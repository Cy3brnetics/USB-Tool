//! SMART health over SCSI/ATA Translation (SAT): ATA PASS-THROUGH (16/12)
//! sent with SG_IO. This is what USB-SATA bridges (ASMedia, JMicron, VIA,
//! Realtek in SATA mode, most UAS enclosures) and Linux libata expose.
//!
//! Everything here is read-only: IDENTIFY DEVICE, SMART READ DATA,
//! SMART READ THRESHOLDS and SMART RETURN STATUS.

use std::fs::OpenOptions;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;

use serde::Serialize;

use super::{Finding, Severity};
use crate::{Error, Result};

const SG_IO: libc::c_ulong = 0x2285;
const SG_DXFER_NONE: i32 = -1;
const SG_DXFER_FROM_DEV: i32 = -3;

#[repr(C)]
struct SgIoHdr {
    interface_id: i32,
    dxfer_direction: i32,
    cmd_len: u8,
    mx_sb_len: u8,
    iovec_count: u16,
    dxfer_len: u32,
    dxferp: *mut libc::c_void,
    cmdp: *const u8,
    sbp: *mut u8,
    timeout: u32,
    flags: u32,
    pack_id: i32,
    usr_ptr: *mut libc::c_void,
    status: u8,
    masked_status: u8,
    msg_status: u8,
    sb_len_wr: u8,
    host_status: u16,
    driver_status: u16,
    resid: i32,
    duration: u32,
    info: u32,
}

/// An ATA taskfile command.
#[derive(Clone, Copy)]
struct Ata {
    command: u8,
    features: u8,
    count: u8,
    lba_low: u8,
    lba_mid: u8,
    lba_high: u8,
    /// true: PIO data-in of `count` sectors; false: non-data.
    data_in: bool,
    /// Ask for the result registers back (needed for SMART RETURN STATUS).
    check: bool,
}

const SMART_LBA_MID: u8 = 0x4F;
const SMART_LBA_HIGH: u8 = 0xC2;

impl Ata {
    fn identify() -> Self {
        Self {
            command: 0xEC,
            features: 0,
            count: 1,
            lba_low: 0,
            lba_mid: 0,
            lba_high: 0,
            data_in: true,
            check: false,
        }
    }
    fn smart(feature: u8, data_in: bool) -> Self {
        Self {
            command: 0xB0,
            features: feature,
            count: if data_in { 1 } else { 0 },
            lba_low: 0,
            lba_mid: SMART_LBA_MID,
            lba_high: SMART_LBA_HIGH,
            data_in,
            check: !data_in,
        }
    }
    fn cdb16(&self) -> Vec<u8> {
        // protocol: 4 = PIO data-in, 3 = non-data
        let proto = if self.data_in { 4 } else { 3 };
        let mut b2 = if self.data_in { 0x0E } else { 0x00 }; // t_dir=in, byt_blok, t_length=count
        if self.check {
            b2 |= 0x20;
        }
        vec![
            0x85,
            proto << 1,
            b2,
            0,
            self.features,
            0,
            self.count,
            0,
            self.lba_low,
            0,
            self.lba_mid,
            0,
            self.lba_high,
            0,
            self.command,
            0,
        ]
    }
    fn cdb12(&self) -> Vec<u8> {
        let proto = if self.data_in { 4 } else { 3 };
        let mut b2 = if self.data_in { 0x0E } else { 0x00 };
        if self.check {
            b2 |= 0x20;
        }
        vec![
            0xA1,
            proto << 1,
            b2,
            self.features,
            self.count,
            self.lba_low,
            self.lba_mid,
            self.lba_high,
            0,
            self.command,
            0,
            0,
        ]
    }
}

/// Result registers returned by a check-condition ATA command.
#[derive(Debug, Default, Clone, Copy)]
struct Regs {
    lba_mid: u8,
    lba_high: u8,
    status: u8,
}

fn sg_io(fd: i32, cdb: &[u8], data: Option<&mut [u8]>) -> std::io::Result<(Regs, bool)> {
    let mut sense = [0u8; 64];
    let (dir, ptr, len) = match data {
        Some(d) => (
            SG_DXFER_FROM_DEV,
            d.as_mut_ptr() as *mut libc::c_void,
            d.len() as u32,
        ),
        None => (SG_DXFER_NONE, std::ptr::null_mut(), 0),
    };
    let mut h = SgIoHdr {
        interface_id: b'S' as i32,
        dxfer_direction: dir,
        cmd_len: cdb.len() as u8,
        mx_sb_len: sense.len() as u8,
        iovec_count: 0,
        dxfer_len: len,
        dxferp: ptr,
        cmdp: cdb.as_ptr(),
        sbp: sense.as_mut_ptr(),
        timeout: 15_000,
        flags: 0,
        pack_id: 0,
        usr_ptr: std::ptr::null_mut(),
        status: 0,
        masked_status: 0,
        msg_status: 0,
        sb_len_wr: 0,
        host_status: 0,
        driver_status: 0,
        resid: 0,
        duration: 0,
        info: 0,
    };
    if unsafe { libc::ioctl(fd, SG_IO as _, &mut h) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if h.host_status != 0 {
        return Err(std::io::Error::other(format!(
            "host status {:#x}",
            h.host_status
        )));
    }
    let mut regs = Regs::default();
    let mut ok = h.status == 0;
    let sb = &sense[..h.sb_len_wr as usize];
    if sb.len() >= 8 {
        let resp = sb[0] & 0x7F;
        if resp == 0x72 || resp == 0x73 {
            // Descriptor format: look for the ATA Status Return descriptor.
            let key = sb[1] & 0x0F;
            let mut i = 8;
            let end = (8 + sb[7] as usize).min(sb.len());
            while i + 1 < end {
                let (code, dl) = (sb[i], sb[i + 1] as usize);
                if code == 0x09 && i + 13 < sb.len() {
                    regs = Regs {
                        lba_mid: sb[i + 9],
                        lba_high: sb[i + 11],
                        status: sb[i + 13],
                    };
                }
                i += 2 + dl;
            }
            // RECOVERED ERROR / NO SENSE with ATA info = success with registers.
            ok = matches!(key, 0x00 | 0x01) && regs.status & 0x01 == 0;
        } else if resp == 0x70 || resp == 0x71 {
            let key = sb[2] & 0x0F;
            ok = matches!(key, 0x00 | 0x01);
        }
    }
    Ok((regs, ok))
}

struct Dev {
    fd: std::fs::File,
    /// Use 12-byte CDBs (some old bridges reject 16).
    short: bool,
}

impl Dev {
    fn cmd(&mut self, a: Ata, data: Option<&mut [u8]>) -> std::io::Result<(Regs, bool)> {
        let fd = self.fd.as_raw_fd();
        let cdb = if self.short { a.cdb12() } else { a.cdb16() };
        sg_io(fd, &cdb, data)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Attribute {
    pub id: u8,
    pub name: &'static str,
    pub current: u8,
    pub worst: u8,
    pub threshold: Option<u8>,
    pub raw: u64,
    /// Pre-failure attribute (vs. old-age/informational).
    pub prefail: bool,
    /// Normalised value is at or below its threshold.
    pub failing: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SmartReport {
    pub device: String,
    /// "sat16" / "sat12"
    pub transport: String,
    pub model: String,
    pub serial: String,
    pub firmware: String,
    pub smart_supported: bool,
    pub smart_enabled: bool,
    /// SMART RETURN STATUS: Some(true) = passed.
    pub passed: Option<bool>,
    pub temperature_c: Option<u32>,
    pub power_on_hours: Option<u64>,
    pub power_cycles: Option<u64>,
    pub reallocated_sectors: Option<u64>,
    pub pending_sectors: Option<u64>,
    pub uncorrectable_sectors: Option<u64>,
    pub attributes: Vec<Attribute>,
    pub findings: Vec<Finding>,
}

pub fn attribute_name(id: u8) -> &'static str {
    match id {
        1 => "Raw_Read_Error_Rate",
        2 => "Throughput_Performance",
        3 => "Spin_Up_Time",
        4 => "Start_Stop_Count",
        5 => "Reallocated_Sector_Ct",
        7 => "Seek_Error_Rate",
        8 => "Seek_Time_Performance",
        9 => "Power_On_Hours",
        10 => "Spin_Retry_Count",
        11 => "Calibration_Retry_Count",
        12 => "Power_Cycle_Count",
        13 => "Read_Soft_Error_Rate",
        170 => "Available_Reservd_Space",
        171 => "Program_Fail_Count",
        172 => "Erase_Fail_Count",
        173 => "Wear_Leveling_Count",
        174 => "Unexpect_Power_Loss_Ct",
        177 => "Wear_Leveling_Count",
        179 => "Used_Rsvd_Blk_Cnt_Tot",
        181 => "Program_Fail_Cnt_Total",
        182 => "Erase_Fail_Count_Total",
        183 => "Runtime_Bad_Block",
        184 => "End-to-End_Error",
        187 => "Reported_Uncorrect",
        188 => "Command_Timeout",
        189 => "High_Fly_Writes",
        190 => "Airflow_Temperature_Cel",
        191 => "G-Sense_Error_Rate",
        192 => "Power-Off_Retract_Count",
        193 => "Load_Cycle_Count",
        194 => "Temperature_Celsius",
        195 => "Hardware_ECC_Recovered",
        196 => "Reallocated_Event_Count",
        197 => "Current_Pending_Sector",
        198 => "Offline_Uncorrectable",
        199 => "UDMA_CRC_Error_Count",
        200 => "Multi_Zone_Error_Rate",
        202 => "Percent_Lifetime_Remain",
        231 => "SSD_Life_Left",
        232 => "Available_Reservd_Space",
        233 => "Media_Wearout_Indicator",
        235 => "POR_Recovery_Count",
        240 => "Head_Flying_Hours",
        241 => "Total_LBAs_Written",
        242 => "Total_LBAs_Read",
        _ => "Unknown_Attribute",
    }
}

fn ata_string(id: &[u8], from_word: usize, words: usize) -> String {
    let mut s = Vec::with_capacity(words * 2);
    for w in from_word..from_word + words {
        s.push(id[w * 2 + 1]);
        s.push(id[w * 2]);
    }
    String::from_utf8_lossy(&s).trim().to_string()
}

fn word(id: &[u8], w: usize) -> u16 {
    u16::from_le_bytes([id[w * 2], id[w * 2 + 1]])
}

/// Parse SMART READ DATA + READ THRESHOLDS sectors.
pub fn parse_attributes(data: &[u8; 512], thresholds: Option<&[u8; 512]>) -> Vec<Attribute> {
    let mut out = Vec::new();
    for i in 0..30 {
        let e = &data[2 + i * 12..2 + i * 12 + 12];
        let id = e[0];
        if id == 0 {
            continue;
        }
        let flags = u16::from_le_bytes([e[1], e[2]]);
        let mut raw = [0u8; 8];
        raw[..6].copy_from_slice(&e[5..11]);
        let threshold = thresholds.and_then(|t| {
            (0..30)
                .map(|j| &t[2 + j * 12..2 + j * 12 + 12])
                .find(|te| te[0] == id)
                .map(|te| te[1])
        });
        let current = e[3];
        out.push(Attribute {
            id,
            name: attribute_name(id),
            current,
            worst: e[4],
            threshold,
            raw: u64::from_le_bytes(raw),
            prefail: flags & 1 != 0,
            failing: threshold.is_some_and(|t| t > 0 && current <= t),
        });
    }
    out
}

impl Attribute {
    /// Raw value decoded the way smartctl shows it for packed attributes.
    pub fn raw_display(&self) -> String {
        let w = |i: u32| (self.raw >> (16 * i)) & 0xFFFF;
        match self.id {
            9 | 240 => format!("{} h", self.raw & 0xFFFF_FFFF),
            190 | 194 => {
                let (t, lo, hi) = (
                    self.raw & 0xFF,
                    (self.raw >> 16) & 0xFF,
                    (self.raw >> 32) & 0xFF,
                );
                if lo > 0 && hi >= lo && hi < 150 {
                    format!("{t} °C (min/max {lo}/{hi})")
                } else {
                    format!("{t} °C")
                }
            }
            188 => format!("{} {} {}", w(0), w(1), w(2)),
            _ => self.raw.to_string(),
        }
    }
}

fn summarize(r: &mut SmartReport) {
    let get = |id: u8| r.attributes.iter().find(|a| a.id == id);
    r.temperature_c = get(194)
        .or_else(|| get(190))
        .map(|a| (a.raw & 0xFF) as u32)
        .filter(|&t| t > 0 && t < 120);
    r.power_on_hours = get(9).map(|a| a.raw & 0xFFFF_FFFF);
    r.power_cycles = get(12).map(|a| a.raw & 0xFFFF_FFFF);
    r.reallocated_sectors = get(5).map(|a| a.raw & 0xFFFF_FFFF);
    r.pending_sectors = get(197).map(|a| a.raw & 0xFFFF_FFFF);
    r.uncorrectable_sectors = get(198).map(|a| a.raw & 0xFFFF_FFFF);

    let mut f = Vec::new();
    let mut push = |s, m: String| {
        f.push(Finding {
            severity: s,
            message: m,
        })
    };
    if r.passed == Some(false) {
        push(
            Severity::Bad,
            "SMART overall health: FAILING (drive predicts its own failure)".into(),
        );
    }
    for a in r.attributes.iter().filter(|a| a.failing) {
        push(
            if a.prefail {
                Severity::Bad
            } else {
                Severity::Warn
            },
            format!(
                "attribute {} {} below threshold ({} ≤ {})",
                a.id,
                a.name,
                a.current,
                a.threshold.unwrap_or(0)
            ),
        );
    }
    for (v, what) in [
        (r.reallocated_sectors, "reallocated sectors"),
        (r.pending_sectors, "sectors pending reallocation"),
        (r.uncorrectable_sectors, "offline-uncorrectable sectors"),
    ] {
        if let Some(n) = v.filter(|&n| n > 0) {
            push(Severity::Warn, format!("{n} {what}"));
        }
    }
    if let Some(t) = r.temperature_c.filter(|&t| t >= 60) {
        push(Severity::Warn, format!("running hot: {t} °C"));
    }
    if r.passed == Some(true)
        && !r.attributes.iter().any(|a| a.failing)
        && r.reallocated_sectors.unwrap_or(0)
            + r.pending_sectors.unwrap_or(0)
            + r.uncorrectable_sectors.unwrap_or(0)
            == 0
        && r.temperature_c.is_none_or(|t| t < 60)
    {
        push(Severity::Info, "SMART health check passed".into());
    }
    r.findings = f;
}

/// Read SMART from a drive behind a SAT-capable path. Needs root.
pub fn read(path: &str) -> Result<SmartReport> {
    let fd = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| Error::io(path, e))?;
    let mut dev = Dev { fd, short: false };
    let mut id = [0u8; 512];
    let mut got = matches!(dev.cmd(Ata::identify(), Some(&mut id)), Ok((_, true)));
    if !got || id.iter().all(|&b| b == 0) {
        dev.short = true;
        id = [0; 512];
        got = matches!(dev.cmd(Ata::identify(), Some(&mut id)), Ok((_, true)));
    }
    if !got || id.iter().all(|&b| b == 0) {
        return Err(Error::NoSmart(
            "no SMART: this drive or its USB bridge doesn't pass ATA commands through (no SAT); \
             most USB flash sticks and SD readers have no SMART",
        ));
    }
    let supported = word(&id, 82) & 1 != 0;
    let enabled = word(&id, 85) & 1 != 0;
    let mut r = SmartReport {
        device: path.into(),
        transport: if dev.short { "sat12" } else { "sat16" }.into(),
        model: ata_string(&id, 27, 20),
        serial: ata_string(&id, 10, 10),
        firmware: ata_string(&id, 23, 4),
        smart_supported: supported,
        smart_enabled: enabled,
        passed: None,
        temperature_c: None,
        power_on_hours: None,
        power_cycles: None,
        reallocated_sectors: None,
        pending_sectors: None,
        uncorrectable_sectors: None,
        attributes: vec![],
        findings: vec![],
    };
    if supported && enabled {
        let mut data = [0u8; 512];
        if let Ok((_, true)) = dev.cmd(Ata::smart(0xD0, true), Some(&mut data)) {
            let mut th = [0u8; 512];
            let thr = matches!(
                dev.cmd(Ata::smart(0xD1, true), Some(&mut th)),
                Ok((_, true))
            );
            r.attributes = parse_attributes(&data, thr.then_some(&th));
        }
        if let Ok((regs, _)) = dev.cmd(Ata::smart(0xDA, false), None) {
            r.passed = match (regs.lba_mid, regs.lba_high) {
                (0x4F, 0xC2) => Some(true),
                (0xF4, 0x2C) => Some(false),
                _ => None,
            };
        }
    } else if supported {
        r.findings.push(Finding {
            severity: Severity::Warn,
            message: "SMART is supported but disabled on this drive".into(),
        });
    }
    if supported && enabled {
        summarize(&mut r);
    }
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cdbs() {
        let c = Ata::smart(0xD0, true).cdb16();
        assert_eq!(c.len(), 16);
        assert_eq!(&c[..3], &[0x85, 0x08, 0x0E]);
        assert_eq!((c[4], c[10], c[12], c[14]), (0xD0, 0x4F, 0xC2, 0xB0));
        let s = Ata::smart(0xDA, false).cdb12();
        assert_eq!(&s[..3], &[0xA1, 0x06, 0x20]);
        assert_eq!(s[9], 0xB0);
    }

    #[test]
    fn parse_and_summarize() {
        let mut d = [0u8; 512];
        let mut t = [0u8; 512];
        // id 5: reallocated, current 100 thr 10, raw 8
        d[2..14].copy_from_slice(&[5, 0x33, 0, 100, 100, 8, 0, 0, 0, 0, 0, 0]);
        t[2..4].copy_from_slice(&[5, 10]);
        // id 194: temperature raw 0x...2A = 42 °C with min/max in upper bytes
        d[14..26].copy_from_slice(&[194, 0x22, 0, 42, 50, 42, 0, 18, 0, 55, 0, 0]);
        // id 1: failing (current 5 ≤ thr 6), prefail
        d[26..38].copy_from_slice(&[1, 0x0F, 0, 5, 5, 0, 0, 0, 0, 0, 0, 0]);
        t[14..16].copy_from_slice(&[1, 6]);
        let attrs = parse_attributes(&d, Some(&t));
        assert_eq!(attrs.len(), 3);
        let mut r = SmartReport {
            device: "x".into(),
            transport: "sat16".into(),
            model: String::new(),
            serial: String::new(),
            firmware: String::new(),
            smart_supported: true,
            smart_enabled: true,
            passed: Some(true),
            temperature_c: None,
            power_on_hours: None,
            power_cycles: None,
            reallocated_sectors: None,
            pending_sectors: None,
            uncorrectable_sectors: None,
            attributes: attrs,
            findings: vec![],
        };
        summarize(&mut r);
        assert_eq!(r.temperature_c, Some(42));
        assert_eq!(r.reallocated_sectors, Some(8));
        assert!(
            r.findings
                .iter()
                .any(|f| matches!(f.severity, Severity::Bad))
        );
    }

    #[test]
    fn ata_strings_are_byte_swapped() {
        let mut id = [0u8; 512];
        id[54..58].copy_from_slice(b"TSSE"); // word 27.. = "ST" "ES"
        assert_eq!(ata_string(&id, 27, 2), "STES");
    }
}
