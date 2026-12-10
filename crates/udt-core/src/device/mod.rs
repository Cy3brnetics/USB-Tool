//! Device discovery: what is plugged in, how it is connected, and whether it
//! is safe to touch.

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{Error, Result};

#[cfg(target_os = "linux")]
mod linux;
pub mod sd;
pub mod smart;
pub mod usb;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Usb,
    /// Native SD/MMC slot (full CID/CSD access).
    Mmc,
    Sata,
    Nvme,
    Scsi,
    Virtual,
    /// A plain file standing in for a device (images, tests).
    File,
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
pub struct UsbLink {
    pub vid: u16,
    pub pid: u16,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub serial: Option<String>,
    /// Speed the link actually negotiated, in Mbit/s.
    pub negotiated_mbps: u32,
    /// bcdUSB the device advertises (e.g. "3.20").
    pub usb_version: String,
    /// Best speed the device claims to support, in Mbit/s.
    pub capable_mbps: u32,
    /// USB-attached SCSI (UAS) vs legacy Bulk-Only Transport.
    pub driver: Option<String>,
    pub max_power_ma: Option<u32>,
    /// Physical port path, stable across reboots (e.g. "7-4.4").
    pub port: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Partition {
    pub path: String,
    pub number: u32,
    pub start: u64,
    pub size: u64,
    pub fstype: Option<String>,
    pub label: Option<String>,
    pub uuid: Option<String>,
    pub mountpoints: Vec<String>,
    /// Device-mapper / LUKS layers stacked on top of this partition.
    pub holders: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Warn,
    Bad,
}

/// Something noteworthy found during identification.
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub severity: Severity,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Device {
    /// Kernel name ("sde", "mmcblk0") or file name.
    pub name: String,
    pub path: String,
    pub vendor: Option<String>,
    pub model: Option<String>,
    pub serial: Option<String>,
    pub revision: Option<String>,
    pub size: u64,
    pub logical_sector: u32,
    pub physical_sector: u32,
    pub removable: bool,
    pub read_only: bool,
    pub rotational: bool,
    pub transport: Transport,
    pub usb: Option<UsbLink>,
    pub sd: Option<sd::SdCard>,
    pub partition_table: Option<String>,
    pub partitions: Vec<Partition>,
    /// Mountpoints of the whole-disk node (superfloppy filesystems).
    pub mountpoints: Vec<String>,
    /// Hosts the running OS (/, /boot, swap, ...). Never touched.
    pub system: Option<String>,
    pub supports_discard: bool,
    /// Short stable id: hash of vendor/model/serial/size.
    pub fingerprint: String,
    pub findings: Vec<Finding>,
}

impl Device {
    pub fn display_name(&self) -> String {
        let mut s = String::new();
        for p in [&self.vendor, &self.model].into_iter().flatten() {
            if !s.is_empty() {
                s.push(' ');
            }
            s.push_str(p.trim());
        }
        if s.is_empty() { self.name.clone() } else { s }
    }

    /// True if the disk lives inside the machine (not USB / SD / file).
    pub fn is_internal(&self) -> bool {
        !matches!(
            self.transport,
            Transport::Usb | Transport::Mmc | Transport::File
        ) && !self.removable
    }

    pub fn is_mounted(&self) -> bool {
        !self.mountpoints.is_empty()
            || self
                .partitions
                .iter()
                .any(|p| !p.mountpoints.is_empty() || !p.holders.is_empty())
    }

    /// Path of partition `n` ("/dev/sde1", "/dev/mmcblk0p1").
    pub fn partition_path(&self, n: u32) -> String {
        if self.path.ends_with(|c: char| c.is_ascii_digit()) {
            format!("{}p{n}", self.path)
        } else {
            format!("{}{n}", self.path)
        }
    }

    pub(crate) fn finalize(&mut self) {
        let mut h = Sha256::new();
        for s in [&self.vendor, &self.model, &self.serial].into_iter() {
            h.update(s.as_deref().unwrap_or("").trim().as_bytes());
            h.update([0]);
        }
        h.update(self.size.to_le_bytes());
        self.fingerprint = hex::encode(&h.finalize()[..6]);
        self.findings = analyze(self);
    }
}

/// Heuristics that run on identification alone (no I/O).
fn analyze(d: &Device) -> Vec<Finding> {
    let mut f = Vec::new();
    let mut push = |severity, message: String| f.push(Finding { severity, message });

    if let Some(u) = &d.usb {
        if let Some(why) = usb::suspicious_ids(u.vid, u.pid) {
            push(
                Severity::Bad,
                format!("USB ID {:04x}:{:04x} {why}", u.vid, u.pid),
            );
        }
        if u.capable_mbps >= 5000 && u.negotiated_mbps <= 480 {
            push(
                Severity::Warn,
                format!(
                    "USB {} device running at {} — plug it into a USB 3 port / use a USB 3 cable",
                    u.usb_version,
                    usb::speed_name(u.negotiated_mbps)
                ),
            );
        } else if u.capable_mbps <= 480 && d.size >= 64_000_000_000 {
            push(
                Severity::Warn,
                format!(
                    "{} drive is USB 2.0 only — expect ≤ 40 MB/s",
                    crate::units::bytes_dec(d.size)
                ),
            );
        }
        if u.driver.as_deref() == Some("usb-storage") && u.capable_mbps >= 5000 {
            push(
                Severity::Info,
                "using Bulk-Only Transport (no UAS) — slightly slower random I/O".into(),
            );
        }
    }
    let placeholder = |s: &Option<String>| {
        s.as_deref().map(|v| {
            let v = v.trim().to_ascii_lowercase();
            [
                "vendorco",
                "productcode",
                "generic",
                "usb disk",
                "mass storage",
                "udisk",
                "disk 2.0",
                "",
            ]
            .contains(&v.as_str())
        })
    };
    if placeholder(&d.vendor) == Some(true) && placeholder(&d.model) == Some(true) {
        push(
            Severity::Warn,
            "placeholder vendor/model strings — typical of no-name or counterfeit controllers"
                .into(),
        );
    }
    // Marketing sizes are decimal; flag sizes that match no common SKU at all.
    if matches!(d.transport, Transport::Usb | Transport::Mmc) && d.size > 0 {
        let gb = d.size as f64 / 1e9;
        let skus = [
            1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 128.0, 256.0, 512.0, 1000.0, 1024.0, 2000.0,
            2048.0,
        ];
        let nearest = skus
            .iter()
            .map(|s| (s, gb / s))
            .filter(|(_, r)| (0.85..=1.0).contains(r))
            .count();
        if nearest == 0 && gb > 2.0 {
            push(
                Severity::Info,
                format!("{gb:.1} GB matches no standard capacity"),
            );
        }
    }
    if let Some(sd) = &d.sd {
        f.extend(sd.findings(d.size));
    }
    f
}

/// List all block devices (removable / external first).
pub fn list() -> Result<Vec<Device>> {
    #[cfg(target_os = "linux")]
    {
        let mut v = linux::enumerate()?;
        v.iter_mut().for_each(Device::finalize);
        v.sort_by_key(|d| (d.is_internal(), d.name.clone()));
        Ok(v)
    }
    #[cfg(not(target_os = "linux"))]
    Err(Error::Unsupported("device enumeration"))
}

/// Resolve "sde", "/dev/sde", a /dev/disk/by-id link, a fingerprint, or a regular file.
pub fn resolve(spec: &str) -> Result<Device> {
    let path = std::path::Path::new(spec);
    if let Ok(meta) = std::fs::metadata(path)
        && meta.is_file()
    {
        return Ok(file_device(path, meta.len()));
    }
    let canon = std::fs::canonicalize(path)
        .ok()
        .map(|p| p.display().to_string());
    let devs = list()?;
    devs.into_iter()
        .find(|d| {
            d.name == spec
                || d.path == spec
                || Some(&d.path) == canon.as_ref()
                || d.fingerprint == spec
                || d.serial.as_deref() == Some(spec)
        })
        .ok_or_else(|| Error::NotFound(spec.to_string()))
}

fn file_device(path: &std::path::Path, size: u64) -> Device {
    let mut d = Device {
        name: path
            .file_name()
            .map(|n| n.to_string_lossy().into())
            .unwrap_or_default(),
        path: path.display().to_string(),
        vendor: None,
        model: Some("image file".into()),
        serial: None,
        revision: None,
        size,
        logical_sector: 512,
        physical_sector: 512,
        removable: true,
        read_only: false,
        rotational: false,
        transport: Transport::File,
        usb: None,
        sd: None,
        partition_table: None,
        partitions: vec![],
        mountpoints: vec![],
        system: None,
        supports_discard: false,
        fingerprint: String::new(),
        findings: vec![],
    };
    d.finalize();
    d
}
