//! Linux discovery via sysfs + udev's database. No root required.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use super::{Device, Partition, Transport, UsbLink, sd::SdCard, usb};
use crate::Result;

const SYSTEM_MOUNTS: &[&str] = &[
    "/",
    "/boot",
    "/boot/efi",
    "/efi",
    "/usr",
    "/var",
    "/home",
    "/nix",
    "/gnu",
];

fn read(p: impl AsRef<Path>) -> Option<String> {
    fs::read_to_string(p)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn read_u64(p: impl AsRef<Path>) -> Option<u64> {
    read(p)?.parse().ok()
}

/// udev properties for a block device ("E:KEY=value" lines).
fn udev_props(devnum: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    if let Ok(s) = fs::read_to_string(format!("/run/udev/data/b{devnum}")) {
        for line in s.lines() {
            if let Some((k, v)) = line.strip_prefix("E:").and_then(|l| l.split_once('=')) {
                m.insert(k.to_string(), v.to_string());
            }
        }
    }
    m
}

/// maj:min -> mountpoints, plus active swap devices.
fn mount_table() -> HashMap<String, Vec<String>> {
    let mut m: HashMap<String, Vec<String>> = HashMap::new();
    if let Ok(s) = fs::read_to_string("/proc/self/mountinfo") {
        for line in s.lines() {
            let f: Vec<&str> = line.split(' ').collect();
            if f.len() > 4 {
                let mp = f[4].replace("\\040", " ");
                m.entry(f[2].to_string()).or_default().push(mp);
            }
        }
    }
    if let Ok(s) = fs::read_to_string("/proc/swaps") {
        for line in s.lines().skip(1) {
            if let Some(dev) = line.split_whitespace().next()
                && let Ok(real) = fs::canonicalize(dev)
            {
                let name = real.file_name().unwrap().to_string_lossy().to_string();
                if let Some(num) = find_devnum(&name) {
                    m.entry(num).or_default().push("[SWAP]".into());
                }
            }
        }
    }
    m
}

fn find_devnum(name: &str) -> Option<String> {
    read(format!("/sys/class/block/{name}/dev"))
}

/// Recursively collect mountpoints of stacked devices (dm-crypt, LVM, md).
fn holder_mounts(
    sys: &Path,
    mounts: &HashMap<String, Vec<String>>,
    out_holders: &mut Vec<String>,
) -> Vec<String> {
    let mut mps = Vec::new();
    let Ok(rd) = fs::read_dir(sys.join("holders")) else {
        return mps;
    };
    for h in rd.flatten() {
        let name = h.file_name().to_string_lossy().to_string();
        let hsys = PathBuf::from(format!("/sys/class/block/{name}"));
        let label = read(hsys.join("dm/name"))
            .map(|n| format!("{name} ({n})"))
            .unwrap_or(name.clone());
        out_holders.push(label);
        if let Some(num) = read(hsys.join("dev"))
            && let Some(m) = mounts.get(&num)
        {
            mps.extend(m.iter().cloned());
        }
        mps.extend(holder_mounts(&hsys, mounts, out_holders));
    }
    mps
}

fn system_reason(mps: &[String]) -> Option<String> {
    mps.iter()
        .find(|m| SYSTEM_MOUNTS.contains(&m.as_str()) || m.as_str() == "[SWAP]")
        .map(|m| format!("hosts {m}"))
}

pub fn enumerate() -> Result<Vec<Device>> {
    let mounts = mount_table();
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir("/sys/block") else {
        return Ok(out);
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if ["loop", "ram", "zram", "dm-", "md", "sr", "fd", "nbd"]
            .iter()
            .any(|p| name.starts_with(p))
        {
            continue;
        }
        let sys = e.path();
        let size = read_u64(sys.join("size")).unwrap_or(0) * 512;
        if size == 0 && read(sys.join("removable")).as_deref() != Some("1") {
            continue;
        }
        if let Some(d) = probe(&name, &sys, size, &mounts) {
            out.push(d);
        }
    }
    Ok(out)
}

fn probe(
    name: &str,
    sys: &Path,
    size: u64,
    mounts: &HashMap<String, Vec<String>>,
) -> Option<Device> {
    let devnum = read(sys.join("dev"))?;
    let props = udev_props(&devnum);
    let real = fs::canonicalize(sys).ok()?.display().to_string();
    let transport =
        if props.get("ID_BUS").map(|s| s.as_str()) == Some("usb") || real.contains("/usb") {
            Transport::Usb
        } else if real.contains("/mmc_host/") {
            Transport::Mmc
        } else if name.starts_with("nvme") {
            Transport::Nvme
        } else if real.contains("/ata") {
            Transport::Sata
        } else if real.contains("/virtual/") {
            Transport::Virtual
        } else if real.contains("/host") {
            Transport::Scsi
        } else {
            Transport::Unknown
        };

    let dev = sys.join("device");
    let usb = if transport == Transport::Usb {
        usb_link(&dev)
    } else {
        None
    };
    let sd = if transport == Transport::Mmc {
        sd_card(&dev, size)
    } else {
        None
    };

    let vendor = props
        .get("ID_VENDOR")
        .cloned()
        .or_else(|| read(dev.join("vendor")))
        .or_else(|| sd.as_ref().and_then(|s| s.manufacturer.clone()));
    let model = props
        .get("ID_MODEL")
        .map(|s| s.replace('_', " "))
        .or_else(|| read(dev.join("model")))
        .or_else(|| read(dev.join("name")));
    let serial = props
        .get("ID_SERIAL_SHORT")
        .cloned()
        .or_else(|| usb.as_ref().and_then(|u| u.serial.clone()))
        .or_else(|| sd.as_ref().and_then(|s| s.serial.clone()));

    // partitions
    let mut partitions = Vec::new();
    if let Ok(rd) = fs::read_dir(sys) {
        for p in rd.flatten() {
            let ps = p.path();
            if !ps.join("partition").exists() {
                continue;
            }
            let pname = p.file_name().to_string_lossy().to_string();
            let pnum = read(ps.join("dev")).unwrap_or_default();
            let pp = udev_props(&pnum);
            let mut holders = Vec::new();
            let mut mps = mounts.get(&pnum).cloned().unwrap_or_default();
            mps.extend(holder_mounts(&ps, mounts, &mut holders));
            partitions.push(Partition {
                path: format!("/dev/{pname}"),
                number: read(ps.join("partition"))
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0),
                start: read_u64(ps.join("start")).unwrap_or(0) * 512,
                size: read_u64(ps.join("size")).unwrap_or(0) * 512,
                fstype: pp.get("ID_FS_TYPE").cloned(),
                label: pp.get("ID_FS_LABEL").cloned(),
                uuid: pp.get("ID_FS_UUID").cloned(),
                mountpoints: mps,
                holders,
            });
        }
    }
    partitions.sort_by_key(|p| p.number);

    let mut holders = Vec::new();
    let mut disk_mps = mounts.get(&devnum).cloned().unwrap_or_default();
    disk_mps.extend(holder_mounts(sys, mounts, &mut holders));
    let all_mps: Vec<String> = disk_mps
        .iter()
        .chain(partitions.iter().flat_map(|p| p.mountpoints.iter()))
        .cloned()
        .collect();

    let mut d = Device {
        name: name.to_string(),
        path: format!("/dev/{name}"),
        vendor,
        model,
        serial,
        revision: props
            .get("ID_REVISION")
            .cloned()
            .or_else(|| read(dev.join("rev"))),
        size,
        logical_sector: read(sys.join("queue/logical_block_size"))
            .and_then(|s| s.parse().ok())
            .unwrap_or(512),
        physical_sector: read(sys.join("queue/physical_block_size"))
            .and_then(|s| s.parse().ok())
            .unwrap_or(512),
        removable: read(sys.join("removable")).as_deref() == Some("1"),
        read_only: read(sys.join("ro")).as_deref() == Some("1"),
        rotational: read(sys.join("queue/rotational")).as_deref() == Some("1"),
        transport,
        usb,
        sd,
        partition_table: props
            .get("ID_PART_TABLE_TYPE")
            .map(|t| if t == "dos" { "mbr".into() } else { t.clone() }),
        partitions,
        mountpoints: disk_mps,
        system: system_reason(&all_mps),
        supports_discard: read_u64(sys.join("queue/discard_max_bytes")).unwrap_or(0) > 0,
        fingerprint: String::new(),
        findings: vec![],
    };
    if d.system.is_none() && !holders.is_empty() {
        d.mountpoints
            .extend(holders.into_iter().map(|h| format!("[held by {h}]")));
    }
    Some(d)
}

fn usb_link(dev: &Path) -> Option<UsbLink> {
    let mut p = fs::canonicalize(dev).ok()?;
    let mut iface_driver = None;
    loop {
        if iface_driver.is_none() && p.join("bInterfaceClass").exists() {
            iface_driver = fs::read_link(p.join("driver"))
                .ok()
                .and_then(|d| d.file_name().map(|n| n.to_string_lossy().to_string()));
        }
        if p.join("idVendor").exists() {
            break;
        }
        if !p.pop() {
            return None;
        }
    }
    let hex = |f: &str| {
        read(p.join(f))
            .and_then(|s| u16::from_str_radix(&s, 16).ok())
            .unwrap_or(0)
    };
    let version = read(p.join("version")).unwrap_or_else(|| "2.00".into());
    let negotiated: f32 = read(p.join("speed"))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0.0);
    Some(UsbLink {
        vid: hex("idVendor"),
        pid: hex("idProduct"),
        manufacturer: read(p.join("manufacturer")),
        product: read(p.join("product")),
        serial: read(p.join("serial")),
        negotiated_mbps: negotiated.ceil() as u32,
        capable_mbps: usb::capable_from_version(&version),
        usb_version: version,
        driver: iface_driver,
        max_power_ma: read(p.join("bMaxPower")).and_then(|s| s.trim_end_matches("mA").parse().ok()),
        port: p
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default(),
    })
}

fn sd_card(dev: &Path, size: u64) -> Option<SdCard> {
    let kind = read(dev.join("type")).unwrap_or_else(|| "SD".into());
    let mid = read(dev.join("manfid"))
        .and_then(|s| u32::from_str_radix(s.trim_start_matches("0x"), 16).ok())?
        as u8;
    let oem = read(dev.join("oemid"))
        .and_then(|s| u32::from_str_radix(s.trim_start_matches("0x"), 16).ok())
        .map(|v| {
            let b = (v as u16).to_be_bytes();
            if b.iter().all(|c| c.is_ascii_graphic()) {
                String::from_utf8_lossy(&b).to_string()
            } else {
                format!("0x{v:04x}")
            }
        })
        .unwrap_or_default();
    Some(SdCard {
        kind,
        manufacturer_id: mid,
        manufacturer: super::sd::manufacturer(mid).map(String::from),
        oem_id: oem,
        product: read(dev.join("name")).unwrap_or_default(),
        hw_rev: read(dev.join("hwrev")),
        fw_rev: read(dev.join("fwrev")),
        serial: read(dev.join("serial")),
        date: read(dev.join("date")),
        cid: read(dev.join("cid")),
        csd: read(dev.join("csd")),
        capacity_class: super::sd::capacity_class(size).into(),
    })
}
