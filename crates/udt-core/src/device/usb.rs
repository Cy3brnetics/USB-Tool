//! USB identification helpers.

pub fn speed_name(mbps: u32) -> &'static str {
    match mbps {
        0..=2 => "USB 1.0 Low Speed (1.5 Mbps)",
        3..=12 => "USB 1.1 Full Speed (12 Mbps)",
        13..=480 => "USB 2.0 High Speed (480 Mbps)",
        481..=5000 => "USB 3.2 Gen 1 (5 Gbps)",
        5001..=10000 => "USB 3.2 Gen 2 (10 Gbps)",
        10001..=20000 => "USB 3.2 Gen 2x2 (20 Gbps)",
        _ => "USB4 (40+ Gbps)",
    }
}

/// Best link speed implied by the device's bcdUSB.
pub fn capable_from_version(ver: &str) -> u32 {
    let v: f32 = ver.trim().parse().unwrap_or(2.0);
    if v >= 3.2 {
        10000
    } else if v >= 3.0 {
        5000
    } else if v >= 2.0 {
        480
    } else {
        12
    }
}

/// Vendor/product IDs that legitimate manufacturers never ship. Every
/// entry here has been seen on counterfeit "2TB" sticks and SD readers.
pub fn suspicious_ids(vid: u16, pid: u16) -> Option<&'static str> {
    match (vid, pid) {
        (0xffff, _) => Some(
            "uses an unregistered vendor ID (0xffff) — the classic counterfeit-flash controller",
        ),
        (0x0000, _) => Some("has a null vendor ID — unbranded / counterfeit controller"),
        (0x1234, _) | (0xabcd, _) | (0xdead, _) => {
            Some("uses a placeholder vendor ID — unbranded / counterfeit controller")
        }
        _ => None,
    }
}

/// Well-known flash vendors, so reports can say "SanDisk" instead of "0781".
pub fn vendor_name(vid: u16) -> Option<&'static str> {
    Some(match vid {
        0x0781 => "SanDisk",
        0x0951 => "Kingston",
        0x090c => "Silicon Motion",
        0x058f => "Alcor Micro",
        0x13fe => "Phison",
        0x1908 => "GEMBIRD",
        0x8564 => "Transcend",
        0x05dc => "Lexar",
        0x04e8 => "Samsung",
        0x0930 => "Toshiba / Kioxia",
        0x154b => "PNY",
        0x18a5 => "Verbatim",
        0x125f => "ADATA",
        0x0bda => "Realtek (card reader)",
        0x05e3 => "Genesys Logic",
        0x14cd => "Super Top",
        0x1f75 => "Innostor",
        0x346d => "USB Disk (generic)",
        0x048d => "Integrated Technology Express",
        0x0dd8 => "Netac",
        0x1e3d => "Chipsbank",
        0x0204 => "Chipsbank (legacy)",
        0x0bc2 => "Seagate",
        0x1058 => "Western Digital",
        0x174c => "ASMedia",
        0x152d => "JMicron",
        0x2537 => "Norelsys",
        0x0480 => "Toshiba America",
        0x0b95 => "ASIX",
        _ => return None,
    })
}
