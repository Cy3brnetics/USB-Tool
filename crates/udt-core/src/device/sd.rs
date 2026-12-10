//! SD card identification (CID register), available when the card sits in a
//! native SD/MMC slot. USB card readers hide the CID.

use serde::Serialize;

use super::{Finding, Severity};

#[derive(Debug, Clone, Serialize)]
pub struct SdCard {
    /// "SD" or "MMC"
    pub kind: String,
    pub manufacturer_id: u8,
    pub manufacturer: Option<String>,
    pub oem_id: String,
    pub product: String,
    pub hw_rev: Option<String>,
    pub fw_rev: Option<String>,
    pub serial: Option<String>,
    pub date: Option<String>,
    pub cid: Option<String>,
    pub csd: Option<String>,
    /// SDSC / SDHC / SDXC / SDUC
    pub capacity_class: String,
}

/// JEDEC/SDA-assigned manufacturer IDs (reverse engineered; the SDA keeps the list private).
pub fn manufacturer(mid: u8) -> Option<&'static str> {
    Some(match mid {
        0x01 => "Panasonic",
        0x02 => "Toshiba / Kioxia",
        0x03 => "SanDisk / Western Digital",
        0x06 => "Ritek",
        0x09 => "ATP",
        0x13 => "Kingmax",
        0x19 => "Dynacard",
        0x1a => "Power Quotient",
        0x1b => "Samsung",
        0x1d => "ADATA",
        0x27 => "Phison (Delkin/Lexar/PNY/Verbatim...)",
        0x28 => "Lexar / Barun",
        0x31 => "Silicon Power",
        0x41 => "Kingston",
        0x51 => "STEC",
        0x5d => "SwissBit",
        0x61 => "Netlist",
        0x63 => "Cactus",
        0x6f => "STMicro (Silicon Motion OEM)",
        0x73 => "Bongiovi",
        0x74 => "Transcend",
        0x76 => "Patriot",
        0x82 => "Sony / Gobe",
        0x9c => "Angelbird / Hoodman",
        0x9f => "Netac / Taishin",
        0xad => "Longsys / Lexar",
        _ => return None,
    })
}

pub fn capacity_class(bytes: u64) -> &'static str {
    match bytes {
        0..=2_147_483_648 => "SDSC",
        2_147_483_649..=34_359_738_368 => "SDHC",
        34_359_738_369..=2_199_023_255_552 => "SDXC",
        _ => "SDUC",
    }
}

impl SdCard {
    pub fn findings(&self, size: u64) -> Vec<Finding> {
        let mut f = Vec::new();
        if self.manufacturer_id == 0 || self.manufacturer.is_none() {
            f.push(Finding {
                severity: Severity::Warn,
                message: format!(
                    "unknown SD manufacturer ID 0x{:02x} (OEM \"{}\") — no-name or counterfeit card",
                    self.manufacturer_id, self.oem_id
                ),
            });
        }
        if self.kind == "SD" && capacity_class(size) == "SDSC" && size > 0 && size < 1 << 30 {
            f.push(Finding {
                severity: Severity::Info,
                message: "tiny SDSC card — FAT16 recommended".into(),
            });
        }
        f
    }
}
