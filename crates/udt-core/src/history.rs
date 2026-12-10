//! Per-drive history: every report is appended to a JSON-lines log keyed by
//! the drive fingerprint, so you can watch a stick degrade over months.

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::{Error, Result};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub time: u64,
    pub fingerprint: String,
    pub device: String,
    pub name: String,
    pub op: String,
    pub summary: String,
    pub report: serde_json::Value,
}

fn base(var: &str, fallback: &str) -> PathBuf {
    std::env::var_os(var)
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(fallback)))
        .unwrap_or_else(|| PathBuf::from("/tmp"))
        .join("udt")
}

pub fn data_dir() -> PathBuf {
    base("XDG_DATA_HOME", ".local/share")
}

pub fn state_dir() -> PathBuf {
    base("XDG_STATE_HOME", ".local/state")
}

fn log_path() -> PathBuf {
    data_dir().join("history.jsonl")
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn record(e: &Entry) -> Result<()> {
    let dir = data_dir();
    fs::create_dir_all(&dir).map_err(|err| Error::io(dir.display().to_string(), err))?;
    let p = log_path();
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&p)
        .map_err(|err| Error::io(p.display().to_string(), err))?;
    let line = serde_json::to_string(e).map_err(|err| Error::Invalid(err.to_string()))?;
    writeln!(f, "{line}").map_err(|err| Error::io(p.display().to_string(), err))
}

pub fn load(fingerprint: Option<&str>) -> Vec<Entry> {
    let Ok(f) = fs::File::open(log_path()) else {
        return vec![];
    };
    BufReader::new(f)
        .lines()
        .map_while(|l| l.ok())
        .filter_map(|l| serde_json::from_str::<Entry>(&l).ok())
        .filter(|e| fingerprint.is_none_or(|fp| e.fingerprint == fp))
        .collect()
}
