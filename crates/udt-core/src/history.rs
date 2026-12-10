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

/// When running as root via sudo/pkexec, the user who asked for it:
/// (uid, gid, home). History belongs in their home, not root's.
pub fn invoking_user() -> Option<(u32, u32, PathBuf)> {
    if unsafe { libc::geteuid() } != 0 {
        return None;
    }
    let uid: u32 = std::env::var("SUDO_UID")
        .or_else(|_| std::env::var("PKEXEC_UID"))
        .ok()?
        .parse()
        .ok()?;
    if uid == 0 {
        return None;
    }
    let pw = unsafe { libc::getpwuid(uid) };
    if pw.is_null() {
        return None;
    }
    let (gid, dir) = unsafe {
        let p = &*pw;
        (
            p.pw_gid,
            std::ffi::CStr::from_ptr(p.pw_dir)
                .to_string_lossy()
                .into_owned(),
        )
    };
    Some((uid, gid, PathBuf::from(dir)))
}

fn base(var: &str, fallback: &str) -> PathBuf {
    if let Some((_, _, home)) = invoking_user() {
        return home.join(fallback).join("udt");
    }
    std::env::var_os(var)
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(fallback)))
        .unwrap_or_else(|| PathBuf::from("/tmp"))
        .join("udt")
}

/// Create `dir` (and parents under the user's home) owned by the invoking
/// user when running elevated.
pub fn ensure_dir(dir: &std::path::Path) -> Result<()> {
    let missing: Vec<PathBuf> = dir
        .ancestors()
        .take_while(|a| !a.exists())
        .map(PathBuf::from)
        .collect();
    fs::create_dir_all(dir).map_err(|err| Error::io(dir.display().to_string(), err))?;
    for d in missing {
        give_to_user(&d);
    }
    Ok(())
}

/// chown a path we created as root back to the invoking user.
pub fn give_to_user(p: &std::path::Path) {
    use std::os::unix::ffi::OsStrExt;
    if let Some((uid, gid, _)) = invoking_user()
        && let Ok(c) = std::ffi::CString::new(p.as_os_str().as_bytes())
    {
        unsafe { libc::chown(c.as_ptr(), uid, gid) };
    }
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
    ensure_dir(&dir)?;
    let p = log_path();
    let fresh = !p.exists();
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&p)
        .map_err(|err| Error::io(p.display().to_string(), err))?;
    let line = serde_json::to_string(e).map_err(|err| Error::Invalid(err.to_string()))?;
    writeln!(f, "{line}").map_err(|err| Error::io(p.display().to_string(), err))?;
    if fresh {
        give_to_user(&p);
    }
    Ok(())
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
