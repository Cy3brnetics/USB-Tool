//! Whole-device / image checksums.

use serde::Serialize;

use super::meter::Throughput;
use crate::Result;
use crate::io::Target;
use crate::progress::Ctx;

#[derive(Debug, Clone, Serialize)]
pub struct HashReport {
    pub target: String,
    pub bytes: u64,
    pub sha256: String,
    pub matches: Option<bool>,
    pub read: Throughput,
}

/// SHA-256 of a device or file. `len` limits it to a prefix (e.g. the size of
/// an image that was flashed to a larger stick).
pub fn sha256(t: &Target, len: Option<u64>, expect: Option<&str>, ctx: &Ctx) -> Result<HashReport> {
    let len = len.unwrap_or(t.size()).min(t.size());
    let (sha, read) = super::image::hash_range(t, len, "Hashing", ctx)?;
    Ok(HashReport {
        target: t.path().display().to_string(),
        bytes: len,
        matches: expect.map(|e| e.trim().eq_ignore_ascii_case(&sha)),
        sha256: sha,
        read,
    })
}
