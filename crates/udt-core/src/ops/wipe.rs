//! Wiping. Note for users: on flash, wear-levelling keeps spare blocks the
//! host can never address, so no overwrite is a forensic guarantee. The
//! strongest practical options are TRIM/secure-discard where supported, or
//! having used encryption from day one (then just destroy the key).

use std::time::Instant;

use serde::{Deserialize, Serialize};

use super::meter::{Meter, Throughput};
use crate::io::{AlignedBuf, Target, chunks};
use crate::pattern::{FastRng, new_seed};
use crate::progress::Ctx;
use crate::{Error, Result};

const CHUNK: u64 = 8 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WipeMode {
    /// Zero-fill the whole device.
    Zero,
    /// Fill with pseudo-random data.
    Random,
    /// Random passes followed by a final zero pass.
    Passes(u8),
    /// TRIM the whole device (fast; the controller erases in the background).
    Discard,
    /// BLKSECDISCARD: discard that must also erase copies (eMMC/SD that support it).
    SecureDiscard,
    /// Only destroy partition tables and filesystem signatures (first/last 16 MiB).
    Quick,
}

#[derive(Debug, Clone, Serialize)]
pub struct WipeReport {
    pub target: String,
    pub mode: WipeMode,
    pub passes: Vec<Throughput>,
    pub verified: Option<bool>,
}

pub fn wipe(t: &Target, mode: WipeMode, verify: bool, ctx: &Ctx) -> Result<WipeReport> {
    let size = t.size();
    let mut passes = Vec::new();
    let mut last_fill: Option<u64> = None; // None = zeros, Some(seed) = random
    match mode {
        WipeMode::Zero => passes.push(fill(t, 0, size, None, "Zero fill", ctx)?),
        WipeMode::Random => {
            let s = new_seed();
            passes.push(fill(t, 0, size, Some(s), "Random fill", ctx)?);
            last_fill = Some(s);
        }
        WipeMode::Passes(n) => {
            for i in 0..n.max(1) {
                passes.push(fill(
                    t,
                    0,
                    size,
                    Some(new_seed()),
                    &format!("Random pass {}/{}", i + 1, n + 1),
                    ctx,
                )?);
            }
            passes.push(fill(
                t,
                0,
                size,
                None,
                &format!("Zero pass {}/{}", n + 1, n + 1),
                ctx,
            )?);
        }
        WipeMode::Discard | WipeMode::SecureDiscard => {
            ctx.progress.phase("Discarding", size);
            t.discard(0, size, mode == WipeMode::SecureDiscard)?;
            ctx.progress.position(size);
        }
        WipeMode::Quick => {
            let edge = (16u64 << 20).min(size / 2);
            passes.push(fill(t, 0, edge, None, "Wiping start", ctx)?);
            passes.push(fill(t, size - edge, size, None, "Wiping end", ctx)?);
        }
    }
    let verified = if verify
        && !matches!(
            mode,
            WipeMode::Discard | WipeMode::SecureDiscard | WipeMode::Quick
        ) {
        Some(check(t, size, last_fill, ctx)?)
    } else {
        None
    };
    t.reread_partitions().ok();
    Ok(WipeReport {
        target: t.path().display().to_string(),
        mode,
        passes,
        verified,
    })
}

fn fill(
    t: &Target,
    start: u64,
    end: u64,
    seed: Option<u64>,
    name: &str,
    ctx: &Ctx,
) -> Result<Throughput> {
    let mut buf = AlignedBuf::new(CHUNK as usize);
    let mut rng = seed.map(FastRng::new);
    let mut m = Meter::new(end - start);
    ctx.progress.phase(name, end - start);
    for (off, len) in chunks(start, end, CHUNK) {
        ctx.cancel.check()?;
        if let Some(r) = rng.as_mut() {
            r.fill(&mut buf[..len]);
        }
        let t0 = Instant::now();
        t.write_at(&buf[..len], off)?;
        m.add(len as u64, t0.elapsed());
        ctx.progress.position(off - start + len as u64);
    }
    t.sync()?;
    Ok(m.finish())
}

fn check(t: &Target, size: u64, seed: Option<u64>, ctx: &Ctx) -> Result<bool> {
    let mut buf = AlignedBuf::new(CHUNK as usize);
    let mut want = AlignedBuf::new(CHUNK as usize);
    let mut rng = seed.map(FastRng::new);
    ctx.progress.phase("Verifying wipe", size);
    for (off, len) in chunks(0, size, CHUNK) {
        ctx.cancel.check()?;
        t.read_at(&mut buf[..len], off)?;
        match rng.as_mut() {
            Some(r) => {
                r.fill(&mut want[..len]);
                if buf[..len] != want[..len] {
                    return Ok(false);
                }
            }
            None => {
                if buf[..len].iter().any(|&b| b != 0) {
                    return Ok(false);
                }
            }
        }
        ctx.progress.position(off + len as u64);
    }
    Ok(true)
}

impl std::str::FromStr for WipeMode {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        Ok(match s {
            "zero" => Self::Zero,
            "random" => Self::Random,
            "discard" | "trim" => Self::Discard,
            "secure-discard" => Self::SecureDiscard,
            "quick" => Self::Quick,
            s if s.starts_with("passes") => Self::Passes(
                s.trim_start_matches("passes")
                    .trim_start_matches([':', '='])
                    .parse()
                    .unwrap_or(3),
            ),
            _ => return Err(Error::Invalid(format!("unknown wipe mode '{s}'"))),
        })
    }
}
