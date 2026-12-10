//! Self-describing test pattern.
//!
//! Every 512-byte unit written by a test carries its own address:
//!
//! ```text
//! [0..8)   magic  "UDTPATv1"
//! [8..16)  run seed (u64 LE)  - distinguishes this run from stale data
//! [16..24) logical offset (u64 LE) - where this unit was *meant* to live
//! [24..512) pseudo-random payload keyed by (seed, offset)
//! ```
//!
//! On read-back this lets us classify each unit precisely: good, never
//! written (blank), corrupted, or — the fake-drive signature — *aliased*:
//! valid data that belongs to a different offset, which tells us exactly
//! where the controller wraps around.

use serde::Serialize;

pub const UNIT: usize = 512;
const MAGIC: &[u8; 8] = b"UDTPATv1";

#[inline]
fn mix(mut z: u64) -> u64 {
    // splitmix64 finalizer
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
    z ^ (z >> 31)
}

#[inline]
fn fill_payload(out: &mut [u8], seed: u64, offset: u64) {
    let mut s = mix(seed ^ mix(offset)) | 1;
    for w in out.as_chunks_mut::<8>().0 {
        // xorshift64*
        s ^= s >> 12;
        s ^= s << 25;
        s ^= s >> 27;
        w.copy_from_slice(&s.wrapping_mul(0x2545F4914F6CDD1D).to_le_bytes());
    }
}

/// Fill `buf` (a multiple of UNIT) with the pattern for logical offset `base`.
pub fn fill(buf: &mut [u8], seed: u64, base: u64) {
    debug_assert_eq!(buf.len() % UNIT, 0);
    for (i, u) in buf.as_chunks_mut::<UNIT>().0.iter_mut().enumerate() {
        let off = base + (i * UNIT) as u64;
        u[0..8].copy_from_slice(MAGIC);
        u[8..16].copy_from_slice(&seed.to_le_bytes());
        u[16..24].copy_from_slice(&off.to_le_bytes());
        fill_payload(&mut u[24..], seed, off);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UnitState {
    Ok,
    /// All 0x00 or all 0xFF: the write was silently dropped.
    Blank,
    /// Holds this run's valid data for another offset: address wrap-around.
    Aliased {
        holds: u64,
    },
    /// Data from an earlier run (different seed): write was dropped, old data survived.
    Stale,
    /// Anything else: bit rot / failing flash.
    Corrupt,
}

pub fn classify(unit: &[u8], seed: u64, expected: u64) -> UnitState {
    debug_assert_eq!(unit.len(), UNIT);
    let mut want = [0u8; UNIT - 24];
    if &unit[0..8] == MAGIC {
        let s = u64::from_le_bytes(unit[8..16].try_into().unwrap());
        let off = u64::from_le_bytes(unit[16..24].try_into().unwrap());
        if s != seed {
            return UnitState::Stale;
        }
        fill_payload(&mut want, seed, off);
        if unit[24..] == want[..] {
            return if off == expected {
                UnitState::Ok
            } else {
                UnitState::Aliased { holds: off }
            };
        }
        return UnitState::Corrupt;
    }
    if unit.iter().all(|&b| b == 0) || unit.iter().all(|&b| b == 0xff) {
        UnitState::Blank
    } else {
        UnitState::Corrupt
    }
}

/// Fast path: is this whole buffer exactly the expected pattern?
pub fn verify_fast(buf: &[u8], scratch: &mut [u8], seed: u64, base: u64) -> bool {
    let s = &mut scratch[..buf.len()];
    fill(s, seed, base);
    s == buf
}

/// Random seed from the clock + address entropy (no extra dependency).
pub fn new_seed() -> u64 {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let local = 0u8;
    mix(t ^ (&local as *const u8 as u64) ^ std::process::id() as u64)
}

/// Fast non-cryptographic random fill (for wiping / random-write benches).
pub struct FastRng(u64);
impl FastRng {
    pub fn new(seed: u64) -> Self {
        Self(mix(seed) | 1)
    }
    pub fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545F4914F6CDD1D)
    }
    pub fn fill(&mut self, buf: &mut [u8]) {
        for w in buf.as_chunks_mut::<8>().0 {
            w.copy_from_slice(&self.next_u64().to_le_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_classify() {
        let seed = 42;
        let mut b = vec![0u8; UNIT * 4];
        fill(&mut b, seed, 4096);
        assert_eq!(
            classify(&b[UNIT..2 * UNIT], seed, 4096 + UNIT as u64),
            UnitState::Ok
        );
        // unit meant for 4096 read back at 1 GiB => aliasing
        assert_eq!(
            classify(&b[..UNIT], seed, 1 << 30),
            UnitState::Aliased { holds: 4096 }
        );
        assert_eq!(classify(&b[..UNIT], seed + 1, 4096), UnitState::Stale);
        assert_eq!(classify(&[0u8; UNIT], seed, 0), UnitState::Blank);
        let mut c = b[..UNIT].to_vec();
        c[100] ^= 1;
        assert_eq!(classify(&c, seed, 4096), UnitState::Corrupt);
        let mut scratch = vec![0u8; b.len()];
        assert!(verify_fast(&b, &mut scratch, seed, 4096));
    }
}
