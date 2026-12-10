//! Real-capacity testing (fake drive detection).
//!
//! * [`probe`]: seconds-long sampled test. Writes a self-addressed block at
//!   thousands of grid points, then reads them all back. A fake drive that
//!   wraps its address space shows up as low blocks holding high blocks'
//!   data. Non-destructive by default: originals are backed up (in RAM and
//!   to a recovery file) and restored in reverse write order.
//! * [`verify_device`]: full destructive write + read of every sector.
//! * [`verify_dir`]: the same through a mounted filesystem — fills free
//!   space with test files, so existing data is untouched.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::Serialize;

use super::meter::{Meter, Throughput};
use crate::io::{AlignedBuf, Blk, Target, chunks};
use crate::pattern::{self, UNIT, UnitState};
use crate::progress::Ctx;
use crate::units;
use crate::{Error, Result};

const CHUNK: u64 = 8 << 20;
const MAX_RANGES: usize = 2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BadKind {
    Aliased,
    Blank,
    Stale,
    Corrupt,
    IoError,
}

#[derive(Debug, Clone, Serialize)]
pub struct BadRange {
    pub start: u64,
    pub len: u64,
    pub kind: BadKind,
    /// For aliased ranges: the offset whose data was found here.
    pub holds: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum Verdict {
    /// Every byte checked out.
    Genuine,
    /// Address space wraps / drops writes: advertised capacity is a lie.
    Fake { real_capacity: u64 },
    /// Capacity is real but some areas lose data.
    Failing { bad_bytes: u64 },
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct Tally {
    pub ok: u64,
    pub aliased: u64,
    pub blank: u64,
    pub stale: u64,
    pub corrupt: u64,
    pub io_error: u64,
}

impl Tally {
    fn add(&mut self, k: Option<BadKind>, n: u64) {
        match k {
            None => self.ok += n,
            Some(BadKind::Aliased) => self.aliased += n,
            Some(BadKind::Blank) => self.blank += n,
            Some(BadKind::Stale) => self.stale += n,
            Some(BadKind::Corrupt) => self.corrupt += n,
            Some(BadKind::IoError) => self.io_error += n,
        }
    }
    pub fn bad(&self) -> u64 {
        self.aliased + self.blank + self.stale + self.corrupt + self.io_error
    }
}

/// Accumulates per-unit results into merged ranges.
#[derive(Default)]
struct RangeLog {
    ranges: Vec<BadRange>,
    truncated: bool,
}

impl RangeLog {
    fn push(&mut self, start: u64, len: u64, kind: BadKind, holds: Option<u64>) {
        if let Some(last) = self.ranges.last_mut() {
            let contiguous_alias = match (last.holds, holds) {
                (Some(a), Some(b)) => b == a + last.len,
                (None, None) => true,
                _ => false,
            };
            if last.kind == kind && last.start + last.len == start && contiguous_alias {
                last.len += len;
                return;
            }
        }
        if self.ranges.len() >= MAX_RANGES {
            self.truncated = true;
            return;
        }
        self.ranges.push(BadRange {
            start,
            len,
            kind,
            holds,
        });
    }
}

fn state_kind(s: UnitState) -> (Option<BadKind>, Option<u64>) {
    match s {
        UnitState::Ok => (None, None),
        UnitState::Blank => (Some(BadKind::Blank), None),
        UnitState::Stale => (Some(BadKind::Stale), None),
        UnitState::Corrupt => (Some(BadKind::Corrupt), None),
        UnitState::Aliased { holds } => (Some(BadKind::Aliased), Some(holds)),
    }
}

fn verdict(claimed: u64, tally: &Tally, first_bad: Option<u64>, wraps_at: Option<u64>) -> Verdict {
    if tally.bad() == 0 {
        return Verdict::Genuine;
    }
    // A drive is "fake" when the damage is a solid tail (or address wrap),
    // rather than scattered bad spots.
    let tail_bad = first_bad.map(|fb| claimed.saturating_sub(fb)).unwrap_or(0);
    if let Some(w) = wraps_at {
        return Verdict::Fake { real_capacity: w };
    }
    if let Some(fb) = first_bad
        && tail_bad > claimed / 20
        && tally.bad() as f64 >= tail_bad as f64 * 0.9
    {
        return Verdict::Fake { real_capacity: fb };
    }
    Verdict::Failing {
        bad_bytes: tally.bad(),
    }
}

// ───────────────────────────── probe ─────────────────────────────

#[derive(Debug, Clone)]
pub struct ProbeOptions {
    /// Upper bound on grid points (more = finer resolution, slower).
    pub points: u32,
    /// Time budget for the write phase; the point count is reduced to fit
    /// after measuring the drive's write latency. None = always use `points`.
    pub budget: Option<std::time::Duration>,
    /// Bytes written per point.
    pub block: u32,
    /// Back up and restore the sampled blocks.
    pub preserve: bool,
    /// Where to keep the recovery file while the probe runs.
    pub backup_dir: PathBuf,
}

impl Default for ProbeOptions {
    fn default() -> Self {
        Self {
            points: 4096,
            budget: Some(std::time::Duration::from_secs(60)),
            block: 32 << 10,
            preserve: true,
            backup_dir: crate::history::state_dir(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ProbeReport {
    pub target: String,
    pub claimed: u64,
    pub points: u32,
    pub step: u64,
    pub tally: Tally,
    pub first_bad: Option<u64>,
    /// Offset at which writes wrap back onto earlier addresses.
    pub wraps_at: Option<u64>,
    /// Highest offset proven good (lower bound on real capacity).
    pub good_up_to: u64,
    pub verdict: Verdict,
    pub preserved: bool,
    /// Blocks that could not be restored (re-read differs): physically bad flash.
    pub restore_failed: Vec<u64>,
    /// Measured latency of one scattered block write, in ms.
    pub write_latency_ms: f64,
    /// Real capacity was narrowed by binary search past the grid resolution.
    pub refined: bool,
    pub seconds: f64,
}

fn probe_points(size: u64, points: u32, block: u64) -> (u64, Vec<u64>) {
    let last = size.saturating_sub(block) / block * block;
    let raw = (size / points.max(2) as u64).max(1 << 20);
    let step = raw.next_power_of_two();
    let mut v: Vec<u64> = (0..).map(|k| k * step).take_while(|&o| o <= last).collect();
    if v.last() != Some(&last) {
        v.push(last);
    }
    (step, v)
}

pub fn probe(t: &dyn Blk, opts: &ProbeOptions, ctx: &Ctx) -> Result<ProbeReport> {
    let started = Instant::now();
    let block = (opts.block as u64)
        .max(t.sector() as u64)
        .next_multiple_of(4096);
    let mut buf = AlignedBuf::new(block as usize);
    // Calibrate: rewrite a few scattered blocks with their own contents
    // (harmless) to learn how slow scattered writes are on this drive. Cheap
    // flash can take over a second each (whole erase-block rewrite).
    ctx.progress.phase("Measuring write latency", 4);
    let mut lat = Vec::new();
    for k in 1..=4u64 {
        ctx.cancel.check()?;
        let o = (t.size() / 5 * k) / block * block;
        t.read_at(&mut buf[..block as usize], o)?;
        let t0 = Instant::now();
        t.write_at(&buf[..block as usize], o)?;
        t.sync()?;
        lat.push(t0.elapsed().as_secs_f64());
        ctx.progress.position(k);
    }
    lat.sort_by(|a, b| a.total_cmp(b));
    let write_lat = (lat[1] + lat[2]) / 2.0;
    let mut points = opts.points.max(16);
    if let Some(b) = opts.budget {
        let fit = (b.as_secs_f64() / write_lat.max(1e-4)) as u32;
        points = points.min(fit.max(64));
    }
    let (step, pts) = probe_points(t.size(), points, block);
    if (pts.len() as u32) < opts.points.min(1024) {
        ctx.progress.note(&format!(
            "scattered writes take {:.0} ms each on this drive — sampling {} points",
            write_lat * 1000.0,
            pts.len()
        ));
    }
    let seed = pattern::new_seed();

    // 1. backup
    let mut backup: Vec<Vec<u8>> = Vec::new();
    let mut backup_path = None;
    if opts.preserve {
        ctx.progress
            .phase("Backing up sampled blocks", pts.len() as u64);
        for (i, &o) in pts.iter().enumerate() {
            ctx.cancel.check()?;
            t.read_at(&mut buf[..block as usize], o)?;
            backup.push(buf[..block as usize].to_vec());
            ctx.progress.position(i as u64 + 1);
        }
        backup_path = Some(write_recovery(&opts.backup_dir, t, block, &pts, &backup)?);
    }

    let mut written = 0usize;
    let mut restore_failed: Vec<u64> = vec![];
    let result = (|| -> Result<(Tally, Vec<(u64, UnitState)>)> {
        // 2. write every point
        ctx.progress.phase("Writing probe blocks", pts.len() as u64);
        for (i, &o) in pts.iter().enumerate() {
            ctx.cancel.check()?;
            pattern::fill(&mut buf[..block as usize], seed, o);
            written = i + 1;
            // A failing write is itself a finding; keep going.
            let _ = t.try_write_at(&buf[..block as usize], o);
            ctx.progress.position(i as u64 + 1);
        }
        t.sync()?;
        // 3. read back
        ctx.progress.phase("Reading probe blocks", pts.len() as u64);
        let mut tally = Tally::default();
        let mut states = Vec::with_capacity(pts.len());
        for (i, &o) in pts.iter().enumerate() {
            ctx.cancel.check()?;
            let st = match t.try_read_at(&mut buf[..block as usize], o) {
                Err(_) => None,
                // Judge the block by its first unit; count all its bytes.
                Ok(()) => Some(pattern::classify(&buf[..UNIT], seed, o)),
            };
            let (kind, _) = st.map(state_kind).unwrap_or((Some(BadKind::IoError), None));
            tally.add(kind, block);
            states.push((o, st.unwrap_or(UnitState::Corrupt)));
            ctx.progress.position(i as u64 + 1);
        }
        Ok((tally, states))
    })();

    // 4. restore, newest write first so aliased locations end up with their original data
    if opts.preserve {
        let entries: Vec<(u64, &[u8])> = pts
            .iter()
            .copied()
            .zip(backup.iter().map(|v| v.as_slice()))
            .take(written)
            .collect();
        restore_blocks(t, block as usize, &entries, ctx)?;
        restore_failed = verify_restored(t, block as usize, &entries, ctx);
        if restore_failed.is_empty() {
            if let Some(p) = &backup_path {
                let _ = fs::remove_file(p);
            }
        } else {
            ctx.progress.note(&format!(
                "{} block(s) would not hold their original data after restore — unstable flash; recovery file kept",
                restore_failed.len()
            ));
        }
    }

    let (tally, states) = result?;
    let first_bad = states
        .iter()
        .find(|(_, s)| *s != UnitState::Ok)
        .map(|(o, _)| *o);
    let wraps_at = states
        .iter()
        .filter_map(|(o, s)| match s {
            UnitState::Aliased { holds } if holds > o => Some(holds - o),
            _ => None,
        })
        .min();
    let limit = wraps_at
        .unwrap_or(u64::MAX)
        .min(first_bad.unwrap_or(u64::MAX));
    let good_up_to = states
        .iter()
        .filter(|(o, s)| *s == UnitState::Ok && *o < limit)
        .map(|(o, _)| o + block)
        .max()
        .unwrap_or(0);
    let mut v = verdict(t.size(), &tally, first_bad, wraps_at);
    if let (Verdict::Failing { .. }, Some(fb)) = (&v, first_bad) {
        // Probe samples are sparse: a bad tail of grid points means fake.
        let bad_after = states
            .iter()
            .filter(|(o, s)| *o >= fb && *s != UnitState::Ok)
            .count();
        let after = states.iter().filter(|(o, _)| *o >= fb).count();
        if after >= 4 && bad_after * 10 >= after * 9 {
            v = Verdict::Fake {
                real_capacity: good_up_to,
            };
        }
    }
    let mut refined = false;
    if let (Verdict::Fake { real_capacity }, None, Some(fb)) = (&mut v, wraps_at, first_bad)
        && fb > good_up_to
    {
        // Grid samples only bound the real capacity to one step; binary
        // search the gap with self-restoring single-block probes.
        let r = refine_boundary(t, block, good_up_to, fb, seed ^ 0x5eed, opts.preserve, ctx)?;
        *real_capacity = r;
        refined = true;
    }
    Ok(ProbeReport {
        target: t.label(),
        claimed: t.size(),
        points: pts.len() as u32,
        step,
        tally,
        first_bad,
        wraps_at,
        good_up_to: if first_bad.is_none() {
            t.size()
        } else {
            good_up_to
        },
        verdict: v,
        preserved: opts.preserve,
        restore_failed,
        write_latency_ms: write_lat * 1000.0,
        refined,
        seconds: started.elapsed().as_secs_f64(),
    })
}

/// Binary search for the end of real storage between `good` (known-good end)
/// and `bad` (known-bad offset). Each step backs up one block, writes a
/// pattern, reads it back, then puts the original back.
fn refine_boundary(
    t: &dyn Blk,
    block: u64,
    good: u64,
    bad: u64,
    seed: u64,
    preserve: bool,
    ctx: &Ctx,
) -> Result<u64> {
    let mut lo = good.next_multiple_of(block);
    let mut hi = bad / block * block;
    let steps = ((hi.saturating_sub(lo) / block).max(1)).ilog2() as u64 + 1;
    ctx.progress.phase("Refining capacity boundary", steps);
    let mut orig = AlignedBuf::new(block as usize);
    let mut buf = AlignedBuf::new(block as usize);
    let b = block as usize;
    let mut n = 0;
    while hi > lo {
        ctx.cancel.check()?;
        let mid = lo + (hi - lo) / block / 2 * block;
        if preserve {
            t.read_at(&mut orig[..b], mid)?;
        }
        pattern::fill(&mut buf[..b], seed, mid);
        let _ = t.try_write_at(&buf[..b], mid);
        t.sync()?;
        let ok = t.try_read_at(&mut buf[..b], mid).is_ok()
            && pattern::classify(&buf[..UNIT], seed, mid) == UnitState::Ok
            && pattern::classify(&buf[b - UNIT..b], seed, mid + block - UNIT as u64)
                == UnitState::Ok;
        if preserve {
            t.write_at(&orig[..b], mid)?;
            t.sync()?;
        }
        if ok {
            lo = mid + block;
        } else {
            hi = mid;
        }
        n += 1;
        ctx.progress.position(n.min(steps));
    }
    Ok(lo)
}

const RECOVERY_MAGIC: &[u8; 8] = b"UDTRCVR1";

fn write_recovery(
    dir: &Path,
    t: &dyn Blk,
    block: u64,
    pts: &[u64],
    data: &[Vec<u8>],
) -> Result<PathBuf> {
    crate::history::ensure_dir(dir)?;
    let name = t.label().replace('/', "_");
    let path = dir.join(format!("probe-backup{name}-{}.bin", std::process::id()));
    let io = |e| Error::io(path.display().to_string(), e);
    let mut f = File::create(&path).map_err(io)?;
    f.write_all(RECOVERY_MAGIC).map_err(io)?;
    f.write_all(&block.to_le_bytes()).map_err(io)?;
    f.write_all(&(pts.len() as u64).to_le_bytes()).map_err(io)?;
    for (o, d) in pts.iter().zip(data) {
        f.write_all(&o.to_le_bytes()).map_err(io)?;
        f.write_all(d).map_err(io)?;
    }
    f.sync_all().map_err(io)?;
    crate::history::give_to_user(&path);
    Ok(path)
}

/// Restore blocks from a probe recovery file (after a crash / unplug mid-probe).
pub fn restore_recovery(file: &Path, t: &dyn Blk) -> Result<u64> {
    let io = |e| Error::io(file.display().to_string(), e);
    let mut f = File::open(file).map_err(io)?;
    let mut hdr = [0u8; 24];
    f.read_exact(&mut hdr).map_err(io)?;
    if &hdr[..8] != RECOVERY_MAGIC {
        return Err(Error::Invalid("not a udt recovery file".into()));
    }
    let block = u64::from_le_bytes(hdr[8..16].try_into().unwrap()) as usize;
    let n = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
    let mut entries = Vec::new();
    for _ in 0..n {
        let mut o = [0u8; 8];
        f.read_exact(&mut o).map_err(io)?;
        let mut d = vec![0u8; block];
        f.read_exact(&mut d).map_err(io)?;
        entries.push((u64::from_le_bytes(o), d));
    }
    let refs: Vec<(u64, &[u8])> = entries.iter().map(|(o, d)| (*o, d.as_slice())).collect();
    restore_blocks(
        t,
        block,
        &refs,
        &Ctx::new(&crate::progress::Silent, crate::progress::Cancel::new()),
    )
}

/// Put original data back, newest write first (so locations that aliased end
/// up holding their original contents). Blocks that already match are skipped:
/// reads are cheap, scattered writes on bad flash are not. Not cancellable.
fn restore_blocks(t: &dyn Blk, block: usize, entries: &[(u64, &[u8])], ctx: &Ctx) -> Result<u64> {
    let mut buf = AlignedBuf::new(block);
    let mut rewritten = 0;
    ctx.progress
        .phase("Restoring original data", entries.len() as u64);
    for (i, (o, d)) in entries.iter().enumerate().rev() {
        let same = t.try_read_at(&mut buf[..block], *o).is_ok() && &buf[..block] == *d;
        if !same {
            buf[..block].copy_from_slice(d);
            t.write_at(&buf[..block], *o)?;
            rewritten += 1;
        }
        ctx.progress.position((entries.len() - i) as u64);
    }
    t.sync()?;
    Ok(rewritten)
}

/// Re-read restored blocks; returns offsets that still don't hold their
/// original data (unstable flash — the drive cannot keep what it is given).
fn verify_restored(t: &dyn Blk, block: usize, entries: &[(u64, &[u8])], ctx: &Ctx) -> Vec<u64> {
    let mut buf = AlignedBuf::new(block);
    ctx.progress
        .phase("Verifying restore", entries.len() as u64);
    let mut bad = vec![];
    for (i, (o, d)) in entries.iter().enumerate() {
        if t.try_read_at(&mut buf[..block], *o).is_err() || &buf[..block] != *d {
            bad.push(*o);
        }
        ctx.progress.position(i as u64 + 1);
    }
    bad
}

// ───────────────────────────── full verify ─────────────────────────────

#[derive(Debug, Clone, Serialize)]
pub struct VerifyReport {
    pub target: String,
    /// "device" or "filesystem"
    pub mode: String,
    pub claimed: u64,
    pub tested: u64,
    pub tally: Tally,
    pub first_bad: Option<u64>,
    pub wraps_at: Option<u64>,
    /// Bytes from the start that are fully good.
    pub usable: u64,
    pub ranges: Vec<BadRange>,
    pub ranges_truncated: bool,
    pub write: Throughput,
    pub read: Throughput,
    pub verdict: Verdict,
}

/// One stretch of storage under test: `len` bytes at `offset` within `target`,
/// carrying logical addresses starting at `logical`.
struct Segment<'a> {
    target: &'a dyn Blk,
    offset: u64,
    len: u64,
    logical: u64,
}

pub fn verify_device(t: &dyn Blk, ctx: &Ctx) -> Result<VerifyReport> {
    let seed = pattern::new_seed();
    let size = t.size() / t.sector() as u64 * t.sector() as u64;
    let mut buf = AlignedBuf::new(CHUNK as usize);
    let mut meter = Meter::new(size);
    let mut write_errors = RangeLog::default();

    ctx.progress.phase("Writing test pattern", size);
    for (off, len) in chunks(0, size, CHUNK) {
        ctx.cancel.check()?;
        pattern::fill(&mut buf[..len], seed, off);
        let t0 = Instant::now();
        if t.try_write_at(&buf[..len], off).is_err() {
            write_errors.push(off, len as u64, BadKind::IoError, None);
        }
        meter.add(len as u64, t0.elapsed());
        ctx.progress.position(off + len as u64);
    }
    let t0 = Instant::now();
    t.sync()?;
    // Flush time belongs to the write phase.
    meter.add(0, t0.elapsed());
    let write = meter.finish();
    if !write_errors.ranges.is_empty() {
        ctx.progress.note(&format!(
            "{} write error range(s)",
            write_errors.ranges.len()
        ));
    }

    let seg = [Segment {
        target: t,
        offset: 0,
        len: size,
        logical: 0,
    }];
    read_verify(&seg, seed, size, &t.label(), "device", write, ctx)
}

fn read_verify(
    segs: &[Segment],
    seed: u64,
    claimed: u64,
    path: &str,
    mode: &str,
    write: Throughput,
    ctx: &Ctx,
) -> Result<VerifyReport> {
    let total: u64 = segs.iter().map(|s| s.len).sum();
    let mut buf = AlignedBuf::new(CHUNK as usize);
    let mut scratch = AlignedBuf::new(CHUNK as usize);
    let mut meter = Meter::new(total);
    let mut tally = Tally::default();
    let mut log = RangeLog::default();
    let mut first_bad: Option<u64> = None;
    let mut wraps_at: Option<u64> = None;

    ctx.progress.phase("Verifying", total);
    let mut done = 0u64;
    for seg in segs {
        for (rel, len) in chunks(0, seg.len, CHUNK) {
            ctx.cancel.check()?;
            let logical = seg.logical + rel;
            let t0 = Instant::now();
            let r = seg.target.try_read_at(&mut buf[..len], seg.offset + rel);
            meter.add(len as u64, t0.elapsed());
            match r {
                Err(_) => {
                    // Pinpoint failing sectors inside the chunk.
                    let ss = seg.target.sector() as usize;
                    for s in (0..len).step_by(ss) {
                        let lo = logical + s as u64;
                        let kind = match seg
                            .target
                            .try_read_at(&mut buf[s..s + ss], seg.offset + rel + s as u64)
                        {
                            Err(_) => Some(BadKind::IoError),
                            Ok(()) => {
                                units_state(&buf[s..s + ss], seed, lo, &mut log, &mut wraps_at)
                            }
                        };
                        tally.add(kind, ss as u64);
                        if kind.is_some() {
                            first_bad.get_or_insert(lo);
                            if kind == Some(BadKind::IoError) {
                                log.push(lo, ss as u64, BadKind::IoError, None);
                            }
                        }
                    }
                }
                Ok(()) if pattern::verify_fast(&buf[..len], &mut scratch, seed, logical) => {
                    tally.ok += len as u64
                }
                Ok(()) => {
                    for u in (0..len).step_by(UNIT) {
                        let lo = logical + u as u64;
                        let kind =
                            units_state(&buf[u..u + UNIT], seed, lo, &mut log, &mut wraps_at);
                        tally.add(kind, UNIT as u64);
                        if kind.is_some() {
                            first_bad.get_or_insert(lo);
                        }
                    }
                }
            }
            done += len as u64;
            ctx.progress.position(done);
        }
    }
    let read = meter.finish();
    let usable = first_bad.unwrap_or(total);
    if let Some(fb) = first_bad {
        ctx.progress
            .note(&format!("first bad byte at {} ({})", fb, units::bytes(fb)));
    }
    Ok(VerifyReport {
        target: path.to_string(),
        mode: mode.into(),
        claimed,
        tested: total,
        verdict: verdict(claimed.max(total), &tally, first_bad, wraps_at),
        tally,
        first_bad,
        wraps_at,
        usable,
        ranges: log.ranges,
        ranges_truncated: log.truncated,
        write,
        read,
    })
}

fn units_state(
    unit: &[u8],
    seed: u64,
    lo: u64,
    log: &mut RangeLog,
    wraps: &mut Option<u64>,
) -> Option<BadKind> {
    let mut worst = None;
    for (i, u) in unit.as_chunks::<UNIT>().0.iter().enumerate() {
        let at = lo + (i * UNIT) as u64;
        let st = pattern::classify(u, seed, at);
        let (kind, holds) = state_kind(st);
        if let Some(k) = kind {
            log.push(at, UNIT as u64, k, holds);
            if let Some(h) = holds {
                // Two addresses share one physical location: wrap at their distance.
                let w = at.abs_diff(h);
                *wraps = Some(wraps.map_or(w, |x| x.min(w)));
            }
            worst = Some(k);
        }
    }
    worst
}

// ───────────────────────────── filesystem mode ─────────────────────────────

const FILE_SIZE: u64 = 1 << 30;

/// Fill the free space of a mounted filesystem with test files and verify them.
pub fn verify_dir(dir: &Path, keep_files: bool, ctx: &Ctx) -> Result<VerifyReport> {
    let seed = pattern::new_seed();
    let free = free_space(dir)?;
    let mut buf = AlignedBuf::new(CHUNK as usize);
    let mut meter = Meter::new(free);
    let mut files: Vec<(PathBuf, u64)> = Vec::new();
    let mut logical = 0u64;

    ctx.progress.phase("Filling free space", free);
    'outer: for idx in 1.. {
        let path = dir.join(format!("UDT{idx:05}.udt"));
        let io = |e| Error::io(path.display().to_string(), e);
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(io)?;
        let t = Target::open(&path, crate::io::Access::Write)?;
        let mut written = 0u64;
        let mut chunk = CHUNK;
        while written < FILE_SIZE {
            ctx.cancel.check().inspect_err(|_| cleanup(&files, &path))?;
            let len = chunk.min(FILE_SIZE - written) as usize;
            pattern::fill(&mut buf[..len], seed, logical + written);
            let t0 = Instant::now();
            match t.try_write_at(&buf[..len], written) {
                Ok(()) => {
                    meter.add(len as u64, t0.elapsed());
                    written += len as u64;
                    ctx.progress.position(logical + written);
                }
                Err(e)
                    if e.raw_os_error() == Some(libc::ENOSPC)
                        || e.raw_os_error() == Some(libc::EFBIG) =>
                {
                    if chunk > 4096 {
                        chunk /= 16;
                        chunk = chunk.max(4096);
                        continue;
                    }
                    // Trim to what was fully written (some FS leave partial extents).
                    let _ = t.file().set_len(written);
                    files.push((path, written));
                    break 'outer;
                }
                Err(e) => {
                    cleanup(&files, &path);
                    return Err(Error::io(path.display().to_string(), e));
                }
            }
        }
        let t0 = Instant::now();
        t.sync()?;
        meter.add(0, t0.elapsed());
        files.push((path, written));
        logical += written;
    }
    let write = meter.finish();

    let targets: Vec<Target> = files
        .iter()
        .filter(|(_, n)| *n > 0)
        .map(|(p, _)| Target::open(p, crate::io::Access::Read))
        .collect::<Result<_>>()?;
    let mut segs = Vec::new();
    let mut lo = 0;
    for (t, (_, n)) in targets.iter().zip(files.iter().filter(|(_, n)| *n > 0)) {
        t.drop_caches();
        segs.push(Segment {
            target: t as &dyn Blk,
            offset: 0,
            len: *n,
            logical: lo,
        });
        lo += n;
    }
    let report = read_verify(
        &segs,
        seed,
        free,
        &dir.display().to_string(),
        "filesystem",
        write,
        ctx,
    );
    drop(targets);
    for (p, _) in &files {
        if keep_files {
            // Kept test files live on the user's filesystem: hand them back.
            crate::history::give_to_user(p);
        } else {
            let _ = fs::remove_file(p);
        }
    }
    report
}

fn cleanup(files: &[(PathBuf, u64)], current: &Path) {
    for (p, _) in files {
        let _ = fs::remove_file(p);
    }
    let _ = fs::remove_file(current);
}

pub fn free_space(dir: &Path) -> Result<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c =
        CString::new(dir.as_os_str().as_bytes()).map_err(|_| Error::Invalid("bad path".into()))?;
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
        return Err(Error::io(
            dir.display().to_string(),
            std::io::Error::last_os_error(),
        ));
    }
    Ok(s.f_bavail as u64 * s.f_frsize as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::Access;
    use crate::progress::{Cancel, Silent};

    /// A fake drive simulated in a file: `real` bytes of storage that wrap.
    fn fake_file(dir: &Path, claimed: u64) -> PathBuf {
        let p = dir.join("fake.img");
        let f = File::create(&p).unwrap();
        f.set_len(claimed).unwrap();
        p
    }

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("udt-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn genuine_full_verify() {
        let d = tmpdir("genuine");
        let p = fake_file(&d, 64 << 20);
        let t = Target::open(&p, Access::Write).unwrap();
        let ctx = Ctx::new(&Silent, Cancel::new());
        let r = verify_device(&t, &ctx).unwrap();
        assert!(matches!(r.verdict, Verdict::Genuine), "{:?}", r.verdict);
        assert_eq!(r.tally.ok, 64 << 20);
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn probe_preserves_data() {
        let d = tmpdir("preserve");
        let p = fake_file(&d, 256 << 20);
        let orig: Vec<u8> = (0..(256u64 << 20)).map(|i| (i * 7 % 251) as u8).collect();
        fs::write(&p, &orig).unwrap();
        let t = Target::open(&p, Access::Write).unwrap();
        let ctx = Ctx::new(&Silent, Cancel::new());
        let opts = ProbeOptions {
            backup_dir: d.clone(),
            points: 256,
            budget: None,
            ..Default::default()
        };
        let r = probe(&t, &opts, &ctx).unwrap();
        assert!(matches!(r.verdict, Verdict::Genuine));
        drop(t);
        assert!(fs::read(&p).unwrap() == orig, "probe altered data");
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn classify_wrap_in_verify() {
        // Simulate what a wrapping fake returns on read: the second half of a
        // "claimed" region holds the first half's data.
        let seed = 7;
        let half = 4 << 20;
        let mut img = vec![0u8; 2 * half];
        pattern::fill(&mut img[..half], seed, 0);
        let first = img[..half].to_vec();
        img[half..].copy_from_slice(&first);
        let mut log = RangeLog::default();
        let mut wraps = None;
        let k = units_state(
            &img[half..half + UNIT],
            seed,
            half as u64,
            &mut log,
            &mut wraps,
        );
        assert_eq!(k, Some(BadKind::Aliased));
        assert_eq!(wraps, Some(half as u64));
    }

    use crate::io::SimDrive;

    #[test]
    fn probe_catches_wrapping_fake() {
        // "1 GiB" drive that really holds 128 MiB and wraps.
        let sim = SimDrive::new(1 << 30, 128 << 20, false);
        let d = tmpdir("wrap");
        let ctx = Ctx::new(&Silent, Cancel::new());
        let opts = ProbeOptions {
            backup_dir: d.clone(),
            points: 512,
            budget: None,
            ..Default::default()
        };
        let r = probe(&sim, &opts, &ctx).unwrap();
        assert_eq!(r.wraps_at, Some(128 << 20), "{r:?}");
        assert!(
            matches!(r.verdict, Verdict::Fake { real_capacity } if real_capacity == 128 << 20),
            "{r:?}"
        );
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn probe_catches_dropping_fake() {
        // Real capacity deliberately off any grid / power-of-two boundary.
        let real = (200 << 20) + (96 << 10);
        let sim = SimDrive::new(1 << 30, real, true);
        let d = tmpdir("drop");
        let ctx = Ctx::new(&Silent, Cancel::new());
        let opts = ProbeOptions {
            backup_dir: d.clone(),
            points: 512,
            budget: None,
            ..Default::default()
        };
        let r = probe(&sim, &opts, &ctx).unwrap();
        let Verdict::Fake { real_capacity } = r.verdict else {
            panic!("{r:?}")
        };
        assert!(r.refined);
        assert!(
            real_capacity <= real && real_capacity + opts.block as u64 > real,
            "{real_capacity} vs {real}"
        );
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn full_verify_catches_wrapping_fake() {
        let sim = SimDrive::new(256 << 20, 96 << 20, false);
        let ctx = Ctx::new(&Silent, Cancel::new());
        let r = verify_device(&sim, &ctx).unwrap();
        assert_eq!(r.wraps_at, Some(96 << 20));
        assert!(
            matches!(r.verdict, Verdict::Fake { real_capacity } if real_capacity == 96 << 20),
            "{:?}",
            r.verdict
        );
    }

    #[test]
    fn verdict_tail_is_fake() {
        let claimed = 100u64 << 20;
        let tally = Tally {
            ok: 40 << 20,
            blank: 60 << 20,
            ..Default::default()
        };
        let v = verdict(claimed, &tally, Some(40 << 20), None);
        assert!(matches!(v, Verdict::Fake { real_capacity } if real_capacity == 40 << 20));
        let tally = Tally {
            ok: 99 << 20,
            corrupt: 1 << 20,
            ..Default::default()
        };
        assert!(matches!(
            verdict(claimed, &tally, Some(10 << 20), None),
            Verdict::Failing { .. }
        ));
    }
}
