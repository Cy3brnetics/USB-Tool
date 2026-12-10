//! Benchmarks: sequential, random 4K at multiple queue depths, sustained
//! write with cache-cliff detection, and a rating against the official SD
//! Association speed classes.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::Serialize;

use super::meter::{Meter, Throughput, cache_cliff};
use crate::io::{Access, AlignedBuf, Blk, Target, chunks};
use crate::pattern::FastRng;
use crate::progress::Ctx;
use crate::units::{self, MIB};
use crate::{Error, Result};

#[derive(Debug, Clone)]
pub struct BenchOptions {
    /// Bytes per sequential test.
    pub seq_size: u64,
    pub seq_block: usize,
    /// Run time of each random test.
    pub duration: Duration,
    pub queue_depths: Vec<u32>,
    /// Allow write tests on a raw device (destroys data in the tested areas).
    pub write: bool,
    /// Sustained write: bytes to write (None = skip, Some(0) = whole device).
    pub sustained: Option<u64>,
}

impl Default for BenchOptions {
    fn default() -> Self {
        Self {
            seq_size: 512 * MIB,
            seq_block: 4 << 20,
            duration: Duration::from_secs(5),
            queue_depths: vec![1, 4, 32],
            write: false,
            sustained: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Iops {
    pub queue_depth: u32,
    pub block: u32,
    pub iops: f64,
    pub bps: f64,
    pub lat_avg_us: f64,
    pub lat_p50_us: u32,
    pub lat_p99_us: u32,
    pub lat_max_us: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct Cliff {
    /// Bytes written at full speed before the slowdown.
    pub after: u64,
    pub fast_bps: f64,
    pub slow_bps: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Sustained {
    pub throughput: Throughput,
    pub cliff: Option<Cliff>,
    /// 10th-percentile window speed: the floor you can count on.
    pub floor_bps: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Rating {
    /// Classes the drive meets, e.g. ["Class 10", "U3", "V30", "A1"].
    pub meets: Vec<String>,
    /// Classes tested but not met.
    pub fails: Vec<String>,
    /// A–F overall grade (for humans; see `score`).
    pub grade: char,
    pub score: u32,
    /// Real-world time estimates.
    pub estimates: Vec<(String, f64)>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BenchReport {
    pub target: String,
    pub mode: String,
    pub size: u64,
    pub direct_io: bool,
    pub seq_read: Option<Throughput>,
    pub seq_write: Option<Throughput>,
    pub rand_read: Vec<Iops>,
    pub rand_write: Vec<Iops>,
    pub sustained: Option<Sustained>,
    pub rating: Rating,
}

/// Benchmark a raw device (read-only unless `opts.write`).
pub fn bench_device(t: &Target, opts: &BenchOptions, ctx: &Ctx) -> Result<BenchReport> {
    let size = t.size();
    let seq = opts.seq_size.min(size / 2).max(4 * MIB) / MIB * MIB;
    let mut r = BenchReport {
        target: t.path().display().to_string(),
        mode: "device".into(),
        size,
        direct_io: t.is_direct(),
        seq_read: None,
        seq_write: None,
        rand_read: vec![],
        rand_write: vec![],
        sustained: None,
        rating: Rating {
            meets: vec![],
            fails: vec![],
            grade: '?',
            score: 0,
            estimates: vec![],
        },
    };

    // Sequential read sampled from start, middle and end (flash is usually uniform,
    // but zoned / SMR / hybrid devices are not).
    let third = (seq / 3).next_multiple_of(opts.seq_block as u64);
    let regions = [
        0,
        (size / 2) / MIB * MIB,
        size.saturating_sub(third) / MIB * MIB,
    ];
    r.seq_read = Some(seq_io(
        t,
        &regions,
        third,
        opts.seq_block,
        false,
        "Sequential read",
        ctx,
    )?);
    for qd in &opts.queue_depths {
        r.rand_read
            .push(random_io(t, 0, size, 4096, *qd, false, opts.duration, ctx)?);
    }

    if opts.write {
        // Write tests land at 1/4 of the disk, away from partition tables.
        let base = (size / 4) / MIB * MIB;
        r.seq_write = Some(seq_io(
            t,
            &[base],
            seq,
            opts.seq_block,
            true,
            "Sequential write",
            ctx,
        )?);
        let span = (1u64 << 30).min(size / 4);
        for qd in &opts.queue_depths {
            r.rand_write.push(random_io(
                t,
                base,
                base + span,
                4096,
                *qd,
                true,
                opts.duration,
                ctx,
            )?);
        }
    }
    if let Some(n) = opts.sustained {
        if !opts.write {
            return Err(Error::Invalid(
                "sustained write test needs write mode".into(),
            ));
        }
        let n = if n == 0 { size } else { n.min(size) };
        r.sustained = Some(sustained(t, n, ctx)?);
    }
    r.rating = rate(&r);
    Ok(r)
}

/// Benchmark through a mounted filesystem using a temporary file (non-destructive).
pub fn bench_dir(dir: &Path, opts: &BenchOptions, ctx: &Ctx) -> Result<BenchReport> {
    let free = super::capacity::free_space(dir)?;
    let size = opts
        .seq_size
        .min(free.saturating_sub(64 * MIB))
        .max(16 * MIB)
        / MIB
        * MIB;
    if free < size + 16 * MIB {
        return Err(Error::Invalid(format!(
            "not enough free space ({})",
            units::bytes(free)
        )));
    }
    let path: PathBuf = dir.join(".udt-bench.tmp");
    struct Rm<'a>(&'a Path);
    impl Drop for Rm<'_> {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(self.0);
        }
    }
    let make = |len: u64| -> Result<Target> {
        let f =
            std::fs::File::create(&path).map_err(|e| Error::io(path.display().to_string(), e))?;
        f.set_len(len)
            .map_err(|e| Error::io(path.display().to_string(), e))?;
        drop(f);
        Target::open(&path, Access::Write)
    };
    let _rm = Rm(&path);
    let t = make(size)?;

    let mut r = BenchReport {
        target: dir.display().to_string(),
        mode: "filesystem".into(),
        size: free,
        direct_io: t.is_direct(),
        seq_read: None,
        seq_write: None,
        rand_read: vec![],
        rand_write: vec![],
        sustained: None,
        rating: Rating {
            meets: vec![],
            fails: vec![],
            grade: '?',
            score: 0,
            estimates: vec![],
        },
    };
    // Write first: reading a sparse file measures nothing.
    r.seq_write = Some(seq_io(
        &t,
        &[0],
        size,
        opts.seq_block,
        true,
        "Sequential write",
        ctx,
    )?);
    t.sync()?;
    r.seq_read = Some(seq_io(
        &t,
        &[0],
        size,
        opts.seq_block,
        false,
        "Sequential read",
        ctx,
    )?);
    for qd in &opts.queue_depths {
        r.rand_read.push(random_io(
            &t,
            0,
            size,
            4096,
            *qd,
            false,
            opts.duration,
            ctx,
        )?);
    }
    for qd in &opts.queue_depths {
        r.rand_write
            .push(random_io(&t, 0, size, 4096, *qd, true, opts.duration, ctx)?);
    }
    if let Some(n) = opts.sustained {
        drop(t);
        let n = if n == 0 {
            free.saturating_sub(64 * MIB)
        } else {
            n.min(free.saturating_sub(64 * MIB))
        };
        let t = make(n)?;
        r.sustained = Some(sustained(&t, n, ctx)?);
    }
    r.rating = rate(&r);
    Ok(r)
}

fn seq_io(
    t: &dyn Blk,
    starts: &[u64],
    len: u64,
    block: usize,
    write: bool,
    name: &str,
    ctx: &Ctx,
) -> Result<Throughput> {
    let mut buf = AlignedBuf::new(block);
    FastRng::new(1).fill(&mut buf);
    let total = len * starts.len() as u64;
    let mut m = Meter::new(total);
    ctx.progress.phase(name, total);
    let mut done = 0;
    for &s in starts {
        let end = (s + len).min(t.size());
        for (off, n) in chunks(s, end, block as u64) {
            ctx.cancel.check()?;
            let t0 = Instant::now();
            if write {
                t.write_at(&buf[..n], off)?
            } else {
                t.read_at(&mut buf[..n], off)?
            }
            m.add(n as u64, t0.elapsed());
            done += n as u64;
            ctx.progress.position(done);
        }
    }
    if write {
        let t0 = Instant::now();
        t.sync()?;
        m.add(0, t0.elapsed());
    }
    Ok(m.finish())
}

#[allow(clippy::too_many_arguments)]
fn random_io(
    t: &dyn Blk,
    lo: u64,
    hi: u64,
    block: u32,
    qd: u32,
    write: bool,
    dur: Duration,
    ctx: &Ctx,
) -> Result<Iops> {
    let name = format!(
        "Random {} {}K QD{qd}",
        if write { "write" } else { "read" },
        block / 1024
    );
    ctx.progress.phase(&name, dur.as_millis() as u64);
    let slots = (hi - lo) / block as u64;
    if slots == 0 {
        return Err(Error::Invalid("region too small for random test".into()));
    }
    let ops = AtomicU64::new(0);
    let deadline = Instant::now() + dur;
    let start = Instant::now();
    let mut lats: Vec<u32> = Vec::new();
    let mut err: Option<Error> = None;
    std::thread::scope(|s| {
        let handles: Vec<_> = (0..qd)
            .map(|i| {
                let ops = &ops;
                s.spawn(move || -> Result<Vec<u32>> {
                    let mut buf = AlignedBuf::new(block as usize);
                    let mut rng =
                        FastRng::new(0x5eed ^ i as u64 ^ start.elapsed().as_nanos() as u64);
                    rng.fill(&mut buf);
                    let mut lat = Vec::with_capacity(4096);
                    while Instant::now() < deadline && !ctx.cancel.is_cancelled() {
                        let off = lo + (rng.next_u64() % slots) * block as u64;
                        let t0 = Instant::now();
                        if write {
                            t.write_at(&buf[..block as usize], off)?;
                        } else {
                            t.read_at(&mut buf[..block as usize], off)?;
                        }
                        lat.push(t0.elapsed().as_micros().min(u32::MAX as u128) as u32);
                        ops.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(lat)
                })
            })
            .collect();
        while handles.iter().any(|h| !h.is_finished()) {
            ctx.progress
                .position(start.elapsed().as_millis().min(dur.as_millis()) as u64);
            std::thread::sleep(Duration::from_millis(100));
        }
        for h in handles {
            match h.join().expect("bench thread panicked") {
                Ok(l) => lats.extend(l),
                Err(e) => err = Some(e),
            }
        }
    });
    if let Some(e) = err {
        return Err(e);
    }
    ctx.cancel.check()?;
    if write {
        t.sync()?;
    }
    let secs = start.elapsed().as_secs_f64();
    let n = ops.load(Ordering::Relaxed) as f64;
    lats.sort_unstable();
    let pct = |p: f64| {
        lats.get(((lats.len() as f64 - 1.0) * p) as usize)
            .copied()
            .unwrap_or(0)
    };
    let r = Iops {
        queue_depth: qd,
        block,
        iops: n / secs,
        bps: n * block as f64 / secs,
        lat_avg_us: if lats.is_empty() {
            0.0
        } else {
            lats.iter().map(|&x| x as f64).sum::<f64>() / lats.len() as f64
        },
        lat_p50_us: pct(0.5),
        lat_p99_us: pct(0.99),
        lat_max_us: lats.last().copied().unwrap_or(0),
    };
    // Front-ends can't derive IOPS from the progress stream (it counts
    // milliseconds), so report the result as the phase ends.
    ctx.progress.note(&format!(
        "{name}: {:.0} IOPS, p50 {} µs, p99 {} µs",
        r.iops, r.lat_p50_us, r.lat_p99_us
    ));
    Ok(r)
}

fn sustained(t: &dyn Blk, n: u64, ctx: &Ctx) -> Result<Sustained> {
    const B: usize = 8 << 20;
    let mut buf = AlignedBuf::new(B);
    let mut rng = FastRng::new(0xc0ffee);
    let mut m = Meter::new(n);
    ctx.progress.phase("Sustained write", n);
    for (off, len) in chunks(0, n, B as u64) {
        ctx.cancel.check()?;
        // Fresh incompressible data each chunk (defeats compressing controllers).
        rng.fill(&mut buf[..len]);
        let t0 = Instant::now();
        t.write_at(&buf[..len], off)?;
        m.add(len as u64, t0.elapsed());
        ctx.progress.position(off + len as u64);
    }
    let t0 = Instant::now();
    t.sync()?;
    m.add(0, t0.elapsed());
    let tp = m.finish();
    let mut speeds: Vec<f64> = tp.curve.iter().map(|c| c.1).collect();
    speeds.sort_by(|a, b| a.total_cmp(b));
    let floor = speeds.get(speeds.len() / 10).copied().unwrap_or(tp.avg_bps);
    Ok(Sustained {
        cliff: cache_cliff(&tp.curve).map(|(after, fast_bps, slow_bps)| Cliff {
            after,
            fast_bps,
            slow_bps,
        }),
        floor_bps: floor,
        throughput: tp,
    })
}

/// Score against SD Association classes and compute real-world estimates.
pub fn rate(r: &BenchReport) -> Rating {
    let mut meets = vec![];
    let mut fails = vec![];
    let mb = 1e6;
    // Class ratings are about minimum sustained write.
    let write_floor = r
        .sustained
        .as_ref()
        .map(|s| s.floor_bps)
        .or_else(|| r.seq_write.as_ref().map(|w| w.min_bps.max(w.avg_bps * 0.8)));
    if let Some(w) = write_floor {
        for (name, need) in [
            ("Class 2", 2.0),
            ("Class 4", 4.0),
            ("Class 6", 6.0),
            ("Class 10", 10.0),
            ("U1", 10.0),
            ("U3", 30.0),
            ("V6", 6.0),
            ("V10", 10.0),
            ("V30", 30.0),
            ("V60", 60.0),
            ("V90", 90.0),
        ] {
            if w >= need * mb {
                meets.push(name.to_string())
            } else {
                fails.push(name.to_string())
            }
        }
    }
    let rr = r
        .rand_read
        .iter()
        .find(|i| i.queue_depth == 1)
        .or(r.rand_read.first());
    let rw = r
        .rand_write
        .iter()
        .find(|i| i.queue_depth == 1)
        .or(r.rand_write.first());
    if let (Some(rr), Some(rw), Some(w)) = (rr, rw, write_floor) {
        for (name, ri, wi) in [("A1", 1500.0, 500.0), ("A2", 4000.0, 2000.0)] {
            // A2 assumes command queueing; use the best QD we measured for it.
            let (ri_got, wi_got) = if name == "A2" {
                (
                    r.rand_read.iter().map(|i| i.iops).fold(0.0, f64::max),
                    r.rand_write.iter().map(|i| i.iops).fold(0.0, f64::max),
                )
            } else {
                (rr.iops, rw.iops)
            };
            if ri_got >= ri && wi_got >= wi && w >= 10.0 * mb {
                meets.push(name.into())
            } else {
                fails.push(name.into())
            }
        }
    }

    // Score: log-scaled blend, 100 ≈ a fast NVMe-in-a-stick.
    let ln = |v: f64, lo: f64, hi: f64| {
        (((v.max(lo)).ln() - lo.ln()) / (hi.ln() - lo.ln())).clamp(0.0, 1.0)
    };
    let sr = r.seq_read.as_ref().map(|t| ln(t.avg_bps / mb, 5.0, 1000.0));
    let sw = write_floor.map(|w| ln(w / mb, 2.0, 1000.0));
    let ri = rr.map(|i| ln(i.iops, 50.0, 20000.0));
    let wi = rw.map(|i| ln(i.iops, 5.0, 20000.0));
    let parts: Vec<(f64, f64)> = [(sr, 0.25), (sw, 0.35), (ri, 0.2), (wi, 0.2)]
        .into_iter()
        .filter_map(|(v, w)| v.map(|v| (v, w)))
        .collect();
    let wsum: f64 = parts.iter().map(|p| p.1).sum();
    let score = if wsum > 0.0 {
        (parts.iter().map(|(v, w)| v * w).sum::<f64>() / wsum * 100.0).round() as u32
    } else {
        0
    };
    let grade = match score {
        80.. => 'A',
        65..=79 => 'B',
        50..=64 => 'C',
        35..=49 => 'D',
        _ => 'F',
    };

    let mut est = vec![];
    if let Some(w) = write_floor.or(r.seq_write.as_ref().map(|t| t.avg_bps)) {
        est.push(("Copy a 4 GB movie".to_string(), 4e9 / w));
        est.push(("Fill the whole drive".to_string(), r.size as f64 / w));
    }
    if let Some(rw) = rw {
        // ~1000 small files of 64 KiB each ≈ 16 random writes per file plus metadata.
        est.push((
            "Copy 1,000 small files".to_string(),
            1000.0 * 20.0 / rw.iops.max(1.0),
        ));
    }
    if let Some(sr) = &r.seq_read {
        est.push(("Read back 4 GB".to_string(), 4e9 / sr.avg_bps.max(1.0)));
    }
    Rating {
        meets,
        fails,
        grade,
        score,
        estimates: est,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::progress::{Cancel, Silent};

    #[test]
    fn bench_file_dir() {
        let d = std::env::temp_dir().join(format!("udt-bench-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let ctx = Ctx::new(&Silent, Cancel::new());
        let o = BenchOptions {
            seq_size: 32 * MIB,
            duration: Duration::from_millis(300),
            queue_depths: vec![1, 4],
            ..Default::default()
        };
        let r = bench_dir(&d, &o, &ctx).unwrap();
        assert!(r.seq_read.unwrap().avg_bps > 0.0);
        assert_eq!(r.rand_read.len(), 2);
        assert!(r.rand_write[0].iops > 0.0);
        assert!(!d.join(".udt-bench.tmp").exists());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn cliff_detected() {
        let mut curve: Vec<(u64, f64)> = (0..20).map(|i| (i * 100, 100e6)).collect();
        curve.extend((20..80).map(|i| (i * 100, 10e6)));
        let c = cache_cliff(&curve).unwrap();
        assert_eq!(c.0, 1900);
    }
}
