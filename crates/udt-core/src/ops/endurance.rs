//! Endurance / burn-in: repeated full write+verify cycles, tracking how
//! speed and error counts change as the flash wears.

use std::time::Instant;

use serde::Serialize;

use super::capacity::{self, Verdict};
use crate::Result;
use crate::io::Blk;
use crate::progress::Ctx;

#[derive(Debug, Clone)]
pub struct EnduranceOptions {
    pub cycles: u32,
    /// Stop as soon as a cycle finds bad sectors.
    pub stop_on_error: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Cycle {
    pub n: u32,
    pub write_bps: f64,
    pub write_min_bps: f64,
    pub read_bps: f64,
    pub bad_bytes: u64,
    /// Bad bytes that were not bad in the previous cycle.
    pub new_bad_bytes: u64,
    pub ranges: usize,
    pub verdict: Verdict,
    pub seconds: f64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Wear {
    /// No errors, speed steady.
    Stable,
    /// No errors, but write speed dropped noticeably.
    Slowing,
    /// Error count grows from cycle to cycle.
    Degrading,
    /// Errors present but not growing.
    Damaged,
    /// Capacity is fake; endurance is meaningless.
    Fake,
}

#[derive(Debug, Clone, Serialize)]
pub struct EnduranceReport {
    pub target: String,
    pub size: u64,
    pub cycles_requested: u32,
    pub cycles: Vec<Cycle>,
    pub bytes_written: u64,
    /// Write speed change from the first to the last cycle, in percent.
    pub write_trend_pct: f64,
    pub wear: Wear,
    pub stopped_early: bool,
    pub seconds: f64,
}

pub fn endurance(
    t: &dyn Blk,
    opts: &EnduranceOptions,
    ctx: &Ctx,
    mut on_cycle: impl FnMut(&Cycle),
) -> Result<EnduranceReport> {
    let started = Instant::now();
    let mut cycles: Vec<Cycle> = Vec::new();
    let mut prev_bad: Vec<(u64, u64)> = Vec::new();
    let mut stopped_early = false;
    let mut bytes_written = 0;
    for n in 1..=opts.cycles.max(1) {
        ctx.progress
            .note(&format!("cycle {n}/{}", opts.cycles.max(1)));
        let c0 = Instant::now();
        let r = capacity::verify_device(t, ctx)?;
        bytes_written += r.tested;
        let bad: Vec<(u64, u64)> = r.ranges.iter().map(|b| (b.start, b.len)).collect();
        let c = Cycle {
            n,
            write_bps: r.write.avg_bps,
            write_min_bps: r.write.min_bps,
            read_bps: r.read.avg_bps,
            bad_bytes: r.tally.bad(),
            new_bad_bytes: new_bytes(&bad, &prev_bad),
            ranges: r.ranges.len(),
            verdict: r.verdict.clone(),
            seconds: c0.elapsed().as_secs_f64(),
        };
        on_cycle(&c);
        let fake = matches!(r.verdict, Verdict::Fake { .. });
        let failed = c.bad_bytes > 0;
        cycles.push(c);
        prev_bad = bad;
        if fake || (failed && opts.stop_on_error) {
            stopped_early = n < opts.cycles;
            break;
        }
    }
    let (wear, trend) = assess(&cycles);
    Ok(EnduranceReport {
        target: t.label(),
        size: t.size(),
        cycles_requested: opts.cycles,
        bytes_written,
        write_trend_pct: trend,
        wear,
        stopped_early,
        cycles,
        seconds: started.elapsed().as_secs_f64(),
    })
}

/// Bytes covered by `cur` ranges but not by `prev` ranges (both sorted).
fn new_bytes(cur: &[(u64, u64)], prev: &[(u64, u64)]) -> u64 {
    let mut total = 0;
    for &(s, l) in cur {
        let e = s + l;
        let overlap: u64 = prev
            .iter()
            .map(|&(ps, pl)| e.min(ps + pl).saturating_sub(s.max(ps)))
            .sum();
        total += l.saturating_sub(overlap);
    }
    total
}

fn assess(cycles: &[Cycle]) -> (Wear, f64) {
    let (Some(first), Some(last)) = (cycles.first(), cycles.last()) else {
        return (Wear::Stable, 0.0);
    };
    let trend = if first.write_bps > 0.0 {
        (last.write_bps - first.write_bps) / first.write_bps * 100.0
    } else {
        0.0
    };
    if cycles
        .iter()
        .any(|c| matches!(c.verdict, Verdict::Fake { .. }))
    {
        return (Wear::Fake, trend);
    }
    let growing = cycles.windows(2).any(|w| w[1].bad_bytes > w[0].bad_bytes);
    let wear = if growing {
        Wear::Degrading
    } else if last.bad_bytes > 0 {
        Wear::Damaged
    } else if trend < -15.0 {
        Wear::Slowing
    } else {
        Wear::Stable
    };
    (wear, trend)
}

/// Summary line used by the CLI and history.
pub fn summary(r: &EnduranceReport) -> String {
    format!(
        "{:?}: {} cycle(s), write trend {:+.0}%, {} bad bytes in last cycle",
        r.wear,
        r.cycles.len(),
        r.write_trend_pct,
        r.cycles.last().map_or(0, |c| c.bad_bytes)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::SimDrive;
    use crate::progress::{Cancel, Silent};

    #[test]
    fn stable_drive() {
        let sim = SimDrive::new(32 << 20, 32 << 20, false);
        let ctx = Ctx::new(&Silent, Cancel::new());
        let mut seen = 0;
        let r = endurance(
            &sim,
            &EnduranceOptions {
                cycles: 3,
                stop_on_error: false,
            },
            &ctx,
            |_| seen += 1,
        )
        .unwrap();
        assert_eq!(seen, 3);
        assert_eq!(r.cycles.len(), 3);
        assert_eq!(r.bytes_written, 3 * (32 << 20));
        assert!(
            matches!(r.wear, Wear::Stable | Wear::Slowing),
            "{:?}",
            r.wear
        );
    }

    #[test]
    fn fake_stops_early() {
        let sim = SimDrive::new(64 << 20, 16 << 20, false);
        let ctx = Ctx::new(&Silent, Cancel::new());
        let r = endurance(
            &sim,
            &EnduranceOptions {
                cycles: 5,
                stop_on_error: false,
            },
            &ctx,
            |_| {},
        )
        .unwrap();
        assert_eq!(r.cycles.len(), 1);
        assert!(r.stopped_early);
        assert!(matches!(r.wear, Wear::Fake));
    }

    #[test]
    fn new_bad_overlap() {
        assert_eq!(new_bytes(&[(0, 100)], &[(50, 100)]), 50);
        assert_eq!(new_bytes(&[(0, 100)], &[]), 100);
        assert_eq!(new_bytes(&[(10, 10)], &[(0, 100)]), 0);
    }
}
