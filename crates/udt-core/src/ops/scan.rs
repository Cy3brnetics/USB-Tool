//! Read-only surface scan: reads every sector, pinpoints unreadable ones,
//! and flags abnormally slow regions (a weak-flash early warning).

use std::time::Instant;

use serde::Serialize;

use super::meter::{Meter, Throughput};
use crate::Result;
use crate::io::{AlignedBuf, Blk, chunks};
use crate::progress::Ctx;

const CHUNK: u64 = 1 << 20;
/// Resolution of the surface map.
pub const MAP_CELLS: usize = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Cell {
    Ok,
    Slow,
    Error,
}

#[derive(Debug, Clone, Serialize)]
pub struct Region {
    pub start: u64,
    pub len: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    pub target: String,
    pub size: u64,
    pub unreadable: Vec<Region>,
    pub unreadable_bytes: u64,
    pub slow: Vec<Region>,
    pub median_ms: f64,
    pub slow_threshold_ms: f64,
    pub read: Throughput,
    /// Health map: MAP_CELLS cells over the device, worst state per cell.
    pub map: Vec<Cell>,
}

pub fn scan(t: &dyn Blk, ctx: &Ctx) -> Result<ScanReport> {
    let size = t.size();
    let ss = t.sector() as usize;
    let mut buf = AlignedBuf::new(CHUNK as usize);
    let mut meter = Meter::new(size);
    let mut lat: Vec<(u64, f32)> = Vec::with_capacity((size / CHUNK) as usize + 1);
    let mut bad: Vec<Region> = Vec::new();
    let mut map = vec![Cell::Ok; MAP_CELLS];
    let cell = |off: u64| {
        ((off as u128 * MAP_CELLS as u128 / size.max(1) as u128) as usize).min(MAP_CELLS - 1)
    };

    ctx.progress.phase("Scanning surface", size);
    for (off, len) in chunks(0, size, CHUNK) {
        ctx.cancel.check()?;
        let t0 = Instant::now();
        let r = t.try_read_at(&mut buf[..len], off);
        let dt = t0.elapsed();
        meter.add(len as u64, dt);
        if r.is_err() {
            // Bisect down to sectors.
            for s in (0..len).step_by(ss) {
                let o = off + s as u64;
                if t.try_read_at(&mut buf[s..s + ss], o).is_err() {
                    match bad.last_mut() {
                        Some(b) if b.start + b.len == o => b.len += ss as u64,
                        _ => bad.push(Region {
                            start: o,
                            len: ss as u64,
                        }),
                    }
                    map[cell(o)] = Cell::Error;
                }
            }
            ctx.progress
                .note(&format!("unreadable sectors near offset {off}"));
        } else {
            lat.push((off, dt.as_secs_f32() * 1000.0));
        }
        ctx.progress.position(off + len as u64);
    }

    let mut sorted: Vec<f32> = lat.iter().map(|l| l.1).collect();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let median = sorted.get(sorted.len() / 2).copied().unwrap_or(0.0) as f64;
    let threshold = (median * 8.0).max(250.0);
    let mut slow: Vec<Region> = Vec::new();
    for &(off, ms) in &lat {
        if ms as f64 > threshold {
            match slow.last_mut() {
                Some(r) if r.start + r.len == off => r.len += CHUNK,
                _ => slow.push(Region {
                    start: off,
                    len: CHUNK,
                }),
            }
            let c = cell(off);
            map[c] = map[c].max(Cell::Slow);
        }
    }
    Ok(ScanReport {
        target: t.label(),
        size,
        unreadable_bytes: bad.iter().map(|b| b.len).sum(),
        unreadable: bad,
        slow,
        median_ms: median,
        slow_threshold_ms: threshold,
        read: meter.finish(),
        map,
    })
}
