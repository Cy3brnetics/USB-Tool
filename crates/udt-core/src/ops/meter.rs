//! Throughput metering: turns a stream of (bytes, duration) into an average
//! plus a ~200-point speed curve (enough to see SLC-cache cliffs).

use std::time::Duration;

use serde::Serialize;

#[derive(Debug, Clone, Default, Serialize)]
pub struct Throughput {
    pub bytes: u64,
    pub seconds: f64,
    /// Mean bytes/second over the whole phase.
    pub avg_bps: f64,
    pub min_bps: f64,
    pub max_bps: f64,
    /// (position in bytes, bytes/second) — one point per window.
    pub curve: Vec<(u64, f64)>,
}

pub struct Meter {
    window: u64,
    w_bytes: u64,
    w_time: f64,
    pos: u64,
    t: Throughput,
}

impl Meter {
    /// `expected_total` sizes the window so the curve has ~200 points.
    pub fn new(expected_total: u64) -> Self {
        Self {
            window: (expected_total / 200).max(8 << 20),
            w_bytes: 0,
            w_time: 0.0,
            pos: 0,
            t: Throughput {
                min_bps: f64::MAX,
                ..Default::default()
            },
        }
    }

    pub fn add(&mut self, bytes: u64, dur: Duration) {
        let s = dur.as_secs_f64();
        self.t.bytes += bytes;
        self.t.seconds += s;
        self.pos += bytes;
        self.w_bytes += bytes;
        self.w_time += s;
        if self.w_bytes >= self.window {
            self.flush_window();
        }
    }

    fn flush_window(&mut self) {
        if self.w_bytes == 0 || self.w_time <= 0.0 {
            return;
        }
        let bps = self.w_bytes as f64 / self.w_time;
        self.t.min_bps = self.t.min_bps.min(bps);
        self.t.max_bps = self.t.max_bps.max(bps);
        self.t.curve.push((self.pos, bps));
        self.w_bytes = 0;
        self.w_time = 0.0;
    }

    pub fn finish(mut self) -> Throughput {
        self.flush_window();
        if self.t.seconds > 0.0 {
            self.t.avg_bps = self.t.bytes as f64 / self.t.seconds;
        }
        if self.t.min_bps == f64::MAX {
            self.t.min_bps = 0.0;
        }
        self.t
    }
}

/// Detect a write-cache cliff in a speed curve: returns (bytes written before
/// the drop, fast speed, slow speed) if sustained speed falls below half of
/// the initial burst.
pub fn cache_cliff(curve: &[(u64, f64)]) -> Option<(u64, f64, f64)> {
    if curve.len() < 10 {
        return None;
    }
    let head = curve[..3].iter().map(|c| c.1).sum::<f64>() / 3.0;
    let tail_n = (curve.len() / 4).max(3);
    let tail = curve[curve.len() - tail_n..]
        .iter()
        .map(|c| c.1)
        .sum::<f64>()
        / tail_n as f64;
    if tail > head * 0.5 {
        return None;
    }
    let threshold = (head + tail) / 2.0;
    let at = curve.iter().position(|c| c.1 < threshold)?;
    let before = if at == 0 { 0 } else { curve[at - 1].0 };
    Some((before, head, tail))
}
