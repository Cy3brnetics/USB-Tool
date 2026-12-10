//! Terminal presentation: progress bars, colours, tables, confirmations.

use std::io::{BufRead, IsTerminal, Write};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use console::{Style, style};
use indicatif::{ProgressBar, ProgressStyle};
use udt_core::device::{Device, Severity};
use udt_core::progress::{Cancel, Progress};
use udt_core::units;

pub struct Bars {
    bar: Mutex<Option<ProgressBar>>,
    quiet: bool,
    /// `--progress-json`: JSON lines on stderr instead of bars (for front-ends).
    json: Option<Mutex<JsonState>>,
}

/// Current phase for `--progress-json`; every line carries the full state.
struct JsonState {
    phase: String,
    total: u64,
    pos: u64,
    last: Instant,
}

impl JsonState {
    fn emit(&self, note: Option<&str>) {
        let line = serde_json::json!({
            "phase": self.phase,
            "total": self.total,
            "pos": self.pos,
            "note": note,
        });
        let mut e = std::io::stderr().lock();
        let _ = writeln!(e, "{line}");
        let _ = e.flush();
    }
}

impl Bars {
    pub fn new(quiet: bool) -> Self {
        Self {
            bar: Mutex::new(None),
            quiet: quiet || !std::io::stderr().is_terminal(),
            json: None,
        }
    }
    /// Machine-readable progress: one JSON object per line on stderr,
    /// `{"phase":…,"total":…,"pos":…,"note":…}` (positions throttled to ~10/s).
    pub fn json() -> Self {
        Self {
            bar: Mutex::new(None),
            quiet: true,
            json: Some(Mutex::new(JsonState {
                phase: String::new(),
                total: 0,
                pos: 0,
                last: Instant::now(),
            })),
        }
    }
    pub fn finish(&self) {
        if let Some(b) = self.bar.lock().unwrap().take() {
            b.finish_and_clear();
        }
    }
}

/// With `--progress-json`, a front-end that cannot signal us (e.g. we run as
/// root under pkexec) asks for a graceful stop by writing `cancel` to stdin.
pub fn cancel_on_stdin(cancel: Cancel) {
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines() {
            match line {
                Ok(l) if l.trim() == "cancel" => cancel.cancel(),
                Ok(_) => {}
                Err(_) => break,
            }
        }
    });
}

impl Progress for Bars {
    fn phase(&self, name: &str, total: u64) {
        if let Some(j) = &self.json {
            let mut j = j.lock().unwrap();
            j.phase = name.to_string();
            j.total = total;
            j.pos = 0;
            j.last = Instant::now();
            j.emit(None);
            return;
        }
        let mut g = self.bar.lock().unwrap();
        if let Some(b) = g.take() {
            b.finish_and_clear();
        }
        if self.quiet {
            eprintln!("{name}…");
            return;
        }
        let tmpl = if name.starts_with("Random") {
            "{spinner:.cyan} {msg:28} [{bar:30.cyan/blue}] {elapsed}"
        } else if name.contains("block") || total < 1000 {
            "{spinner:.cyan} {msg:28} [{bar:30.cyan/blue}] {pos}/{len}"
        } else {
            "{spinner:.cyan} {msg:28} [{bar:30.cyan/blue}] {bytes}/{total_bytes} {binary_bytes_per_sec} ETA {eta}"
        };
        let b = if total == 0 {
            ProgressBar::new_spinner()
        } else {
            ProgressBar::new(total)
        };
        b.set_style(
            ProgressStyle::with_template(tmpl)
                .unwrap()
                .progress_chars("█▉▊▋▌▍▎▏ "),
        );
        b.set_message(name.to_string());
        b.enable_steady_tick(Duration::from_millis(120));
        *g = Some(b);
    }
    fn position(&self, done: u64) {
        if let Some(j) = &self.json {
            let mut j = j.lock().unwrap();
            j.pos = done;
            if j.last.elapsed() >= Duration::from_millis(100) || (j.total > 0 && done >= j.total) {
                j.last = Instant::now();
                j.emit(None);
            }
            return;
        }
        if let Some(b) = self.bar.lock().unwrap().as_ref() {
            b.set_position(done);
        }
    }
    fn note(&self, msg: &str) {
        if let Some(j) = &self.json {
            j.lock().unwrap().emit(Some(msg));
            return;
        }
        match self.bar.lock().unwrap().as_ref() {
            Some(b) => b.println(format!("  {} {msg}", style("•").yellow())),
            None => eprintln!("  • {msg}"),
        }
    }
}

pub fn ok(s: &str) -> String {
    style(s).green().bold().to_string()
}
pub fn bad(s: &str) -> String {
    style(s).red().bold().to_string()
}
pub fn warn(s: &str) -> String {
    style(s).yellow().bold().to_string()
}
pub fn dim(s: &str) -> String {
    style(s).dim().to_string()
}
pub fn head(s: &str) -> String {
    style(s).bold().underlined().to_string()
}

pub fn kv(k: &str, v: impl std::fmt::Display) {
    println!("  {:<22} {v}", style(k).dim());
}

pub fn severity(s: Severity) -> String {
    match s {
        Severity::Info => style("ℹ").cyan().to_string(),
        Severity::Warn => style("⚠").yellow().to_string(),
        Severity::Bad => style("✖").red().bold().to_string(),
    }
}

pub fn duration(secs: f64) -> String {
    let s = secs.round() as u64;
    match s {
        0..=59 => format!("{secs:.1}s"),
        60..=3599 => format!("{}m {:02}s", s / 60, s % 60),
        _ => format!("{}h {:02}m", s / 3600, (s % 3600) / 60),
    }
}

pub fn device_line(d: &Device) -> String {
    let link = d
        .usb
        .as_ref()
        .map(|u| format!("USB {}", short_speed(u.negotiated_mbps)))
        .unwrap_or_else(|| format!("{:?}", d.transport));
    format!(
        "{} — {} ({}) {}",
        d.path,
        d.display_name(),
        units::bytes_dec(d.size),
        dim(&link)
    )
}

pub fn short_speed(mbps: u32) -> &'static str {
    match mbps {
        0..=12 => "1.1",
        13..=480 => "2.0",
        481..=5000 => "5G",
        5001..=10000 => "10G",
        _ => "20G+",
    }
}

/// Destructive-operation confirmation. Requires typing the device name.
pub fn confirm(d: &Device, action: &str, warnings: &[String], yes: bool) -> anyhow::Result<()> {
    let red = Style::new().red().bold();
    eprintln!();
    eprintln!("  {} {action}", red.apply_to("DESTRUCTIVE:"));
    eprintln!("  {}", device_line(d));
    if let Some(s) = &d.serial {
        eprintln!("  {} {s}", dim("serial"));
    }
    for p in &d.partitions {
        eprintln!(
            "  {} {} {} {}",
            dim("└"),
            p.path,
            p.fstype.as_deref().unwrap_or("?"),
            p.label
                .as_deref()
                .map(|l| format!("\"{l}\""))
                .unwrap_or_default()
        );
    }
    for w in warnings {
        eprintln!("  {} {w}", warn("!"));
    }
    eprintln!(
        "  {}",
        red.apply_to("All data on this device will be lost.")
    );
    if yes {
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        anyhow::bail!("refusing to run a destructive operation non-interactively without --yes");
    }
    eprint!("  Type {} to continue: ", style(&d.name).bold());
    std::io::stderr().flush().ok();
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    if line.trim() != d.name {
        anyhow::bail!("not confirmed — nothing was changed");
    }
    Ok(())
}
