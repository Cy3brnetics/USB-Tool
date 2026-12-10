//! Batch mode: run one operation on many drives at once (duplicator use).

use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{Result, bail};
use clap::{Args, Subcommand};
use console::style;
use indicatif::{MultiProgress, ProgressBar, ProgressStyle};
use serde::Serialize;
use udt_core::device::{self, Device};
use udt_core::io::{Access, Target};
use udt_core::ops::{bench, capacity, format, image, scan, wipe};
use udt_core::progress::{Cancel, Ctx, Progress};
use udt_core::safety::{self, Policy};
use udt_core::units;

use crate::ui::*;
use crate::{Danger, FormatArgs, format_opts, record, verdict_line};

#[derive(Args, Clone)]
pub struct Selection {
    /// Drives to process (name, /dev path, serial or fingerprint).
    devices: Vec<String>,
    /// Every external (USB / SD) drive that isn't a system disk.
    #[arg(long)]
    all: bool,
    /// Leave these drives alone (with --all).
    #[arg(long, short = 'x')]
    exclude: Vec<String>,
    #[command(flatten)]
    danger: Danger,
}

#[derive(Subcommand, Clone)]
pub enum BatchOp {
    /// Fake-capacity probe on every drive (non-destructive).
    Probe {
        #[command(flatten)]
        sel: Selection,
        #[arg(long, default_value_t = 60)]
        budget: u64,
    },
    /// Full write + verify of every sector (DESTRUCTIVE).
    Verify {
        #[command(flatten)]
        sel: Selection,
    },
    /// Read-only surface scan.
    Scan {
        #[command(flatten)]
        sel: Selection,
    },
    /// Read-only quick benchmark (runs drives one at a time for fair numbers).
    Bench {
        #[command(flatten)]
        sel: Selection,
    },
    /// Erase every drive.
    Wipe {
        #[command(flatten)]
        sel: Selection,
        #[arg(long, default_value = "zero")]
        mode: String,
        #[arg(long)]
        verify: bool,
    },
    /// Partition and format every drive.
    Format {
        #[command(flatten)]
        sel: Selection,
        #[command(flatten)]
        f: FormatArgs,
    },
    /// Write the same image to every drive and verify each.
    Flash {
        image: PathBuf,
        #[command(flatten)]
        sel: Selection,
        #[arg(long)]
        no_verify: bool,
        /// Write even if the image looks unbootable when raw-written.
        #[arg(long)]
        force: bool,
    },
}

impl BatchOp {
    fn sel(&self) -> &Selection {
        match self {
            Self::Probe { sel, .. }
            | Self::Verify { sel }
            | Self::Scan { sel }
            | Self::Bench { sel }
            | Self::Wipe { sel, .. }
            | Self::Format { sel, .. }
            | Self::Flash { sel, .. } => sel,
        }
    }
    fn name(&self) -> &'static str {
        match self {
            Self::Probe { .. } => "probe",
            Self::Verify { .. } => "verify",
            Self::Scan { .. } => "scan",
            Self::Bench { .. } => "bench",
            Self::Wipe { .. } => "wipe",
            Self::Format { .. } => "format",
            Self::Flash { .. } => "flash",
        }
    }
    fn destructive(&self) -> bool {
        matches!(
            self,
            Self::Verify { .. } | Self::Wipe { .. } | Self::Format { .. } | Self::Flash { .. }
        )
    }
    fn writes(&self) -> bool {
        !matches!(self, Self::Scan { .. } | Self::Bench { .. })
    }
}

/// One progress bar per drive.
struct DevBar {
    bar: ProgressBar,
    name: String,
}

impl Progress for DevBar {
    fn phase(&self, phase: &str, total: u64) {
        let bytes = total >= 1000 && !phase.contains("block");
        let tmpl = if bytes {
            "{prefix:>10} {msg:26} [{bar:28.cyan/blue}] {bytes}/{total_bytes} {binary_bytes_per_sec} ETA {eta}"
        } else {
            "{prefix:>10} {msg:26} [{bar:28.cyan/blue}] {pos}/{len}"
        };
        self.bar.set_style(
            ProgressStyle::with_template(tmpl)
                .unwrap()
                .progress_chars("█▉▊▋▌▍▎▏ "),
        );
        self.bar.set_length(total.max(1));
        self.bar.set_position(0);
        self.bar.set_message(phase.to_string());
    }
    fn position(&self, done: u64) {
        self.bar.set_position(done);
    }
    fn note(&self, msg: &str) {
        self.bar
            .println(format!("  {} {}: {msg}", style("•").yellow(), self.name));
    }
}

#[derive(Serialize)]
struct Outcome {
    device: String,
    name: String,
    serial: Option<String>,
    ok: bool,
    summary: String,
    report: Option<serde_json::Value>,
}

fn select(sel: &Selection) -> Result<Vec<Device>> {
    let excluded: Vec<Device> = sel
        .exclude
        .iter()
        .map(|x| device::resolve(x))
        .collect::<std::result::Result<_, _>>()?;
    let is_excluded = |d: &Device| excluded.iter().any(|x| x.path == d.path);
    let mut out: Vec<Device> = Vec::new();
    for spec in &sel.devices {
        let d = device::resolve(spec)?;
        if !is_excluded(&d) && !out.iter().any(|o| o.path == d.path) {
            out.push(d);
        }
    }
    if sel.all {
        for d in device::list()? {
            if !d.is_internal()
                && d.system.is_none()
                && d.size > 0
                && !is_excluded(&d)
                && !out.iter().any(|o| o.path == d.path)
            {
                out.push(d);
            }
        }
    }
    if out.is_empty() {
        bail!("no drives selected — name them or use --all");
    }
    Ok(out)
}

fn confirm_all(op: &BatchOp, devs: &[Device], warnings: &[(String, Vec<String>)]) -> Result<()> {
    let red = style("DESTRUCTIVE:").red().bold();
    eprintln!();
    eprintln!(
        "  {red} {} on {} drive(s); all data on them will be lost",
        op.name(),
        devs.len()
    );
    for d in devs {
        eprintln!(
            "  • {}{}",
            device_line(d),
            d.serial
                .as_deref()
                .map(|s| format!("  {}", dim(&format!("serial {s}"))))
                .unwrap_or_default()
        );
        for (n, ws) in warnings {
            if *n == d.name {
                for w in ws {
                    eprintln!("    {} {w}", warn("!"));
                }
            }
        }
    }
    if op.sel().danger.yes {
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        bail!("refusing to run a destructive batch non-interactively without --yes");
    }
    let want = format!("{} drives", devs.len());
    eprint!("  Type {} to continue: ", style(&want).bold());
    std::io::stderr().flush().ok();
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    if line.trim() != want {
        bail!("not confirmed — nothing was changed");
    }
    Ok(())
}

/// Run one drive's job. Returns (summary, passed, report).
fn job(op: &BatchOp, d: &Device, ctx: &Ctx) -> JobResult {
    let access = if op.writes() {
        Access::Write
    } else {
        Access::Read
    };
    let t = Target::open(&d.path, access)?;
    Ok(match op {
        BatchOp::Probe { budget, .. } => {
            let opts = capacity::ProbeOptions {
                budget: (*budget > 0).then(|| Duration::from_secs(*budget)),
                ..Default::default()
            };
            let r = capacity::probe(&t, &opts, ctx)?;
            let (s, _) = verdict_line(&r.verdict, r.claimed);
            record(d, "probe", s.clone(), &r);
            let ok = matches!(r.verdict, capacity::Verdict::Genuine) && r.restore_failed.is_empty();
            (s, ok, v(&r))
        }
        BatchOp::Verify { .. } => {
            let r = capacity::verify_device(&t, ctx)?;
            let (s, _) = verdict_line(&r.verdict, r.claimed);
            record(d, "verify", s.clone(), &r);
            let ok = matches!(r.verdict, capacity::Verdict::Genuine);
            (
                format!(
                    "{s} · write {} read {}",
                    units::rate(r.write.avg_bps),
                    units::rate(r.read.avg_bps)
                ),
                ok,
                v(&r),
            )
        }
        BatchOp::Scan { .. } => {
            let r = scan::scan(&t, ctx)?;
            let s = format!(
                "{} unreadable, {} slow region(s), {}",
                units::bytes(r.unreadable_bytes),
                r.slow.len(),
                units::rate(r.read.avg_bps)
            );
            record(d, "scan", s.clone(), &r);
            (s, r.unreadable_bytes == 0, v(&r))
        }
        BatchOp::Bench { .. } => {
            let opts = bench::BenchOptions {
                seq_size: 128 << 20,
                duration: Duration::from_secs(2),
                queue_depths: vec![1],
                ..Default::default()
            };
            let r = bench::bench_device(&t, &opts, ctx)?;
            let s = format!(
                "grade {} · read {}",
                r.rating.grade,
                r.seq_read
                    .as_ref()
                    .map_or("-".into(), |x| units::rate(x.avg_bps))
            );
            record(d, "bench", s.clone(), &r);
            (s, true, v(&r))
        }
        BatchOp::Wipe { mode, verify, .. } => {
            let m: wipe::WipeMode = mode.parse()?;
            let r = wipe::wipe(&t, m, *verify, ctx)?;
            let s = format!("wiped ({mode}) verified={:?}", r.verified);
            record(d, "wipe", s.clone(), &r);
            (s, r.verified != Some(false), v(&r))
        }
        BatchOp::Format { f, .. } => {
            let o = format_opts(d, f)?;
            let r = format::format(&t, d, &o, ctx)?;
            let s = format!("{:?} {:?}", r.table, r.fs);
            record(d, "format", s.clone(), &r);
            (s, true, v(&r))
        }
        BatchOp::Flash {
            image, no_verify, ..
        } => {
            let r = image::flash(image, &t, !no_verify, ctx)?;
            let s = format!(
                "{} written, sha256 {}…, verified={:?}",
                units::bytes(r.bytes),
                &r.sha256[..12.min(r.sha256.len())],
                r.verified
            );
            record(d, "flash", s.clone(), &r);
            (s, r.verified != Some(false), v(&r))
        }
    })
}

type JobResult = Result<(String, bool, serde_json::Value)>;

fn v<T: Serialize>(x: &T) -> serde_json::Value {
    serde_json::to_value(x).unwrap_or_default()
}

pub fn run(op: &BatchOp, json: bool, quiet: bool, cancel: &Cancel) -> Result<bool> {
    let sel = op.sel();
    if let BatchOp::Flash { image, force, .. } = op {
        let info = image::inspect(image)?;
        if !json {
            eprintln!("  {} {}", dim("image"), image.display());
            if let Some(sz) = info.size {
                eprintln!("  {} {}", dim("size"), units::bytes(sz));
            }
            for w in &info.warnings {
                eprintln!("  {} {w}", warn("!"));
            }
        }
        if info.iso.as_ref().is_some_and(|i| i.windows) && !force {
            bail!(
                "Windows installer ISO detected — raw writing won't boot (pass --force to write anyway)"
            );
        }
    }
    let devs = select(sel)?;
    let policy = Policy {
        allow_internal: sel.danger.allow_internal,
        unmount: sel.danger.unmount,
    };
    let mut warnings = Vec::new();
    if op.writes() {
        for d in &devs {
            warnings.push((d.name.clone(), safety::check_destructive(d, &policy)?));
        }
    }
    if op.destructive() {
        confirm_all(op, &devs, &warnings)?;
    }
    if op.writes() && sel.danger.unmount {
        for d in devs.iter().filter(|d| d.is_mounted()) {
            safety::unmount_all(d)?;
        }
    }

    let multi = MultiProgress::new();
    if quiet || json || !std::io::stderr().is_terminal() {
        multi.set_draw_target(indicatif::ProgressDrawTarget::hidden());
    }
    let bars: Vec<DevBar> = devs
        .iter()
        .map(|d| {
            let bar = multi.add(ProgressBar::new(1));
            bar.set_prefix(d.name.clone());
            bar.enable_steady_tick(Duration::from_millis(150));
            DevBar {
                bar,
                name: d.name.clone(),
            }
        })
        .collect();

    // Benchmarks share the USB bus; run them one at a time so numbers are fair.
    let parallel = !matches!(op, BatchOp::Bench { .. });
    let results: Mutex<Vec<Option<JobResult>>> =
        Mutex::new((0..devs.len()).map(|_| None).collect());
    let work = |i: usize| {
        let ctx = Ctx::new(&bars[i], cancel.clone());
        let r = job(op, &devs[i], &ctx);
        let line = match &r {
            Ok((s, true, _)) => format!("{} {}", ok("✔"), s),
            Ok((s, false, _)) => format!("{} {}", bad("✖"), s),
            Err(e) => format!("{} {e:#}", bad("✖")),
        };
        bars[i].bar.finish_with_message(line);
        results.lock().unwrap()[i] = Some(r);
    };
    if parallel {
        std::thread::scope(|s| {
            for i in 0..devs.len() {
                s.spawn(move || work(i));
            }
        });
    } else {
        (0..devs.len()).for_each(work);
    }
    let _ = multi.clear();

    let outcomes: Vec<Outcome> = devs
        .iter()
        .zip(results.into_inner().unwrap())
        .map(|(d, r)| {
            let (summary, ok, report) = match r {
                Some(Ok((s, ok, v))) => (s, ok, Some(v)),
                Some(Err(e)) => (format!("error: {e:#}"), false, None),
                None => ("not run".into(), false, None),
            };
            Outcome {
                device: d.path.clone(),
                name: d.display_name(),
                serial: d.serial.clone(),
                ok,
                summary,
                report,
            }
        })
        .collect();
    let passed = outcomes.iter().filter(|o| o.ok).count();
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "op": op.name(),
                "passed": passed,
                "failed": outcomes.len() - passed,
                "drives": outcomes,
            }))?
        );
    } else {
        println!(
            "{}",
            head(&format!(
                "Batch {}: {passed}/{} passed",
                op.name(),
                outcomes.len()
            ))
        );
        for o in &outcomes {
            let mark = if o.ok { ok("✔") } else { bad("✖") };
            println!(
                "  {mark} {:<10} {:<28} {}",
                o.device.trim_start_matches("/dev/"),
                o.name.chars().take(28).collect::<String>(),
                o.summary
            );
            if let Some(s) = &o.serial {
                println!("    {}", dim(&format!("serial {s}")));
            }
        }
    }
    Ok(passed == outcomes.len())
}
