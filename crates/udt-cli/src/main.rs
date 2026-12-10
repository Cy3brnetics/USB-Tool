mod batch;
mod ui;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use serde::Serialize;
use udt_core::device::{self, Device, Transport, usb};
use udt_core::io::{Access, Target};
use udt_core::ops::{bench, capacity, carve, endurance, format, hash, image, scan, wipe};
use udt_core::progress::{Cancel, Ctx};
use udt_core::safety::{self, Policy};
use udt_core::units::{self, parse_size};
use udt_core::{history, report};

use ui::*;

#[derive(Parser)]
#[command(
    name = "udt",
    version,
    about = "USB / SD / flash drive toolkit: test, benchmark, format, encrypt, flash"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
    /// Machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,
    /// No progress bars.
    #[arg(long, short, global = true)]
    quiet: bool,
    /// Progress as JSON lines on stderr (for front-ends); `cancel` on stdin stops gracefully.
    #[arg(long, global = true)]
    progress_json: bool,
}

#[derive(Args, Clone)]
struct Danger {
    /// Skip the type-the-device-name confirmation.
    #[arg(long, short = 'y')]
    yes: bool,
    /// Allow internal (non-USB, non-SD) disks. The OS disk is always refused.
    #[arg(long)]
    allow_internal: bool,
    /// Unmount the device's filesystems first.
    #[arg(long)]
    unmount: bool,
}

#[derive(Subcommand)]
enum Cmd {
    /// List drives (external only unless --all).
    #[command(alias = "ls")]
    List {
        #[arg(long, short)]
        all: bool,
    },
    /// Identify a drive: controller, USB link speed, SD card ID, counterfeit red flags.
    Info { device: String },
    /// Quick fake-capacity probe (seconds). Non-destructive: sampled blocks are backed up and restored.
    Probe {
        device: String,
        /// Maximum grid points to sample (more = finer, slower).
        #[arg(long, default_value_t = 4096)]
        points: u32,
        /// Seconds to spend writing samples (the point count adapts to the drive's speed); 0 = no limit.
        #[arg(long, default_value_t = 60)]
        budget: u64,
        /// Skip backup/restore (faster, destroys sampled blocks).
        #[arg(long)]
        destructive: bool,
        #[command(flatten)]
        danger: Danger,
    },
    /// Full capacity + integrity test. On a device: writes and verifies every sector (DESTRUCTIVE).
    /// On a mounted directory: fills free space with test files (keeps your data).
    Verify {
        target: String,
        /// Keep the test files (directory mode).
        #[arg(long)]
        keep: bool,
        #[command(flatten)]
        danger: Danger,
    },
    /// Benchmark: sequential, random 4K (QD1/4/32), sustained write with cache-cliff detection, class rating.
    Bench {
        target: String,
        /// Include write tests on a raw device (DESTRUCTIVE in the tested areas).
        #[arg(long)]
        write: bool,
        /// Sustained write test; optional size, e.g. 8G (default: whole device). Implies --write.
        #[arg(long, num_args = 0..=1, default_missing_value = "0")]
        sustained: Option<String>,
        /// Bytes per sequential test.
        #[arg(long, default_value = "512M")]
        size: String,
        /// Seconds per random test.
        #[arg(long, default_value_t = 5.0)]
        duration: f64,
        /// Fast run: 128M sequential, 2 s random, QD1 only.
        #[arg(long)]
        quick: bool,
        #[command(flatten)]
        danger: Danger,
    },
    /// Read-only surface scan: unreadable sectors and slow regions.
    Scan { device: String },
    /// Erase a drive.
    Wipe {
        device: String,
        /// zero | random | passes:N | discard | secure-discard | quick
        #[arg(long, default_value = "zero")]
        mode: String,
        /// Read everything back to confirm the wipe.
        #[arg(long)]
        verify: bool,
        #[command(flatten)]
        danger: Danger,
    },
    /// Partition and format (FAT32 works at any size).
    Format {
        device: String,
        #[command(flatten)]
        f: FormatArgs,
        #[command(flatten)]
        danger: Danger,
    },
    /// Partition, encrypt (LUKS2) and format.
    Encrypt {
        device: String,
        #[command(flatten)]
        f: FormatArgs,
        /// Read the passphrase from a file instead of prompting.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        #[command(flatten)]
        danger: Danger,
    },
    /// Write an image (.img/.iso, optionally .gz/.xz/.zst) and verify it.
    #[command(alias = "burn")]
    Flash {
        image: PathBuf,
        device: String,
        #[arg(long)]
        no_verify: bool,
        /// Write even if the image looks unbootable when raw-written (e.g. Windows ISOs).
        #[arg(long)]
        force: bool,
        #[command(flatten)]
        danger: Danger,
    },
    /// Back up a whole drive to an image (.zst = compressed; otherwise sparse raw).
    Backup { device: String, output: PathBuf },
    /// SHA-256 of a drive or image.
    Hash {
        target: String,
        /// Only hash the first N bytes (e.g. the size of a flashed image).
        #[arg(long)]
        len: Option<String>,
        /// Compare against this hash.
        #[arg(long)]
        expect: Option<String>,
    },
    /// Inspect an image: compression, ISO type, bootability.
    Inspect { image: PathBuf },
    /// Past results for a drive (or all drives).
    History { device: Option<String> },
    /// Restore blocks from a probe recovery file (after an interrupted probe).
    Recover {
        file: PathBuf,
        device: String,
        #[command(flatten)]
        danger: Danger,
    },
    /// Endurance / burn-in: repeated full write+verify cycles tracking wear (DESTRUCTIVE).
    #[command(alias = "burnin")]
    Endurance {
        device: String,
        /// Number of full write+verify cycles.
        #[arg(long, short = 'n', default_value_t = 3)]
        cycles: u32,
        /// Stop at the first cycle that finds bad sectors.
        #[arg(long)]
        stop_on_error: bool,
        #[command(flatten)]
        danger: Danger,
    },
    /// Run one operation on many drives in parallel (e.g. `udt batch probe --all`).
    Batch {
        #[command(subcommand)]
        op: batch::BatchOp,
    },
    /// Write a standalone HTML report of a drive's identity and recorded results.
    Report {
        /// Drive (connected: name/path/serial; or a fingerprint/serial from history). Omit for all drives.
        device: Option<String>,
        /// Output file (default: udt-report-<drive>-<date>.html).
        #[arg(long, short)]
        output: Option<PathBuf>,
    },
    /// SMART health (USB SSD/HDD enclosures and SATA drives; read-only, needs root).
    Smart {
        device: String,
        /// Show every attribute, not just the important ones.
        #[arg(long, short)]
        all: bool,
    },
    /// Recover deleted/lost files by signature carving (read-only, PhotoRec-style).
    Carve {
        device: String,
        /// Directory for recovered files (must not be on the source drive).
        output: PathBuf,
        /// Only these types, e.g. jpg,png,mp4 or groups raw,photo,video,audio,office.
        #[arg(long, value_delimiter = ',')]
        types: Vec<String>,
        /// Skip files smaller than this, e.g. 64K.
        #[arg(long)]
        min_size: Option<String>,
        /// Skip files larger than this, e.g. 2G (each type also has its own limit).
        #[arg(long)]
        max_size: Option<String>,
        /// Test every sector, even inside a FAT/exFAT cluster heap (slower; finds
        /// files left by an earlier, differently formatted filesystem).
        #[arg(long)]
        every_sector: bool,
    },
}

#[derive(Args, Clone)]
struct FormatArgs {
    /// auto | fat16 | fat32 | exfat | ntfs | ext4 | btrfs | f2fs | xfs
    #[arg(long, default_value = "auto")]
    fs: String,
    /// auto | mbr | gpt | none
    #[arg(long, default_value = "auto")]
    table: String,
    #[arg(long, short = 'L', default_value = "UDT")]
    label: String,
    /// Cluster / allocation unit size, e.g. 32K.
    #[arg(long)]
    cluster: Option<String>,
}

fn main() -> ExitCode {
    // Behave like a normal Unix tool when piped into `head`.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    let cli = Cli::parse();
    let cancel = Cancel::new();
    {
        let c = cancel.clone();
        let mut hits = 0;
        let _ = ctrlc::set_handler(move || {
            hits += 1;
            if hits == 1 {
                eprintln!(
                    "\n  {} stopping safely (restoring data if needed)… press Ctrl-C again to force",
                    warn("!")
                );
                c.cancel();
            } else {
                std::process::exit(130);
            }
        });
    }
    let bars = if cli.progress_json {
        ui::cancel_on_stdin(cancel.clone());
        Bars::json()
    } else {
        Bars::new(cli.quiet || cli.json)
    };
    let ctx = Ctx::new(&bars, cancel);
    let r = run(&cli, &ctx);
    bars.finish();
    match r {
        Ok(code) => code,
        Err(e) => {
            if cli.json {
                println!("{}", serde_json::json!({ "error": format!("{e:#}") }));
            } else {
                eprintln!("{} {e:#}", bad("error:"));
                if format!("{e:#}").contains("permission denied") {
                    eprintln!(
                        "  {}",
                        dim("hint: raw device access needs root — try: sudo udt …")
                    );
                }
            }
            ExitCode::from(1)
        }
    }
}

fn emit<T: Serialize>(json: bool, v: &T, pretty: impl FnOnce(&T)) {
    if json {
        println!("{}", serde_json::to_string_pretty(v).unwrap());
    } else {
        pretty(v);
    }
}

fn record<T: Serialize>(d: &Device, op: &str, summary: String, v: &T) {
    if d.transport == Transport::File {
        return;
    }
    let _ = history::record(&history::Entry {
        time: history::now(),
        fingerprint: d.fingerprint.clone(),
        device: d.path.clone(),
        name: d.display_name(),
        op: op.into(),
        summary,
        report: serde_json::to_value(v).unwrap_or_default(),
    });
}

/// Resolve + safety-check + confirm + unmount, then open for writing.
fn prepare_write(
    spec: &str,
    action: &str,
    danger: &Danger,
    confirm_needed: bool,
) -> Result<(Device, Target)> {
    let d = device::resolve(spec)?;
    let policy = Policy {
        allow_internal: danger.allow_internal,
        unmount: danger.unmount,
    };
    let warnings = safety::check_destructive(&d, &policy)?;
    if confirm_needed {
        confirm(&d, action, &warnings, danger.yes)?;
    }
    if d.is_mounted() && danger.unmount {
        safety::unmount_all(&d)?;
    }
    let t = Target::open(&d.path, Access::Write)?;
    Ok((d, t))
}

fn run(cli: &Cli, ctx: &Ctx) -> Result<ExitCode> {
    let json = cli.json;
    match &cli.cmd {
        Cmd::List { all } => {
            let devs: Vec<Device> = device::list()?
                .into_iter()
                .filter(|d| *all || !d.is_internal())
                .collect();
            emit(json, &devs, |devs| print_list(devs, *all));
        }
        Cmd::Info { device } => {
            let d = device::resolve(device)?;
            emit(json, &d, print_info);
        }
        Cmd::Probe {
            device,
            points,
            budget,
            destructive,
            danger,
        } => {
            let (d, t) = prepare_write(
                device,
                "fake-capacity probe without backup",
                danger,
                *destructive,
            )?;
            if !*destructive && !json {
                eprintln!(
                    "  {} sampled blocks are backed up and restored; don't unplug during the probe",
                    dim("ℹ")
                );
            }
            let opts = capacity::ProbeOptions {
                points: *points,
                budget: (*budget > 0).then(|| Duration::from_secs(*budget)),
                preserve: !*destructive,
                ..Default::default()
            };
            let r = capacity::probe(&t, &opts, ctx)?;
            let (summary, code) = verdict_line(&r.verdict, r.claimed);
            record(&d, "probe", summary.clone(), &r);
            emit(json, &r, |r| print_probe(r, &summary));
            return Ok(code);
        }
        Cmd::Verify {
            target,
            keep,
            danger,
        } => {
            let r = if Path::new(target).is_dir() {
                capacity::verify_dir(Path::new(target), *keep, ctx)?
            } else {
                let (d, t) = prepare_write(target, "write + verify every sector", danger, true)?;
                let r = capacity::verify_device(&t, ctx)?;
                let (s, _) = verdict_line(&r.verdict, r.claimed);
                record(&d, "verify", s, &r);
                r
            };
            let (summary, code) = verdict_line(&r.verdict, r.claimed);
            emit(json, &r, |r| print_verify(r, &summary));
            return Ok(code);
        }
        Cmd::Bench {
            target,
            write,
            sustained,
            size,
            duration,
            quick,
            danger,
        } => {
            let mut o = bench::BenchOptions {
                seq_size: parse_size(size).context("bad --size")?,
                duration: Duration::from_secs_f64(*duration),
                write: *write || sustained.is_some(),
                sustained: sustained.as_deref().map(|s| parse_size(s).unwrap_or(0)),
                ..Default::default()
            };
            if *quick {
                o.seq_size = 128 << 20;
                o.duration = Duration::from_secs(2);
                o.queue_depths = vec![1];
            }
            let r = if Path::new(target).is_dir() {
                bench::bench_dir(Path::new(target), &o, ctx)?
            } else if o.write {
                let (d, t) = prepare_write(
                    target,
                    "write benchmark (overwrites tested areas)",
                    danger,
                    true,
                )?;
                let r = bench::bench_device(&t, &o, ctx)?;
                record(
                    &d,
                    "bench",
                    format!("grade {} ({})", r.rating.grade, r.rating.score),
                    &r,
                );
                r
            } else {
                let d = device::resolve(target)?;
                let t = Target::open(&d.path, Access::Read)?;
                let r = bench::bench_device(&t, &o, ctx)?;
                record(
                    &d,
                    "bench",
                    format!("read-only, score {}", r.rating.score),
                    &r,
                );
                r
            };
            emit(json, &r, print_bench);
        }
        Cmd::Scan { device } => {
            let d = device::resolve(device)?;
            let t = Target::open(&d.path, Access::Read)?;
            let r = scan::scan(&t, ctx)?;
            let s = format!(
                "{} unreadable, {} slow regions",
                units::bytes(r.unreadable_bytes),
                r.slow.len()
            );
            record(&d, "scan", s, &r);
            emit(json, &r, print_scan);
            if r.unreadable_bytes > 0 {
                return Ok(ExitCode::from(2));
            }
        }
        Cmd::Wipe {
            device,
            mode,
            verify,
            danger,
        } => {
            let m: wipe::WipeMode = mode.parse()?;
            let (d, t) = prepare_write(device, &format!("wipe ({mode})"), danger, true)?;
            let r = wipe::wipe(&t, m, *verify, ctx)?;
            record(&d, "wipe", format!("{mode} verified={:?}", r.verified), &r);
            emit(json, &r, |r| {
                println!("{} wiped {} ({mode})", ok("✔"), r.target);
                if let Some(v) = r.verified {
                    println!(
                        "  verification: {}",
                        if v { ok("clean") } else { bad("DATA REMAINS") }
                    );
                }
                if matches!(
                    m,
                    wipe::WipeMode::Zero | wipe::WipeMode::Random | wipe::WipeMode::Passes(_)
                ) {
                    println!(
                        "  {}",
                        dim(
                            "note: flash wear-levelling can keep hidden copies; for secrets, encrypt from day one."
                        )
                    );
                }
            });
        }
        Cmd::Format { device, f, danger } => {
            let (d, t) = prepare_write(device, "repartition and format", danger, true)?;
            let o = format_opts(&d, f)?;
            let r = format::format(&t, &d, &o, ctx)?;
            record(&d, "format", format!("{:?} {:?}", r.table, r.fs), &r);
            emit(json, &r, print_format);
        }
        Cmd::Encrypt {
            device,
            f,
            passphrase_file,
            danger,
        } => {
            let mut f = f.clone();
            if f.fs == "auto" {
                f.fs = "ext4".into();
            }
            let pass = match passphrase_file {
                Some(p) => std::fs::read_to_string(p)?
                    .trim_end_matches('\n')
                    .to_string(),
                None => {
                    let a = rpassword::prompt_password("  Passphrase: ")?;
                    let b = rpassword::prompt_password("  Repeat:     ")?;
                    if a != b {
                        bail!("passphrases don't match");
                    }
                    a
                }
            };
            let (d, t) = prepare_write(
                device,
                "repartition, encrypt (LUKS2) and format",
                danger,
                true,
            )?;
            let o = format_opts(&d, &f)?;
            let r = format::encrypt(&t, &d, &o, &pass, ctx)?;
            record(&d, "encrypt", format!("LUKS2 + {:?}", r.fs), &r);
            emit(json, &r, print_format);
        }
        Cmd::Flash {
            image,
            device,
            no_verify,
            force,
            danger,
        } => {
            let info = image::inspect(image)?;
            if !json {
                for w in &info.warnings {
                    eprintln!("  {} {w}", warn("!"));
                }
            }
            if info.iso.as_ref().is_some_and(|i| i.windows) && !force {
                bail!(
                    "Windows installer ISO detected — raw writing won't boot (pass --force to write anyway)"
                );
            }
            let (d, t) =
                prepare_write(device, &format!("write {}", image.display()), danger, true)?;
            let r = image::flash(image, &t, !no_verify, ctx)?;
            record(
                &d,
                "flash",
                format!("{} verified={:?}", image.display(), r.verified),
                &r,
            );
            emit(json, &r, |r| {
                println!(
                    "{} wrote {} to {} in {}",
                    ok("✔"),
                    units::bytes(r.bytes),
                    r.target,
                    duration(r.write.seconds)
                );
                kv("write speed", units::rate(r.write.avg_bps));
                kv("sha256", &r.sha256);
                match r.verified {
                    Some(true) => kv("verify", ok("passed")),
                    Some(false) => kv(
                        "verify",
                        bad("FAILED — the drive did not return what was written"),
                    ),
                    None => kv("verify", dim("skipped")),
                }
            });
            if r.verified == Some(false) {
                return Ok(ExitCode::from(2));
            }
        }
        Cmd::Backup { device, output } => {
            let d = device::resolve(device)?;
            let t = Target::open(&d.path, Access::Read)?;
            let r = image::backup(&t, output, ctx)?;
            // Under sudo/pkexec the image is the user's file, not root's.
            history::give_to_user(output);
            history::give_to_user(Path::new(&format!("{}.sha256", r.output)));
            record(&d, "backup", r.output.clone(), &r);
            emit(json, &r, |r| {
                println!("{} backed up {} → {}", ok("✔"), r.source, r.output);
                kv(
                    "size",
                    format!(
                        "{} (stored {})",
                        units::bytes(r.bytes),
                        units::bytes(r.stored)
                    ),
                );
                kv("sha256", &r.sha256);
                kv("read speed", units::rate(r.read.avg_bps));
            });
        }
        Cmd::Hash {
            target,
            len,
            expect,
        } => {
            let t = Target::open(resolve_path(target)?, Access::Read)?;
            let len = len
                .as_deref()
                .map(|s| parse_size(s).context("bad --len"))
                .transpose()?;
            let r = hash::sha256(&t, len, expect.as_deref(), ctx)?;
            emit(json, &r, |r| {
                println!("{}  {}", r.sha256, r.target);
                if let Some(m) = r.matches {
                    println!(
                        "{}",
                        if m {
                            ok("✔ matches")
                        } else {
                            bad("✖ MISMATCH")
                        }
                    );
                }
            });
            if r.matches == Some(false) {
                return Ok(ExitCode::from(2));
            }
        }
        Cmd::Inspect { image } => {
            let r = image::inspect(image)?;
            emit(json, &r, |r| {
                println!("{}", head(&r.path));
                kv("file size", units::bytes(r.file_size));
                kv("compression", format!("{:?}", r.compression));
                kv(
                    "image size",
                    r.size
                        .map(units::bytes)
                        .unwrap_or_else(|| "unknown until decompressed".into()),
                );
                kv(
                    "partition table",
                    r.partition_table.as_deref().unwrap_or("none"),
                );
                if let Some(i) = &r.iso {
                    kv("ISO volume", &i.volume_id);
                    kv(
                        "hybrid (USB-bootable)",
                        if i.hybrid { ok("yes") } else { warn("no") },
                    );
                    kv(
                        "Windows installer",
                        if i.windows { warn("yes") } else { "no".into() },
                    );
                }
                for w in &r.warnings {
                    println!("  {} {w}", warn("!"));
                }
            });
        }
        Cmd::History { device } => {
            let fp = device
                .as_deref()
                .map(|s| device::resolve(s).map(|d| d.fingerprint))
                .transpose()?;
            let h = history::load(fp.as_deref());
            emit(json, &h, |h| {
                if h.is_empty() {
                    println!("{}", dim("no history yet"));
                }
                for e in h {
                    println!(
                        "{}  {}  {:<9} {:<30} {}",
                        dim(&report::date(e.time)),
                        e.fingerprint,
                        e.op,
                        e.name,
                        e.summary
                    );
                }
            });
        }
        Cmd::Recover {
            file,
            device,
            danger,
        } => {
            let (d, t) = prepare_write(
                device,
                "restore blocks from a probe recovery file",
                danger,
                true,
            )?;
            let n = capacity::restore_recovery(file, &t)?;
            emit(
                json,
                &serde_json::json!({ "file": file, "device": d.path, "rewritten": n }),
                |_| {
                    println!(
                        "{} recovery complete — {n} block(s) needed rewriting",
                        ok("✔")
                    )
                },
            );
        }
        Cmd::Endurance {
            device,
            cycles,
            stop_on_error,
            danger,
        } => {
            let (d, t) = prepare_write(
                device,
                &format!("{cycles} full write+verify cycle(s)"),
                danger,
                true,
            )?;
            let opts = endurance::EnduranceOptions {
                cycles: *cycles,
                stop_on_error: *stop_on_error,
            };
            let r = endurance::endurance(&t, &opts, ctx, |c| {
                if !json || cli.progress_json {
                    ctx.progress.note(&format!(
                        "cycle {}: write {} (min {}), read {}, {} bad ({} new) in {}",
                        c.n,
                        units::rate(c.write_bps),
                        units::rate(c.write_min_bps),
                        units::rate(c.read_bps),
                        units::bytes(c.bad_bytes),
                        units::bytes(c.new_bad_bytes),
                        duration(c.seconds)
                    ));
                }
            })?;
            let summary = endurance::summary(&r);
            record(&d, "endurance", summary.clone(), &r);
            emit(json, &r, |r| print_endurance(r, &summary));
            if !matches!(r.wear, endurance::Wear::Stable | endurance::Wear::Slowing) {
                return Ok(ExitCode::from(2));
            }
        }
        Cmd::Batch { op } => {
            if !batch::run(op, json, cli.quiet, &ctx.cancel)? {
                return Ok(ExitCode::from(2));
            }
        }
        Cmd::Smart { device, all } => {
            let d = device::resolve(device)?;
            if d.transport == Transport::File {
                bail!("SMART needs a real drive, not an image file");
            }
            let r = device::smart::read(&d.path)?;
            let failing =
                r.passed == Some(false) || r.attributes.iter().any(|a| a.failing && a.prefail);
            let summary = match r.passed {
                Some(true) if !failing => "SMART passed".to_string(),
                Some(false) => "SMART FAILING".to_string(),
                _ if failing => "SMART attribute below threshold".to_string(),
                _ => "SMART status unknown".to_string(),
            };
            record(&d, "smart", summary, &r);
            emit(json, &r, |r| print_smart(r, *all));
            if failing {
                return Ok(ExitCode::from(2));
            }
        }
        Cmd::Report { device, output } => {
            let (dev, entries) = match device.as_deref() {
                None => (None, history::load(None)),
                Some(spec) => match device::resolve(spec) {
                    Ok(d) => {
                        let e = history::load(Some(&d.fingerprint));
                        (Some(d), e)
                    }
                    // Not connected: match history by fingerprint, serial or name.
                    Err(_) => {
                        let e: Vec<_> = history::load(None)
                            .into_iter()
                            .filter(|e| {
                                e.fingerprint == spec
                                    || e.device == spec
                                    || e.name.contains(spec)
                                    || e.report.pointer("/serial").and_then(|v| v.as_str())
                                        == Some(spec)
                            })
                            .collect();
                        if e.is_empty() {
                            bail!("'{spec}' is not connected and has no recorded history");
                        }
                        (None, e)
                    }
                },
            };
            let html = report::html(dev.as_ref(), &entries);
            let out = output.clone().unwrap_or_else(|| {
                let who = dev
                    .as_ref()
                    .map(|d| d.display_name())
                    .or_else(|| device.clone())
                    .unwrap_or_else(|| "all".into());
                let slug: String = who
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() {
                            c.to_ascii_lowercase()
                        } else {
                            '-'
                        }
                    })
                    .collect::<String>()
                    .split('-')
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join("-");
                PathBuf::from(format!(
                    "udt-report-{slug}-{}.html",
                    &report::date(history::now())[..10]
                ))
            });
            std::fs::write(&out, html).with_context(|| format!("writing {}", out.display()))?;
            history::give_to_user(&out);
            emit(
                json,
                &serde_json::json!({ "report": out, "entries": entries.len() }),
                |_| {
                    println!(
                        "{} report written to {} ({} result(s))",
                        ok("✔"),
                        out.display(),
                        entries.len()
                    )
                },
            );
        }
        Cmd::Carve {
            device,
            output,
            types,
            min_size,
            max_size,
            every_sector,
        } => {
            let size = |s: &Option<String>| -> Result<Option<u64>> {
                s.as_deref()
                    .map(|v| parse_size(v).with_context(|| format!("bad size `{v}`")))
                    .transpose()
            };
            let opts = carve::CarveOptions {
                types: carve::parse_types(types)?,
                min_size: size(min_size)?.unwrap_or(0),
                max_size: size(max_size)?,
                use_clusters: !*every_sector,
            };
            let d = device::resolve(device)?;
            let mounts: Vec<String> = d
                .mountpoints
                .iter()
                .chain(d.partitions.iter().flat_map(|p| p.mountpoints.iter()))
                .cloned()
                .collect();
            carve::check_output_dir(Path::new(&d.path), output, &mounts)?;
            // Image files go through the page cache; devices use O_DIRECT.
            let t = Target::open_opts(&d.path, Access::Read, d.transport != Transport::File)?;
            let r = carve::carve(&t, output, &opts, ctx)?;
            let s = format!(
                "{} file(s), {} recovered, {} unreadable",
                r.files_recovered,
                units::bytes(r.bytes_recovered),
                units::bytes(r.unreadable_bytes)
            );
            let mut slim = r.clone();
            slim.files.clear();
            record(&d, "carve", s, &slim);
            emit(json, &r, print_carve);
            if r.unreadable_bytes > 0 {
                return Ok(ExitCode::from(2));
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn resolve_path(spec: &str) -> Result<String> {
    if Path::new(spec).is_file() {
        return Ok(spec.into());
    }
    Ok(device::resolve(spec)?.path)
}

fn format_opts(d: &Device, f: &FormatArgs) -> Result<format::FormatOptions> {
    let mut o = format::FormatOptions::for_device(d);
    if f.fs != "auto" {
        o.fs = f.fs.parse()?;
    }
    o.table = match f.table.as_str() {
        "auto" => o.table,
        "mbr" | "dos" => format::Table::Mbr,
        "gpt" => format::Table::Gpt,
        "none" | "superfloppy" => format::Table::None,
        t => bail!("unknown table '{t}'"),
    };
    o.label = f.label.clone();
    o.cluster = f
        .cluster
        .as_deref()
        .map(|c| parse_size(c).map(|v| v as u32).context("bad --cluster"))
        .transpose()?;
    Ok(o)
}

fn verdict_line(v: &capacity::Verdict, claimed: u64) -> (String, ExitCode) {
    match v {
        capacity::Verdict::Genuine => (
            format!("GENUINE — full {} verified", units::bytes_dec(claimed)),
            ExitCode::SUCCESS,
        ),
        capacity::Verdict::Fake { real_capacity } => (
            format!(
                "FAKE — claims {} but only ~{} is real ({:.0}%)",
                units::bytes_dec(claimed),
                units::bytes_dec(*real_capacity),
                *real_capacity as f64 / claimed.max(1) as f64 * 100.0
            ),
            ExitCode::from(2),
        ),
        capacity::Verdict::Failing { bad_bytes } => (
            format!(
                "FAILING — {} of bad storage found",
                units::bytes(*bad_bytes)
            ),
            ExitCode::from(2),
        ),
    }
}

fn verdict_style(s: &str) -> String {
    if s.starts_with("GENUINE") {
        ok(s)
    } else {
        bad(s)
    }
}

// ───────────────────────────── printers ─────────────────────────────

fn print_list(devs: &Vec<Device>, all: bool) {
    if devs.is_empty() {
        println!(
            "{}",
            dim(if all {
                "no drives found"
            } else {
                "no external drives found (use --all to include internal disks)"
            })
        );
        return;
    }
    println!(
        "{}",
        dim(&format!(
            "{:<10} {:>9}  {:<9} {:<34} {}",
            "DEVICE", "SIZE", "LINK", "MODEL", "NOTES"
        ))
    );
    for d in devs {
        let link = match (&d.usb, d.transport) {
            (Some(u), _) => format!("USB {}", short_speed(u.negotiated_mbps)),
            (None, t) => format!("{t:?}"),
        };
        let mut notes = vec![];
        if d.system.is_some() {
            notes.push(dim("system"));
        }
        if d.is_mounted() {
            notes.push(dim("mounted"));
        }
        let worst = d
            .findings
            .iter()
            .map(|f| f.severity)
            .max_by_key(|s| *s as u8);
        if let Some(s) = worst {
            notes.push(format!("{} {}", severity(s), d.findings.len()));
        }
        let mut model = d.display_name();
        model.truncate(34);
        println!(
            "{:<10} {:>9}  {:<9} {:<34} {}",
            d.name,
            units::bytes_dec(d.size),
            link,
            model,
            notes.join(" ")
        );
    }
}

fn print_info(d: &Device) {
    println!("{}", head(&format!("{} — {}", d.path, d.display_name())));
    kv(
        "capacity",
        format!(
            "{} ({}, {} bytes)",
            units::bytes_dec(d.size),
            units::bytes(d.size),
            d.size
        ),
    );
    kv(
        "sectors",
        format!(
            "{} logical / {} physical",
            d.logical_sector, d.physical_sector
        ),
    );
    kv(
        "transport",
        format!(
            "{:?}{}",
            d.transport,
            if d.removable { ", removable" } else { "" }
        ),
    );
    if let Some(s) = &d.serial {
        kv("serial", s);
    }
    if let Some(r) = &d.revision {
        kv("firmware", r);
    }
    kv("fingerprint", &d.fingerprint);
    kv(
        "TRIM / discard",
        if d.supports_discard {
            "supported"
        } else {
            "no"
        },
    );
    if d.read_only {
        kv("write-protect", warn("ON"));
    }
    if let Some(u) = &d.usb {
        println!("\n{}", head("USB"));
        let vname = usb::vendor_name(u.vid)
            .map(|n| format!(" ({n})"))
            .unwrap_or_default();
        kv("id", format!("{:04x}:{:04x}{vname}", u.vid, u.pid));
        if let Some(m) = &u.manufacturer {
            kv("manufacturer string", m);
        }
        if let Some(p) = &u.product {
            kv("product string", p);
        }
        kv(
            "device supports",
            format!(
                "USB {} ({})",
                u.usb_version.trim(),
                usb::speed_name(u.capable_mbps)
            ),
        );
        let link = usb::speed_name(u.negotiated_mbps);
        kv(
            "link negotiated",
            if u.capable_mbps > u.negotiated_mbps {
                warn(link)
            } else {
                link.to_string()
            },
        );
        if let Some(dr) = &u.driver {
            kv(
                "driver",
                if dr == "uas" {
                    "uas (USB Attached SCSI)".to_string()
                } else {
                    format!("{dr} (Bulk-Only)")
                },
            );
        }
        if let Some(p) = u.max_power_ma {
            kv("max power", format!("{p} mA"));
        }
        kv("port", &u.port);
    }
    if let Some(s) = &d.sd {
        println!("\n{}", head("SD card"));
        kv("type", format!("{} ({})", s.kind, s.capacity_class));
        kv(
            "manufacturer",
            format!(
                "0x{:02x} {}",
                s.manufacturer_id,
                s.manufacturer.as_deref().unwrap_or("unknown")
            ),
        );
        kv("OEM / product", format!("{} / {}", s.oem_id, s.product));
        if let Some(v) = &s.date {
            kv("manufactured", v);
        }
        if let Some(v) = &s.serial {
            kv("serial", v);
        }
        if let Some(v) = &s.cid {
            kv("CID", v);
        }
    }
    println!("\n{}", head("Layout"));
    kv(
        "partition table",
        d.partition_table.as_deref().unwrap_or("none"),
    );
    for p in &d.partitions {
        let mut extra = p.mountpoints.join(", ");
        if !p.holders.is_empty() {
            extra = format!("{extra} [{}]", p.holders.join(", "));
        }
        println!(
            "  {:<14} {:>10}  {:<8} {:<14} {}",
            p.path,
            units::bytes(p.size),
            p.fstype.as_deref().unwrap_or("-"),
            p.label.as_deref().unwrap_or(""),
            dim(&extra)
        );
    }
    if let Some(s) = &d.system {
        println!(
            "\n  {} system disk: {s} — udt will never write to it",
            ok("🔒")
        );
    }
    if !d.findings.is_empty() {
        println!("\n{}", head("Findings"));
        for f in &d.findings {
            println!("  {} {}", severity(f.severity), f.message);
        }
        if d.findings
            .iter()
            .any(|f| f.severity != device::Severity::Info)
        {
            println!(
                "  {}",
                dim(&format!(
                    "→ run `udt probe {}` to check the real capacity in seconds",
                    d.name
                ))
            );
        }
    }
}

fn print_probe(r: &capacity::ProbeReport, summary: &str) {
    println!("{}", verdict_style(summary));
    kv(
        "sampled",
        format!(
            "{} points every {} ({})",
            r.points,
            units::bytes(r.step),
            duration(r.seconds)
        ),
    );
    kv(
        "good samples",
        format!(
            "{} / {}",
            r.tally.ok * r.points as u64 / (r.tally.ok + r.tally.bad()).max(1),
            r.points
        ),
    );
    if let Some(w) = r.wraps_at {
        kv(
            "address wrap at",
            format!(
                "{} — writes beyond this overwrite earlier data",
                units::bytes(w)
            ),
        );
    }
    if let Some(fb) = r.first_bad {
        kv("first bad sample", units::bytes(fb));
        kv("proven good up to", units::bytes(r.good_up_to));
    }
    kv(
        "scattered write",
        format!("{:.0} ms per block", r.write_latency_ms),
    );
    kv(
        "data preserved",
        if r.preserved {
            "yes (sampled blocks restored)"
        } else {
            "no (--destructive)"
        },
    );
    if !r.restore_failed.is_empty() {
        kv(
            "unstable blocks",
            bad(&format!(
                "{} block(s) won't hold data (first at {})",
                r.restore_failed.len(),
                units::bytes(r.restore_failed[0])
            )),
        );
    }
    if !matches!(r.verdict, capacity::Verdict::Genuine) {
        println!(
            "  {}",
            dim("→ run `udt verify` for an exact, sector-by-sector map")
        );
    }
}

fn print_verify(r: &capacity::VerifyReport, summary: &str) {
    println!("{}", verdict_style(summary));
    kv("tested", format!("{} ({})", units::bytes(r.tested), r.mode));
    kv("good", units::bytes(r.tally.ok));
    for (n, v) in [
        ("aliased (wrapped)", r.tally.aliased),
        ("blank (write dropped)", r.tally.blank),
        ("stale (old data)", r.tally.stale),
        ("corrupt", r.tally.corrupt),
        ("read errors", r.tally.io_error),
    ] {
        if v > 0 {
            kv(n, bad(&units::bytes(v)));
        }
    }
    if let Some(w) = r.wraps_at {
        kv("address wrap at", units::bytes(w));
    }
    kv(
        "write",
        format!(
            "{} avg, {} min",
            units::rate(r.write.avg_bps),
            units::rate(r.write.min_bps)
        ),
    );
    kv("read", format!("{} avg", units::rate(r.read.avg_bps)));
    for b in r.ranges.iter().take(10) {
        println!(
            "  {} {:>12} +{:<10} {:?}",
            dim("bad"),
            b.start,
            units::bytes(b.len),
            b.kind
        );
    }
    if r.ranges.len() > 10 {
        println!(
            "  {}",
            dim(&format!(
                "… {} more ranges (use --json)",
                r.ranges.len() - 10
            ))
        );
    }
}

fn print_smart(r: &device::smart::SmartReport, all: bool) {
    println!("{}", head(&format!("SMART — {} ({})", r.model, r.device)));
    kv("serial", &r.serial);
    kv("firmware", &r.firmware);
    kv("path", &r.transport);
    kv(
        "overall health",
        match r.passed {
            Some(true) => ok("PASSED"),
            Some(false) => bad("FAILING"),
            None => dim("unknown"),
        },
    );
    if let Some(t) = r.temperature_c {
        kv("temperature", format!("{t} °C"));
    }
    if let Some(h) = r.power_on_hours {
        kv(
            "power-on",
            format!("{h} h ({:.1} years)", h as f64 / 8766.0),
        );
    }
    if let Some(c) = r.power_cycles {
        kv("power cycles", c);
    }
    for (k, v) in [
        ("reallocated", r.reallocated_sectors),
        ("pending", r.pending_sectors),
        ("uncorrectable", r.uncorrectable_sectors),
    ] {
        if let Some(v) = v {
            kv(
                k,
                if v > 0 {
                    warn(&v.to_string())
                } else {
                    v.to_string()
                },
            );
        }
    }
    const KEY: &[u8] = &[
        1, 5, 9, 10, 12, 177, 184, 187, 188, 194, 196, 197, 198, 199, 202, 231, 233, 241,
    ];
    println!(
        "  {}",
        dim("  id name                        value worst thresh  raw")
    );
    for a in r
        .attributes
        .iter()
        .filter(|a| all || KEY.contains(&a.id) || a.failing)
    {
        let line = format!(
            "  {:>3} {:<27} {:>5} {:>5} {:>6}  {}",
            a.id,
            a.name,
            a.current,
            a.worst,
            a.threshold.map_or("-".into(), |t| t.to_string()),
            a.raw_display()
        );
        println!("{}", if a.failing { bad(&line) } else { line });
    }
    for f in &r.findings {
        println!("  {} {}", severity(f.severity), f.message);
    }
}

fn print_endurance(r: &endurance::EnduranceReport, summary: &str) {
    use endurance::Wear;
    let line = match r.wear {
        Wear::Stable => ok(summary),
        Wear::Slowing => warn(summary),
        _ => bad(summary),
    };
    println!("{line}");
    kv("data written", units::bytes(r.bytes_written));
    kv("time", duration(r.seconds));
    println!(
        "  {}",
        dim("cycle      write (avg / min)        read        bad        new bad")
    );
    for c in &r.cycles {
        println!(
            "  {:>5}  {:>11} / {:<11} {:>11} {:>10} {:>10}",
            c.n,
            units::rate(c.write_bps),
            units::rate(c.write_min_bps),
            units::rate(c.read_bps),
            units::bytes(c.bad_bytes),
            units::bytes(c.new_bad_bytes)
        );
    }
    if r.stopped_early {
        println!("  {}", warn("stopped early"));
    }
}

fn print_bench(r: &bench::BenchReport) {
    println!(
        "{}",
        head(&format!("Benchmark — {} ({})", r.target, r.mode))
    );
    if !r.direct_io {
        println!(
            "  {}",
            warn("O_DIRECT unavailable here; results may include OS caching")
        );
    }
    if let Some(t) = &r.seq_read {
        kv("sequential read", units::rate(t.avg_bps));
    }
    if let Some(t) = &r.seq_write {
        kv("sequential write", units::rate(t.avg_bps));
    }
    for (name, v) in [
        ("random read 4K", &r.rand_read),
        ("random write 4K", &r.rand_write),
    ] {
        for i in v {
            kv(
                &format!("{name} QD{}", i.queue_depth),
                format!(
                    "{:>8.0} IOPS {:>10}  {}",
                    i.iops,
                    units::rate(i.bps),
                    dim(&format!(
                        "lat p50 {}µs p99 {}µs",
                        i.lat_p50_us, i.lat_p99_us
                    ))
                ),
            );
        }
    }
    if let Some(s) = &r.sustained {
        kv(
            "sustained write",
            format!(
                "{} avg, floor {}",
                units::rate(s.throughput.avg_bps),
                units::rate(s.floor_bps)
            ),
        );
        match &s.cliff {
            Some(c) => kv(
                "write cache",
                warn(&format!(
                    "~{} at {}, then drops to {}",
                    units::bytes(c.after),
                    units::rate(c.fast_bps),
                    units::rate(c.slow_bps)
                )),
            ),
            None => kv("write cache", "no cliff — speed holds steady"),
        }
    }
    let g = r.rating.grade.to_string();
    let gs = match r.rating.grade {
        'A' | 'B' => ok(&g),
        'C' => warn(&g),
        _ => bad(&g),
    };
    println!(
        "\n  {} {gs}  {}",
        style_bold("Grade"),
        dim(&format!("score {}/100", r.rating.score))
    );
    if !r.rating.meets.is_empty() || !r.rating.fails.is_empty() {
        kv("meets", ok(&r.rating.meets.join(" ")));
        kv("fails", dim(&r.rating.fails.join(" ")));
    } else {
        println!(
            "  {}",
            dim("speed-class rating needs write tests (--write, or bench a mounted folder)")
        );
    }
    for (what, secs) in &r.rating.estimates {
        kv(what, duration(*secs));
    }
}

fn style_bold(s: &str) -> String {
    console::style(s).bold().to_string()
}

fn print_scan(r: &scan::ScanReport) {
    let healthy = r.unreadable.is_empty();
    println!(
        "{}",
        if healthy {
            ok("✔ every sector readable")
        } else {
            bad(&format!(
                "✖ {} unreadable",
                units::bytes(r.unreadable_bytes)
            ))
        }
    );
    kv(
        "read speed",
        format!(
            "{} avg, {} min",
            units::rate(r.read.avg_bps),
            units::rate(r.read.min_bps)
        ),
    );
    kv(
        "latency",
        format!(
            "median {:.1} ms per MiB, slow > {:.0} ms",
            r.median_ms, r.slow_threshold_ms
        ),
    );
    kv("slow regions", r.slow.len());
    // Surface map, 100 columns × 10 rows.
    println!();
    for row in r.map.chunks(100) {
        let line: String = row
            .iter()
            .map(|c| match c {
                scan::Cell::Ok => console::style("▪").green().to_string(),
                scan::Cell::Slow => console::style("▪").yellow().to_string(),
                scan::Cell::Error => console::style("▪").red().to_string(),
            })
            .collect();
        println!("  {line}");
    }
}

fn print_format(r: &format::FormatReport) {
    println!(
        "{} {} → {:?} {:?}{}",
        ok("✔"),
        r.target,
        r.table,
        r.fs,
        if r.encrypted { " inside LUKS2" } else { "" }
    );
    if let Some(p) = &r.partition {
        kv("partition", p);
    }
    kv("size", units::bytes(r.size));
    kv("label", &r.label);
    kv("took", duration(r.seconds));
}

fn print_carve(r: &carve::CarveReport) {
    if r.files_recovered == 0 {
        println!("{} no recoverable files found", warn("!"));
    } else {
        println!(
            "{} recovered {} file(s), {} → {}",
            ok("✔"),
            r.files_recovered,
            units::bytes(r.bytes_recovered),
            r.output_dir
        );
    }
    for (t, s) in &r.types {
        kv(t, format!("{} file(s), {}", s.files, units::bytes(s.bytes)));
    }
    let partial = r.files.iter().filter(|f| !f.complete).count();
    if partial > 0 {
        kv(
            "partial",
            warn(&format!("{partial} file(s) cut short (end not found)")),
        );
    }
    let damaged = r.files.iter().filter(|f| f.unreadable_bytes > 0).count();
    if damaged > 0 {
        kv(
            "damaged",
            warn(&format!(
                "{damaged} file(s) contain unreadable sectors (zeroed)"
            )),
        );
    }
    for f in &r.filesystems {
        kv(
            "filesystem",
            format!(
                "{} at {:#x}, {} clusters",
                f.kind,
                f.start,
                units::bytes(f.cluster)
            ),
        );
    }
    kv(
        "unreadable",
        if r.unreadable_bytes == 0 {
            ok("none")
        } else {
            bad(&format!(
                "{} in {} region(s)",
                units::bytes(r.unreadable_bytes),
                r.unreadable.len()
            ))
        },
    );
    kv(
        "rejected hits",
        format!("{} (invalid or truncated)", r.rejected),
    );
    if r.skipped > 0 {
        kv("skipped", format!("{} (type/size filters)", r.skipped));
    }
    kv("took", duration(r.seconds));
    if r.cancelled {
        println!(
            "{}",
            warn("! stopped early; files recovered so far were kept")
        );
    }
}
