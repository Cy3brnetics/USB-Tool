//! The udt desktop app: drive list, per-drive actions, live progress.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, RichText, Ui};
use serde_json::Value;
use udt_core::device::{self, Device, Severity, Transport, usb};
use udt_core::history;
use udt_core::units;

use crate::report::{self, BAD, GOOD, INFO, WARN, kv};
use crate::runner::{self, Event, ProgressLine, Running, Unit};

// ───────────────────────────── operations ─────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Probe,
    Verify,
    Bench,
    Scan,
    Format,
    Encrypt,
    Flash,
    Backup,
    Wipe,
    Hash,
    Endurance,
    Recover,
}

impl Op {
    /// Order of the per-drive action buttons.
    const ALL: [Op; 12] = [
        Op::Probe,
        Op::Verify,
        Op::Bench,
        Op::Scan,
        Op::Endurance,
        Op::Hash,
        Op::Format,
        Op::Encrypt,
        Op::Flash,
        Op::Backup,
        Op::Wipe,
        Op::Recover,
    ];
    fn sub(self) -> &'static str {
        match self {
            Op::Probe => "probe",
            Op::Verify => "verify",
            Op::Bench => "bench",
            Op::Scan => "scan",
            Op::Format => "format",
            Op::Encrypt => "encrypt",
            Op::Flash => "flash",
            Op::Backup => "backup",
            Op::Wipe => "wipe",
            Op::Hash => "hash",
            Op::Endurance => "endurance",
            Op::Recover => "recover",
        }
    }
    fn label(self) -> &'static str {
        match self {
            Op::Probe => "Probe capacity",
            Op::Verify => "Full verify",
            Op::Bench => "Benchmark",
            Op::Scan => "Surface scan",
            Op::Format => "Format",
            Op::Encrypt => "Encrypt",
            Op::Flash => "Flash image",
            Op::Backup => "Backup",
            Op::Wipe => "Wipe",
            Op::Hash => "Hash",
            Op::Endurance => "Endurance test",
            Op::Recover => "Recover probe data",
        }
    }
    fn hover(self) -> &'static str {
        match self {
            Op::Probe => "Fast fake-capacity check; sampled blocks are restored",
            Op::Verify => "Write and read back every sector (or a mounted filesystem's free space)",
            Op::Bench => "Sequential and random speed, SD class rating",
            Op::Scan => "Read every sector: unreadable and slow regions",
            Op::Format => "Partition and format",
            Op::Encrypt => "LUKS2 + filesystem",
            Op::Flash => "Write an image and verify it",
            Op::Backup => "Image the whole drive to a file",
            Op::Wipe => "Erase the drive",
            Op::Hash => "SHA-256 of the drive (or its first N bytes)",
            Op::Endurance => "Burn-in: repeated full write+verify cycles tracking wear",
            Op::Recover => "Put back the blocks an interrupted probe saved",
        }
    }
    /// Opens the device for writing (refused on system / write-protected disks).
    fn writes(self) -> bool {
        !matches!(self, Op::Scan | Op::Backup | Op::Hash)
    }
    /// Takes the CLI's shared danger flags (-y, --unmount, --allow-internal).
    fn has_danger_flags(self) -> bool {
        !matches!(self, Op::Scan | Op::Backup | Op::Hash)
    }
}

const FILESYSTEMS: [&str; 9] = [
    "auto", "fat16", "fat32", "exfat", "ntfs", "ext4", "btrfs", "f2fs", "xfs",
];
const TABLES: [&str; 4] = ["auto", "mbr", "gpt", "none"];
const WIPE_MODES: [(&str, &str); 6] = [
    ("quick", "Quick: partition tables and signatures only"),
    ("zero", "Zero-fill everything"),
    ("random", "Random data"),
    ("passes:3", "3 random passes + zero"),
    ("discard", "TRIM / discard (fast, controller erases)"),
    ("secure-discard", "Secure discard (eMMC/SD that support it)"),
];

/// Parameters + confirmation for one operation on one drive.
struct Form {
    op: Op,
    dev: Device,
    fs: String,
    table: String,
    label: String,
    pass1: String,
    pass2: String,
    image: Option<PathBuf>,
    image_info: Option<Result<Value, String>>,
    verify_after: bool,
    force: bool,
    output: Option<PathBuf>,
    wipe_mode: String,
    wipe_verify: bool,
    bench_write: bool,
    bench_sustained: bool,
    bench_quick: bool,
    /// Verify through this mounted filesystem instead of the raw device.
    verify_dir: Option<String>,
    unmount: bool,
    allow_internal: bool,
    typed: String,
    /// Hash: optional `--len` (e.g. "4G") and `--expect` (hex SHA-256).
    hash_len: String,
    hash_expect: String,
    cycles: u32,
    stop_on_error: bool,
    /// Recover: the chosen probe recovery file, and the ones found in the state dir.
    recovery: Option<PathBuf>,
    recovery_files: Vec<PathBuf>,
}

/// Probe recovery files (`probe-backup*.bin`) in udt's state dir, newest first.
/// The CLI writes them there (in the invoking user's home under pkexec).
fn recovery_files() -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(history::state_dir()) else {
        return vec![];
    };
    let mut v: Vec<(std::time::SystemTime, PathBuf)> = rd
        .filter_map(Result::ok)
        .filter(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.starts_with("probe-backup") && n.ends_with(".bin")
        })
        .map(|e| {
            let t = e
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(std::time::UNIX_EPOCH);
            (t, e.path())
        })
        .collect();
    v.sort_by_key(|e| std::cmp::Reverse(e.0));
    v.into_iter().map(|(_, p)| p).collect()
}

/// Recovery files are named after the device path they were taken from
/// (`probe-backup_dev_sde-<pid>.bin`).
fn recovery_matches(file: &std::path::Path, dev: &Device) -> bool {
    file.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .is_some_and(|n| n.starts_with(&format!("probe-backup{}-", dev.path.replace('/', "_"))))
}

fn valid_sha256(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

impl Form {
    fn new(op: Op, dev: Device) -> Self {
        let recovery_files = if op == Op::Recover {
            recovery_files()
        } else {
            vec![]
        };
        Self {
            hash_len: String::new(),
            hash_expect: String::new(),
            cycles: 3,
            stop_on_error: false,
            recovery: recovery_files
                .iter()
                .find(|p| recovery_matches(p, &dev))
                .cloned(),
            recovery_files,
            op,
            fs: if op == Op::Encrypt { "ext4" } else { "auto" }.into(),
            table: "auto".into(),
            label: "UDT".into(),
            pass1: String::new(),
            pass2: String::new(),
            image: None,
            image_info: None,
            verify_after: true,
            force: false,
            output: None,
            wipe_mode: "quick".into(),
            wipe_verify: false,
            bench_write: false,
            bench_sustained: false,
            bench_quick: true,
            verify_dir: None,
            unmount: false,
            allow_internal: false,
            typed: String::new(),
            dev,
        }
    }

    /// Needs the type-the-device-name confirmation (mirrors the CLI).
    fn destructive(&self) -> bool {
        match self.op {
            Op::Verify => self.verify_dir.is_none(),
            Op::Bench => self.bench_write || self.bench_sustained,
            // Recover writes saved blocks back: the CLI confirms it too.
            Op::Format | Op::Encrypt | Op::Flash | Op::Wipe | Op::Endurance | Op::Recover => true,
            Op::Probe | Op::Scan | Op::Backup | Op::Hash => false,
        }
    }

    /// What the confirmation box warns about.
    fn danger_text(&self) -> &'static str {
        match self.op {
            Op::Recover => {
                "Writes the saved blocks back over the drive. Only use a recovery file taken from this drive."
            }
            Op::Endurance => {
                "Every cycle overwrites the whole drive. All data on this device will be lost."
            }
            _ => "All data on this device will be lost.",
        }
    }

    fn start_label(&self) -> String {
        match self.op {
            Op::Recover => "Restore blocks".into(),
            Op::Endurance => "Erase and run endurance test".into(),
            op => format!("Erase and {}", op.label().to_lowercase()),
        }
    }

    fn touches_device(&self) -> bool {
        self.op.writes()
            && !(self.op == Op::Verify && self.verify_dir.is_some())
            && !(self.op == Op::Bench && !self.destructive())
    }

    /// Why Start is disabled, if it is.
    fn blocker(&self) -> Option<String> {
        if self.touches_device() {
            if self.dev.is_mounted() && !self.unmount && self.dev.transport != Transport::File {
                return Some("The drive has mounted filesystems: tick \"Unmount first\".".into());
            }
            if self.dev.is_internal() && !self.allow_internal {
                return Some(
                    "Internal disk: tick \"Allow internal disk\" if you really mean it.".into(),
                );
            }
        }
        match self.op {
            Op::Encrypt if self.pass1.is_empty() => return Some("Enter a passphrase.".into()),
            Op::Encrypt if self.pass1 != self.pass2 => {
                return Some("Passphrases don't match.".into());
            }
            Op::Flash if self.image.is_none() => return Some("Choose an image file.".into()),
            Op::Flash
                if self
                    .image_info
                    .as_ref()
                    .and_then(|i| i.as_ref().ok())
                    .is_some_and(|i| i["iso"]["windows"].as_bool() == Some(true))
                    && !self.force =>
            {
                return Some(
                    "Windows installer ISO: raw writing won't boot (tick \"Write anyway\").".into(),
                );
            }
            Op::Backup if self.output.is_none() => {
                return Some("Choose where to save the backup.".into());
            }
            Op::Format | Op::Encrypt if self.label.trim().is_empty() => {
                return Some("Enter a volume label.".into());
            }
            Op::Hash
                if !self.hash_len.trim().is_empty()
                    && units::parse_size(self.hash_len.trim()).is_none() =>
            {
                return Some("Length: a size like 4G, 1500M or 123456789.".into());
            }
            Op::Hash
                if !self.hash_expect.trim().is_empty()
                    && !valid_sha256(self.hash_expect.trim()) =>
            {
                return Some("Expected hash: 64 hex digits.".into());
            }
            Op::Endurance if self.cycles == 0 => return Some("At least one cycle.".into()),
            Op::Recover if self.recovery.is_none() => {
                return Some("Choose a recovery file.".into());
            }
            _ => {}
        }
        if self.destructive() && self.typed.trim() != self.dev.name {
            return Some(format!("Type {} to confirm.", self.dev.name));
        }
        None
    }

    /// CLI arguments (without the --json/--progress-json added by the runner).
    fn args(&self, passfile: Option<&PathBuf>) -> Vec<String> {
        let dev = self.dev.path.clone();
        let mut a: Vec<String> = vec![self.op.sub().into()];
        match self.op {
            Op::Probe => a.push(dev),
            Op::Verify => a.push(self.verify_dir.clone().unwrap_or(dev)),
            Op::Bench => {
                a.push(dev);
                if self.bench_write {
                    a.push("--write".into());
                }
                if self.bench_sustained {
                    a.push("--sustained".into());
                }
                if self.bench_quick {
                    a.push("--quick".into());
                }
            }
            Op::Scan => a.push(dev),
            Op::Format | Op::Encrypt => {
                a.extend([dev, "--fs".into(), self.fs.clone()]);
                a.extend(["--table".into(), self.table.clone()]);
                a.extend(["--label".into(), self.label.trim().into()]);
                if let Some(p) = passfile {
                    a.extend(["--passphrase-file".into(), p.display().to_string()]);
                }
            }
            Op::Flash => {
                a.push(
                    self.image
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default(),
                );
                a.push(dev);
                if !self.verify_after {
                    a.push("--no-verify".into());
                }
                if self.force {
                    a.push("--force".into());
                }
            }
            Op::Backup => {
                a.push(dev);
                a.push(
                    self.output
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default(),
                );
            }
            Op::Wipe => {
                a.extend([dev, "--mode".into(), self.wipe_mode.clone()]);
                if self.wipe_verify {
                    a.push("--verify".into());
                }
            }
            Op::Hash => {
                a.push(dev);
                let len = self.hash_len.trim();
                if !len.is_empty() {
                    a.extend(["--len".into(), len.into()]);
                }
                let expect = self.hash_expect.trim();
                if !expect.is_empty() {
                    a.extend(["--expect".into(), expect.to_ascii_lowercase()]);
                }
            }
            Op::Endurance => {
                a.extend([dev, "--cycles".into(), self.cycles.to_string()]);
                if self.stop_on_error {
                    a.push("--stop-on-error".into());
                }
            }
            Op::Recover => {
                a.push(
                    self.recovery
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default(),
                );
                a.push(dev);
            }
        }
        // Commands with the shared danger flags (the GUI has already confirmed).
        if self.op.has_danger_flags() {
            a.push("-y".into());
            if self.unmount {
                a.push("--unmount".into());
            }
            if self.allow_internal {
                a.push("--allow-internal".into());
            }
        }
        a
    }

    /// Path whose permissions decide whether pkexec is needed.
    fn access_path(&self) -> (&str, bool) {
        match (&self.verify_dir, self.op) {
            (Some(d), Op::Verify) => (d.as_str(), true),
            _ => (self.dev.path.as_str(), self.touches_device()),
        }
    }
}

// ───────────────────────────── jobs ─────────────────────────────

struct Job {
    op: Op,
    title: String,
    dev: Device,
    run: Running,
    started: Instant,
    cur: Option<ProgressLine>,
    last_sample: Option<(Instant, u64)>,
    /// Live MB/s per phase: (phase, [seconds since start, MB/s]).
    series: Vec<(String, Vec<[f64; 2]>)>,
    /// Live sampling rate of count-based phases (probe): points/s.
    rates: Vec<(String, Vec<[f64; 2]>)>,
    /// IOPS of finished random-I/O phases (from the CLI's notes).
    iops: Vec<(String, f64)>,
    /// "cycle 2/5" during an endurance run, to tell repeated phases apart.
    cycle: Option<String>,
    log: Vec<String>,
    cancel_requested: bool,
    passfile: Option<PathBuf>,
    finished: bool,
}

/// Count-based phases shorter than this don't get a rate (format steps etc.).
const MIN_RATE_TOTAL: u64 = 16;

impl Job {
    fn new(op: Op, title: String, dev: Device, run: Running, passfile: Option<PathBuf>) -> Self {
        Self {
            op,
            title,
            dev,
            run,
            started: Instant::now(),
            cur: None,
            last_sample: None,
            series: Vec::new(),
            rates: Vec::new(),
            iops: Vec::new(),
            cycle: None,
            log: Vec::new(),
            cancel_requested: false,
            passfile,
            finished: false,
        }
    }

    fn on_progress(&mut self, p: ProgressLine) {
        let now = Instant::now();
        if let Some(n) = &p.note {
            self.log.push(n.clone());
            if let Some(r) = runner::parse_iops_note(n) {
                self.iops.push(r);
            }
            // Endurance announces "cycle 2/5" before each cycle.
            if let Some(c) = n.strip_prefix("cycle ")
                && c.contains('/')
                && !c.contains(':')
            {
                self.cycle = Some(format!("cycle {c}"));
            }
        }
        let unit = p.unit();
        let rated = match unit {
            Unit::Bytes => true,
            Unit::Points => p.total >= MIN_RATE_TOTAL,
            Unit::Millis => false,
        };
        let same_phase = self.cur.as_ref().is_some_and(|c| c.phase == p.phase);
        if !same_phase {
            let name = match &self.cycle {
                Some(c) => format!("{c} · {}", p.phase),
                None => p.phase.clone(),
            };
            match unit {
                Unit::Bytes => self.series.push((name, Vec::new())),
                Unit::Points if rated => self.rates.push((name, Vec::new())),
                _ => {}
            }
            self.last_sample = Some((now, p.pos));
        } else if rated && let Some((t0, pos0)) = self.last_sample {
            let dt = now.duration_since(t0).as_secs_f64();
            if dt >= 0.5 && p.pos >= pos0 {
                let per_sec = (p.pos - pos0) as f64 / dt;
                let x = now.duration_since(self.started).as_secs_f64();
                let (target, y) = if unit == Unit::Bytes {
                    (&mut self.series, per_sec / 1e6)
                } else {
                    (&mut self.rates, per_sec)
                };
                if let Some(s) = target.last_mut() {
                    s.1.push([x, y]);
                }
                self.last_sample = Some((now, p.pos));
            }
        }
        self.cur = Some(p);
    }

    /// Live readout for the current phase: "12.3 MB/s", "41 points/s", or
    /// the random-I/O countdown.
    fn readout(&self) -> Option<String> {
        let p = self.cur.as_ref()?;
        let last =
            |v: &[(String, Vec<[f64; 2]>)]| v.last().and_then(|s| s.1.last()).map(|pt| pt[1]);
        match p.unit() {
            Unit::Bytes => last(&self.series).map(|v| format!("{v:.1} MB/s")),
            Unit::Points if p.total >= MIN_RATE_TOTAL => {
                last(&self.rates).map(|v| format!("{v:.0} points/s"))
            }
            Unit::Points => None,
            Unit::Millis => Some(format!(
                "measuring IOPS, {:.0} s left",
                (p.total.saturating_sub(p.pos)) as f64 / 1000.0
            )),
        }
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        if !self.finished {
            self.run.cancel();
        }
        if let Some(p) = &self.passfile {
            let _ = std::fs::remove_file(p);
        }
    }
}

struct Outcome {
    op: Op,
    title: String,
    result: Result<Value, String>,
    log: Vec<String>,
    series: Vec<(String, Vec<[f64; 2]>)>,
    rates: Vec<(String, Vec<[f64; 2]>)>,
    seconds: f64,
}

// ───────────────────────────── device poller ─────────────────────────────

struct Poller {
    rx: Receiver<Result<Vec<Device>, String>>,
    trigger: Sender<()>,
    files: Arc<Mutex<Vec<PathBuf>>>,
}

impl Poller {
    fn start(ctx: egui::Context) -> Self {
        let (tx, rx) = channel();
        let (trigger, trx) = channel::<()>();
        let files: Arc<Mutex<Vec<PathBuf>>> = Arc::default();
        let f2 = files.clone();
        std::thread::spawn(move || {
            loop {
                let mut r = device::list().map_err(|e| e.to_string());
                if let Ok(v) = &mut r {
                    for p in f2.lock().unwrap().iter() {
                        if let Ok(d) = device::resolve(&p.display().to_string()) {
                            v.push(d);
                        }
                    }
                }
                if tx.send(r).is_err() {
                    break;
                }
                ctx.request_repaint();
                match trx.recv_timeout(Duration::from_secs(2)) {
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    _ => while trx.try_recv().is_ok() {},
                }
            }
        });
        Self { rx, trigger, files }
    }
    fn refresh(&self) {
        let _ = self.trigger.send(());
    }
}

// ───────────────────────────── app ─────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    Info,
    Result,
    History,
}

#[derive(Clone)]
enum Pick {
    OpenImageDevice,
    FlashImage,
    BackupOutput,
    RecoveryFile,
    InspectImage,
    /// Save an HTML report; the String is the suggested file name.
    ReportOutput(String),
}

/// "Inspect image…" result window.
struct Inspected {
    path: PathBuf,
    info: Result<udt_core::ops::image::ImageInfo, String>,
}

/// A report waiting for its save path: (html, number of results).
struct PendingReport {
    html: String,
    entries: usize,
}

pub struct App {
    ctx: egui::Context,
    /// The CLI found next to udt-gui or on PATH.
    udt: Option<PathBuf>,
    /// Run /usr/bin/udt (which the polkit policy names) when it exists.
    prefer_system: bool,
    poller: Poller,
    devices: Vec<Device>,
    list_error: Option<String>,
    selected: Option<String>,
    view: View,
    form: Option<Form>,
    job: Option<Job>,
    outcomes: HashMap<String, Outcome>,
    history: Option<(String, Vec<history::Entry>)>,
    picker: Option<(Pick, Receiver<Option<PathBuf>>)>,
    error: Option<String>,
    inspected: Option<Inspected>,
    pending_report: Option<PendingReport>,
    /// Last report export: the saved file, or why it failed.
    exported: Option<Result<(PathBuf, usize), String>>,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        Self {
            ctx: cc.egui_ctx.clone(),
            udt: runner::find_udt(),
            // With the policy installed, /usr/bin/udt gets the named prompt and
            // cached authorization; otherwise stay with the CLI we were built with.
            prefer_system: runner::policy_installed() && runner::system_udt().is_some(),
            inspected: None,
            pending_report: None,
            exported: None,
            poller: Poller::start(cc.egui_ctx.clone()),
            devices: Vec::new(),
            list_error: None,
            selected: None,
            view: View::Info,
            form: None,
            job: None,
            outcomes: HashMap::new(),
            history: None,
            picker: None,
            error: None,
        }
    }

    fn selected_device(&self) -> Option<&Device> {
        let s = self.selected.as_ref()?;
        self.devices.iter().find(|d| &d.path == s)
    }

    /// The CLI to run: /usr/bin/udt when preferred and installed (so the polkit
    /// policy applies), else the one found next to us / on PATH.
    fn cli(&self) -> Option<PathBuf> {
        self.prefer_system
            .then(runner::system_udt)
            .flatten()
            .or_else(|| self.udt.clone())
    }

    fn pick(&mut self, what: Pick, ctx: &egui::Context) {
        let (tx, rx) = channel();
        let ctx = ctx.clone();
        let kind = what.clone();
        // rfd's blocking dialog runs on its own thread (fine on Linux), so the UI stays live.
        std::thread::spawn(move || {
            let r = dialog(&kind);
            let _ = tx.send(r);
            ctx.request_repaint();
        });
        self.picker = Some((what, rx));
    }
}

/// Show the file dialog for `what` (blocking; call off the UI thread).
fn dialog(what: &Pick) -> Option<PathBuf> {
    let d = rfd::FileDialog::new();
    let d = match what {
        Pick::BackupOutput => d
            .add_filter("zstd-compressed image", &["zst"])
            .add_filter("raw image", &["img"])
            .set_file_name("backup.img.zst"),
        Pick::RecoveryFile => {
            let dir = history::state_dir();
            let d = d
                .add_filter("udt probe recovery file", &["bin"])
                .add_filter("all files", &["*"]);
            if dir.is_dir() {
                d.set_directory(dir)
            } else {
                d
            }
        }
        Pick::ReportOutput(name) => d
            .add_filter("HTML report", &["html"])
            .set_file_name(name.as_str()),
        Pick::OpenImageDevice | Pick::FlashImage | Pick::InspectImage => d
            .add_filter(
                "disk images",
                &["img", "iso", "gz", "xz", "zst", "raw", "bin"],
            )
            .add_filter("all files", &["*"]),
    };
    if matches!(what, Pick::BackupOutput | Pick::ReportOutput(_)) {
        d.save_file()
    } else {
        d.pick_file()
    }
}

/// "Kingston DataTraveler 3.0" → "kingston-datatraveler-3-0" (as `udt report`).
fn slug(s: &str) -> String {
    s.chars()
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
        .join("-")
}

impl App {
    /// Build an HTML report in-process (same as `udt report`) from the
    /// history in our own home, then ask where to save it.
    fn export_report(&mut self, dev: Option<&Device>, ctx: &egui::Context) {
        let entries = history::load(dev.map(|d| d.fingerprint.as_str()));
        let html = udt_core::report::html(dev, &entries);
        let who = dev
            .map(Device::display_name)
            .unwrap_or_else(|| "all".into());
        let name = format!(
            "udt-report-{}-{}.html",
            slug(&who),
            &udt_core::report::date(history::now())[..10]
        );
        self.pending_report = Some(PendingReport {
            html,
            entries: entries.len(),
        });
        self.pick(Pick::ReportOutput(name), ctx);
    }

    // ── event pumping ──

    fn pump(&mut self) {
        while let Ok(r) = self.poller.rx.try_recv() {
            match r {
                Ok(v) => {
                    self.devices = v;
                    self.list_error = None;
                }
                Err(e) => self.list_error = Some(e),
            }
        }
        if let Some((what, rx)) = &self.picker
            && let Ok(r) = rx.try_recv()
        {
            match (what, r) {
                (Pick::OpenImageDevice, Some(p)) => {
                    self.selected = Some(p.display().to_string());
                    self.poller.files.lock().unwrap().push(p);
                    self.poller.refresh();
                }
                (Pick::FlashImage, Some(p)) => {
                    if let Some(f) = &mut self.form {
                        f.image_info = Some(
                            udt_core::ops::image::inspect(&p)
                                .map_err(|e| e.to_string())
                                .and_then(|i| serde_json::to_value(i).map_err(|e| e.to_string())),
                        );
                        f.image = Some(p);
                    }
                }
                (Pick::BackupOutput, Some(p)) => {
                    if let Some(f) = &mut self.form {
                        f.output = Some(p);
                    }
                }
                (Pick::RecoveryFile, Some(p)) => {
                    if let Some(f) = &mut self.form {
                        f.recovery = Some(p);
                    }
                }
                (Pick::InspectImage, Some(p)) => {
                    // Reading an image needs no root: run the inspection in-process.
                    self.inspected = Some(Inspected {
                        info: udt_core::ops::image::inspect(&p).map_err(|e| e.to_string()),
                        path: p,
                    });
                }
                (Pick::ReportOutput(_), Some(p)) => {
                    if let Some(r) = self.pending_report.take() {
                        self.exported = Some(
                            std::fs::write(&p, r.html)
                                .map(|()| {
                                    // No-op unless the GUI itself runs under sudo.
                                    history::give_to_user(&p);
                                    (p.clone(), r.entries)
                                })
                                .map_err(|e| format!("could not write {}: {e}", p.display())),
                        );
                    }
                }
                (Pick::ReportOutput(_), None) => self.pending_report = None,
                (_, None) => {}
            }
            self.picker = None;
        }
        let Some(job) = &mut self.job else { return };
        let mut exit = None;
        while let Ok(ev) = job.run.rx.try_recv() {
            match ev {
                Event::Progress(p) => job.on_progress(p),
                Event::Log(l) => job.log.push(l),
                Event::Exit { code, stdout } => exit = Some((code, stdout)),
            }
        }
        if let Some((code, stdout)) = exit {
            job.finished = true;
            let result = match code {
                Some(126) if job.run.elevated => Err("Authentication was cancelled.".into()),
                Some(127) if job.run.elevated && stdout.trim().is_empty() => {
                    Err("Not authorized (is a polkit authentication agent running?)".into())
                }
                _ => runner::parse_result(&stdout).map_err(|e| {
                    if job.cancel_requested && e.contains("cancel") {
                        "Cancelled: the drive was left consistent (probe data restored).".into()
                    } else {
                        e
                    }
                }),
            };
            // History needs no mirroring here: under pkexec the CLI sees
            // PKEXEC_UID and already writes to the invoking user's home.
            let out = Outcome {
                op: job.op,
                title: job.title.clone(),
                result,
                log: std::mem::take(&mut job.log),
                series: std::mem::take(&mut job.series),
                rates: std::mem::take(&mut job.rates),
                seconds: job.started.elapsed().as_secs_f64(),
            };
            let path = job.dev.path.clone();
            self.outcomes.insert(path.clone(), out);
            if self.selected.as_deref() == Some(path.as_str()) {
                self.view = View::Result;
            }
            self.job = None;
            self.history = None;
            self.poller.refresh();
        }
    }

    // ── starting work ──

    fn request(&mut self, op: Op, d: &Device) {
        let f = Form::new(op, d.clone());
        // The quick probe is non-destructive: start straight away unless the
        // drive needs an unmount / internal-disk decision first.
        if op == Op::Probe && f.blocker().is_none() {
            self.start(f);
        } else {
            self.form = Some(f);
        }
    }

    fn start(&mut self, f: Form) {
        self.error = None;
        let Some(udt) = self.cli() else {
            self.error = Some(
                "The `udt` command-line tool was not found next to udt-gui or on PATH.".into(),
            );
            return;
        };
        // Guard against hot-plug: the node must still be the drive the user confirmed.
        match device::resolve(&f.dev.path) {
            Ok(now) if now.fingerprint == f.dev.fingerprint => {}
            _ => {
                self.error = Some(format!(
                    "{} changed or disappeared since you selected it; nothing was done.",
                    f.dev.path
                ));
                return;
            }
        }
        let passfile = if f.op == Op::Encrypt {
            match write_passfile(&f.pass1) {
                Ok(p) => Some(p),
                Err(e) => {
                    self.error = Some(format!("could not write passphrase file: {e}"));
                    return;
                }
            }
        } else {
            None
        };
        let (path, write) = f.access_path();
        let elevate = !runner::is_root() && !runner::can_access(path, write);
        let args = f.args(passfile.as_ref());
        let ctx = self.ctx.clone();
        match runner::spawn(&udt, &args, elevate, move || ctx.request_repaint()) {
            Ok(run) => {
                self.selected = Some(f.dev.path.clone());
                self.job = Some(Job::new(
                    f.op,
                    format!("{} — {}", f.op.label(), f.dev.name),
                    f.dev,
                    run,
                    passfile,
                ));
                self.view = View::Result;
            }
            Err(e) => {
                if let Some(p) = passfile {
                    let _ = std::fs::remove_file(p);
                }
                self.error = Some(format!("could not start udt: {e}"));
            }
        }
    }
}

/// Passphrase into a fresh 0600 file for `--passphrase-file` (removed when the job ends).
fn write_passfile(pass: &str) -> std::io::Result<PathBuf> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let p = std::env::temp_dir().join(format!("udt-pass-{}-{nanos}", std::process::id()));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&p)?;
    f.write_all(pass.as_bytes())?;
    Ok(p)
}

// ───────────────────────────── helpers ─────────────────────────────

fn short_speed(mbps: u32) -> &'static str {
    match mbps {
        0..=12 => "1.1",
        13..=480 => "2.0",
        481..=5000 => "5G",
        5001..=10000 => "10G",
        _ => "20G+",
    }
}

fn link_text(d: &Device) -> RichText {
    match &d.usb {
        Some(u) if u.capable_mbps > u.negotiated_mbps => RichText::new(format!(
            "USB {} (capable {})",
            short_speed(u.negotiated_mbps),
            short_speed(u.capable_mbps)
        ))
        .color(WARN),
        Some(u) => RichText::new(format!("USB {}", short_speed(u.negotiated_mbps))),
        None => RichText::new(format!("{:?}", d.transport)),
    }
}

fn severity_color(s: Severity) -> Color32 {
    match s {
        Severity::Info => INFO,
        Severity::Warn => WARN,
        Severity::Bad => BAD,
    }
}

fn severity_icon(s: Severity) -> &'static str {
    match s {
        Severity::Info => "ℹ",
        Severity::Warn => "⚠",
        Severity::Bad => "✖",
    }
}

/// Why writes to this drive are impossible, if they are.
fn write_block(d: &Device) -> Option<String> {
    if let Some(s) = &d.system {
        return Some(format!("System disk ({s}): udt never writes to it."));
    }
    if d.read_only {
        return Some("Write-protected (check the lock switch on SD cards).".into());
    }
    None
}

fn badge(ui: &mut Ui, text: &str, color: Color32) {
    egui::Frame::new()
        .fill(color.gamma_multiply(0.2))
        .corner_radius(4.0)
        .inner_margin(egui::Margin::symmetric(5, 1))
        .show(ui, |ui| {
            ui.label(RichText::new(text).small().color(color));
        });
}

fn badges(ui: &mut Ui, d: &Device) {
    if d.system.is_some() {
        badge(ui, "SYSTEM", BAD);
    }
    if d.read_only {
        badge(ui, "READ-ONLY", WARN);
    }
    if d.is_mounted() {
        badge(ui, "mounted", INFO);
    }
    if d.is_internal() {
        badge(ui, "internal", Color32::GRAY);
    }
    if d.transport == Transport::File {
        badge(ui, "image file", Color32::GRAY);
    }
}

/// "2026-12-10 14:03" (UTC) from a unix timestamp.
fn utc(ts: u64) -> String {
    let days = (ts / 86400) as i64;
    let secs = ts % 86400;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        secs / 3600,
        secs % 3600 / 60
    )
}

fn speed_plot(ui: &mut Ui, id: &str, y_label: &str, series: &[(String, Vec<[f64; 2]>)]) {
    if series.iter().all(|s| s.1.is_empty()) {
        return;
    }
    egui_plot::Plot::new(id)
        .height(200.0)
        .include_y(0.0)
        .x_axis_label("seconds")
        .y_axis_label(y_label)
        .legend(egui_plot::Legend::default())
        .allow_scroll(false)
        .show(ui, |p| {
            for (name, pts) in series.iter().filter(|s| !s.1.is_empty()) {
                p.line(egui_plot::Line::new(name.clone(), pts.clone()));
            }
        });
}

// ───────────────────────────── drawing ─────────────────────────────

impl App {
    fn top_bar(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            ui.heading("udt");
            ui.label(RichText::new("USB / SD drive tester").weak());
            ui.separator();
            if ui.button("⟳ Refresh").clicked() {
                self.poller.refresh();
            }
            if ui
                .button("Open image file…")
                .on_hover_text("Test or flash a disk image file as if it were a drive")
                .clicked()
            {
                let ctx = ui.ctx().clone();
                self.pick(Pick::OpenImageDevice, &ctx);
            }
            if ui
                .button("Inspect image…")
                .on_hover_text("Compression, size, ISO type and bootability of an image file")
                .clicked()
            {
                let ctx = ui.ctx().clone();
                self.pick(Pick::InspectImage, &ctx);
            }
            if ui
                .button("Report (all drives)…")
                .on_hover_text("Export every recorded result as one HTML report")
                .clicked()
            {
                let ctx = ui.ctx().clone();
                self.export_report(None, &ctx);
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                match self.cli() {
                    None => {
                        ui.colored_label(BAD, "udt CLI not found");
                    }
                    Some(p) => {
                        let policy = runner::policy_installed();
                        let mode = if runner::is_root() {
                            "running as root"
                        } else if policy
                            && runner::pkexec_program(&p) == Path::new(runner::SYSTEM_UDT)
                        {
                            "privileged steps via pkexec (udt policy)"
                        } else {
                            "privileged steps via pkexec"
                        };
                        ui.label(RichText::new(mode).weak())
                            .on_hover_text(format!("CLI: {}", p.display()));
                    }
                }
                if runner::system_udt().is_some()
                    && self
                        .udt
                        .as_ref()
                        .is_some_and(|u| runner::pkexec_program(u) != Path::new(runner::SYSTEM_UDT))
                {
                    ui.checkbox(&mut self.prefer_system, "use /usr/bin/udt")
                        .on_hover_text(if runner::policy_installed() {
                            "Run the installed CLI: the udt polkit policy applies to it, so the \
                             password prompt names udt and is remembered for a few minutes."
                        } else {
                            "Run the installed CLI instead of the one next to udt-gui. Install \
                             packaging/linux/org.udt.policy to get a udt-specific, cached prompt."
                        });
                }
            });
        });
        if let Some(e) = &self.exported {
            let mut close = false;
            ui.horizontal(|ui| match e {
                Ok((p, n)) => {
                    ui.colored_label(
                        GOOD,
                        format!("Report saved to {} ({n} result(s))", p.display()),
                    );
                    if ui.button("Open").clicked() {
                        open_file(p);
                    }
                    if ui.small_button("Dismiss").clicked() {
                        close = true;
                    }
                }
                Err(e) => {
                    ui.colored_label(BAD, e);
                    if ui.small_button("Dismiss").clicked() {
                        close = true;
                    }
                }
            });
            if close {
                self.exported = None;
            }
        }
    }

    fn inspect_window(&mut self, ctx: &egui::Context) {
        let Some(ins) = &self.inspected else { return };
        let mut open = true;
        egui::Window::new("Inspect image")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_width(480.0)
            .show(ctx, |ui| {
                ui.label(RichText::new(ins.path.display().to_string()).strong());
                ui.add_space(4.0);
                match &ins.info {
                    Err(e) => {
                        ui.colored_label(BAD, e);
                    }
                    Ok(i) => {
                        egui::Grid::new("inspect").num_columns(2).show(ui, |ui| {
                            kv(ui, "file size", units::bytes(i.file_size));
                            kv(ui, "compression", format!("{:?}", i.compression));
                            kv(
                                ui,
                                "image size",
                                i.size
                                    .map(units::bytes)
                                    .unwrap_or_else(|| "unknown until decompressed".into()),
                            );
                            kv(
                                ui,
                                "partition table",
                                i.partition_table.as_deref().unwrap_or("none"),
                            );
                            if let Some(iso) = &i.iso {
                                kv(ui, "ISO volume", &iso.volume_id);
                                kv(
                                    ui,
                                    "hybrid (USB-bootable)",
                                    if iso.hybrid {
                                        RichText::new("yes").color(GOOD)
                                    } else {
                                        RichText::new("no").color(WARN)
                                    },
                                );
                                kv(
                                    ui,
                                    "Windows installer",
                                    if iso.windows {
                                        RichText::new("yes: raw writing won't boot").color(WARN)
                                    } else {
                                        RichText::new("no")
                                    },
                                );
                            }
                        });
                        for w in &i.warnings {
                            ui.colored_label(WARN, w);
                        }
                    }
                }
            });
        if !open {
            self.inspected = None;
        }
    }

    fn drive_list(&mut self, ui: &mut Ui) {
        if let Some(e) = &self.list_error {
            ui.colored_label(BAD, format!("Could not list drives: {e}"));
        }
        let (internal, external): (Vec<Device>, Vec<Device>) =
            self.devices.iter().cloned().partition(Device::is_internal);
        egui::ScrollArea::vertical()
            .auto_shrink(false)
            .show(ui, |ui| {
                if external.is_empty() {
                    ui.add_space(20.0);
                    ui.label(RichText::new("Plug in a USB stick or SD card…").weak());
                    ui.add_space(20.0);
                }
                for d in &external {
                    self.drive_card(ui, d);
                }
                if !internal.is_empty() {
                    ui.add_space(8.0);
                    egui::CollapsingHeader::new(format!("Internal disks ({})", internal.len()))
                        .default_open(false)
                        .show(ui, |ui| {
                            for d in &internal {
                                self.drive_card(ui, d);
                            }
                        });
                }
            });
    }

    fn drive_card(&mut self, ui: &mut Ui, d: &Device) {
        let selected = self.selected.as_deref() == Some(d.path.as_str());
        let busy = self.job.as_ref().is_some_and(|j| j.dev.path == d.path);
        let visuals = ui.visuals().clone();
        let resp = egui::Frame::group(ui.style())
            .fill(if selected {
                visuals.selection.bg_fill.gamma_multiply(0.35)
            } else {
                visuals.extreme_bg_color
            })
            .inner_margin(8.0)
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&d.name).strong().monospace());
                    ui.label(RichText::new(units::bytes_dec(d.size)).strong());
                    if busy {
                        ui.spinner();
                    }
                });
                ui.label(d.display_name());
                ui.horizontal_wrapped(|ui| {
                    ui.label(link_text(d).small());
                    badges(ui, d);
                    if let Some(worst) = d
                        .findings
                        .iter()
                        .map(|f| f.severity)
                        .max_by_key(|s| *s as u8)
                    {
                        ui.label(
                            RichText::new(format!("{} {}", severity_icon(worst), d.findings.len()))
                                .color(severity_color(worst)),
                        );
                    }
                });
            })
            .response;
        if ui
            .interact(resp.rect, resp.id.with("click"), egui::Sense::click())
            .clicked()
        {
            if !selected {
                self.view = if self.outcomes.contains_key(&d.path) || busy {
                    View::Result
                } else {
                    View::Info
                };
            }
            self.selected = Some(d.path.clone());
        }
        ui.add_space(4.0);
    }

    fn device_panel(&mut self, ui: &mut Ui) {
        let Some(d) = self.selected_device().cloned() else {
            ui.centered_and_justified(|ui| {
                ui.label(
                    RichText::new(if self.selected.is_some() {
                        "That drive is no longer connected."
                    } else {
                        "Select a drive on the left."
                    })
                    .size(18.0)
                    .weak(),
                );
            });
            return;
        };
        let busy = self.job.is_some();
        let blocked = write_block(&d);

        ui.horizontal(|ui| {
            ui.heading(RichText::new(d.display_name()).strong());
            badges(ui, &d);
        });
        ui.label(
            RichText::new(format!(
                "{}  ·  {}  ·  {}",
                d.path,
                units::bytes_dec(d.size),
                link_text(&d).text()
            ))
            .weak(),
        );
        if let Some(b) = &blocked {
            ui.colored_label(WARN, format!("🔒 {b} Destructive actions are disabled."));
        }
        for f in &d.findings {
            ui.label(
                RichText::new(format!("{} {}", severity_icon(f.severity), f.message))
                    .color(severity_color(f.severity)),
            );
        }
        ui.add_space(8.0);

        // One-click "is it real?"
        let real = ui
            .add_enabled(
                !busy && blocked.is_none(),
                egui::Button::new(RichText::new("🔍  Is this drive real?").size(20.0).strong())
                    .min_size(egui::vec2(260.0, 44.0)),
            )
            .on_hover_text(
                "Quick fake-capacity probe: samples the whole drive and restores your data",
            )
            .on_disabled_hover_text(
                blocked
                    .clone()
                    .unwrap_or_else(|| "Another operation is running".into()),
            );
        if real.clicked() {
            self.request(Op::Probe, &d);
        }
        ui.add_space(6.0);

        ui.horizontal_wrapped(|ui| {
            if ui
                .selectable_label(self.view == View::Info, "Info")
                .clicked()
            {
                self.view = View::Info;
            }
            let has_result = self.outcomes.contains_key(&d.path)
                || self.job.as_ref().is_some_and(|j| j.dev.path == d.path);
            if ui
                .add_enabled(
                    has_result,
                    egui::Button::selectable(self.view == View::Result, "Result"),
                )
                .clicked()
            {
                self.view = View::Result;
            }
            if ui
                .selectable_label(self.view == View::History, "History")
                .clicked()
            {
                self.view = View::History;
                self.history = Some((d.fingerprint.clone(), history::load(Some(&d.fingerprint))));
            }
            if ui
                .button("Export report…")
                .on_hover_text("Standalone HTML report: identity, verdicts, charts, surface map")
                .clicked()
            {
                let ctx = ui.ctx().clone();
                self.export_report(Some(&d), &ctx);
            }
            ui.separator();
            for op in Op::ALL {
                let block = if busy {
                    Some("Another operation is running".to_string())
                } else if op.writes() {
                    blocked.clone()
                } else {
                    None
                };
                // Bench can still run read-only on a protected disk.
                let block = if op == Op::Bench && !busy {
                    None
                } else {
                    block
                };
                let b = ui.add_enabled(block.is_none(), egui::Button::new(op.label()));
                let b = match &block {
                    Some(why) => b.on_disabled_hover_text(why),
                    None => b.on_hover_text(op.hover()),
                };
                if b.clicked() {
                    self.request(op, &d);
                }
            }
        });
        if let Some(e) = &self.error {
            ui.colored_label(BAD, e);
        }
        ui.separator();

        egui::ScrollArea::vertical()
            .auto_shrink(false)
            .show(ui, |ui| match self.view {
                View::Info => info_view(ui, &d),
                View::History => self.history_view(ui, &d),
                View::Result => self.result_view(ui, &d),
            });
    }

    fn result_view(&mut self, ui: &mut Ui, d: &Device) {
        if let Some(job) = self.job.as_mut().filter(|j| j.dev.path == d.path) {
            ui.horizontal(|ui| {
                ui.heading(&job.title);
                ui.label(
                    RichText::new(report::duration(job.started.elapsed().as_secs_f64())).weak(),
                );
            });
            if job.run.elevated {
                ui.label(RichText::new("running as root via pkexec").small().weak());
            }
            if let Some(c) = &job.cycle {
                ui.label(RichText::new(c).strong().color(INFO));
            }
            match &job.cur {
                Some(p) => {
                    let frac = if p.total > 0 {
                        (p.pos as f64 / p.total as f64).clamp(0.0, 1.0) as f32
                    } else {
                        0.0
                    };
                    let detail = match p.unit() {
                        Unit::Bytes => {
                            format!("{} / {}", units::bytes(p.pos), units::bytes(p.total))
                        }
                        Unit::Millis => String::new(),
                        Unit::Points => format!("{} / {}", p.pos, p.total),
                    };
                    let speed = job
                        .readout()
                        .map(|r| format!("  ·  {r}"))
                        .unwrap_or_default();
                    ui.label(RichText::new(format!("{}  {detail}{speed}", p.phase)).strong());
                    ui.add(
                        egui::ProgressBar::new(frac)
                            .show_percentage()
                            .animate(p.total == 0),
                    );
                }
                None => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(if job.run.elevated {
                            "Waiting for authentication…"
                        } else {
                            "Starting…"
                        });
                    });
                }
            }
            ui.horizontal(|ui| {
                if job.cancel_requested {
                    ui.spinner();
                    ui.label("Stopping safely (restoring data if needed)…");
                } else if ui.button("Cancel").clicked() {
                    job.cancel_requested = true;
                    job.run.cancel();
                }
            });
            ui.add_space(6.0);
            // Byte phases get MB/s; probe phases count sample points, random
            // I/O counts milliseconds (IOPS arrive as each phase ends).
            speed_plot(ui, "live_speed", "MB/s", &job.series);
            speed_plot(ui, "live_rate", "points/s", &job.rates);
            iops_table(ui, &job.iops);
            log_lines(ui, &job.log);
            ui.collapsing("Command", |ui| ui.monospace(&job.run.command_line));
            ui.ctx().request_repaint_after(Duration::from_millis(250));
            return;
        }
        let Some(o) = self.outcomes.get(&d.path) else {
            ui.label(RichText::new("No results yet.").weak());
            return;
        };
        ui.horizontal(|ui| {
            ui.heading(&o.title);
            ui.label(RichText::new(format!("took {}", report::duration(o.seconds))).weak());
        });
        match &o.result {
            Ok(v) => report::show(ui, o.op.sub(), v),
            Err(e) => report::banner(ui, "Did not complete", e, BAD),
        }
        if o.series.iter().any(|s| !s.1.is_empty()) {
            ui.add_space(6.0);
            ui.label(RichText::new("Live speed during the run").strong());
            speed_plot(ui, "done_speed", "MB/s", &o.series);
        }
        if o.rates.iter().any(|s| !s.1.is_empty()) {
            ui.add_space(6.0);
            ui.label(RichText::new("Sampling rate during the run").strong());
            speed_plot(ui, "done_rate", "points/s", &o.rates);
        }
        log_lines(ui, &o.log);
    }

    fn history_view(&mut self, ui: &mut Ui, d: &Device) {
        let entries = match &self.history {
            Some((fp, e)) if *fp == d.fingerprint => e,
            _ => {
                self.history = Some((d.fingerprint.clone(), history::load(Some(&d.fingerprint))));
                &self.history.as_ref().unwrap().1
            }
        };
        if d.transport == Transport::File {
            ui.label(RichText::new("History is not kept for image files.").weak());
        }
        if entries.is_empty() {
            ui.label(RichText::new("No history for this drive yet.").weak());
            return;
        }
        egui::Grid::new("history")
            .num_columns(3)
            .striped(true)
            .show(ui, |ui| {
                for e in entries.iter().rev() {
                    ui.label(RichText::new(utc(e.time)).weak());
                    ui.label(RichText::new(&e.op).strong());
                    let bad = e.summary.starts_with("FAKE")
                        || e.summary.starts_with("FAILING")
                        || e.summary.starts_with("Fake")
                        || e.summary.starts_with("Failing");
                    ui.label(if bad {
                        RichText::new(&e.summary).color(BAD)
                    } else {
                        RichText::new(&e.summary)
                    });
                    ui.end_row();
                }
            });
    }
}

/// IOPS of the random-I/O phases finished so far.
fn iops_table(ui: &mut Ui, iops: &[(String, f64)]) {
    if iops.is_empty() {
        return;
    }
    egui::Grid::new("live_iops").num_columns(2).show(ui, |ui| {
        for (phase, n) in iops {
            kv(ui, phase, RichText::new(format!("{n:.0} IOPS")).strong());
        }
    });
}

/// Open a file in the desktop's default app (and reap the helper).
fn open_file(p: &std::path::Path) {
    if let Ok(mut c) = std::process::Command::new("xdg-open").arg(p).spawn() {
        std::thread::spawn(move || {
            let _ = c.wait();
        });
    }
}

fn log_lines(ui: &mut Ui, log: &[String]) {
    if log.is_empty() {
        return;
    }
    egui::CollapsingHeader::new(format!("Messages ({})", log.len()))
        .default_open(true)
        .show(ui, |ui| {
            for l in log.iter().rev().take(50).rev() {
                ui.label(RichText::new(format!("• {l}")).small());
            }
        });
}

fn info_view(ui: &mut Ui, d: &Device) {
    egui::Grid::new("info").num_columns(2).show(ui, |ui| {
        kv(
            ui,
            "capacity",
            format!(
                "{} ({}, {} bytes)",
                units::bytes_dec(d.size),
                units::bytes(d.size),
                d.size
            ),
        );
        kv(
            ui,
            "sectors",
            format!(
                "{} logical / {} physical",
                d.logical_sector, d.physical_sector
            ),
        );
        kv(
            ui,
            "transport",
            format!(
                "{:?}{}",
                d.transport,
                if d.removable { ", removable" } else { "" }
            ),
        );
        if let Some(s) = &d.serial {
            kv(ui, "serial", s);
        }
        if let Some(r) = &d.revision {
            kv(ui, "firmware", r);
        }
        kv(ui, "fingerprint", &d.fingerprint);
        kv(
            ui,
            "TRIM / discard",
            if d.supports_discard {
                "supported"
            } else {
                "no"
            },
        );
        if let Some(s) = &d.system {
            kv(ui, "system disk", RichText::new(s).color(BAD));
        }
    });
    if let Some(u) = &d.usb {
        ui.add_space(6.0);
        ui.label(RichText::new("USB").strong());
        egui::Grid::new("usb").num_columns(2).show(ui, |ui| {
            let vname = usb::vendor_name(u.vid)
                .map(|n| format!(" ({n})"))
                .unwrap_or_default();
            kv(ui, "id", format!("{:04x}:{:04x}{vname}", u.vid, u.pid));
            if let Some(m) = &u.manufacturer {
                kv(ui, "manufacturer string", m);
            }
            if let Some(p) = &u.product {
                kv(ui, "product string", p);
            }
            kv(
                ui,
                "device supports",
                format!(
                    "USB {} ({})",
                    u.usb_version.trim(),
                    usb::speed_name(u.capable_mbps)
                ),
            );
            let link = usb::speed_name(u.negotiated_mbps);
            kv(
                ui,
                "link negotiated",
                if u.capable_mbps > u.negotiated_mbps {
                    RichText::new(link).color(WARN)
                } else {
                    RichText::new(link).color(GOOD)
                },
            );
            if let Some(dr) = &u.driver {
                kv(
                    ui,
                    "driver",
                    if dr == "uas" {
                        "uas (USB Attached SCSI)".to_string()
                    } else {
                        format!("{dr} (Bulk-Only)")
                    },
                );
            }
            if let Some(p) = u.max_power_ma {
                kv(ui, "max power", format!("{p} mA"));
            }
            kv(ui, "port", &u.port);
        });
    }
    if let Some(s) = &d.sd {
        ui.add_space(6.0);
        ui.label(RichText::new("SD card").strong());
        egui::Grid::new("sd").num_columns(2).show(ui, |ui| {
            kv(ui, "type", format!("{} ({})", s.kind, s.capacity_class));
            kv(
                ui,
                "manufacturer",
                format!(
                    "0x{:02x} {}",
                    s.manufacturer_id,
                    s.manufacturer.as_deref().unwrap_or("unknown")
                ),
            );
            kv(ui, "OEM / product", format!("{} / {}", s.oem_id, s.product));
            if let Some(v) = &s.date {
                kv(ui, "manufactured", v);
            }
            if let Some(v) = &s.serial {
                kv(ui, "serial", v);
            }
            if let Some(v) = &s.cid {
                kv(ui, "CID", RichText::new(v).monospace());
            }
        });
    }
    ui.add_space(6.0);
    ui.label(RichText::new("Layout").strong());
    egui::Grid::new("layout")
        .num_columns(5)
        .striped(true)
        .show(ui, |ui| {
            ui.label(RichText::new("partition table").weak());
            ui.label(d.partition_table.as_deref().unwrap_or("none"));
            ui.end_row();
            for p in &d.partitions {
                ui.monospace(&p.path);
                ui.label(units::bytes(p.size));
                ui.label(p.fstype.as_deref().unwrap_or("-"));
                ui.label(p.label.as_deref().unwrap_or(""));
                let mut extra = p.mountpoints.join(", ");
                if !p.holders.is_empty() {
                    extra = format!("{extra} [{}]", p.holders.join(", "));
                }
                ui.label(RichText::new(extra).weak());
                ui.end_row();
            }
        });
}

// ───────────────────────────── the form dialog ─────────────────────────────

impl App {
    fn form_dialog(&mut self, ctx: &egui::Context) {
        let Some(f) = &mut self.form else { return };
        let mut start = false;
        let mut close = false;
        let mut pick = None;
        let modal = egui::Modal::new(egui::Id::unique("form")).show(ctx, |ui| {
            ui.set_width(460.0);
            ui.heading(format!("{} — {}", f.op.label(), f.dev.name));
            ui.label(
                RichText::new(format!(
                    "{}  ·  {}  ·  {}",
                    f.dev.path,
                    f.dev.display_name(),
                    units::bytes_dec(f.dev.size)
                ))
                .weak(),
            );
            ui.add_space(8.0);
            form_params(ui, f, &mut pick);

            // Safety switches, as on the CLI.
            if f.touches_device() {
                if f.dev.is_mounted() && f.dev.transport != Transport::File {
                    ui.checkbox(&mut f.unmount, "Unmount first");
                }
                if f.dev.is_internal() {
                    ui.checkbox(
                        &mut f.allow_internal,
                        RichText::new("Allow internal disk").color(BAD),
                    );
                }
            }

            if f.destructive() {
                ui.add_space(8.0);
                egui::Frame::new()
                    .fill(BAD.gamma_multiply(0.15))
                    .corner_radius(4.0)
                    .inner_margin(10.0)
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(RichText::new("DESTRUCTIVE").strong().color(BAD));
                        ui.label(f.danger_text());
                        for p in &f.dev.partitions {
                            ui.label(
                                RichText::new(format!(
                                    "└ {} {} {}",
                                    p.path,
                                    p.fstype.as_deref().unwrap_or("?"),
                                    p.label
                                        .as_deref()
                                        .map(|l| format!("\"{l}\""))
                                        .unwrap_or_default()
                                ))
                                .small(),
                            );
                        }
                        ui.horizontal(|ui| {
                            ui.label(format!("Type {} to continue:", f.dev.name));
                            ui.add(egui::TextEdit::singleline(&mut f.typed).desired_width(120.0));
                        });
                    });
            }

            ui.add_space(8.0);
            let blocker = f.blocker();
            if let Some(b) = &blocker {
                ui.label(RichText::new(b).small().weak());
            }
            ui.horizontal(|ui| {
                let label = if f.destructive() {
                    RichText::new(f.start_label()).color(BAD)
                } else {
                    RichText::new("Start")
                };
                if ui
                    .add_enabled(blocker.is_none(), egui::Button::new(label))
                    .clicked()
                {
                    start = true;
                }
                if ui.button("Cancel").clicked() {
                    close = true;
                }
            });
        });
        if modal.should_close() {
            close = true;
        }
        if let Some(p) = pick {
            self.pick(p, ctx);
        }
        if start {
            if let Some(f) = self.form.take() {
                self.start(f);
            }
        } else if close {
            self.form = None;
        }
    }
}

fn combo(ui: &mut Ui, id: &str, value: &mut String, options: &[(&str, &str)]) {
    let shown = options
        .iter()
        .find(|o| o.0 == value)
        .map(|o| o.1)
        .unwrap_or(value.as_str())
        .to_string();
    egui::ComboBox::from_id_salt(id)
        .selected_text(shown)
        .width(300.0)
        .show_ui(ui, |ui| {
            for (v, l) in options {
                ui.selectable_value(value, v.to_string(), *l);
            }
        });
}

fn form_params(ui: &mut Ui, f: &mut Form, pick: &mut Option<Pick>) {
    match f.op {
        Op::Probe => {
            ui.label("Samples the whole drive in about a minute. Sampled blocks are backed up and restored.");
        }
        Op::Verify => {
            let mps: Vec<String> = f
                .dev
                .partitions
                .iter()
                .flat_map(|p| p.mountpoints.iter())
                .chain(f.dev.mountpoints.iter())
                .filter(|m| m.starts_with('/'))
                .cloned()
                .collect();
            ui.radio_value(
                &mut f.verify_dir,
                None,
                "Whole device: write and verify every sector (erases everything)",
            );
            for m in mps {
                ui.radio_value(
                    &mut f.verify_dir,
                    Some(m.clone()),
                    format!("Free space on {m} (keeps your files)"),
                );
            }
        }
        Op::Bench => {
            ui.checkbox(
                &mut f.bench_quick,
                "Quick run (128 MiB sequential, 2 s random, QD1)",
            );
            let block = write_block(&f.dev);
            ui.add_enabled_ui(block.is_none(), |ui| {
                ui.checkbox(
                    &mut f.bench_write,
                    "Include write tests (overwrites tested areas)",
                );
                ui.checkbox(
                    &mut f.bench_sustained,
                    "Sustained write over the whole drive (finds the cache cliff; slow)",
                );
            });
            if let Some(b) = block {
                f.bench_write = false;
                f.bench_sustained = false;
                ui.label(
                    RichText::new(format!("Read-only benchmark: {b}"))
                        .small()
                        .weak(),
                );
            }
        }
        Op::Scan => {
            ui.label("Reads every sector; nothing is written.");
        }
        Op::Format | Op::Encrypt => {
            egui::Grid::new("fmt").num_columns(2).show(ui, |ui| {
                ui.label("Filesystem");
                let fs: Vec<(&str, &str)> = FILESYSTEMS
                    .iter()
                    .filter(|s| f.op == Op::Format || **s != "auto")
                    .map(|s| (*s, *s))
                    .collect();
                combo(ui, "fs", &mut f.fs, &fs);
                ui.end_row();
                ui.label("Partition table");
                let t: Vec<(&str, &str)> = TABLES.iter().map(|s| (*s, *s)).collect();
                combo(ui, "table", &mut f.table, &t);
                ui.end_row();
                ui.label("Label");
                ui.text_edit_singleline(&mut f.label);
                ui.end_row();
                if f.op == Op::Encrypt {
                    ui.label("Passphrase");
                    ui.add(egui::TextEdit::singleline(&mut f.pass1).password(true));
                    ui.end_row();
                    ui.label("Repeat");
                    ui.add(egui::TextEdit::singleline(&mut f.pass2).password(true));
                    ui.end_row();
                }
            });
            if f.op == Op::Format && f.fs == "auto" {
                ui.label(
                    RichText::new(
                        "auto: FAT16 ≤ 2 GB, FAT32 ≤ 32 GB, exFAT above (SD Association rules)",
                    )
                    .small()
                    .weak(),
                );
            }
        }
        Op::Flash => {
            ui.horizontal(|ui| {
                if ui.button("Choose image…").clicked() {
                    *pick = Some(Pick::FlashImage);
                }
                ui.label(
                    f.image
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "no image selected".into()),
                );
            });
            match &f.image_info {
                Some(Ok(i)) => {
                    let size = i["size"].as_u64();
                    ui.label(
                        RichText::new(format!(
                            "{} compression, {}{}",
                            i["compression"].as_str().unwrap_or("?"),
                            size.map(units::bytes)
                                .unwrap_or_else(|| "size unknown until decompressed".into()),
                            i["iso"]["volume_id"]
                                .as_str()
                                .map(|v| format!(", ISO \"{v}\""))
                                .unwrap_or_default()
                        ))
                        .small(),
                    );
                    if size.is_some_and(|s| s > f.dev.size) {
                        ui.colored_label(BAD, "The image is larger than the drive.");
                    }
                    for w in i["warnings"].as_array().into_iter().flatten() {
                        ui.colored_label(WARN, w.as_str().unwrap_or_default());
                    }
                    if i["iso"]["windows"].as_bool() == Some(true) {
                        ui.checkbox(&mut f.force, "Write anyway (won't boot)");
                    }
                }
                Some(Err(e)) => {
                    ui.colored_label(BAD, e);
                }
                None => {}
            }
            ui.checkbox(&mut f.verify_after, "Read back and verify after writing");
        }
        Op::Backup => {
            ui.horizontal(|ui| {
                if ui.button("Save as…").clicked() {
                    *pick = Some(Pick::BackupOutput);
                }
                ui.label(
                    f.output
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "no file chosen".into()),
                );
            });
            ui.label(
                RichText::new(".zst = compressed; anything else = sparse raw image. A .sha256 sidecar is written too.")
                    .small()
                    .weak(),
            );
        }
        Op::Wipe => {
            combo(ui, "wipe", &mut f.wipe_mode, &WIPE_MODES);
            ui.checkbox(&mut f.wipe_verify, "Read everything back to confirm");
        }
        Op::Hash => {
            ui.label("Reads the drive and computes its SHA-256; nothing is written.");
            egui::Grid::new("hash_form").num_columns(2).show(ui, |ui| {
                ui.label("Only the first");
                ui.add(
                    egui::TextEdit::singleline(&mut f.hash_len)
                        .hint_text("whole drive")
                        .desired_width(140.0),
                )
                .on_hover_text("e.g. the exact size of an image you flashed (4G, 1500M, or bytes)");
                ui.end_row();
                ui.label("Expected SHA-256");
                ui.add(
                    egui::TextEdit::singleline(&mut f.hash_expect)
                        .hint_text("optional: compare against this")
                        .font(egui::TextStyle::Monospace)
                        .desired_width(300.0),
                );
                ui.end_row();
            });
            if let Some(len) = units::parse_size(f.hash_len.trim()) {
                ui.label(
                    RichText::new(format!("Hashes {}", units::bytes(len.min(f.dev.size))))
                        .small()
                        .weak(),
                );
            }
        }
        Op::Endurance => {
            ui.label(
                "Writes and verifies the whole drive repeatedly, tracking speed and new bad \
                 sectors per cycle. Each cycle takes as long as a full verify.",
            );
            ui.horizontal(|ui| {
                ui.label("Cycles");
                ui.add(egui::DragValue::new(&mut f.cycles).range(1..=1000));
                ui.label(
                    RichText::new(format!(
                        "= {} written",
                        units::bytes(f.dev.size.saturating_mul(f.cycles as u64))
                    ))
                    .weak(),
                );
            });
            ui.checkbox(
                &mut f.stop_on_error,
                "Stop at the first cycle that finds bad sectors",
            );
        }
        Op::Recover => {
            ui.label(
                "If a probe was interrupted (crash, unplug), the blocks it overwrote are \
                 still in its recovery file. This writes them back.",
            );
            ui.add_space(4.0);
            if f.recovery_files.is_empty() {
                ui.label(
                    RichText::new(format!(
                        "No recovery files in {}: probes that finish clean up after themselves.",
                        history::state_dir().display()
                    ))
                    .small()
                    .weak(),
                );
            }
            for p in f.recovery_files.clone() {
                let name = p
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let mine = recovery_matches(&p, &f.dev);
                let text = if mine {
                    RichText::new(format!("{name}  (from {})", f.dev.path)).strong()
                } else {
                    RichText::new(name)
                };
                ui.radio_value(&mut f.recovery, Some(p), text);
            }
            ui.horizontal(|ui| {
                if ui.button("Choose other file…").clicked() {
                    *pick = Some(Pick::RecoveryFile);
                }
                if let Some(p) = f
                    .recovery
                    .as_ref()
                    .filter(|p| !f.recovery_files.contains(p))
                {
                    ui.label(p.display().to_string());
                }
            });
            if let Some(p) = &f.recovery
                && !recovery_matches(p, &f.dev)
            {
                ui.colored_label(
                    WARN,
                    format!(
                        "This file was not taken from {} (device names can change after \
                         replugging; make sure it is the same drive).",
                        f.dev.path
                    ),
                );
            }
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        self.pump();
        let ctx = ui.ctx().clone();
        egui::Panel::top("top").show(ui, |ui| {
            ui.add_space(4.0);
            self.top_bar(ui);
            ui.add_space(4.0);
        });
        egui::Panel::left("drives")
            .resizable(true)
            .default_size(320.0)
            .show(ui, |ui| {
                ui.add_space(6.0);
                self.drive_list(ui);
            });
        egui::CentralPanel::default_margins().show(ui, |ui| self.device_panel(ui));
        self.form_dialog(&ctx);
        self.inspect_window(&ctx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scratch image file as a Device (never a real block device).
    fn image_dev(tag: &str) -> (PathBuf, Device) {
        let p = std::env::temp_dir().join(format!("udt-gui-form-{tag}-{}.img", std::process::id()));
        std::fs::File::create(&p).unwrap().set_len(8 << 20).unwrap();
        let d = device::resolve(&p.display().to_string()).unwrap();
        (p, d)
    }

    #[test]
    fn hash_form_args_and_validation() {
        let (p, d) = image_dev("hash");
        let mut f = Form::new(Op::Hash, d.clone());
        assert!(!f.destructive());
        assert!(f.blocker().is_none());
        assert_eq!(f.args(None), vec!["hash".to_string(), d.path.clone()]);
        f.hash_len = "4x".into();
        assert!(f.blocker().is_some());
        f.hash_len = "4M".into();
        f.hash_expect = "abc".into();
        assert!(f.blocker().is_some());
        f.hash_expect = "AB".repeat(32);
        assert!(f.blocker().is_none());
        assert_eq!(
            f.args(None),
            vec![
                "hash".to_string(),
                d.path.clone(),
                "--len".into(),
                "4M".into(),
                "--expect".into(),
                "ab".repeat(32),
            ]
        );
        std::fs::remove_file(p).ok();
    }

    #[test]
    fn endurance_and_recover_need_confirmation() {
        let (p, d) = image_dev("endu");
        let mut f = Form::new(Op::Endurance, d.clone());
        f.cycles = 5;
        f.stop_on_error = true;
        assert!(f.destructive());
        assert!(f.blocker().is_some_and(|b| b.contains("Type")));
        f.typed = d.name.clone();
        assert!(f.blocker().is_none());
        assert_eq!(
            f.args(None),
            vec![
                "endurance".to_string(),
                d.path.clone(),
                "--cycles".into(),
                "5".into(),
                "--stop-on-error".into(),
                "-y".into(),
            ]
        );

        let mut f = Form::new(Op::Recover, d.clone());
        f.typed = d.name.clone();
        f.recovery = None;
        assert!(f.blocker().is_some_and(|b| b.contains("recovery file")));
        let rec = PathBuf::from(format!(
            "/x/probe-backup{}-123.bin",
            d.path.replace('/', "_")
        ));
        assert!(recovery_matches(&rec, &d));
        assert!(!recovery_matches(
            Path::new("/x/probe-backup_dev_sdz-1.bin"),
            &d
        ));
        f.recovery = Some(rec.clone());
        assert!(f.blocker().is_none());
        assert_eq!(
            f.args(None),
            vec![
                "recover".to_string(),
                rec.display().to_string(),
                d.path.clone(),
                "-y".into(),
            ]
        );
        std::fs::remove_file(p).ok();
    }

    #[test]
    fn report_file_slug() {
        assert_eq!(
            slug("Kingston DataTraveler 3.0"),
            "kingston-datatraveler-3-0"
        );
        assert_eq!(slug("--all--"), "all");
    }
}
