//! Runs the `udt` CLI as a child process (through pkexec when privileges are
//! needed) and turns its `--progress-json` stderr and `--json` stdout into
//! events for the UI thread.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, Command, Stdio};
use std::sync::Mutex;
use std::sync::mpsc::{Receiver, Sender, channel};

use serde::Deserialize;

/// One `--progress-json` line: `{"phase":…,"total":…,"pos":…,"note":…}`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct ProgressLine {
    pub phase: String,
    #[serde(default)]
    pub total: u64,
    #[serde(default)]
    pub pos: u64,
    #[serde(default)]
    pub note: Option<String>,
}

/// What a phase's `total`/`pos` count (mirrors the CLI's own bar templates).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unit {
    /// Bytes: turned into MB/s.
    Bytes,
    /// Random-I/O phases count milliseconds; IOPS arrive as a note at the end.
    Millis,
    /// Probe / restore phases count sample points (or search steps).
    Points,
}

impl ProgressLine {
    pub fn unit(&self) -> Unit {
        if self.phase.starts_with("Random") {
            Unit::Millis
        } else if self.phase.contains("block") || self.total < 1000 {
            Unit::Points
        } else {
            Unit::Bytes
        }
    }
}

/// The note the core emits when a random-I/O phase ends:
/// `"Random read 4K QD1: 2345 IOPS, p50 …"` → `("Random read 4K QD1", 2345.0)`.
pub fn parse_iops_note(note: &str) -> Option<(String, f64)> {
    let (phase, rest) = note.split_once(": ")?;
    if !phase.starts_with("Random") {
        return None;
    }
    let (n, _) = rest.split_once(" IOPS")?;
    Some((phase.to_string(), n.trim().parse().ok()?))
}

#[derive(Debug)]
pub enum Event {
    Progress(ProgressLine),
    /// A non-JSON stderr line (warnings, pkexec messages).
    Log(String),
    Exit {
        code: Option<i32>,
        stdout: String,
    },
}

/// Parse one stderr line from the child.
pub fn parse_stderr(line: &str) -> Event {
    let t = line.trim();
    if t.starts_with('{')
        && let Ok(p) = serde_json::from_str::<ProgressLine>(t)
    {
        return Event::Progress(p);
    }
    Event::Log(t.to_string())
}

pub fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

/// Can we open `path` ourselves (disk group, image file) without pkexec?
pub fn can_access(path: &str, write: bool) -> bool {
    let Ok(c) = std::ffi::CString::new(path) else {
        return false;
    };
    let mode = if write {
        libc::R_OK | libc::W_OK
    } else {
        libc::R_OK
    };
    // SAFETY: c is a valid NUL-terminated string.
    unsafe { libc::access(c.as_ptr(), mode) == 0 }
}

/// Where packages install the CLI; the polkit policy
/// (`packaging/linux/org.udt.policy`) names exactly this path.
pub const SYSTEM_UDT: &str = "/usr/bin/udt";
pub const POLICY_FILE: &str = "/usr/share/polkit-1/actions/org.udt.policy";

/// `/usr/bin/udt`, if installed.
pub fn system_udt() -> Option<PathBuf> {
    Some(PathBuf::from(SYSTEM_UDT)).filter(|p| p.is_file())
}

/// Is the udt polkit action installed?
pub fn policy_installed() -> bool {
    Path::new(POLICY_FILE).is_file()
}

/// The program path to hand pkexec. pkexec picks the polkit action by
/// comparing this exact string with the policy's `exec.path`, so when `udt`
/// is the system binary reached some other way (`/bin/udt` on merged /usr,
/// a symlink on PATH) we pass the literal `/usr/bin/udt`. That keeps the
/// action, and with it polkit's auth_admin_keep cache, the same every time.
pub fn pkexec_program(udt: &Path) -> PathBuf {
    let sys = Path::new(SYSTEM_UDT);
    match (udt.canonicalize(), sys.canonicalize()) {
        (Ok(a), Ok(b)) if a == b => sys.to_path_buf(),
        _ => udt.to_path_buf(),
    }
}

/// The `udt` CLI: next to our own executable first, then on PATH.
pub fn find_udt() -> Option<PathBuf> {
    let beside = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(|d| d.join("udt")));
    if let Some(p) = beside.filter(|p| p.is_file()) {
        return Some(p);
    }
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|d| d.join("udt"))
            .find(|p| p.is_file())
    })
}

/// A running CLI child.
pub struct Running {
    pid: u32,
    stdin: Mutex<Option<ChildStdin>>,
    pub rx: Receiver<Event>,
    pub elevated: bool,
    pub command_line: String,
}

impl Running {
    /// Ask the child to stop gracefully: SIGINT (works when we own the
    /// process) plus `cancel` on stdin (works through pkexec, where the
    /// child runs as root and cannot be signalled by us).
    pub fn cancel(&self) {
        // SAFETY: plain kill(2); failure (EPERM for a root child) is fine.
        unsafe {
            libc::kill(self.pid as libc::pid_t, libc::SIGINT);
        }
        if let Some(s) = self.stdin.lock().unwrap().as_mut() {
            let _ = s.write_all(b"cancel\n");
            let _ = s.flush();
        }
    }
}

/// Spawn `udt <args> --json --progress-json`, via pkexec if `elevate`.
/// `wake` is called whenever an event is queued (to repaint the UI).
pub fn spawn(
    udt: &Path,
    args: &[String],
    elevate: bool,
    wake: impl Fn() + Send + Sync + Clone + 'static,
) -> std::io::Result<Running> {
    let program = if elevate {
        pkexec_program(udt)
    } else {
        udt.to_path_buf()
    };
    let udt = program.as_path();
    let mut cmd = if elevate {
        let mut c = Command::new("pkexec");
        c.arg(udt);
        c
    } else {
        Command::new(udt)
    };
    cmd.args(args)
        .arg("--json")
        .arg("--progress-json")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let command_line = format!(
        "{}{} {} --json --progress-json",
        if elevate { "pkexec " } else { "" },
        udt.display(),
        args.join(" ")
    );
    let mut child = cmd.spawn()?;
    let pid = child.id();
    let stdin = child.stdin.take();
    let mut stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");
    let (tx, rx) = channel::<Event>();

    let err_tx: Sender<Event> = tx.clone();
    let err_wake = wake.clone();
    let err_thread = std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if line.trim().is_empty() {
                continue;
            }
            if err_tx.send(parse_stderr(&line)).is_err() {
                break;
            }
            err_wake();
        }
    });
    std::thread::spawn(move || {
        let mut out = String::new();
        let _ = stdout.read_to_string(&mut out);
        let _ = err_thread.join();
        let code = child.wait().ok().and_then(|s| s.code());
        let _ = tx.send(Event::Exit { code, stdout: out });
        wake();
    });
    Ok(Running {
        pid,
        stdin: Mutex::new(stdin),
        rx,
        elevated: elevate,
        command_line,
    })
}

/// Final stdout of a `--json` run: the report, or `{"error": …}`.
pub fn parse_result(stdout: &str) -> Result<serde_json::Value, String> {
    let t = stdout.trim();
    if t.is_empty() {
        return Err("no output".into());
    }
    match serde_json::from_str::<serde_json::Value>(t) {
        Ok(v) => match v.get("error").and_then(|e| e.as_str()) {
            Some(e) => Err(e.to_string()),
            None => Ok(v),
        },
        Err(_) => Err(t.lines().last().unwrap_or(t).to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_progress_lines() {
        match parse_stderr(
            r#"{"phase":"Writing test pattern","total":268435456,"pos":1048576,"note":null}"#,
        ) {
            Event::Progress(p) => {
                assert_eq!(p.phase, "Writing test pattern");
                assert_eq!(p.total, 268435456);
                assert_eq!(p.pos, 1048576);
                assert!(p.note.is_none());
                assert_eq!(p.unit(), Unit::Bytes);
            }
            e => panic!("{e:?}"),
        }
        match parse_stderr(r#"{"phase":"Writing probe blocks","total":4096,"pos":3,"note":"x"}"#) {
            Event::Progress(p) => {
                assert_eq!(p.note.as_deref(), Some("x"));
                assert_eq!(p.unit(), Unit::Points);
            }
            e => panic!("{e:?}"),
        }
        match parse_stderr(r#"{"phase":"Random read 4K QD1","total":2000,"pos":900,"note":null}"#) {
            Event::Progress(p) => assert_eq!(p.unit(), Unit::Millis),
            e => panic!("{e:?}"),
        }
        assert!(matches!(parse_stderr("  ! stopping safely"), Event::Log(_)));
        assert!(matches!(parse_stderr("{not json"), Event::Log(_)));
    }

    #[test]
    fn parses_iops_notes() {
        assert_eq!(
            parse_iops_note("Random read 4K QD32: 2345 IOPS, p50 120 µs, p99 900 µs"),
            Some(("Random read 4K QD32".into(), 2345.0))
        );
        assert_eq!(parse_iops_note("cycle 1/3"), None);
        assert_eq!(parse_iops_note("Random read: lots"), None);
    }

    #[test]
    fn pkexec_path_is_stable() {
        // Anything that isn't the system binary is passed through untouched.
        let p = Path::new("/nonexistent/udt");
        assert_eq!(pkexec_program(p), p);
        if let Some(sys) = system_udt() {
            assert_eq!(pkexec_program(&sys), Path::new(SYSTEM_UDT));
        }
    }

    #[test]
    fn parses_results() {
        assert_eq!(
            parse_result(r#"{"error":"permission denied"}"#).unwrap_err(),
            "permission denied"
        );
        let v = parse_result("{\n  \"target\": \"x\"\n}\n").unwrap();
        assert_eq!(v["target"], "x");
        assert!(parse_result("").is_err());
    }

    /// End-to-end against the debug CLI on a scratch image file (never a real
    /// device). Needs `cargo build -p udt` first:
    /// `cargo test -p udt-gui -- --ignored`
    #[test]
    #[ignore]
    fn runs_cli_on_image_file_and_cancels() {
        let udt = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/udt");
        assert!(udt.is_file(), "build the CLI first: cargo build -p udt");
        let img = std::env::temp_dir().join(format!("udt-gui-test-{}.img", std::process::id()));
        std::fs::File::create(&img)
            .unwrap()
            .set_len(512 << 20)
            .unwrap();
        let path = img.display().to_string();
        let run_to_end = |args: Vec<String>| {
            let r = spawn(&udt, &args, false, || {}).unwrap();
            let mut progress = 0;
            loop {
                match r.rx.recv().unwrap() {
                    Event::Progress(_) => progress += 1,
                    Event::Log(_) => {}
                    Event::Exit { code, stdout } => return (code, stdout, progress),
                }
            }
        };

        // Completed run: progress lines + a parseable report.
        let (code, out, n) = run_to_end(vec!["scan".into(), path.clone()]);
        assert_eq!(code, Some(0));
        assert!(n >= 2);
        let v = parse_result(&out).unwrap();
        assert_eq!(v["map"].as_array().unwrap().len(), 1000);

        // Cancel mid-run: the CLI stops gracefully and reports it.
        let r = spawn(
            &udt,
            &["verify".into(), path.clone(), "-y".into()],
            false,
            || {},
        )
        .unwrap();
        let mut cancelled = false;
        let (code, stdout) = loop {
            match r.rx.recv().unwrap() {
                Event::Progress(p) if !cancelled && p.pos > 0 => {
                    r.cancel();
                    cancelled = true;
                }
                Event::Exit { code, stdout } => break (code, stdout),
                _ => {}
            }
        };
        std::fs::remove_file(&img).ok();
        assert!(cancelled);
        assert_eq!(code, Some(1));
        assert!(parse_result(&stdout).unwrap_err().contains("ancel"));
    }
}
