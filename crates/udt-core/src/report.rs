//! Standalone HTML reports: drive identity plus every recorded result, with
//! inline SVG speed charts and surface maps. No external assets, so the file
//! can be mailed, attached to a return request, or archived as is.

use std::fmt::Write as _;

use serde_json::Value;

use crate::device::{Device, Severity};
use crate::history::Entry;
use crate::units;

const CSS: &str = r#"
:root{--bg:#f7f7f5;--card:#fff;--fg:#1d1d1f;--mute:#6b6b70;--line:#e3e3e0;
--ok:#1f8a4c;--warn:#b26b00;--bad:#c62828;--accent:#2457c5;--slow:#e0a000}
@media (prefers-color-scheme:dark){:root{--bg:#141416;--card:#1d1d20;--fg:#ececef;
--mute:#9a9aa2;--line:#2e2e33;--ok:#4cc27a;--warn:#f0a43a;--bad:#ff6b6b;--accent:#7aa2ff;--slow:#f0c030}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:920px;margin:0 auto;padding:24px 16px 64px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:28px 0 10px}
h3{font-size:15px;margin:0}.mute{color:var(--mute)}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px;margin:12px 0}
.kv{display:grid;grid-template-columns:max-content 1fr;gap:4px 16px}
.kv dt{color:var(--mute)}.kv dd{margin:0;overflow-wrap:anywhere}
.badge{display:inline-block;padding:2px 10px;border-radius:99px;font-weight:600;font-size:13px;color:#fff}
.ok{background:var(--ok)}.warn{background:var(--warn)}.bad{background:var(--bad)}
.find{margin:2px 0}.find::before{content:"● ";}
.find.info::before{color:var(--mute)}.find.warn::before{color:var(--warn)}.find.bad::before{color:var(--bad)}
table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--mute);font-weight:500}
.head{display:flex;justify-content:space-between;gap:12px;align-items:baseline;flex-wrap:wrap}
svg{width:100%;height:auto;display:block}.chart text{fill:var(--mute);font-size:11px}
.chart .grid{stroke:var(--line)}.chart .line{fill:none;stroke:var(--accent);stroke-width:1.6}
.map{display:grid;grid-template-columns:repeat(50,1fr);gap:1px;margin-top:8px}
.map i{display:block;aspect-ratio:1;background:var(--ok);opacity:.8}
.map i.s{background:var(--slow)}.map i.e{background:var(--bad)}
.chip{display:inline-block;border:1px solid var(--line);border-radius:6px;padding:0 6px;margin:2px;font-size:13px}
.chip.no{text-decoration:line-through;color:var(--mute)}
footer{margin-top:40px;color:var(--mute);font-size:13px}
"#;

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Unix seconds → "YYYY-MM-DD HH:MM UTC".
pub fn date(t: u64) -> String {
    let days = (t / 86400) as i64;
    let secs = t % 86400;
    // Civil-from-days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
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

fn verdict_badge(v: &Value) -> Option<String> {
    let kind = v.get("verdict")?.as_str()?;
    Some(match kind {
        "genuine" => r#"<span class="badge ok">Genuine</span>"#.to_string(),
        "fake" => format!(
            r#"<span class="badge bad">Fake: real capacity {}</span>"#,
            units::bytes(v.get("real_capacity").and_then(Value::as_u64).unwrap_or(0))
        ),
        "failing" => format!(
            r#"<span class="badge warn">Failing: {} bad</span>"#,
            units::bytes(v.get("bad_bytes").and_then(Value::as_u64).unwrap_or(0))
        ),
        other => format!(r#"<span class="badge warn">{}</span>"#, esc(other)),
    })
}

/// Line chart of (x, y) points. x in bytes, y in bytes/s.
/// `xend` labels the right end of the x axis.
pub fn speed_chart(title: &str, pts: &[(f64, f64)], xend: &str) -> String {
    if pts.len() < 2 {
        return String::new();
    }
    let (w, h, l, b) = (640.0, 170.0, 48.0, 22.0);
    let xmax = pts.iter().map(|p| p.0).fold(0.0, f64::max).max(1.0);
    let ymax = pts.iter().map(|p| p.1).fold(0.0, f64::max).max(1.0) * 1.1;
    let mut s = format!(
        r#"<svg class="chart" viewBox="0 0 {w} {h}" role="img" aria-label="{}">"#,
        esc(title)
    );
    for k in 0..=4 {
        let y = 8.0 + (h - b - 8.0) * k as f64 / 4.0;
        let v = ymax * (1.0 - k as f64 / 4.0);
        let _ = write!(
            s,
            r#"<line class="grid" x1="{l}" x2="{w}" y1="{y:.1}" y2="{y:.1}"/><text x="{}" y="{:.1}" text-anchor="end">{:.0}</text>"#,
            l - 6.0,
            y + 4.0,
            v / 1e6
        );
    }
    let mut poly = String::new();
    for (x, y) in pts {
        let px = l + (w - l - 4.0) * x / xmax;
        let py = 8.0 + (h - b - 8.0) * (1.0 - y / ymax);
        let _ = write!(poly, "{px:.1},{py:.1} ");
    }
    let _ = write!(
        s,
        r#"<polyline class="line" points="{poly}"/><text x="{l}" y="{}">0</text><text x="{w}" y="{}" text-anchor="end">{}</text></svg>"#,
        h - 4.0,
        h - 4.0,
        esc(xend)
    );
    s
}

fn throughput_chart(name: &str, t: &Value) -> String {
    let Some(curve) = t.get("curve").and_then(Value::as_array) else {
        return String::new();
    };
    let pts: Vec<(f64, f64)> = curve
        .iter()
        .filter_map(|p| Some((p.get(0)?.as_f64()?, p.get(1)?.as_f64()?)))
        .collect();
    if pts.len() < 2 {
        return String::new();
    }
    let avg = t.get("avg_bps").and_then(Value::as_f64).unwrap_or(0.0);
    format!(
        r#"<p class="mute">{} (MB/s) · avg {}</p>{}"#,
        esc(name),
        units::rate(avg),
        speed_chart(
            name,
            &pts,
            &units::bytes(pts.last().map_or(0.0, |p| p.0) as u64)
        )
    )
}

fn scan_map(map: &[Value]) -> String {
    let mut s = String::from(r#"<div class="map" aria-label="surface map">"#);
    for c in map {
        s.push_str(match c.as_str() {
            Some("slow") => r#"<i class="s"></i>"#,
            Some("error") => r#"<i class="e"></i>"#,
            _ => "<i></i>",
        });
    }
    s.push_str("</div>");
    s
}

fn entry_html(e: &Entry) -> String {
    let r = &e.report;
    let mut s = format!(
        r#"<div class="card"><div class="head"><h3>{}</h3><span class="mute">{}</span></div><p>{}</p>"#,
        esc(&e.op),
        date(e.time),
        esc(&e.summary)
    );
    if let Some(b) = r.get("verdict").and_then(verdict_badge) {
        s.push_str(&b);
    }
    if let Some(rating) = r.get("rating") {
        let grade = rating.get("grade").and_then(Value::as_str).unwrap_or("?");
        let cls = match grade {
            "A" | "B" => "ok",
            "C" | "D" => "warn",
            _ => "bad",
        };
        let _ = write!(
            s,
            r#"<p><span class="badge {cls}">Grade {}</span> "#,
            esc(grade)
        );
        for (key, no) in [("meets", ""), ("fails", " no")] {
            for c in rating
                .get(key)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let _ = write!(
                    s,
                    r#"<span class="chip{no}">{}</span>"#,
                    esc(c.as_str().unwrap_or(""))
                );
            }
        }
        s.push_str("</p>");
    }
    for (key, label) in [
        ("write", "Write"),
        ("read", "Read"),
        ("seq_read", "Sequential read"),
        ("seq_write", "Sequential write"),
    ] {
        if let Some(t) = r.get(key) {
            s.push_str(&throughput_chart(label, t));
        }
    }
    if let Some(t) = r.get("sustained").and_then(|v| v.get("write")) {
        s.push_str(&throughput_chart("Sustained write", t));
    }
    if let Some(cycles) = r.get("cycles").and_then(Value::as_array) {
        let pts: Vec<(f64, f64)> = cycles
            .iter()
            .filter_map(|c| Some((c.get("n")?.as_f64()?, c.get("write_bps")?.as_f64()?)))
            .collect();
        if pts.len() >= 2 {
            s.push_str(r#"<p class="mute">Write speed per endurance cycle (MB/s)</p>"#);
            s.push_str(&speed_chart(
                "endurance",
                &pts,
                &format!("cycle {}", pts.len()),
            ));
        }
        s.push_str(
            "<table><tr><th>Cycle</th><th>Write</th><th>Read</th><th>Bad</th><th>New bad</th></tr>",
        );
        for c in cycles {
            let f = |k| c.get(k).and_then(Value::as_f64).unwrap_or(0.0);
            let u = |k| c.get(k).and_then(Value::as_u64).unwrap_or(0);
            let _ = write!(
                s,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                u("n"),
                units::rate(f("write_bps")),
                units::rate(f("read_bps")),
                units::bytes(u("bad_bytes")),
                units::bytes(u("new_bad_bytes"))
            );
        }
        s.push_str("</table>");
    }
    if let Some(map) = r.get("map").and_then(Value::as_array) {
        s.push_str(r#"<p class="mute">Surface map (each cell = 1/1000 of the drive)</p>"#);
        s.push_str(&scan_map(map));
    }
    s.push_str("</div>");
    s
}

fn device_html(d: &Device) -> String {
    let mut kv = vec![
        ("Device", d.path.clone()),
        (
            "Capacity",
            format!("{} ({} bytes)", units::bytes_dec(d.size), d.size),
        ),
        ("Transport", format!("{:?}", d.transport)),
    ];
    if let Some(s) = &d.serial {
        kv.push(("Serial", s.clone()));
    }
    if let Some(u) = &d.usb {
        kv.push((
            "USB",
            format!(
                "{:04x}:{:04x} · USB {} · link {} Mbit/s (device capable of {} Mbit/s) · port {}",
                u.vid, u.pid, u.usb_version, u.negotiated_mbps, u.capable_mbps, u.port
            ),
        ));
    }
    kv.push(("Fingerprint", d.fingerprint.clone()));
    let mut s = format!(
        r#"<div class="card"><h3>{}</h3><dl class="kv">"#,
        esc(&d.display_name())
    );
    for (k, v) in kv {
        let _ = write!(s, "<dt>{k}</dt><dd>{}</dd>", esc(&v));
    }
    s.push_str("</dl>");
    for f in &d.findings {
        let c = match f.severity {
            Severity::Info => "info",
            Severity::Warn => "warn",
            Severity::Bad => "bad",
        };
        let _ = write!(s, r#"<div class="find {c}">{}</div>"#, esc(&f.message));
    }
    s.push_str("</div>");
    s
}

/// Build a full report. `entries` are shown newest first.
pub fn html(device: Option<&Device>, entries: &[Entry]) -> String {
    let title = device
        .map(|d| d.display_name())
        .or_else(|| entries.first().map(|e| e.name.clone()))
        .unwrap_or_else(|| "drive".into());
    let mut s = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>udt report: {}</title><style>{CSS}</style></head><body><main><h1>Drive report: {}</h1><p class="mute">Generated {} by udt {}</p>"#,
        esc(&title),
        esc(&title),
        date(crate::history::now()),
        env!("CARGO_PKG_VERSION")
    );
    if let Some(d) = device {
        s.push_str(&device_html(d));
    }
    let mut sorted: Vec<&Entry> = entries.iter().collect();
    sorted.sort_by_key(|e| std::cmp::Reverse(e.time));

    // At a glance: the latest capacity verdict and benchmark grade.
    let mut glance = String::new();
    if let Some((e, b)) = sorted.iter().find_map(|e| {
        let v = match e.op.as_str() {
            "probe" | "verify" => e.report.get("verdict"),
            "endurance" => e
                .report
                .pointer("/cycles")
                .and_then(|c| c.as_array()?.last()?.get("verdict")),
            _ => None,
        }?;
        Some((e, verdict_badge(v)?))
    }) {
        let _ = write!(
            glance,
            "<p>Capacity ({}, {}): {b}</p>",
            esc(&e.op),
            date(e.time)
        );
    }
    if let Some(e) = sorted.iter().find(|e| e.op == "bench")
        && let Some(g) = e.report.pointer("/rating/grade").and_then(Value::as_str)
    {
        let _ = write!(
            glance,
            "<p>Speed grade ({}): <b>{}</b></p>",
            date(e.time),
            esc(g)
        );
    }
    if !glance.is_empty() {
        let _ = write!(s, r#"<h2>At a glance</h2><div class="card">{glance}</div>"#);
    }

    if !sorted.is_empty() {
        s.push_str("<h2>Results</h2>");
        for e in sorted.iter().take(100) {
            s.push_str(&entry_html(e));
        }
    } else {
        s.push_str(r#"<p class="mute">No recorded results for this drive yet.</p>"#);
    }
    s.push_str("<footer>Speeds in MB/s (10<sup>6</sup> bytes/s). Report produced locally; nothing was uploaded.</footer></main></body></html>");
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(date(0), "1970-01-01 00:00 UTC");
        assert_eq!(date(951_782_400), "2000-02-29 00:00 UTC");
        assert_eq!(date(1_798_848_000 + 3661), "2027-01-02 01:01 UTC");
    }

    #[test]
    fn renders_entries() {
        let e = Entry {
            time: 1_700_000_000,
            fingerprint: "fp".into(),
            device: "/dev/sdz".into(),
            name: "Test <stick>".into(),
            op: "verify".into(),
            summary: "fake".into(),
            report: serde_json::json!({
                "verdict": {"verdict": "fake", "real_capacity": 8u64 << 30},
                "write": {"avg_bps": 1e7, "curve": [[0, 1e7], [1u64 << 30, 9e6]]},
                "map": ["ok", "slow", "error"],
            }),
        };
        let h = html(None, &[e]);
        assert!(h.contains("Test &lt;stick&gt;"));
        assert!(h.contains("Fake: real capacity 8.0 GiB"), "{h}");
        assert!(h.contains("<polyline"));
        assert!(h.contains(r#"<i class="e">"#));
    }
}
