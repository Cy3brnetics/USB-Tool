//! Rendering of the CLI's `--json` reports.

use eframe::egui::{self, Color32, RichText, Sense, Ui, vec2};
use serde_json::Value;
use udt_core::units;

pub const GOOD: Color32 = Color32::from_rgb(46, 160, 67);
pub const WARN: Color32 = Color32::from_rgb(210, 153, 34);
pub const BAD: Color32 = Color32::from_rgb(218, 54, 51);
pub const INFO: Color32 = Color32::from_rgb(56, 139, 253);

fn u(v: &Value, k: &str) -> u64 {
    v.get(k).and_then(Value::as_u64).unwrap_or(0)
}
fn f(v: &Value, k: &str) -> f64 {
    v.get(k).and_then(Value::as_f64).unwrap_or(0.0)
}
fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}
fn rate(v: &Value) -> String {
    units::rate(f(v, "avg_bps"))
}

/// WipeMode serializes as "zero" or {"passes": 3}.
fn wipe_mode(r: &Value) -> String {
    match &r["mode"] {
        Value::String(m) => m.clone(),
        Value::Object(o) => o
            .iter()
            .map(|(k, v)| format!("{k}:{v}"))
            .collect::<Vec<_>>()
            .join(" "),
        v => v.to_string(),
    }
}

pub fn duration(secs: f64) -> String {
    let t = secs.round() as u64;
    match t {
        0..=59 => format!("{secs:.1}s"),
        60..=3599 => format!("{}m {:02}s", t / 60, t % 60),
        _ => format!("{}h {:02}m", t / 3600, (t % 3600) / 60),
    }
}

/// Verdict of a probe / verify report: (headline, detail, colour).
pub fn verdict(r: &Value) -> Option<(String, String, Color32)> {
    let v = r.get("verdict")?;
    let claimed = u(r, "claimed");
    Some(match s(v, "verdict") {
        "genuine" => (
            "Genuine".into(),
            format!("The full {} is real storage.", units::bytes_dec(claimed)),
            GOOD,
        ),
        "fake" => {
            let real = u(v, "real_capacity");
            (
                format!("Fake: only ~{} is real", units::bytes_dec(real)),
                format!(
                    "Claims {} but only ~{} ({:.0}%) actually stores data. Writes beyond that are lost.",
                    units::bytes_dec(claimed),
                    units::bytes_dec(real),
                    real as f64 / claimed.max(1) as f64 * 100.0
                ),
                BAD,
            )
        }
        "failing" => (
            "Failing".into(),
            format!(
                "The capacity is real, but {} of storage loses data.",
                units::bytes(u(v, "bad_bytes"))
            ),
            BAD,
        ),
        _ => return None,
    })
}

pub fn kv(ui: &mut Ui, k: &str, v: impl Into<egui::WidgetText>) {
    ui.label(RichText::new(k).weak());
    ui.label(v);
    ui.end_row();
}

/// Big coloured verdict banner.
pub fn banner(ui: &mut Ui, head: &str, detail: &str, color: Color32) {
    egui::Frame::group(ui.style())
        .fill(color.gamma_multiply(0.18))
        .stroke(egui::Stroke::new(2.0, color))
        .inner_margin(16.0)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(head).size(32.0).strong().color(color));
            ui.label(RichText::new(detail).size(15.0));
        });
}

/// Render a finished report for `op`.
pub fn show(ui: &mut Ui, op: &str, r: &Value) {
    match op {
        "probe" => probe(ui, r),
        "verify" => verify(ui, r),
        "bench" => bench(ui, r),
        "scan" => scan(ui, r),
        "format" | "encrypt" => format(ui, r),
        "flash" => flash(ui, r),
        "backup" => backup(ui, r),
        "wipe" => wipe(ui, r),
        "hash" => hash(ui, r),
        "endurance" => endurance(ui, r),
        "recover" => recover(ui, r),
        _ => {}
    }
    ui.add_space(6.0);
    egui::CollapsingHeader::new("Raw JSON")
        .id_salt(("raw", op))
        .show(ui, |ui| {
            let mut text = serde_json::to_string_pretty(r).unwrap_or_default();
            egui::ScrollArea::vertical()
                .max_height(300.0)
                .show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut text)
                            .code_editor()
                            .desired_width(f32::INFINITY),
                    );
                });
        });
}

fn probe(ui: &mut Ui, r: &Value) {
    if let Some((h, d, c)) = verdict(r) {
        banner(ui, &h, &d, c);
    }
    egui::Grid::new("probe").num_columns(2).show(ui, |ui| {
        kv(
            ui,
            "sampled",
            format!(
                "{} points every {} in {}",
                u(r, "points"),
                units::bytes(u(r, "step")),
                duration(f(r, "seconds"))
            ),
        );
        let t = &r["tally"];
        let bad: u64 = ["aliased", "blank", "stale", "corrupt", "io_error"]
            .iter()
            .map(|k| u(t, k))
            .sum();
        let points = u(r, "points");
        kv(
            ui,
            "good samples",
            format!(
                "{} / {points}",
                u(t, "ok") * points / (u(t, "ok") + bad).max(1)
            ),
        );
        if let Some(w) = r["wraps_at"].as_u64() {
            kv(
                ui,
                "address wrap at",
                RichText::new(units::bytes(w)).color(BAD),
            );
        }
        if let Some(fb) = r["first_bad"].as_u64() {
            kv(ui, "first bad sample", units::bytes(fb));
            kv(ui, "proven good up to", units::bytes(u(r, "good_up_to")));
        }
        kv(
            ui,
            "scattered write",
            format!("{:.0} ms per block", f(r, "write_latency_ms")),
        );
        kv(
            ui,
            "data preserved",
            if r["preserved"].as_bool() == Some(true) {
                "yes (sampled blocks restored)"
            } else {
                "no"
            },
        );
        if let Some(a) = r["restore_failed"].as_array().filter(|a| !a.is_empty()) {
            kv(
                ui,
                "unstable blocks",
                RichText::new(format!("{} block(s) won't hold data", a.len())).color(BAD),
            );
        }
    });
}

fn verify(ui: &mut Ui, r: &Value) {
    if let Some((h, d, c)) = verdict(r) {
        banner(ui, &h, &d, c);
    }
    egui::Grid::new("verify").num_columns(2).show(ui, |ui| {
        kv(
            ui,
            "tested",
            format!("{} ({})", units::bytes(u(r, "tested")), s(r, "mode")),
        );
        let t = &r["tally"];
        kv(ui, "good", units::bytes(u(t, "ok")));
        for (k, n) in [
            ("aliased", "aliased (wrapped)"),
            ("blank", "blank (write dropped)"),
            ("stale", "stale (old data)"),
            ("corrupt", "corrupt"),
            ("io_error", "read errors"),
        ] {
            if u(t, k) > 0 {
                kv(ui, n, RichText::new(units::bytes(u(t, k))).color(BAD));
            }
        }
        if let Some(w) = r["wraps_at"].as_u64() {
            kv(ui, "address wrap at", units::bytes(w));
        }
        kv(
            ui,
            "write",
            format!(
                "{} avg, {} min",
                rate(&r["write"]),
                units::rate(f(&r["write"], "min_bps"))
            ),
        );
        kv(ui, "read", format!("{} avg", rate(&r["read"])));
    });
    curve_plot(
        ui,
        "verify_curve",
        &[("write", &r["write"]), ("read", &r["read"])],
    );
}

fn bench(ui: &mut Ui, r: &Value) {
    let g = &r["rating"];
    let grade = s(g, "grade");
    let color = match grade {
        "A" | "B" => GOOD,
        "C" => WARN,
        _ => BAD,
    };
    ui.horizontal(|ui| {
        ui.label(RichText::new(grade).size(48.0).strong().color(color));
        ui.vertical(|ui| {
            ui.label(RichText::new(format!("score {}/100", u(g, "score"))).size(16.0));
            ui.label(RichText::new(format!("{} ({})", s(r, "target"), s(r, "mode"))).weak());
        });
    });
    if r["direct_io"].as_bool() == Some(false) {
        ui.colored_label(
            WARN,
            "O_DIRECT unavailable here; results may include OS caching",
        );
    }
    egui::Grid::new("bench")
        .num_columns(2)
        .striped(true)
        .show(ui, |ui| {
            if r["seq_read"].is_object() {
                kv(ui, "sequential read", rate(&r["seq_read"]));
            }
            if r["seq_write"].is_object() {
                kv(ui, "sequential write", rate(&r["seq_write"]));
            }
            for (name, key) in [
                ("random read 4K", "rand_read"),
                ("random write 4K", "rand_write"),
            ] {
                for i in r[key].as_array().into_iter().flatten() {
                    kv(
                        ui,
                        &format!("{name} QD{}", u(i, "queue_depth")),
                        format!(
                            "{:.0} IOPS  {}  (p50 {} µs, p99 {} µs)",
                            f(i, "iops"),
                            units::rate(f(i, "bps")),
                            u(i, "lat_p50_us"),
                            u(i, "lat_p99_us")
                        ),
                    );
                }
            }
            if let Some(sus) = r["sustained"].as_object() {
                let tp = &sus["throughput"];
                kv(
                    ui,
                    "sustained write",
                    format!(
                        "{} avg, floor {}",
                        rate(tp),
                        units::rate(sus["floor_bps"].as_f64().unwrap_or(0.0))
                    ),
                );
                match sus.get("cliff").filter(|c| c.is_object()) {
                    Some(c) => kv(
                        ui,
                        "write cache",
                        RichText::new(format!(
                            "~{} at {}, then {}",
                            units::bytes(u(c, "after")),
                            units::rate(f(c, "fast_bps")),
                            units::rate(f(c, "slow_bps"))
                        ))
                        .color(WARN),
                    ),
                    None => kv(ui, "write cache", "no cliff: speed holds steady"),
                }
            }
            let list = |k: &str| {
                g[k].as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(" ")
                    })
                    .unwrap_or_default()
            };
            if !list("meets").is_empty() || !list("fails").is_empty() {
                kv(ui, "meets", RichText::new(list("meets")).color(GOOD));
                kv(ui, "fails", RichText::new(list("fails")).weak());
            }
            for e in g["estimates"].as_array().into_iter().flatten() {
                if let (Some(what), Some(secs)) = (e[0].as_str(), e[1].as_f64()) {
                    kv(ui, what, duration(secs));
                }
            }
        });
    if let Some(sus) = r["sustained"].as_object() {
        curve_plot(
            ui,
            "bench_sustained",
            &[("sustained write", &sus["throughput"])],
        );
    }
}

fn scan(ui: &mut Ui, r: &Value) {
    let bad = u(r, "unreadable_bytes");
    if bad == 0 {
        banner(ui, "Every sector readable", "", GOOD);
    } else {
        banner(
            ui,
            &format!("{} unreadable", units::bytes(bad)),
            "Back up anything important and stop using this drive.",
            BAD,
        );
    }
    egui::Grid::new("scan").num_columns(2).show(ui, |ui| {
        let rd = &r["read"];
        kv(
            ui,
            "read speed",
            format!("{} avg, {} min", rate(rd), units::rate(f(rd, "min_bps"))),
        );
        kv(
            ui,
            "latency",
            format!(
                "median {:.1} ms per MiB, slow > {:.0} ms",
                f(r, "median_ms"),
                f(r, "slow_threshold_ms")
            ),
        );
        kv(
            ui,
            "slow regions",
            r["slow"].as_array().map_or(0, Vec::len).to_string(),
        );
    });
    ui.add_space(6.0);
    ui.label(RichText::new("Surface map").strong());
    if let Some(cells) = r["map"].as_array() {
        surface_map(ui, cells, u(r, "size"));
    }
    ui.horizontal(|ui| {
        for (c, n) in [(GOOD, "ok"), (WARN, "slow"), (BAD, "unreadable")] {
            let (rect, _) = ui.allocate_exact_size(vec2(10.0, 10.0), Sense::hover());
            ui.painter().rect_filled(rect, 2.0, c);
            ui.label(n);
        }
    });
    curve_plot(ui, "scan_curve", &[("read", &r["read"])]);
}

/// 1000-cell health map, 50 columns × 20 rows, with hover offsets.
fn surface_map(ui: &mut Ui, cells: &[Value], size: u64) {
    const COLS: usize = 50;
    let rows = cells.len().div_ceil(COLS);
    let gap = 2.0;
    let cell = ((ui.available_width().min(700.0) - gap * COLS as f32) / COLS as f32).max(4.0);
    let (rect, resp) = ui.allocate_exact_size(
        vec2(COLS as f32 * (cell + gap), rows as f32 * (cell + gap)),
        Sense::hover(),
    );
    let painter = ui.painter_at(rect);
    for (i, c) in cells.iter().enumerate() {
        let color = match c.as_str() {
            Some("error") => BAD,
            Some("slow") => WARN,
            _ => GOOD,
        };
        let min = rect.min + vec2((i % COLS) as f32, (i / COLS) as f32) * (cell + gap);
        painter.rect_filled(egui::Rect::from_min_size(min, vec2(cell, cell)), 1.5, color);
    }
    if let Some(p) = resp.hover_pos() {
        let rel = p - rect.min;
        let i = (rel.y / (cell + gap)) as usize * COLS + (rel.x / (cell + gap)) as usize;
        if i < cells.len() {
            let n = cells.len() as u64;
            resp.on_hover_text(format!(
                "{} – {}: {}",
                units::bytes(size * i as u64 / n),
                units::bytes(size * (i as u64 + 1) / n),
                cells[i].as_str().unwrap_or("?")
            ));
        }
    }
}

fn format(ui: &mut Ui, r: &Value) {
    let enc = r["encrypted"].as_bool() == Some(true);
    banner(
        ui,
        "Formatted",
        &format!(
            "{} → {} {}{}",
            s(r, "target"),
            s(r, "table").to_uppercase(),
            s(r, "fs"),
            if enc { " inside LUKS2" } else { "" }
        ),
        GOOD,
    );
    egui::Grid::new("format").num_columns(2).show(ui, |ui| {
        if let Some(p) = r["partition"].as_str() {
            kv(ui, "partition", p);
        }
        kv(ui, "size", units::bytes(u(r, "size")));
        kv(ui, "label", s(r, "label"));
        kv(ui, "took", duration(f(r, "seconds")));
    });
}

fn flash(ui: &mut Ui, r: &Value) {
    match r["verified"].as_bool() {
        Some(false) => banner(
            ui,
            "Verify FAILED",
            "The drive did not return what was written.",
            BAD,
        ),
        v => banner(
            ui,
            "Image written",
            if v == Some(true) {
                "Read-back verify passed."
            } else {
                "Verify skipped."
            },
            GOOD,
        ),
    }
    egui::Grid::new("flash").num_columns(2).show(ui, |ui| {
        kv(ui, "image", s(&r["image"], "path"));
        kv(ui, "written", units::bytes(u(r, "bytes")));
        kv(
            ui,
            "write speed",
            format!(
                "{} in {}",
                rate(&r["write"]),
                duration(f(&r["write"], "seconds"))
            ),
        );
        kv(ui, "sha256", s(r, "sha256"));
    });
    curve_plot(
        ui,
        "flash_curve",
        &[("write", &r["write"]), ("read", &r["read"])],
    );
}

fn backup(ui: &mut Ui, r: &Value) {
    banner(ui, "Backup complete", s(r, "output"), GOOD);
    egui::Grid::new("backup").num_columns(2).show(ui, |ui| {
        kv(
            ui,
            "size",
            format!(
                "{} (stored {})",
                units::bytes(u(r, "bytes")),
                units::bytes(u(r, "stored"))
            ),
        );
        kv(ui, "sha256", s(r, "sha256"));
        kv(ui, "read speed", rate(&r["read"]));
    });
}

fn wipe(ui: &mut Ui, r: &Value) {
    match r["verified"].as_bool() {
        Some(false) => banner(
            ui,
            "Data remains",
            "Verification found non-wiped data.",
            BAD,
        ),
        v => banner(
            ui,
            "Wiped",
            if v == Some(true) {
                "Verified clean."
            } else {
                "Flash wear-levelling can keep hidden copies; for secrets, encrypt from day one."
            },
            GOOD,
        ),
    }
    egui::Grid::new("wipe").num_columns(2).show(ui, |ui| {
        kv(ui, "mode", wipe_mode(r));
        for (i, p) in r["passes"].as_array().into_iter().flatten().enumerate() {
            kv(
                ui,
                &format!("pass {}", i + 1),
                format!("{} in {}", rate(p), duration(f(p, "seconds"))),
            );
        }
    });
}

fn hash(ui: &mut Ui, r: &Value) {
    match r["matches"].as_bool() {
        Some(true) => banner(ui, "Hash matches", "The expected SHA-256 was found.", GOOD),
        Some(false) => banner(
            ui,
            "Hash MISMATCH",
            "The data differs from the expected SHA-256.",
            BAD,
        ),
        None => banner(
            ui,
            "SHA-256",
            &format!("of the first {}", units::bytes(u(r, "bytes"))),
            INFO,
        ),
    }
    egui::Grid::new("hash").num_columns(2).show(ui, |ui| {
        kv(ui, "target", s(r, "target"));
        kv(ui, "hashed", units::bytes(u(r, "bytes")));
        ui.label(RichText::new("sha256").weak());
        let mut h = s(r, "sha256").to_string();
        ui.add(
            egui::TextEdit::singleline(&mut h)
                .font(egui::TextStyle::Monospace)
                .desired_width(520.0),
        );
        ui.end_row();
        kv(
            ui,
            "read speed",
            format!(
                "{} in {}",
                rate(&r["read"]),
                duration(f(&r["read"], "seconds"))
            ),
        );
    });
}

/// Headline + colour for an endurance `wear` value.
pub fn wear(w: &str) -> (&'static str, &'static str, Color32) {
    match w {
        "stable" => ("Stable", "No errors; write speed holds steady.", GOOD),
        "slowing" => (
            "Slowing",
            "No errors, but write speed dropped noticeably between cycles.",
            WARN,
        ),
        "degrading" => (
            "Degrading",
            "Bad sectors grow from cycle to cycle: the flash is wearing out.",
            BAD,
        ),
        "damaged" => ("Damaged", "Bad sectors are present (but not growing).", BAD),
        "fake" => (
            "Fake capacity",
            "The drive is not as big as it claims; endurance is meaningless.",
            BAD,
        ),
        _ => ("Endurance", "", INFO),
    }
}

fn endurance(ui: &mut Ui, r: &Value) {
    let (head, detail, color) = wear(s(r, "wear"));
    banner(ui, head, detail, color);
    let cycles = r["cycles"].as_array().cloned().unwrap_or_default();
    egui::Grid::new("endurance_sum")
        .num_columns(2)
        .show(ui, |ui| {
            kv(
                ui,
                "cycles",
                format!("{} of {}", cycles.len(), u(r, "cycles_requested")),
            );
            kv(ui, "data written", units::bytes(u(r, "bytes_written")));
            kv(
                ui,
                "write speed trend",
                format!("{:+.0}% first → last cycle", f(r, "write_trend_pct")),
            );
            kv(ui, "time", duration(f(r, "seconds")));
            if r["stopped_early"].as_bool() == Some(true) {
                kv(ui, "stopped early", RichText::new("yes").color(WARN));
            }
        });
    ui.add_space(6.0);
    egui::Grid::new("endurance_cycles")
        .num_columns(8)
        .striped(true)
        .spacing(vec2(14.0, 4.0))
        .show(ui, |ui| {
            for h in [
                "cycle",
                "write avg",
                "write min",
                "read",
                "bad",
                "new bad",
                "verdict",
                "time",
            ] {
                ui.label(RichText::new(h).weak());
            }
            ui.end_row();
            for c in &cycles {
                ui.label(RichText::new(u(c, "n").to_string()).strong());
                ui.label(units::rate(f(c, "write_bps")));
                ui.label(units::rate(f(c, "write_min_bps")));
                ui.label(units::rate(f(c, "read_bps")));
                let bad = u(c, "bad_bytes");
                ui.label(if bad > 0 {
                    RichText::new(units::bytes(bad)).color(BAD)
                } else {
                    RichText::new("0")
                });
                let new = u(c, "new_bad_bytes");
                ui.label(if new > 0 {
                    RichText::new(units::bytes(new)).color(BAD)
                } else {
                    RichText::new("0")
                });
                ui.label(s(&c["verdict"], "verdict"));
                ui.label(duration(f(c, "seconds")));
                ui.end_row();
            }
        });
    // Speed per cycle: a flat line is healthy, a falling one is wear.
    if cycles.len() > 1 {
        let line = |k: &str| -> Vec<[f64; 2]> {
            cycles
                .iter()
                .map(|c| [u(c, "n") as f64, f(c, k) / 1e6])
                .collect()
        };
        ui.add_space(6.0);
        egui_plot::Plot::new("endurance_plot")
            .height(180.0)
            .include_y(0.0)
            .x_axis_label("cycle")
            .y_axis_label("MB/s")
            .legend(egui_plot::Legend::default())
            .allow_scroll(false)
            .show(ui, |p| {
                p.line(egui_plot::Line::new("write avg", line("write_bps")));
                p.line(egui_plot::Line::new("write min", line("write_min_bps")));
                p.line(egui_plot::Line::new("read", line("read_bps")));
            });
    }
}

fn recover(ui: &mut Ui, r: &Value) {
    let n = u(r, "rewritten");
    banner(
        ui,
        "Recovery complete",
        &if n == 0 {
            "Every saved block was already in place.".to_string()
        } else {
            format!("{n} block(s) were rewritten with their original data.")
        },
        GOOD,
    );
    egui::Grid::new("recover").num_columns(2).show(ui, |ui| {
        kv(ui, "recovery file", s(r, "file"));
        kv(ui, "device", s(r, "device"));
    });
}

/// Plot one or more Throughput curves (position GB → MB/s).
fn curve_plot(ui: &mut Ui, id: &str, series: &[(&str, &Value)]) {
    let lines: Vec<(String, Vec<[f64; 2]>)> = series
        .iter()
        .filter_map(|(name, t)| {
            let pts: Vec<[f64; 2]> = t["curve"]
                .as_array()?
                .iter()
                .filter_map(|p| Some([p[0].as_f64()? / 1e9, p[1].as_f64()? / 1e6]))
                .collect();
            (pts.len() > 1).then(|| (name.to_string(), pts))
        })
        .collect();
    if lines.is_empty() {
        return;
    }
    ui.add_space(6.0);
    egui_plot::Plot::new(id)
        .height(180.0)
        .include_y(0.0)
        .x_axis_label("position (GB)")
        .y_axis_label("MB/s")
        .legend(egui_plot::Legend::default())
        .allow_scroll(false)
        .show(ui, |p| {
            for (name, pts) in lines {
                p.line(egui_plot::Line::new(name, pts));
            }
        });
}
