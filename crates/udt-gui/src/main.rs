//! udt-gui: desktop front-end for udt.
//!
//! Runs unprivileged: drive discovery uses udt-core directly, and anything
//! that touches a raw device runs the `udt` CLI as a child (via pkexec when
//! needed), reading its `--progress-json` stream for live progress.

mod app;
mod report;
mod runner;

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("udt — USB Drive Tester")
            .with_app_id("udt-gui")
            .with_inner_size([1100.0, 760.0])
            .with_min_inner_size([760.0, 480.0]),
        ..Default::default()
    };
    eframe::run_native(
        "udt-gui",
        options,
        Box::new(|cc| Ok(Box::new(app::App::new(cc)))),
    )
}
