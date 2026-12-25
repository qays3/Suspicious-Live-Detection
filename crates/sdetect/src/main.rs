#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod crashlog;
mod data;
mod livemap;
mod runner;
mod sigview;
mod theme;
mod util;

use clap::Parser;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "sdetect",
    version,
    about = "Suspicious Detection: live workstation review, process map, findings and coverage"
)]
struct Cli {
    #[arg(help = "Optional path to an existing case.db to open instead of the setup screen")]
    path: Option<PathBuf>,
    #[arg(
        long,
        default_value = "alerts",
        help = "Tab to open: alerts, live, map, tree, signatures, processes, events, coverage, artifacts, about"
    )]
    tab: String,
}

fn main() -> eframe::Result<()> {
    crashlog::install();
    let cli = Cli::parse();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1500.0, 940.0])
            .with_min_inner_size([980.0, 640.0])
            .with_title("Suspicious Detection"),
        ..Default::default()
    };
    eframe::run_native(
        "Suspicious Detection",
        options,
        Box::new(move |_cc| {
            let tab = app::Tab::from_name(&cli.tab).unwrap_or(app::Tab::Alerts);
            let app = match cli.path.clone() {
                Some(p) => app::App::with_case(p, tab),
                None => {
                    let mut a = app::App::new();
                    match tab {
                        app::Tab::Signatures => a.mode = app::Mode::Signatures,
                        app::Tab::Live => {
                            a.live.start();
                            a.mode = app::Mode::Live;
                        }
                        _ => {}
                    }
                    a
                }
            };
            Ok(Box::new(app))
        }),
    )
}
