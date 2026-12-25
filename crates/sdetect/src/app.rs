use crate::data::CaseData;
use crate::livemap::LiveMap;
use crate::runner::{self, Finished, Msg, RunConfig, Running};
use crate::theme;
use crate::util::{ellipsize, human_bytes};
use sdcore::model::Severity;
use sdcore::timeconv::{fmt_ms, fmt_ms_local, fmt_ms_local_short, fmt_ms_short, local_input_offset, now_ms, now_local_input, parse_time_local};
use sdcore::window::ProcessView;
use egui::{RichText, ScrollArea};
use std::path::PathBuf;

#[derive(PartialEq, Eq, Clone, Copy)]
pub enum Tab {
    Alerts,
    Live,
    Browser,
    Signatures,
    Processes,
    Workstation,
    Coverage,
    Artifacts,
    About,
}

impl Tab {
    pub fn from_name(name: &str) -> Option<Tab> {
        match name.to_lowercase().replace([' ', '-'], "_").as_str() {
            "alerts" => Some(Tab::Alerts),
            "live" | "live_map" | "livemap" => Some(Tab::Live),
            "processes" | "process_list" | "list" => Some(Tab::Processes),
            "workstation" | "system" => Some(Tab::Workstation),
            "coverage" => Some(Tab::Coverage),
            "artifacts" => Some(Tab::Artifacts),
            "browser" | "browsers" | "urls" | "links" => Some(Tab::Browser),
            "signatures" | "sigs" => Some(Tab::Signatures),
            "about" | "reading" => Some(Tab::About),
            _ => None,
        }
    }
}

#[derive(PartialEq, Eq, Clone, Copy)]
pub enum Mode {
    Setup,
    Signatures,
    Running,
    Results,
    Live,
}

pub struct App {
    pub mode: Mode,
    pub cfg: RunConfig,
    pub running: Option<Running>,
    pub log: Vec<String>,
    pub error: Option<String>,
    pub finished: Option<Finished>,
    pub data: Option<CaseData>,
    pub open_existing: String,
    pub elevated: bool,
    pub host_name: String,
    pub tab: Tab,
    pub filter: String,
    pub scope: String,
    pub only_window: bool,
    pub browser_findings_only: bool,
    pub browser_inside: bool,
    pub browser_untimed: bool,
    pub browser_outside: bool,
    pub browser_grouped: bool,
    pub only_alerts: bool,
    pub min_score: i64,
    pub event_category: String,
    pub live: LiveMap,
    pub sigs: crate::sigview::SigView,
    pub cases: Vec<runner::CaseEntry>,
    pub cases_scanned: bool,
}

impl App {
    pub fn new() -> App {
        App {
            mode: Mode::Setup,
            cfg: RunConfig::default(),
            running: None,
            log: Vec::new(),
            error: None,
            finished: None,
            data: None,
            open_existing: String::new(),
            elevated: sdcore::workstation::is_elevated(),
            host_name: sdcore::workstation::hostname(),
            tab: Tab::Alerts,
            filter: String::new(),
            scope: String::new(),
            only_window: true,
            browser_findings_only: true,
            browser_inside: true,
            browser_untimed: true,
            browser_outside: false,
            browser_grouped: true,
            only_alerts: false,
            min_score: 15,
            event_category: String::new(),
            live: LiveMap::default(),
            sigs: crate::sigview::SigView::default(),
            cases: Vec::new(),
            cases_scanned: false,
        }
    }

    pub fn with_case(path: PathBuf, tab: Tab) -> App {
        let mut app = App::new();
        app.open_existing = path.display().to_string();
        app.tab = tab;
        if path.exists() {
            app.load_case(&path);
        }
        app
    }

    fn load_case(&mut self, path: &std::path::Path) {
        match CaseData::load(path) {
            Ok(d) => {
                self.data = Some(d);
                self.error = None;
                self.mode = Mode::Results;
            }
            Err(e) => {
                self.error = Some(format!("could not open {}: {e}", path.display()));
            }
        }
    }

    fn visible_processes<'a>(&self, d: &'a CaseData) -> Vec<&'a ProcessView> {
        let f = self.filter.to_lowercase();
        d.processes
            .iter()
            .filter(|p| {
                if self.only_window && !p.relation.counts_in_window() {
                    return false;
                }
                if !self.scope.is_empty() && p.scope != self.scope {
                    return false;
                }
                if self.only_alerts && d.alert_score_for(&p.image) < self.min_score {
                    return false;
                }
                if f.is_empty() {
                    return true;
                }
                p.image.to_lowercase().contains(&f)
                    || p.name.to_lowercase().contains(&f)
                    || p.sources.iter().any(|s| s.to_lowercase().contains(&f))
                    || p.cmdlines.iter().any(|c| c.to_lowercase().contains(&f))
            })
            .collect()
    }

    fn pump(&mut self) {
        let mut done: Option<Result<Finished, String>> = None;
        if let Some(r) = &self.running {
            while let Ok(msg) = r.rx.try_recv() {
                match msg {
                    Msg::Line(l) => self.log.push(l),
                    Msg::Done(res) => done = Some(res),
                }
            }
        }
        if let Some(res) = done {
            self.running = None;
            match res {
                Ok(f) => {
                    let db = f.layout.db_path();
                    self.finished = Some(f);
                    self.load_case(&db);
                    if self.error.is_some() {
                        self.mode = Mode::Running;
                    }
                }
                Err(e) => {
                    self.error = Some(e);
                    self.mode = Mode::Running;
                }
            }
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui_root: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui_root.ctx().clone();
        theme::apply(&ctx);
        self.pump();
        if self.running.is_some() {
            ctx.request_repaint_after(std::time::Duration::from_millis(200));
        }

        egui::Panel::top("brand").show(ui_root, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("SUSPICIOUS DETECTION")
                        .color(theme::PRIMARY)
                        .strong()
                        .size(19.0),
                );
                ui.label(
                    RichText::new("live workstation review")
                        .color(theme::DIM)
                        .size(13.0),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.hyperlink_to(
                        RichText::new(format!("developed by {}", theme::CREDIT_NAME))
                            .color(theme::SECONDARY)
                            .size(12.0),
                        theme::CREDIT_URL,
                    );
                });
            });
            ui.add_space(2.0);
        });

        match self.mode {
            Mode::Setup => self.ui_setup(ui_root),
            Mode::Live => self.ui_live_standalone(ui_root),
            Mode::Signatures => self.ui_signatures_standalone(ui_root),
            Mode::Running => self.ui_running(ui_root),
            Mode::Results => self.ui_results(ui_root),
        }
    }
}

impl App {
    fn ui_setup(&mut self, ui_root: &mut egui::Ui) {
        egui::Panel::right("setup_side")
            .resizable(true)
            .default_size(420.0)
            .min_size(320.0)
            .max_size(620.0)
            .show(ui_root, |ui| {
                ui.add_space(6.0);
                self.ui_setup_side(ui);
            });
        egui::CentralPanel::default().show(ui_root, |ui| {
            ScrollArea::vertical().id_salt("setup_main").show(ui, |ui| {
                ui.add_space(6.0);
                if !self.elevated {
                    theme::card(theme::CRITICAL.linear_multiply(0.12), theme::CRITICAL).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.label(
                            RichText::new("NOT RUNNING AS ADMINISTRATOR")
                                .color(theme::CRITICAL)
                                .strong(),
                        );
                        ui.add(egui::Label::new(
                            RichText::new("Start it again with administrator or root rights. Without them the registry hives, prefetch, the event logs and other users' profiles cannot be read and the result will be nearly empty.")
                                .color(theme::TEXT),
                        ).wrap());
                    });
                    ui.add_space(8.0);
                }

                theme::card(theme::PANEL, theme::LINE).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(RichText::new("Target").color(theme::SECONDARY).strong().size(15.0));
                    ui.add_space(4.0);
                    egui::Grid::new("target").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
                        ui.label(RichText::new("Workstation").color(theme::MUTED));
                        ui.label(RichText::new(&self.host_name).monospace().color(theme::TEXT));
                        ui.end_row();
                        ui.label(RichText::new("Results go to").color(theme::MUTED));
                        let host_folder = self
                            .cfg
                            .base_dir
                            .join("case")
                            .join(sdcore::casepath::sanitize_name(&self.host_name));
                        ui.label(
                            RichText::new(format!(
                                "{}{}<date and time>{}findings",
                                host_folder.display(),
                                std::path::MAIN_SEPARATOR,
                                std::path::MAIN_SEPARATOR
                            ))
                                .monospace()
                                .size(11.5)
                                .color(theme::ACCENT),
                        );
                        ui.end_row();
                        ui.label(RichText::new("Local time now").color(theme::MUTED));
                        ui.label(RichText::new(fmt_ms_local(now_ms())).monospace().color(theme::TEXT));
                        ui.end_row();
                    });
                });

                ui.add_space(8.0);
                theme::card(theme::PANEL, theme::LINE).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(RichText::new("Case").color(theme::SECONDARY).strong().size(15.0));
                    ui.add_space(4.0);
                    egui::Grid::new("case").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
                        ui.label(RichText::new("Case name").color(theme::MUTED));
                        ui.add_sized([380.0, 24.0], egui::TextEdit::singleline(&mut self.cfg.case_id).hint_text("exam-2026-12-21-lab-3"));
                        ui.end_row();
                        ui.label(RichText::new("Operator").color(theme::MUTED));
                        ui.add_sized([380.0, 24.0], egui::TextEdit::singleline(&mut self.cfg.operator).hint_text("your name"));
                        ui.end_row();
                        ui.label(RichText::new("Notes").color(theme::MUTED));
                        ui.add_sized([380.0, 46.0], egui::TextEdit::multiline(&mut self.cfg.notes));
                        ui.end_row();
                    });
                });

                ui.add_space(8.0);
                theme::card(theme::PANEL, theme::PRIMARY.linear_multiply(0.4)).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(RichText::new("Exam window").color(theme::SECONDARY).strong().size(15.0));
                    ui.label(
                        RichText::new("Local time. Everything that touches this window is marked in the report.")
                            .color(theme::DIM)
                            .size(12.0),
                    );
                    ui.add_space(4.0);
                    egui::Grid::new("window").num_columns(3).spacing([12.0, 6.0]).min_col_width(80.0).show(ui, |ui| {
                        ui.label(RichText::new("Start").color(theme::MUTED));
                        ui.add_sized([230.0, 24.0], egui::TextEdit::singleline(&mut self.cfg.from).hint_text("2026-12-21 09:00"));
                        match parse_time_local(&self.cfg.from) {
                            Ok(v) if !self.cfg.from.trim().is_empty() => {
                                ui.label(RichText::new(format!("= {}", fmt_ms(v))).color(theme::DIM).size(11.0));
                            }
                            _ if self.cfg.from.trim().is_empty() => {
                                ui.label(RichText::new("open ended").color(theme::DIM).size(11.0));
                            }
                            _ => {
                                ui.label(RichText::new("not a valid time").color(theme::CRITICAL).size(11.0));
                            }
                        }
                        ui.end_row();
                        ui.label(RichText::new("End").color(theme::MUTED));
                        ui.add_sized([230.0, 24.0], egui::TextEdit::singleline(&mut self.cfg.to).hint_text("2026-12-21 12:00"));
                        match parse_time_local(&self.cfg.to) {
                            Ok(v) if !self.cfg.to.trim().is_empty() => {
                                ui.label(RichText::new(format!("= {}", fmt_ms(v))).color(theme::DIM).size(11.0));
                            }
                            _ if self.cfg.to.trim().is_empty() => {
                                ui.label(RichText::new("open ended").color(theme::DIM).size(11.0));
                            }
                            _ => {
                                ui.label(RichText::new("not a valid time").color(theme::CRITICAL).size(11.0));
                            }
                        }
                        ui.end_row();
                    });
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("quick set").color(theme::MUTED).size(12.0));
                        for (label, minutes) in [
                            ("last 30 minutes", 30i64),
                            ("last hour", 60),
                            ("last 2 hours", 120),
                            ("last 3 hours", 180),
                            ("last 6 hours", 360),
                            ("today", -1),
                        ] {
                            if ui.button(label).clicked() {
                                if minutes < 0 {
                                    self.cfg.from = format!("{} 00:00", &now_local_input()[..10]);
                                } else {
                                    self.cfg.from = local_input_offset(-minutes);
                                }
                                self.cfg.to = now_local_input();
                            }
                        }
                        if ui.button("clear").clicked() {
                            self.cfg.from.clear();
                            self.cfg.to.clear();
                        }
                    });
                });

                ui.add_space(8.0);
                theme::card(theme::PANEL, theme::LINE).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(RichText::new("What to collect").color(theme::SECONDARY).strong().size(15.0));
                    ui.add_space(4.0);
                    ui.checkbox(&mut self.cfg.copy_raw, "keep a hashed copy of every artifact read");
                    ui.checkbox(&mut self.cfg.deep, "deep scan: every event log and a wider file walk, slower");
                    ui.add_space(6.0);
                    egui::CollapsingHeader::new(RichText::new("advanced").color(theme::MUTED)).show(ui, |ui| {
                        egui::Grid::new("adv").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
                            ui.label(RichText::new("Baseline file").color(theme::MUTED));
                            ui.add_sized([440.0, 24.0], egui::TextEdit::singleline(&mut self.cfg.baseline).hint_text("optional, recorded on a clean image"));
                            ui.end_row();
                            ui.label(RichText::new("Signature file").color(theme::MUTED));
                            ui.add_sized([440.0, 24.0], egui::TextEdit::singleline(&mut self.cfg.signatures).hint_text("optional, overrides the built in signatures"));
                            ui.end_row();
                            ui.label(RichText::new("Lowest score to report").color(theme::MUTED));
                            ui.add(egui::DragValue::new(&mut self.cfg.min_score).range(0..=100));
                            ui.end_row();
                            ui.label(RichText::new("Skip vm disks above").color(theme::MUTED));
                            ui.add(egui::DragValue::new(&mut self.cfg.max_vm_disk_gib).range(1..=4096).suffix(" GiB"));
                            ui.end_row();
                        });
                        ui.checkbox(&mut self.cfg.only_new, "report only what is absent from the baseline");
                    ui.checkbox(
                        &mut self.cfg.vms_touching_window_only,
                        "skip virtual machines that were switched off before the window",
                    );
                    });
                });

                ui.add_space(10.0);
                theme::card(theme::PANEL, theme::PRIMARY).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("Artifacts to scan")
                                .color(theme::SECONDARY)
                                .strong()
                                .size(15.0),
                        );
                        let on = self.cfg.sources.chosen().len();
                        ui.label(
                            RichText::new(format!("{on} of 13 selected"))
                                .color(if on == 0 { theme::CRITICAL } else { theme::ACCENT }),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button("None").clicked() {
                                self.cfg.sources = sdcore::collect::Sources::none();
                            }
                            if ui.button("All").clicked() {
                                self.cfg.sources = sdcore::collect::Sources::all();
                            }
                        });
                    });
                    ui.label(
                        RichText::new("only the ticked sources are read. Everything else is skipped and noted in coverage.")
                            .color(theme::DIM)
                            .size(11.5),
                    );
                    ui.add_space(4.0);
                    let s = &mut self.cfg.sources;
                    ui.columns(3, |c| {
                        c[0].checkbox(&mut s.live, "live processes and sockets");
                        c[0].checkbox(&mut s.browser, "browsers");
                        c[0].checkbox(&mut s.registry, "registry hives");
                        c[0].checkbox(&mut s.amcache, "amcache");
                        c[0].checkbox(&mut s.prefetch, "prefetch");
                        c[1].checkbox(&mut s.event_logs, "event logs");
                        c[1].checkbox(&mut s.srum, "srum");
                        c[1].checkbox(&mut s.tasks, "scheduled tasks");
                        c[1].checkbox(&mut s.users, "user profiles");
                        c[1].checkbox(&mut s.recycle, "recycle bin");
                        c[2].checkbox(&mut s.filesystem, "file walk");
                        c[2].checkbox(&mut s.raw_volume, "raw volume: mft and usn journal");
                        c[2].checkbox(&mut s.vms, "virtual machines");
                    });
                });

                ui.add_space(10.0);
                theme::card(theme::PANEL, theme::SECONDARY).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("Speed").color(theme::SECONDARY).strong());
                        let fast = egui::Button::new(RichText::new("Fast").color(theme::TEXT).strong())
                            .fill(theme::PANEL_ALT)
                            .stroke(egui::Stroke::new(1.0, theme::PRIMARY));
                        if ui.add_sized([96.0, 26.0], fast).clicked() {
                            self.cfg.copy_raw = false;
                            self.cfg.deep = false;

                            self.cfg.vms_touching_window_only = true;
                            let mut s = sdcore::collect::Sources::all();
                            s.vms = false;
                            s.srum = false;
                            s.raw_volume = false;
                            s.filesystem = false;
                            self.cfg.sources = s;
                        }
                        let balanced = egui::Button::new(RichText::new("Balanced").color(theme::TEXT))
                            .fill(theme::PANEL_ALT)
                            .stroke(egui::Stroke::new(1.0, theme::LINE));
                        if ui.add_sized([110.0, 26.0], balanced).clicked() {
                            self.cfg.copy_raw = false;
                            self.cfg.deep = false;

                            self.cfg.vms_touching_window_only = true;
                            self.cfg.sources = sdcore::collect::Sources::all();
                        }
                        let full = egui::Button::new(RichText::new("Everything").color(theme::TEXT))
                            .fill(theme::PANEL_ALT)
                            .stroke(egui::Stroke::new(1.0, theme::LINE));
                        if ui.add_sized([120.0, 26.0], full).clicked() {
                            self.cfg.copy_raw = true;
                            self.cfg.deep = true;

                            self.cfg.vms_touching_window_only = false;
                            self.cfg.sources = sdcore::collect::Sources::all();
                        }
                    });
                    ui.add(egui::Label::new(
                        RichText::new("Fast reads the host only and keeps no artifact copies. Balanced adds virtual machines that ran during the window. Everything opens every machine and copies every artifact, which is the slowest.")
                            .color(theme::DIM)
                            .size(11.5),
                    ).wrap());
                });

                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    let btn = egui::Button::new(
                        RichText::new("  Start live collection  ")
                            .size(16.0)
                            .strong()
                            .color(theme::TEXT),
                    )
                    .fill(theme::PRIMARY_DEEP)
                    .corner_radius(8.0);
                    let nothing = self.cfg.sources.chosen().is_empty();
                    if ui.add_sized([260.0, 40.0], btn).clicked() && !nothing {
                        self.log.clear();
                        self.error = None;
                        self.finished = None;
                        self.mode = Mode::Running;
                        self.running = Some(runner::start(self.cfg.clone()));
                    }
                    ui.add(egui::Label::new(
                        RichText::new(if nothing {
                            "tick at least one artifact above before starting".to_string()
                        } else {
                            format!("reads {} from this workstation, then writes the case beside this program", self.cfg.sources.chosen().join(", "))
                        })
                        .color(if nothing { theme::CRITICAL } else { theme::DIM })
                        .size(12.0),
                    ).wrap());
                });

                if let Some(e) = &self.error {
                    ui.add_space(8.0);
                    theme::card(theme::CRITICAL.linear_multiply(0.12), theme::CRITICAL).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.add(egui::Label::new(RichText::new(e).color(theme::TEXT)).wrap());
                    });
                }
                ui.add_space(12.0);
            });
        });
    }

    fn ui_setup_side(&mut self, ui: &mut egui::Ui) {
        let live_btn = egui::Button::new(
            RichText::new("Live process map")
                .size(15.0)
                .strong()
                .color(theme::TEXT),
        )
        .fill(theme::PANEL_ALT)
        .stroke(egui::Stroke::new(1.0, theme::PRIMARY))
        .corner_radius(8.0);
        if ui
            .add_sized([ui.available_width(), 40.0], live_btn)
            .clicked()
        {
            self.live.start();
            self.mode = Mode::Live;
        }
        ui.add(egui::Label::new(
            RichText::new("watch the process tree of this workstation right now, no case needed")
                .color(theme::DIM)
                .size(11.5),
        ).wrap());

        ui.add_space(8.0);
        let sig_btn = egui::Button::new(
            RichText::new(format!("Detection signatures  ({})", self.sigs.scan_total))
                .size(15.0)
                .strong()
                .color(theme::TEXT),
        )
        .fill(theme::PANEL_ALT)
        .stroke(egui::Stroke::new(1.0, theme::SECONDARY))
        .corner_radius(8.0);
        if ui
            .add_sized([ui.available_width(), 40.0], sig_btn)
            .clicked()
        {
            self.mode = Mode::Signatures;
        }
        ui.add(egui::Label::new(
            RichText::new(format!(
                "{} profiles are used for scanning. See them, add your own, upload more.",
                self.sigs.selected.len()
            ))
                .color(theme::DIM)
                .size(11.5),
        ).wrap());

        ui.add_space(12.0);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Cases already collected")
                    .color(theme::SECONDARY)
                    .strong()
                    .size(15.0),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Rescan").clicked() {
                    self.cases = runner::discover_cases(&self.cfg.base_dir);
                    self.cases_scanned = true;
                }
            });
        });
        ui.add_space(4.0);
        if !self.cases_scanned {
            self.cases = runner::discover_cases(&self.cfg.base_dir);
            self.cases_scanned = true;
        }
        if self.cases.is_empty() {
            theme::card(theme::PANEL, theme::LINE).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.add(egui::Label::new(
                    RichText::new("No case here yet. The first collection creates a case folder beside this program.")
                        .color(theme::DIM),
                ).wrap());
            });
            return;
        }

        let mut open: Option<PathBuf> = None;
        let mut reveal: Option<PathBuf> = None;
        ScrollArea::vertical()
            .id_salt("case_list")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for case in self.cases.clone() {
                    let border = if case.findings > 0 { theme::PRIMARY } else { theme::LINE };
                    theme::card(theme::PANEL, border).show(ui, |ui| {
                        ui.set_min_width(ui.available_width() - 6.0);
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(&case.workstation)
                                    .color(theme::TEXT)
                                    .strong()
                                    .size(14.0),
                            );
                            if !case.finished {
                                ui.label(RichText::new("unfinished").color(theme::HIGH).size(11.0));
                            }
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.label(
                                    RichText::new(format!("{} findings", case.findings))
                                        .color(if case.findings > 0 {
                                            theme::CRITICAL
                                        } else {
                                            theme::MUTED
                                        })
                                        .size(12.0),
                                );
                            });
                        });
                        let when = if case.started_at > 0 {
                            fmt_ms_local_short(case.started_at)
                        } else {
                            "unknown time".to_string()
                        };
                        let mut line = format!("collected {when}");
                        if !case.folder.is_empty() && case.folder != case.workstation {
                            line.push_str(&format!("  |  folder {}", case.folder));
                        }
                        if !case.case_id.is_empty() {
                            line.push_str(&format!("  |  case {}", case.case_id));
                        }
                        if !case.operator.is_empty() {
                            line.push_str(&format!("  |  {}", case.operator));
                        }
                        ui.add(egui::Label::new(
                            RichText::new(line).color(theme::DIM).size(11.0),
                        ).wrap());
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            let btn = egui::Button::new(
                                RichText::new("Open").color(theme::TEXT).strong(),
                            )
                            .fill(theme::PRIMARY_DEEP);
                            if ui.add_sized([84.0, 26.0], btn).clicked() {
                                open = Some(case.db.clone());
                            }
                            if ui.button("Folder").clicked() {
                                reveal = Some(case.root.clone());
                            }
                            if ui.button("Report").clicked() {
                                reveal = Some(case.root.join("report.html"));
                            }
                        });
                    });
                    ui.add_space(6.0);
                }
            });
        if let Some(p) = open {
            self.open_existing = p.display().to_string();
            self.load_case(&p);
        }
        if let Some(p) = reveal {
            runner::open_path(&p);
        }
    }

    fn ui_signatures_standalone(&mut self, ui_root: &mut egui::Ui) {
        egui::CentralPanel::default().show(ui_root, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.button("Back").clicked() {
                    self.mode = Mode::Setup;
                }
                ui.label(
                    RichText::new("Detection signatures")
                        .color(theme::ACCENT)
                        .strong()
                        .size(16.0),
                );
                ui.label(
                    RichText::new("everything the tool looks for, and anything you add to it")
                        .color(theme::DIM)
                        .size(12.0),
                );
            });
            ui.add_space(4.0);
            self.sigs.ui(ui);
        });
    }

    fn ui_live_standalone(&mut self, ui_root: &mut egui::Ui) {
        egui::CentralPanel::default().show(ui_root, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.button("Back").clicked() {
                    self.live.stop();
                    self.mode = Mode::Setup;
                }
                ui.label(
                    RichText::new("Live process map")
                        .color(theme::ACCENT)
                        .strong()
                        .size(16.0),
                );
                ui.label(
                    RichText::new("the process tree of this workstation, redrawn every few seconds")
                        .color(theme::DIM)
                        .size(12.0),
                );
            });
            ui.add_space(4.0);
            self.live.ui(ui);
        });
    }

    fn ui_running(&mut self, ui_root: &mut egui::Ui) {
        let started = self.running.as_ref().map(|r| r.started_at);
        egui::CentralPanel::default().show(ui_root, |ui| {
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if self.running.is_some() {
                    ui.spinner();
                    ui.label(
                        RichText::new("Collecting from this workstation")
                            .color(theme::ACCENT)
                            .strong()
                            .size(16.0),
                    );
                } else if self.error.is_some() {
                    ui.label(RichText::new("Collection failed").color(theme::CRITICAL).strong().size(16.0));
                } else {
                    ui.label(RichText::new("Finished").color(theme::OK).strong().size(16.0));
                }
                if let Some(s) = started {
                    let secs = (now_ms() - s) / 1000;
                    ui.label(RichText::new(format!("{secs} s")).color(theme::DIM).monospace());
                }
            });
            ui.add_space(6.0);

            if let Some(e) = self.error.clone() {
                theme::card(theme::CRITICAL.linear_multiply(0.12), theme::CRITICAL).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(RichText::new(e).color(theme::TEXT));
                });
                ui.add_space(6.0);
                if ui.button("Back").clicked() {
                    self.mode = Mode::Setup;
                }
            }

            let log_height = (ui.available_height() * 0.34).clamp(120.0, 280.0);
            theme::card(theme::PANEL, theme::LINE).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .stick_to_bottom(true)
                    .max_height(log_height)
                    .show(ui, |ui| {
                        for line in &self.log {
                            ui.label(RichText::new(line).monospace().size(12.0).color(theme::MUTED));
                        }
                    });
            });

            ui.add_space(6.0);
            if self.running.is_some() {
                self.live.start();
                self.live.ui(ui);
            }
        });
    }

    fn ui_results(&mut self, ui_root: &mut egui::Ui) {
        let Some(data) = self.data.take() else {
            self.mode = Mode::Setup;
            return;
        };

        egui::Panel::top("head").show(ui_root, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(format!("case {}", data.case.case_id)).color(theme::MUTED));
                ui.separator();
                ui.label(RichText::new(format!("workstation {}", data.case.host_name)).color(theme::MUTED));
                ui.separator();
                match (data.case.window_start, data.case.window_end) {
                    (Some(a), Some(b)) => {
                        ui.label(
                            RichText::new(format!(
                                "window {} to {} local",
                                fmt_ms_local_short(a),
                                fmt_ms_local_short(b)
                            ))
                            .color(theme::ACCENT),
                        );
                    }
                    _ => {
                        ui.label(RichText::new("no window set").color(theme::HIGH));
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("New collection").clicked() {
                        self.mode = Mode::Setup;
                        self.log.clear();
                    }
                    if let Some(f) = &self.finished {
                        if ui.button("Open report").clicked() {
                            runner::open_path(&f.report_html);
                        }
                        if ui.button("Open case folder").clicked() {
                            runner::open_path(f.layout.root());
                        }
                    } else {
                        let root = data.path.parent().map(|p| p.to_path_buf());
                        if let Some(root) = root {
                            if ui.button("Open report").clicked() {
                                runner::open_path(&root.join("report.html"));
                            }
                            if ui.button("Open case folder").clicked() {
                                runner::open_path(&root);
                            }
                        }
                    }
                    if ui.button("Reload").clicked() {
                        let p = data.path.clone();
                        self.data = None;
                        self.load_case(&p);
                    }
                });
            });

            let ai_hits: Vec<_> = data
                .alerts
                .iter()
                .filter(|a| (a.kind == "ai_tool" || a.kind == "ai_chat") && a.severity >= Severity::High)
                .collect();
            if !ai_hits.is_empty() {
                let worst = ai_hits.iter().map(|a| a.severity).max();
                let color = if worst == Some(Severity::Critical) {
                    theme::CRITICAL
                } else {
                    theme::HIGH
                };
                theme::card(color.linear_multiply(0.14), color).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new("AI TOOLING OR AI CHAT DETECTED")
                                .color(color)
                                .strong()
                                .size(16.0),
                        );
                        ui.label(
                            RichText::new(format!(
                                "{} findings at high or critical, {} inside the window",
                                ai_hits.len(),
                                ai_hits.iter().filter(|a| a.in_window).count()
                            ))
                            .color(theme::TEXT),
                        );
                    });
                    for a in ai_hits.iter().take(6) {
                        ui.label(
                            RichText::new(format!(
                                "{}  {}  ({})",
                                a.title,
                                ellipsize(&a.subject, 90),
                                if a.in_window { "in window" } else { "outside window" }
                            ))
                            .color(theme::TEXT)
                            .monospace()
                            .size(12.0),
                        );
                    }
                });
            }
            if data
                .alerts
                .iter()
                .any(|a| a.kind == "anti_forensics" && a.severity >= Severity::High)
            {
                ui.colored_label(
                    theme::CRITICAL,
                    RichText::new("Anti forensics findings are present. Read the coverage tab before treating an empty result as clean.").strong(),
                );
            }

            ui.horizontal_wrapped(|ui| {
                for (t, name) in [
                    (Tab::Alerts, "Alerts"),
                    (Tab::Live, "Live map"),
                    (Tab::Processes, "Process list"),
                    (Tab::Browser, "Browser"),
                    (Tab::Workstation, "Workstation"),
                    (Tab::Coverage, "Coverage"),
                    (Tab::Artifacts, "Artifacts"),
                    (Tab::Signatures, "Signatures"),
                    (Tab::About, "Reading this"),
                ] {
                    if ui.selectable_label(self.tab == t, name).clicked() {
                        self.tab = t;
                    }
                }
            });
            ui.add_space(4.0);
        });

        if !matches!(self.tab, Tab::Live | Tab::Workstation | Tab::About | Tab::Signatures | Tab::Browser) {
        egui::Panel::top("filters").show(ui_root, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Filter").color(theme::MUTED));
                ui.add(egui::TextEdit::singleline(&mut self.filter).desired_width(240.0));
                ui.label(RichText::new("Scope").color(theme::MUTED));
                egui::ComboBox::from_id_salt("scope")
                    .selected_text(if self.scope.is_empty() { "all".to_string() } else { self.scope.clone() })
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.scope, String::new(), "all");
                        for s in data.scope_ids() {
                            ui.selectable_value(&mut self.scope, s.clone(), s);
                        }
                    });
                ui.checkbox(&mut self.only_window, "only inside the window");
                ui.checkbox(&mut self.only_alerts, "only with a finding");
                ui.label(RichText::new("min score").color(theme::MUTED));
                ui.add(egui::DragValue::new(&mut self.min_score).range(0..=100));
            });
        });
        }

        egui::Panel::bottom("credit").show(ui_root, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "{} programs  |  {} events  |  {} findings  |  {} artifacts",
                        data.processes.len(),
                        data.events.len(),
                        data.alerts.len(),
                        data.artifacts.len()
                    ))
                    .color(theme::DIM)
                    .size(11.5),
                );
            });
        });

        egui::CentralPanel::default().show(ui_root, |ui| match self.tab {
            Tab::Alerts => self.ui_alerts(ui, &data),
            Tab::Live => {
                self.live.start();
                self.live.ui(ui)
            }
            Tab::Processes => self.ui_processes(ui, &data),
            Tab::Workstation => self.ui_workstation(ui, &data),
            Tab::Coverage => self.ui_coverage(ui, &data),
            Tab::Artifacts => self.ui_artifacts(ui, &data),
            Tab::Browser => self.ui_browser(ui, &data),
            Tab::Signatures => self.sigs.ui(ui),
            Tab::About => self.ui_about(ui, &data),
        });

        if self.data.is_none() {
            self.data = Some(data);
        }
    }

    fn ui_alerts(&mut self, ui: &mut egui::Ui, d: &CaseData) {
        let f = self.filter.to_lowercase();
        let list: Vec<_> = d
            .alerts
            .iter()
            .filter(|a| a.score >= self.min_score)
            .filter(|a| self.scope.is_empty() || a.scope == self.scope)
            .filter(|a| !self.only_window || a.in_window)
            .filter(|a| {
                f.is_empty()
                    || a.title.to_lowercase().contains(&f)
                    || a.subject.to_lowercase().contains(&f)
                    || a.kind.to_lowercase().contains(&f)
            })
            .collect();
        ui.label(
            RichText::new(format!("{} findings shown of {} recorded", list.len(), d.alerts.len()))
                .color(theme::MUTED),
        );
        ScrollArea::vertical().show(ui, |ui| {
            for a in list {
                let color = theme::severity_color(a.severity);
                theme::card(theme::PANEL, color.linear_multiply(0.55)).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(a.severity.as_str().to_uppercase()).color(color).strong());
                        ui.label(RichText::new(format!("score {}", a.score)).color(theme::DIM));
                        ui.label(RichText::new(&a.kind).color(theme::PRIMARY));
                        if a.in_window {
                            ui.label(RichText::new("in window").color(theme::OK));
                        }
                        if a.new_vs_baseline {
                            ui.label(RichText::new("new against the baseline").color(theme::HIGH));
                        }
                        ui.label(RichText::new(&a.scope).color(theme::DIM));
                    });
                    ui.label(RichText::new(&a.title).strong().color(theme::TEXT));
                    ui.label(RichText::new(&a.subject).monospace().color(theme::ACCENT).size(12.0));
                    if let Some(t) = a.first_seen {
                        ui.label(
                            RichText::new(format!("first seen {} local", fmt_ms_local(t)))
                                .color(theme::DIM)
                                .size(12.0),
                        );
                    }
                    egui::CollapsingHeader::new(
                        RichText::new(format!("evidence ({})", a.evidence.len())).color(theme::MUTED),
                    )
                    .id_salt((a.kind.clone(), a.subject.clone(), a.score))
                    .show(ui, |ui| {
                        for e in &a.evidence {
                            ui.label(RichText::new(e).monospace().size(11.0).color(theme::MUTED));
                        }
                    });
                });
                ui.add_space(4.0);
            }
        });
    }

    fn ui_processes(&mut self, ui: &mut egui::Ui, d: &CaseData) {
        let rows = self.visible_processes(d);
        ui.label(RichText::new(format!("{} programs", rows.len())).color(theme::MUTED));
        ScrollArea::both().show(ui, |ui| {
            egui::Grid::new("procs").striped(true).min_col_width(60.0).show(ui, |ui| {
                for h in [
                    "score", "program", "relation", "evidence", "conf", "first start", "last end",
                    "running", "pids", "users", "sources", "scope",
                ] {
                    ui.label(RichText::new(h).strong().color(theme::SECONDARY));
                }
                ui.end_row();
                for p in rows {
                    let score = d.alert_score_for(&p.image);
                    ui.label(
                        RichText::new(if score > 0 { score.to_string() } else { "-".into() })
                            .color(theme::score_color(score)),
                    );
                    ui.label(RichText::new(ellipsize(&p.image, 64)).monospace().size(11.0))
                        .on_hover_text(&p.image);
                    ui.label(RichText::new(p.relation.as_str()).color(theme::MUTED));
                    ui.label(RichText::new(p.best_evidence.as_str()).color(theme::MUTED));
                    ui.label(p.confidence.to_string());
                    ui.label(p.first_start.map(fmt_ms_short).unwrap_or_default());
                    ui.label(p.last_end.map(fmt_ms_short).unwrap_or_default());
                    ui.label(if p.running_now { "yes" } else { "" });
                    ui.label(p.pids.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(","));
                    ui.label(ellipsize(&p.users.join(","), 24));
                    ui.label(ellipsize(&p.sources.join(", "), 40))
                        .on_hover_text(p.sources.join(", "));
                    ui.label(&p.scope);
                    ui.end_row();
                }
            });
        });
    }

    fn ui_browser(&mut self, ui: &mut egui::Ui, d: &CaseData) {
        #[derive(PartialEq, Clone, Copy)]
        enum When {
            Inside,
            NoTime,
            Outside,
        }

        let rows: Vec<(&crate::data::EventRow, bool, When)> = d
            .events
            .iter()
            .filter(|e| {
                matches!(
                    e.category.as_str(),
                    "ai_site_visit" | "web_visit" | "download" | "search_term"
                )
            })
            .map(|e| {
                let finding = e.category == "ai_site_visit";
                let when = match (e.ts, d.case.window_start, d.case.window_end) {
                    (None, _, _) => When::NoTime,
                    (Some(t), Some(a), Some(b)) => {
                        if t >= a && t <= b {
                            When::Inside
                        } else {
                            When::Outside
                        }
                    }
                    (Some(_), _, _) => When::Inside,
                };
                (e, finding, when)
            })
            .collect();

        if rows.is_empty() {
            theme::card(theme::PANEL, theme::LINE).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(
                    RichText::new("No browser record was read on this workstation.")
                        .color(theme::TEXT)
                        .strong(),
                );
                ui.add(egui::Label::new(RichText::new(
                    "Tick browsers under artifacts to scan, then collect again. The Coverage tab lists every browser path that was read and every one that was absent.",
                ).color(theme::MUTED)).wrap());
            });
            return;
        }

        let count = |f: bool, w: When| {
            rows.iter()
                .filter(|(_, fi, wi)| *fi == f && *wi == w)
                .count()
        };
        let hits_in = count(true, When::Inside);
        let hits_no = count(true, When::NoTime);
        let hits_out = count(true, When::Outside);
        let plain_in = count(false, When::Inside);
        let plain_no = count(false, When::NoTime);
        let plain_out = count(false, When::Outside);

        let banner_border = if hits_in + hits_no > 0 {
            theme::CRITICAL
        } else {
            theme::OK
        };
        theme::card(banner_border.linear_multiply(0.12), banner_border).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.vertical(|ui| {
                if hits_in > 0 {
                    ui.label(
                        RichText::new(format!("{hits_in} visits to an ai service inside the window"))
                            .color(theme::CRITICAL)
                            .strong()
                            .size(16.0),
                    );
                } else if hits_no > 0 {
                    ui.label(
                        RichText::new(format!(
                            "{hits_no} ai service urls with no timestamp, carved from open browser sessions"
                        ))
                        .color(theme::CRITICAL)
                        .strong()
                        .size(16.0),
                    );
                    ui.add(egui::Label::new(RichText::new(
                        "These come from session and leveldb files, which keep the url but no visit time. A tab open before the window and still open at the end lands here, so read these as present during the window unless something says otherwise.",
                    ).color(theme::TEXT).size(11.5)).wrap());
                } else {
                    ui.label(
                        RichText::new("No ai service visit inside the window")
                            .color(theme::OK)
                            .strong()
                            .size(16.0),
                    );
                }
                if hits_out > 0 {
                    ui.label(
                        RichText::new(format!(
                            "{hits_out} more ai visits fall outside the window and are hidden"
                        ))
                        .color(theme::MUTED)
                        .size(11.5),
                    );
                }
            });
        });

        ui.add_space(8.0);
        theme::card(theme::PANEL, theme::LINE).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Show").color(theme::SECONDARY).strong());
                ui.checkbox(
                    &mut self.browser_findings_only,
                    format!("findings only ({} ai)", hits_in + hits_no + hits_out),
                );
                ui.separator();
                ui.checkbox(
                    &mut self.browser_inside,
                    format!("inside the window ({})", hits_in + plain_in),
                );
                ui.checkbox(
                    &mut self.browser_untimed,
                    format!("no timestamp ({})", hits_no + plain_no),
                );
                ui.checkbox(
                    &mut self.browser_outside,
                    format!("outside the window ({})", hits_out + plain_out),
                );
                ui.separator();
                ui.label(RichText::new("Filter").color(theme::MUTED));
                let w = (ui.available_width() * 0.35).clamp(150.0, 320.0);
                ui.add_sized(
                    [w, 24.0],
                    egui::TextEdit::singleline(&mut self.filter).hint_text("url, site, profile"),
                );
            });
        });

        let f = self.filter.to_lowercase();
        let shown: Vec<&(&crate::data::EventRow, bool, When)> = rows
            .iter()
            .filter(|(_, finding, when)| {
                if self.browser_findings_only && !finding {
                    return false;
                }
                match when {
                    When::Inside => self.browser_inside,
                    When::NoTime => self.browser_untimed,
                    When::Outside => self.browser_outside,
                }
            })
            .filter(|(e, _, _)| {
                f.is_empty()
                    || e.subject.to_lowercase().contains(&f)
                    || e.source.to_lowercase().contains(&f)
                    || e.user.to_lowercase().contains(&f)
            })
            .collect();

        let mut hosts: std::collections::BTreeMap<String, (usize, bool)> =
            std::collections::BTreeMap::new();
        for (e, finding, _) in &shown {
            if e.category == "download" || e.category == "search_term" {
                continue;
            }
            let h = sdcore::win::browser::host_of(&e.subject);
            if h.is_empty() {
                continue;
            }
            let entry = hosts.entry(h).or_insert((0, false));
            entry.0 += 1;
            if *finding {
                entry.1 = true;
            }
        }
        let mut top: Vec<(&String, &(usize, bool))> = hosts.iter().collect();
        top.sort_by(|a, b| b.1 .1.cmp(&a.1 .1).then(b.1 .0.cmp(&a.1 .0)));

        ui.add_space(8.0);
        ui.horizontal_top(|ui| {
            let w = (ui.available_width() * 0.42).clamp(260.0, 460.0);
            ui.allocate_ui(egui::vec2(w, 10.0), |ui| {
                theme::card(theme::PANEL, theme::LINE).show(ui, |ui| {
                    ui.vertical(|ui| {
                        ui.set_min_width(ui.available_width());
                        ui.label(
                            RichText::new("sites in this view")
                                .color(theme::SECONDARY)
                                .strong(),
                        );
                        if top.is_empty() {
                            ui.label(RichText::new("none").color(theme::DIM).size(11.5));
                        }
                        for (host, (n, ai)) in top.iter().take(12) {
                            ui.horizontal(|ui| {
                                ui.add_sized(
                                    [200.0, 16.0],
                                    egui::Label::new(
                                        RichText::new(ellipsize(host, 30))
                                            .color(if *ai { theme::CRITICAL } else { theme::TEXT })
                                            .monospace()
                                            .size(11.0),
                                    ),
                                );
                                ui.label(
                                    RichText::new(n.to_string()).color(theme::MUTED).size(11.0),
                                );
                            });
                        }
                    });
                });
            });
            ui.add_space(8.0);
            theme::card(theme::PANEL, theme::LINE).show(ui, |ui| {
                ui.vertical(|ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        RichText::new("what the browsers held")
                            .color(theme::SECONDARY)
                            .strong(),
                    );
                    for (k, v) in [
                        ("ai visits inside the window", hits_in),
                        ("ai urls with no timestamp", hits_no),
                        ("ai visits outside the window", hits_out),
                        ("ordinary visits inside the window", plain_in),
                        ("everything read", rows.len()),
                    ] {
                        ui.horizontal(|ui| {
                            ui.add_sized(
                                [220.0, 16.0],
                                egui::Label::new(
                                    RichText::new(k).color(theme::MUTED).size(11.5),
                                ),
                            );
                            ui.label(
                                RichText::new(v.to_string())
                                    .color(if k.starts_with("ai") && v > 0 {
                                        theme::CRITICAL
                                    } else {
                                        theme::TEXT
                                    })
                                    .size(11.5),
                            );
                        });
                    }
                });
            });
        });

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("{} records shown", shown.len()))
                    .color(theme::DIM)
                    .size(11.5),
            );
            ui.separator();
            ui.checkbox(&mut self.browser_grouped, "group by site");
        });
        ui.add_space(2.0);

        if !self.browser_grouped {
            ScrollArea::vertical()
                .id_salt("browser_rows")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    egui::Grid::new("browser_grid")
                        .num_columns(5)
                        .striped(true)
                        .spacing([16.0, 5.0])
                        .min_col_width(70.0)
                        .show(ui, |ui| {
                            for (e, finding, when) in shown.iter().take(4000) {
                                browser_row(ui, e, *finding, matches!(when, When::NoTime), matches!(when, When::Outside));
                                ui.end_row();
                            }
                        });
                });
            return;
        }

        #[derive(Default)]
        struct Group<'r> {
            rows: Vec<&'r crate::data::EventRow>,
            finding: bool,
            first: Option<i64>,
            last: Option<i64>,
            untimed: usize,
            profiles: std::collections::BTreeSet<String>,
        }

        let mut groups: std::collections::BTreeMap<String, Group> = std::collections::BTreeMap::new();
        for (e, finding, when) in &shown {
            let key = match e.category.as_str() {
                "download" => "downloads".to_string(),
                "search_term" => "typed searches".to_string(),
                _ => {
                    let h = sdcore::win::browser::host_of(&e.subject);
                    if h.is_empty() {
                        "no site".to_string()
                    } else {
                        h
                    }
                }
            };
            let g = groups.entry(key).or_default();
            g.rows.push(e);
            g.finding |= *finding;
            g.profiles.insert(e.source.clone());
            if matches!(when, When::NoTime) {
                g.untimed += 1;
            }
            if let Some(t) = e.ts {
                g.first = Some(g.first.map_or(t, |v: i64| v.min(t)));
                g.last = Some(g.last.map_or(t, |v: i64| v.max(t)));
            }
        }
        let mut ordered: Vec<(&String, &Group)> = groups.iter().collect();
        ordered.sort_by(|a, b| {
            b.1.finding
                .cmp(&a.1.finding)
                .then(b.1.rows.len().cmp(&a.1.rows.len()))
        });

        ScrollArea::vertical()
            .id_salt("browser_groups")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for (site, g) in ordered {
                    let border = if g.finding { theme::CRITICAL } else { theme::LINE };
                    theme::card(theme::PANEL, border).show(ui, |ui| {
                        ui.set_min_width(ui.available_width() - 6.0);
                        let header = format!(
                            "{}   {} records",
                            site,
                            g.rows.len()
                        );
                        egui::CollapsingHeader::new(
                            RichText::new(header)
                                .color(if g.finding { theme::CRITICAL } else { theme::TEXT })
                                .strong()
                                .size(13.5),
                        )
                        .id_salt(format!("grp{site}"))
                        .default_open(g.finding && g.rows.len() <= 40)
                        .show(ui, |ui| {
                            egui::Grid::new(format!("g{site}"))
                                .num_columns(5)
                                .striped(true)
                                .spacing([16.0, 4.0])
                                .min_col_width(70.0)
                                .show(ui, |ui| {
                                    for e in g.rows.iter().take(400) {
                                        let fin = e.category == "ai_site_visit";
                                        let no_time = e.ts.is_none();
                                        let outside = match (e.ts, d.case.window_start, d.case.window_end) {
                                            (Some(t), Some(x), Some(y)) => t < x || t > y,
                                            _ => false,
                                        };
                                        browser_row(ui, e, fin, no_time, outside);
                                        ui.end_row();
                                    }
                                });
                            if g.rows.len() > 400 {
                                ui.label(
                                    RichText::new(format!(
                                        "{} more not listed, the csv in the case folder has them all",
                                        g.rows.len() - 400
                                    ))
                                    .color(theme::DIM)
                                    .size(11.0),
                                );
                            }
                        });
                        let when = match (g.first, g.last) {
                            (Some(a), Some(b)) if a != b => format!(
                                "{} to {}",
                                fmt_ms_local_short(a),
                                fmt_ms_local_short(b)
                            ),
                            (Some(a), _) => fmt_ms_local_short(a),
                            _ => "no timestamps".to_string(),
                        };
                        let mut line = when;
                        if g.untimed > 0 {
                            line.push_str(&format!("  |  {} with no time", g.untimed));
                        }
                        line.push_str(&format!("  |  {} profiles", g.profiles.len()));
                        ui.label(RichText::new(line).color(theme::DIM).size(11.0));
                    });
                    ui.add_space(5.0);
                }
            });
    }

    fn ui_workstation(&mut self, ui: &mut egui::Ui, d: &CaseData) {
        ScrollArea::vertical().show(ui, |ui| {
            match &d.workstation {
                Some(w) => {
                    let gib = |b: u64| format!("{:.1} GiB", b as f64 / (1u64 << 30) as f64);
                    theme::card(theme::PANEL, theme::LINE).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        egui::Grid::new("ws").num_columns(2).spacing([14.0, 4.0]).show(ui, |ui| {
                            for (k, v) in [
                                ("Name", w.host_name.clone()),
                                ("Operating system", format!("{} {}", w.operating_system, w.os_version)),
                                ("Kernel", w.kernel_version.clone()),
                                ("Architecture", w.cpu_architecture.clone()),
                                ("Processor", format!("{} ({} logical cores, {} MHz)", w.cpu_brand, w.cpu_cores, w.cpu_frequency_mhz)),
                                ("Memory", format!("{} total, {} in use", gib(w.total_memory_bytes), gib(w.used_memory_bytes))),
                                ("Booted", w.boot_time_ms.map(fmt_ms_local).unwrap_or_else(|| "unknown".into())),
                                ("Uptime", format!("{} hours", w.uptime_seconds / 3600)),
                                ("Collector elevated", w.elevated.to_string()),
                                ("Collector path", w.executable_path.clone()),
                                ("Signed in as", w.current_user.clone()),
                            ] {
                                ui.label(RichText::new(k).color(theme::MUTED));
                                ui.label(RichText::new(v).color(theme::TEXT).monospace().size(12.0));
                                ui.end_row();
                            }
                        });
                    });
                    ui.add_space(8.0);
                    ui.label(RichText::new("Disks").color(theme::SECONDARY).strong());
                    egui::Grid::new("disks").striped(true).show(ui, |ui| {
                        for h in ["device", "mount", "file system", "kind", "total", "free", "removable"] {
                            ui.label(RichText::new(h).strong().color(theme::SECONDARY));
                        }
                        ui.end_row();
                        for disk in &w.disks {
                            ui.label(RichText::new(&disk.name).monospace().size(11.0));
                            ui.label(RichText::new(&disk.mount_point).monospace().size(11.0));
                            ui.label(&disk.file_system);
                            ui.label(&disk.kind);
                            ui.label(gib(disk.total_bytes));
                            ui.label(gib(disk.available_bytes));
                            if disk.removable {
                                ui.colored_label(theme::HIGH, "yes");
                            } else {
                                ui.label("no");
                            }
                            ui.end_row();
                        }
                    });
                    ui.add_space(8.0);
                    ui.label(RichText::new("Network interfaces").color(theme::SECONDARY).strong());
                    egui::Grid::new("nets").striped(true).show(ui, |ui| {
                        for h in ["interface", "hardware address", "addresses"] {
                            ui.label(RichText::new(h).strong().color(theme::SECONDARY));
                        }
                        ui.end_row();
                        for n in &w.networks {
                            ui.label(&n.interface);
                            ui.label(RichText::new(&n.mac_address).monospace().size(11.0));
                            ui.label(RichText::new(n.addresses.join(", ")).monospace().size(11.0));
                            ui.end_row();
                        }
                    });
                    ui.add_space(8.0);
                    ui.label(RichText::new("Accounts").color(theme::SECONDARY).strong());
                    for u in &w.users {
                        ui.label(
                            RichText::new(format!("{}  id {}  groups {}", u.name, u.id, u.groups.join(",")))
                                .monospace()
                                .size(11.5)
                                .color(theme::MUTED),
                        );
                    }
                }
                None => {
                    ui.colored_label(theme::MUTED, "no workstation profile was recorded in this case");
                }
            }
        });
    }

    fn ui_coverage(&mut self, ui: &mut egui::Ui, d: &CaseData) {
        ui.label(
            RichText::new("A source that is disabled, empty or truncated is the reason an expected finding may be absent. Read this before treating a clean result as clean.")
                .color(theme::MUTED),
        );
        ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("cov").striped(true).show(ui, |ui| {
                for h in ["scope", "source", "status", "note"] {
                    ui.label(RichText::new(h).strong().color(theme::SECONDARY));
                }
                ui.end_row();
                for c in &d.coverage {
                    if !self.scope.is_empty() && c.scope != self.scope {
                        continue;
                    }
                    ui.label(RichText::new(&c.scope).color(theme::DIM));
                    ui.label(&c.artifact);
                    ui.colored_label(theme::status_color(&c.status), &c.status);
                    ui.label(RichText::new(&c.note).size(11.0).color(theme::MUTED));
                    ui.end_row();
                }
            });
            if !d.errors.is_empty() {
                ui.add_space(10.0);
                ui.label(RichText::new(format!("errors ({})", d.errors.len())).strong().color(theme::SECONDARY));
                for (scope, stage, target, message) in &d.errors {
                    ui.label(
                        RichText::new(format!("{scope} {stage} {target}: {message}"))
                            .size(11.0)
                            .color(theme::DIM),
                    );
                }
            }
        });
    }

    fn ui_artifacts(&mut self, ui: &mut egui::Ui, d: &CaseData) {
        ui.label(
            RichText::new("Every raw copy is hashed so a second examiner can repeat the work.")
                .color(theme::MUTED),
        );
        let f = self.filter.to_lowercase();
        ScrollArea::both().show(ui, |ui| {
            egui::Grid::new("arts").striped(true).show(ui, |ui| {
                for h in ["logical path", "stored copy", "size", "sha-256", "scope"] {
                    ui.label(RichText::new(h).strong().color(theme::SECONDARY));
                }
                ui.end_row();
                for a in &d.artifacts {
                    if !self.scope.is_empty() && a.scope != self.scope {
                        continue;
                    }
                    if !f.is_empty() && !a.logical.to_lowercase().contains(&f) {
                        continue;
                    }
                    ui.label(RichText::new(ellipsize(&a.logical, 70)).monospace().size(11.0))
                        .on_hover_text(&a.logical);
                    ui.label(
                        RichText::new(ellipsize(a.stored.as_deref().unwrap_or("not copied"), 50))
                            .monospace()
                            .size(11.0)
                            .color(theme::DIM),
                    );
                    ui.label(human_bytes(a.size));
                    ui.label(
                        RichText::new(a.sha256.clone().unwrap_or_default())
                            .monospace()
                            .size(10.0)
                            .color(theme::DIM),
                    );
                    ui.label(RichText::new(&a.scope).color(theme::DIM));
                    ui.end_row();
                }
            });
        });
    }

    fn ui_about(&mut self, ui: &mut egui::Ui, d: &CaseData) {
        ScrollArea::vertical().show(ui, |ui| {
            ui.label(RichText::new("How to read this case").strong().size(16.0).color(theme::SECONDARY));
            for line in [
                "A program appears in the window because an artifact places it there. Artifacts record execution at points in time, not continuous presence, so a program missing from the list is not proof that it never ran.",
                "Programs that were running when the collection happened carry exact start times from the live process list. When that start time precedes the window they are marked as started before the window and still running.",
                "Rows whose strongest evidence is existence_only come from Amcache or the application compatibility cache. Those record that a binary was on disk, not that it executed.",
                "Rows marked bucket_presence come from the system resource usage monitor, which summarizes activity by the hour.",
                "Interval rows come from sources that record both a start and a stop: Sysmon, process creation and exit auditing, Linux process accounting, container metadata and the live process list.",
                "The coverage tab lists every source that was disabled, empty, truncated or unreadable. An empty result from a disabled source means nothing was recorded, not that nothing happened.",
                "This tool examines one workstation. It cannot see a phone, a second computer, or a person in the room.",
            ] {
                ui.label(RichText::new(format!("- {line}")).color(theme::TEXT));
                ui.add_space(4.0);
            }
            ui.separator();
            ui.label(RichText::new("Window summary").strong().color(theme::SECONDARY));
            for (k, v) in [
                ("started inside the window", d.summary.started_in_window),
                ("started before the window and still running", d.summary.started_before_still_running),
                ("started before the window with no recorded end", d.summary.started_before_end_unknown),
                ("started before and ended inside", d.summary.started_before_ended_in_window),
                ("active across the window", d.summary.active_in_window),
                ("ended inside the window", d.summary.ended_in_window),
                ("outside the window", d.summary.outside_window),
                ("no usable time", d.summary.untimed),
            ] {
                ui.label(RichText::new(format!("{v:>6}  {k}")).monospace().color(theme::MUTED));
            }
            ui.separator();
            ui.label(RichText::new("Scopes").strong().color(theme::SECONDARY));
            for s in &d.scopes {
                ui.label(
                    RichText::new(format!("{}  [{}]  {}  {}", s.id, s.kind, s.os, s.label))
                        .monospace()
                        .size(11.0)
                        .color(theme::TEXT),
                );
                if !s.detail.is_empty() {
                    ui.label(RichText::new(format!("    {}", s.detail)).size(10.0).color(theme::DIM));
                }
            }
            ui.add_space(10.0);
        });
    }
}

fn browser_row(
    ui: &mut egui::Ui,
    e: &crate::data::EventRow,
    finding: bool,
    no_time: bool,
    outside: bool,
) {
    let when_text = if no_time {
        "no time".to_string()
    } else {
        e.ts.map(fmt_ms_local_short).unwrap_or_else(|| "-".into())
    };
    ui.label(
        RichText::new(when_text)
            .monospace()
            .color(if no_time {
                theme::HIGH
            } else if outside {
                theme::DIM
            } else {
                theme::TEXT
            })
            .size(11.0),
    );
    ui.label(
        RichText::new(match e.category.as_str() {
            "ai_site_visit" => "ai site",
            "web_visit" => "visit",
            "download" => "download",
            _ => "search",
        })
        .color(if finding { theme::CRITICAL } else { theme::MUTED })
        .size(11.0),
    );
    ui.label(
        RichText::new(ellipsize(&e.source, 30))
            .color(theme::MUTED)
            .size(11.0),
    );
    ui.label(
        RichText::new(ellipsize(&e.user, 16))
            .color(theme::DIM)
            .size(11.0),
    );
    ui.label(
        RichText::new(ellipsize(&e.subject, 110))
            .color(if finding { theme::TEXT } else { theme::MUTED })
            .monospace()
            .size(11.0),
    )
    .on_hover_text(&e.subject);
}
