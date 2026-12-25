use sdcore::ai::Signatures;
use sdcore::analyze::{self, AnalyzeOptions};
use sdcore::baseline::Baseline;
use sdcore::casepath::CaseLayout;
use sdcore::host::{self, HostOptions};
use sdcore::report;
use sdcore::store::Store;
use sdcore::timeconv::{now_ms, parse_time};
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};

pub enum Msg {
    Line(String),
    Done(Result<Finished, String>),
}

pub struct Finished {
    pub layout: CaseLayout,
    pub report_html: PathBuf,
    pub sections: Vec<String>,
    pub elapsed_ms: i64,
}

#[derive(Clone)]
pub struct RunConfig {
    pub base_dir: PathBuf,
    pub case_id: String,
    pub operator: String,
    pub notes: String,
    pub from: String,
    pub to: String,
    pub include_vms: bool,
    pub deep: bool,
    pub copy_raw: bool,
    pub min_score: i64,
    pub only_new: bool,
    pub baseline: String,
    pub signatures: String,
    pub max_vm_disk_gib: u64,
    pub vms_touching_window_only: bool,
    pub sources: sdcore::collect::Sources,
}

impl Default for RunConfig {
    fn default() -> Self {
        RunConfig {
            base_dir: sdcore::casepath::exe_dir(),
            case_id: String::new(),
            operator: String::new(),
            notes: String::new(),
            from: String::new(),
            to: String::new(),
            include_vms: true,
            deep: false,
            copy_raw: true,
            min_score: 15,
            only_new: false,
            baseline: String::new(),
            signatures: String::new(),
            max_vm_disk_gib: 512,
            vms_touching_window_only: true,
            sources: sdcore::collect::Sources::default(),
        }
    }
}

pub struct Running {
    pub rx: Receiver<Msg>,
    pub log: Arc<Mutex<Vec<String>>>,
    pub started_at: i64,
}

fn parse_window(cfg: &RunConfig) -> Result<(Option<i64>, Option<i64>), String> {
    let from = if cfg.from.trim().is_empty() {
        None
    } else {
        Some(parse_time(&cfg.from).map_err(|e| format!("window start: {e}"))?)
    };
    let to = if cfg.to.trim().is_empty() {
        None
    } else {
        Some(parse_time(&cfg.to).map_err(|e| format!("window end: {e}"))?)
    };
    if let (Some(a), Some(b)) = (from, to) {
        if b <= a {
            return Err("the window end must be after the window start".to_string());
        }
    }
    Ok((from, to))
}

pub fn start(cfg: RunConfig) -> Running {
    let (tx, rx): (Sender<Msg>, Receiver<Msg>) = channel();
    let log = Arc::new(Mutex::new(Vec::new()));
    let log_thread = log.clone();
    let started_at = now_ms();

    std::thread::spawn(move || {
        let send = |tx: &Sender<Msg>, log: &Arc<Mutex<Vec<String>>>, line: String| {
            if let Ok(mut l) = log.lock() {
                l.push(line.clone());
            }
            let _ = tx.send(Msg::Line(line));
        };

        let mut profile_name = String::new();
        let work = || -> Result<Finished, String> {
            let window = parse_window(&cfg)?;
            let sigs = if cfg.signatures.trim().is_empty() {
                let (s, names, errs) = sdcore::ai::profiles::load_selected();
                for e in errs {
                    send(&tx, &log_thread, e);
                }
                let joined = names.join(", ");
                send(
                    &tx,
                    &log_thread,
                    format!("profiles {joined}, {} signatures together", s.total()),
                );
                profile_name = joined;
                s
            } else {
                Signatures::load(Some(std::path::Path::new(&cfg.signatures)))
                    .map_err(|e| format!("signature file: {e}"))?
            };
            let baseline = if cfg.baseline.trim().is_empty() {
                None
            } else {
                Some(
                    Baseline::load(std::path::Path::new(&cfg.baseline))
                        .map_err(|e| format!("baseline file: {e}"))?,
                )
            };

            let host_name = sdcore::workstation::hostname();
            send(&tx, &log_thread, format!("workstation {host_name}"));
            let layout = CaseLayout::new(&cfg.base_dir, &host_name);
            layout
                .prepare()
                .map_err(|e| format!("could not create {}: {e}", layout.root().display()))?;
            send(
                &tx,
                &log_thread,
                format!("writing the case to {}", layout.root().display()),
            );

            let mut store = Store::open(&layout.db_path())
                .map_err(|e| format!("could not open the case database: {e}"))?;

            let tx_progress = tx.clone();
            let log_progress = log_thread.clone();
            let progress = std::sync::Arc::new(move |m: &str| {
                if let Ok(mut l) = log_progress.lock() {
                    l.push(m.to_string());
                }
                let _ = tx_progress.send(Msg::Line(m.to_string()));
            });

            let opts = HostOptions {
                out_dir: layout.root().to_path_buf(),
                window,
                copy_raw: cfg.copy_raw,
                deep: cfg.deep,
                skip_vms: !cfg.sources.vms,
                vm_search_roots: Vec::new(),
                max_vm_disk_gib: cfg.max_vm_disk_gib,
                vms_touching_window_only: cfg.vms_touching_window_only,
                sources: cfg.sources,
                operator: cfg.operator.clone(),
                case_id: cfg.case_id.clone(),
                notes: cfg.notes.clone(),
                progress: Some(progress),
            };

            host::run(&mut store, &sigs, &opts).map_err(|e| format!("collection failed: {e}"))?;

            send(&tx, &log_thread, "scoring the findings".to_string());
            let alerts = analyze::run(
                &mut store,
                &sigs,
                baseline.as_ref(),
                &AnalyzeOptions {
                    min_score: cfg.min_score,
                    only_new: cfg.only_new,
                },
            )
            .map_err(|e| format!("analysis failed: {e}"))?;
            send(
                &tx,
                &log_thread,
                format!("{} findings recorded", alerts.len()),
            );

            if !profile_name.is_empty() {
                let _ = store.set_meta("signature_profiles", &profile_name);
            }
            let _ = store.set_meta("finished_at", &now_ms().to_string());
            send(&tx, &log_thread, "writing the report and exports".to_string());
            let (html, _json, sections) = report::write_case(&store, &layout)
                .map_err(|e| format!("report failed: {e}"))?;
            for s in &sections {
                send(&tx, &log_thread, format!("exported {s}"));
            }

            Ok(Finished {
                layout,
                report_html: html,
                sections,
                elapsed_ms: now_ms() - started_at,
            })
        };

        let result = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)) {
            Ok(r) => r,
            Err(payload) => {
                let detail = if let Some(s) = payload.downcast_ref::<&str>() {
                    (*s).to_string()
                } else if let Some(s) = payload.downcast_ref::<String>() {
                    s.clone()
                } else {
                    "unknown reason".to_string()
                };
                Err(format!(
                    "the collection stopped unexpectedly: {detail}\nthe details were written to {}",
                    crate::crashlog::path().display()
                ))
            }
        };

        let _ = tx.send(Msg::Done(result));
    });

    Running { rx, log, started_at }
}

#[derive(Clone)]
pub struct CaseEntry {
    pub db: PathBuf,
    pub root: PathBuf,
    pub folder: String,
    pub workstation: String,
    pub case_id: String,
    pub operator: String,
    pub started_at: i64,
    pub finished: bool,
    pub findings: i64,
}

pub fn discover_cases(base: &std::path::Path) -> Vec<CaseEntry> {
    let mut out: Vec<CaseEntry> = Vec::new();
    let mut seen: Vec<PathBuf> = Vec::new();
    let roots = [base.join("case"), PathBuf::from("case")];
    let mut dirs: Vec<PathBuf> = Vec::new();
    for root in roots.iter() {
        let Ok(entries) = std::fs::read_dir(root) else {
            continue;
        };
        for entry in entries.flatten() {
            let host_dir = entry.path();
            if !host_dir.is_dir() {
                continue;
            }
            dirs.push(host_dir.clone());
            if let Ok(runs) = std::fs::read_dir(&host_dir) {
                for run in runs.flatten() {
                    let run_dir = run.path();
                    if run_dir.is_dir()
                        && run_dir.file_name().map(|n| n != "findings").unwrap_or(false)
                    {
                        dirs.push(run_dir);
                    }
                }
            }
        }
    }
    {
        for dir in dirs {
            for candidate in [dir.join("findings").join("case.db"), dir.join("case.db")] {
                if !candidate.is_file() {
                    continue;
                }
                let canonical = std::fs::canonicalize(&candidate).unwrap_or(candidate.clone());
                if seen.contains(&canonical) {
                    continue;
                }
                seen.push(canonical);
                let workstation = dir
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                let run_label = workstation.clone();
                let parent = candidate
                    .parent()
                    .map(|p| p.to_path_buf())
                    .unwrap_or_else(|| dir.clone());
                let mut e = CaseEntry {
                    db: candidate.clone(),
                    root: parent,
                    folder: run_label,
                    workstation,
                    case_id: String::new(),
                    operator: String::new(),
                    started_at: 0,
                    finished: false,
                    findings: 0,
                };
                if let Ok(store) = Store::open_ro(&candidate) {
                    let meta = store.get_case();
                    e.case_id = meta.case_id.clone();
                    e.operator = meta.operator.clone();
                    e.started_at = meta.started_at;
                    e.finished = meta.finished_at.is_some();
                    if !meta.host_name.is_empty() {
                        e.workstation = meta.host_name.clone();
                    }
                    e.findings = store.count_alerts().unwrap_or(0);
                }
                out.push(e);
            }
        }
    }
    out.sort_by(|a, b| b.started_at.cmp(&a.started_at));
    out
}

pub fn open_path(path: &std::path::Path) {
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", "", &path.display().to_string()])
            .spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(path).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = std::process::Command::new("xdg-open").arg(path).spawn();
    }
}
