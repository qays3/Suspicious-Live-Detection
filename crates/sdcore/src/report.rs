use crate::model::{Alert, Severity};
use crate::store::Store;
use crate::timeconv::{fmt_ms, fmt_ms_short};
use crate::window::{build_views, summarize, ProcessView};
use anyhow::Result;
use serde::Serialize;
use std::path::Path;

pub const REPORT_CSS: &str = include_str!("../assets/report.css");
pub const ROOT_CSS: &str = include_str!("../../../config/root.css");
pub const CREDIT_NAME: &str = "qayssarayra.com";
pub const CREDIT_URL: &str = "https://qayssarayra.com";

#[derive(Serialize)]
pub struct ReportJson {
    pub case: crate::model::CaseMeta,
    pub scopes: Vec<crate::model::ScopeInfo>,
    pub summary: crate::window::WindowSummary,
    pub alerts: Vec<Alert>,
    pub coverage: Vec<crate::model::CoverageNote>,
    pub artifacts: Vec<crate::model::ArtifactRecord>,
    pub processes: Vec<ProcessView>,
    pub errors: Vec<ErrorRow>,
    pub key_events: Vec<KeyEvent>,
    pub workstation: Option<crate::workstation::WorkstationProfile>,
}

#[derive(Serialize)]
pub struct ErrorRow {
    pub scope: String,
    pub stage: String,
    pub target: String,
    pub message: String,
}

#[derive(Serialize)]
pub struct KeyEvent {
    pub scope: String,
    pub ts: Option<i64>,
    pub category: String,
    pub source: String,
    pub subject: String,
    pub detail: String,
    pub user: Option<String>,
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn trunc(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let t: String = s.chars().take(n).collect();
        format!("{t}...")
    }
}

const KEY_CATEGORIES: &[&str] = &[
    "log_cleared",
    "ai_site_visit",
    "ai_artifact",
    "ai_package",
    "browser_extension",
    "remote_session",
    "vm_lifecycle",
    "vm_disk",
    "vhd_mount",
    "usb_device",
    "mounted_device",
    "search_term",
    "download",
    "container",
    "signature_reference",
    "system_power",
    "logon",
    "logoff",
    "scheduled_task",
    "service_installed",
    "privilege",
];

pub fn gather(store: &Store) -> Result<ReportJson> {
    let case = store.get_case();
    let rows = store.all_exec()?;
    let processes = build_views(&rows, case.window_start, case.window_end);
    let summary = summarize(&processes);
    let alerts = store.alerts()?;
    let coverage = store.coverage()?;
    let artifacts = store.artifacts()?;
    let errors = store
        .errors()?
        .into_iter()
        .map(|(scope, stage, target, message)| ErrorRow {
            scope,
            stage,
            target,
            message,
        })
        .collect();

    let placeholders = KEY_CATEGORIES
        .iter()
        .map(|_| "?")
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!(
        "SELECT scope, ts, category, source, subject, detail, user FROM events
         WHERE category IN ({placeholders}) ORDER BY COALESCE(ts, 0) LIMIT 20000"
    );
    let mut st = store.conn.prepare(&sql)?;
    let params: Vec<&dyn rusqlite::ToSql> = KEY_CATEGORIES
        .iter()
        .map(|c| c as &dyn rusqlite::ToSql)
        .collect();
    let key_events = st
        .query_map(params.as_slice(), |r| {
            Ok(KeyEvent {
                scope: r.get(0)?,
                ts: r.get(1)?,
                category: r.get(2)?,
                source: r.get(3)?,
                subject: r.get(4)?,
                detail: r.get(5)?,
                user: r.get(6)?,
            })
        })?
        .filter_map(|x| x.ok())
        .collect();

    let workstation = store
        .get_meta("workstation_profile")
        .and_then(|v| serde_json::from_str(&v).ok());

    Ok(ReportJson {
        workstation,
        case,
        scopes: store.scopes()?,
        summary,
        alerts,
        coverage,
        artifacts,
        processes,
        errors,
        key_events,
    })
}

pub fn write_case(
    store: &Store,
    layout: &crate::casepath::CaseLayout,
) -> Result<(std::path::PathBuf, std::path::PathBuf, Vec<String>)> {
    layout.prepare()?;
    let data = gather(store)?;
    std::fs::write(layout.report_json(), serde_json::to_vec_pretty(&data)?)?;
    std::fs::write(layout.root().join("report.css"), REPORT_CSS)?;
    std::fs::write(layout.root().join("root.css"), ROOT_CSS)?;
    std::fs::write(layout.report_html(), render_html(&data))?;
    let sections = crate::exports::write_all(store, layout, &data)?;
    Ok((layout.report_html(), layout.report_json(), sections))
}

pub fn write_all(store: &Store, out_dir: &Path) -> Result<(std::path::PathBuf, std::path::PathBuf)> {
    std::fs::create_dir_all(out_dir)?;
    let data = gather(store)?;
    let json_path = out_dir.join("report.json");
    std::fs::write(&json_path, serde_json::to_vec_pretty(&data)?)?;
    std::fs::write(out_dir.join("report.css"), REPORT_CSS)?;
    std::fs::write(out_dir.join("root.css"), ROOT_CSS)?;
    let html_path = out_dir.join("report.html");
    std::fs::write(&html_path, render_html(&data))?;
    Ok((html_path, json_path))
}

fn sev_class(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "sev-critical",
        Severity::High => "sev-high",
        Severity::Medium => "sev-medium",
        Severity::Low => "sev-low",
        Severity::Info => "sev-info",
    }
}

pub fn render_html(d: &ReportJson) -> String {
    let mut h = String::new();
    h.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    h.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    h.push_str(&format!(
        "<title>Suspicious detection report {}</title>\n",
        esc(&d.case.case_id)
    ));
    h.push_str(&format!("<meta name=\"author\" content=\"{CREDIT_NAME}\">\n"));
    h.push_str("<link rel=\"stylesheet\" href=\"report.css\">\n</head>\n<body>\n");

    h.push_str(&format!(
        "<header>\n<h1>Process and tooling report</h1>\n<p class=\"credit\">Developed by <strong><a href=\"{CREDIT_URL}\">{CREDIT_NAME}</a></strong></p>\n<table class=\"meta\">\n"
    ));
    let window = match (d.case.window_start, d.case.window_end) {
        (Some(a), Some(b)) => format!("{} to {}", fmt_ms(a), fmt_ms(b)),
        (Some(a), None) => format!("from {}", fmt_ms(a)),
        (None, Some(b)) => format!("up to {}", fmt_ms(b)),
        (None, None) => "no window set, every record is listed".to_string(),
    };
    for (k, v) in [
        ("Case", d.case.case_id.clone()),
        ("Operator", d.case.operator.clone()),
        ("Host", d.case.host_name.clone()),
        ("Host operating system", d.case.host_os.clone()),
        ("Examined window", window),
        ("Collection started", fmt_ms(d.case.started_at)),
        (
            "Collection finished",
            d.case.finished_at.map(fmt_ms).unwrap_or_else(|| "not recorded".into()),
        ),
        ("Tool version", d.case.tool_version.clone()),
        ("Notes", d.case.notes.clone()),
    ] {
        h.push_str(&format!(
            "<tr><th>{}</th><td>{}</td></tr>\n",
            esc(k),
            esc(&v)
        ));
    }
    h.push_str("</table>\n</header>\n");

    let ai_hits: Vec<&Alert> = d
        .alerts
        .iter()
        .filter(|a| (a.kind == "ai_tool" || a.kind == "ai_chat") && a.severity >= Severity::High)
        .collect();
    if !ai_hits.is_empty() {
        h.push_str("<section class=\"banner\">\n<h3>AI TOOLING OR AI CHAT DETECTED</h3>\n");
        h.push_str(&format!(
            "<p>{} findings at high or critical, {} of them inside the examined window.</p>\n<ul>\n",
            ai_hits.len(),
            ai_hits.iter().filter(|a| a.in_window).count()
        ));
        for a in ai_hits.iter().take(12) {
            h.push_str(&format!(
                "<li>{} <span class=\"pill\">{}</span> {}</li>\n",
                esc(&a.title),
                if a.in_window { "in window" } else { "outside window" },
                esc(&trunc(&a.subject, 140))
            ));
        }
        h.push_str("</ul>\n</section>\n");
    }

    if let Some(w) = &d.workstation {
        h.push_str("<section><h2>Workstation</h2><table class=\"meta\">\n");
        let gib = |b: u64| format!("{:.1} GiB", b as f64 / (1u64 << 30) as f64);
        for (k, v) in [
            ("Name", w.host_name.clone()),
            ("Operating system", format!("{} {}", w.operating_system, w.os_version)),
            ("Kernel", w.kernel_version.clone()),
            ("Architecture", w.cpu_architecture.clone()),
            (
                "Processor",
                format!("{} ({} logical cores)", w.cpu_brand, w.cpu_cores),
            ),
            ("Memory", gib(w.total_memory_bytes)),
            (
                "Booted",
                w.boot_time_ms.map(fmt_ms).unwrap_or_else(|| "unknown".into()),
            ),
            ("Uptime", format!("{} hours", w.uptime_seconds / 3600)),
            ("Collector elevated", w.elevated.to_string()),
            ("Collector path", w.executable_path.clone()),
            ("Signed in as", w.current_user.clone()),
            (
                "Removable drives",
                if w.removable_disks.is_empty() {
                    "none attached".to_string()
                } else {
                    w.removable_disks.join(", ")
                },
            ),
            (
                "Accounts",
                w.users.iter().map(|u| u.name.clone()).collect::<Vec<_>>().join(", "),
            ),
        ] {
            h.push_str(&format!("<tr><th>{}</th><td>{}</td></tr>\n", esc(k), esc(&v)));
        }
        h.push_str("</table>\n<h2>Disks</h2><table class=\"grid\">\n<tr><th>Device</th><th>Mount</th><th>File system</th><th>Kind</th><th>Total</th><th>Free</th><th>Removable</th></tr>\n");
        for disk in &w.disks {
            h.push_str(&format!(
                "<tr><td class=\"path\">{}</td><td class=\"path\">{}</td><td>{}</td><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td>{}</td></tr>\n",
                esc(&disk.name),
                esc(&disk.mount_point),
                esc(&disk.file_system),
                esc(&disk.kind),
                gib(disk.total_bytes),
                gib(disk.available_bytes),
                if disk.removable { "yes" } else { "no" }
            ));
        }
        h.push_str("</table>\n<h2>Network interfaces</h2><table class=\"grid\">\n<tr><th>Interface</th><th>Hardware address</th><th>Addresses</th></tr>\n");
        for n in &w.networks {
            h.push_str(&format!(
                "<tr><td>{}</td><td class=\"path\">{}</td><td class=\"path\">{}</td></tr>\n",
                esc(&n.interface),
                esc(&n.mac_address),
                esc(&n.addresses.join(", "))
            ));
        }
        h.push_str("</table></section>\n");
    }

    h.push_str("<section><h2>What this report can and cannot show</h2><ul class=\"caveats\">\n");
    for line in [
        "A process is listed when an artifact places it in the window. Artifacts record execution at a point in time, not continuous presence, so absence from this list is not proof that a program did not run.",
        "Processes that were running when the tool ran have exact start times taken from the live process list. They appear as started before the window and still running when their start time precedes the window.",
        "Entries from Amcache and the application compatibility cache record that a binary existed on disk, not that it ran. They are listed separately and carry low confidence.",
        "Rows from the system resource usage monitor are hourly summaries, so their window placement is accurate to the hour and not to the second.",
        "This tool examines the workstation. It cannot see a phone, a second computer or a person in the room, so a clean result is not proof of innocence.",
    ] {
        h.push_str(&format!("<li>{}</li>\n", esc(line)));
    }
    h.push_str("</ul></section>\n");

    h.push_str("<section><h2>Window summary</h2><table class=\"grid\">\n");
    h.push_str("<tr><th>Relation to the window</th><th>Distinct programs</th></tr>\n");
    for (k, v) in [
        ("Started inside the window", d.summary.started_in_window),
        (
            "Started before the window and still running when the tool ran",
            d.summary.started_before_still_running,
        ),
        (
            "Started before the window with no recorded end",
            d.summary.started_before_end_unknown,
        ),
        (
            "Started before the window and ended inside it",
            d.summary.started_before_ended_in_window,
        ),
        ("Active across the window", d.summary.active_in_window),
        ("Ended inside the window", d.summary.ended_in_window),
        ("Outside the window", d.summary.outside_window),
        ("No usable time", d.summary.untimed),
    ] {
        h.push_str(&format!(
            "<tr><td>{}</td><td class=\"num\">{}</td></tr>\n",
            esc(k),
            v
        ));
    }
    h.push_str("</table></section>\n");

    h.push_str("<section><h2>Alerts</h2>\n");
    if d.alerts.is_empty() {
        h.push_str("<p class=\"empty\">No alert reached the reporting threshold.</p>\n");
    } else {
        h.push_str("<table class=\"grid alerts\">\n<tr><th>Severity</th><th>Score</th><th>Kind</th><th>Finding</th><th>Subject</th><th>Scope</th><th>In window</th><th>New</th><th>First seen</th><th>Evidence</th></tr>\n");
        for a in &d.alerts {
            h.push_str(&format!(
                "<tr class=\"{}\"><td>{}</td><td class=\"num\">{}</td><td>{}</td><td>{}</td><td class=\"path\">{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><details><summary>{} items</summary><ul>{}</ul></details></td></tr>\n",
                sev_class(a.severity),
                esc(a.severity.as_str()),
                a.score,
                esc(&a.kind),
                esc(&a.title),
                esc(&trunc(&a.subject, 160)),
                esc(&a.scope),
                if a.in_window { "yes" } else { "no" },
                if a.new_vs_baseline { "yes" } else { "no" },
                a.first_seen.map(fmt_ms_short).unwrap_or_default(),
                a.evidence.len(),
                a.evidence
                    .iter()
                    .map(|e| format!("<li>{}</li>", esc(&trunc(e, 400))))
                    .collect::<String>()
            ));
        }
        h.push_str("</table>\n");
    }
    h.push_str("</section>\n");

    h.push_str("<section><h2>Programs placed in the window</h2>\n");
    h.push_str("<table class=\"grid procs\">\n<tr><th>Program</th><th>Relation</th><th>Confidence</th><th>Strongest evidence</th><th>First start</th><th>Last end</th><th>Running</th><th>Pids</th><th>Users</th><th>Sources</th><th>Scope</th></tr>\n");
    for p in d.processes.iter().filter(|p| p.relation.counts_in_window()) {
        h.push_str(&format!(
            "<tr><td class=\"path\" title=\"{}\">{}</td><td>{}</td><td class=\"num\">{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
            esc(&p.image),
            esc(&trunc(&p.image, 110)),
            esc(p.relation.as_str()),
            p.confidence,
            esc(p.best_evidence.as_str()),
            p.first_start.map(fmt_ms_short).unwrap_or_default(),
            p.last_end.map(fmt_ms_short).unwrap_or_default(),
            if p.running_now { "yes" } else { "no" },
            esc(&p.pids.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(",")),
            esc(&trunc(&p.users.join(","), 60)),
            esc(&trunc(&p.sources.join(", "), 120)),
            esc(&p.scope)
        ));
    }
    h.push_str("</table></section>\n");

    let untimed: Vec<&ProcessView> = d
        .processes
        .iter()
        .filter(|p| !p.relation.counts_in_window())
        .collect();
    h.push_str(&format!(
        "<section><h2>Programs without a usable time or outside the window ({})</h2>\n",
        untimed.len()
    ));
    h.push_str("<details><summary>Show</summary><table class=\"grid\">\n<tr><th>Program</th><th>Relation</th><th>Strongest evidence</th><th>Sources</th><th>Scope</th></tr>\n");
    for p in untimed {
        h.push_str(&format!(
            "<tr><td class=\"path\">{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
            esc(&trunc(&p.image, 140)),
            esc(p.relation.as_str()),
            esc(p.best_evidence.as_str()),
            esc(&trunc(&p.sources.join(", "), 120)),
            esc(&p.scope)
        ));
    }
    h.push_str("</table></details></section>\n");

    h.push_str("<section><h2>Scopes examined</h2><table class=\"grid\">\n<tr><th>Scope</th><th>Kind</th><th>Operating system</th><th>Label</th><th>Source</th><th>Detail</th></tr>\n");
    for s in &d.scopes {
        h.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
            esc(&s.id),
            esc(&s.kind),
            esc(&s.os),
            esc(&s.label),
            esc(&s.source),
            esc(&trunc(&s.detail, 300))
        ));
    }
    h.push_str("</table></section>\n");

    h.push_str("<section><h2>Source coverage</h2><table class=\"grid\">\n<tr><th>Scope</th><th>Source</th><th>Status</th><th>Note</th></tr>\n");
    for c in &d.coverage {
        h.push_str(&format!(
            "<tr class=\"cov-{}\"><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
            esc(&c.status),
            esc(&c.scope),
            esc(&c.artifact),
            esc(&c.status),
            esc(&trunc(&c.note, 400))
        ));
    }
    h.push_str("</table></section>\n");

    h.push_str(&format!(
        "<section><h2>Key events ({})</h2>\n<details><summary>Show</summary><table class=\"grid events\">\n<tr><th>Time</th><th>Category</th><th>Source</th><th>Subject</th><th>User</th><th>Detail</th><th>Scope</th></tr>\n",
        d.key_events.len()
    ));
    for e in &d.key_events {
        h.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td class=\"path\">{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
            e.ts.map(fmt_ms_short).unwrap_or_default(),
            esc(&e.category),
            esc(&e.source),
            esc(&trunc(&e.subject, 200)),
            esc(e.user.as_deref().unwrap_or("")),
            esc(&trunc(&e.detail, 300)),
            esc(&e.scope)
        ));
    }
    h.push_str("</table></details></section>\n");

    h.push_str(&format!(
        "<section><h2>Collected artifacts and hashes ({})</h2>\n<details><summary>Show</summary><table class=\"grid\">\n<tr><th>Logical path</th><th>Stored copy</th><th>Size</th><th>SHA-256</th><th>Scope</th></tr>\n",
        d.artifacts.len()
    ));
    for a in &d.artifacts {
        h.push_str(&format!(
            "<tr><td class=\"path\">{}</td><td class=\"path\">{}</td><td class=\"num\">{}</td><td class=\"hash\">{}</td><td>{}</td></tr>\n",
            esc(&trunc(&a.logical, 160)),
            esc(a.stored.as_deref().unwrap_or("not copied")),
            a.size,
            esc(a.sha256.as_deref().unwrap_or("")),
            esc(&a.scope)
        ));
    }
    h.push_str("</table></details></section>\n");

    if !d.errors.is_empty() {
        h.push_str(&format!(
            "<section><h2>Errors ({})</h2><details><summary>Show</summary><table class=\"grid\">\n<tr><th>Scope</th><th>Stage</th><th>Target</th><th>Message</th></tr>\n",
            d.errors.len()
        ));
        for e in &d.errors {
            h.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td class=\"path\">{}</td><td>{}</td></tr>\n",
                esc(&e.scope),
                esc(&e.stage),
                esc(&trunc(&e.target, 160)),
                esc(&trunc(&e.message, 300))
            ));
        }
        h.push_str("</table></details></section>\n");
    }

    h.push_str(&format!(
        "<footer><p>Generated by Suspicious Detection. Keep report.html, report.css and root.css together. The raw artifact copies and their hashes allow a second examiner to verify every statement above.</p><p class=\"credit\">Developed by <strong><a href=\"{}\">{}</a></strong></p></footer>\n",
        CREDIT_URL, CREDIT_NAME
    ));
    h.push_str("</body>\n</html>\n");
    h
}
