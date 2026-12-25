use crate::casepath::*;
use crate::model::Severity;
use crate::report::ReportJson;
use crate::store::Store;
use crate::timeconv::fmt_ms_short;
use crate::window::{ProcessView, WindowRelation};
use anyhow::Result;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

pub fn csv_escape(s: &str) -> String {
    let clean: String = s
        .chars()
        .map(|c| if c == '\n' || c == '\r' || c == '\t' { ' ' } else { c })
        .collect();
    if clean.contains(',') || clean.contains('"') {
        format!("\"{}\"", clean.replace('"', "\"\""))
    } else {
        clean
    }
}

pub struct CsvWriter {
    buf: String,
    cols: usize,
}

impl CsvWriter {
    pub fn new(headers: &[&str]) -> CsvWriter {
        let mut buf = String::new();
        buf.push_str(&headers.join(","));
        buf.push('\n');
        CsvWriter { buf, cols: headers.len() }
    }
    pub fn row(&mut self, cells: &[String]) {
        let mut out: Vec<String> = cells.iter().map(|c| csv_escape(c)).collect();
        while out.len() < self.cols {
            out.push(String::new());
        }
        self.buf.push_str(&out.join(","));
        self.buf.push('\n');
    }
    pub fn finish(self) -> String {
        self.buf
    }
}

fn opt_ms(v: Option<i64>) -> String {
    v.map(fmt_ms_short).unwrap_or_default()
}

fn write_text(path: &Path, text: &str) -> Result<()> {
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p)?;
    }
    std::fs::write(path, text)?;
    Ok(())
}

fn write_json<T: serde::Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p)?;
    }
    std::fs::write(path, serde_json::to_vec_pretty(value)?)?;
    Ok(())
}

pub fn write_all(store: &Store, layout: &CaseLayout, data: &ReportJson) -> Result<Vec<String>> {
    layout.prepare()?;
    let mut written = Vec::new();

    write_json(&layout.file(SECTION_ALERTS, "alerts.json"), &data.alerts)?;
    let mut csv = CsvWriter::new(&[
        "severity", "score", "kind", "title", "subject", "scope", "in_window", "new_vs_baseline",
        "first_seen", "last_seen", "evidence",
    ]);
    for a in &data.alerts {
        csv.row(&[
            a.severity.as_str().to_string(),
            a.score.to_string(),
            a.kind.clone(),
            a.title.clone(),
            a.subject.clone(),
            a.scope.clone(),
            a.in_window.to_string(),
            a.new_vs_baseline.to_string(),
            opt_ms(a.first_seen),
            opt_ms(a.last_seen),
            a.evidence.join(" | "),
        ]);
    }
    write_text(&layout.file(SECTION_ALERTS, "alerts.csv"), &csv.finish())?;
    let high: Vec<_> = data
        .alerts
        .iter()
        .filter(|a| a.severity >= Severity::High)
        .collect();
    write_json(&layout.file(SECTION_ALERTS, "alerts-high.json"), &high)?;
    written.push(format!("{} alerts", data.alerts.len()));

    write_json(&layout.file(SECTION_PROCESSES, "processes.json"), &data.processes)?;
    let mut csv = CsvWriter::new(&[
        "score", "program", "name", "relation", "evidence", "confidence", "first_start",
        "last_end", "running_now", "pids", "ppids", "users", "run_count", "sources", "scope",
        "command_lines", "sha256",
    ]);
    for p in &data.processes {
        csv.row(&[
            store_score(data, &p.image).to_string(),
            p.image.clone(),
            p.name.clone(),
            p.relation.as_str().to_string(),
            p.best_evidence.as_str().to_string(),
            p.confidence.to_string(),
            opt_ms(p.first_start),
            opt_ms(p.last_end),
            p.running_now.to_string(),
            join_i64(&p.pids),
            join_i64(&p.ppids),
            p.users.join(" "),
            p.run_count.map(|v| v.to_string()).unwrap_or_default(),
            p.sources.join(" | "),
            p.scope.clone(),
            p.cmdlines.join(" | "),
            p.sha256.clone().unwrap_or_default(),
        ]);
    }
    write_text(&layout.file(SECTION_PROCESSES, "processes.csv"), &csv.finish())?;
    written.push(format!("{} programs", data.processes.len()));

    let in_window: Vec<&ProcessView> = data
        .processes
        .iter()
        .filter(|p| p.relation.counts_in_window())
        .collect();
    write_json(&layout.file(SECTION_PROCESS_MAP, "process-map.json"), &in_window)?;
    let mut csv = CsvWriter::new(&[
        "program", "relation", "first_start", "last_end", "running_now", "confidence",
        "evidence", "segments", "scope",
    ]);
    for p in &in_window {
        let segments = p
            .intervals
            .iter()
            .map(|(a, b)| format!("{} to {}", opt_ms(*a), opt_ms(*b)))
            .collect::<Vec<_>>()
            .join(" ; ");
        csv.row(&[
            p.image.clone(),
            p.relation.as_str().to_string(),
            opt_ms(p.first_start),
            opt_ms(p.last_end),
            p.running_now.to_string(),
            p.confidence.to_string(),
            p.best_evidence.as_str().to_string(),
            segments,
            p.scope.clone(),
        ]);
    }
    write_text(&layout.file(SECTION_PROCESS_MAP, "process-map.csv"), &csv.finish())?;
    write_text(
        &layout.file(SECTION_PROCESS_MAP, "process-map.txt"),
        &render_gantt(&in_window, data.case.window_start, data.case.window_end),
    )?;
    write_json(&layout.file(SECTION_PROCESS_MAP, "summary.json"), &data.summary)?;
    written.push(format!("{} programs placed in the window", in_window.len()));

    let tree_rows = tree_rows(store)?;
    write_json(&layout.file(SECTION_PROCESS_TREE, "process-tree.json"), &tree_rows)?;
    write_text(
        &layout.file(SECTION_PROCESS_TREE, "process-tree.txt"),
        &render_tree(&tree_rows),
    )?;
    let mut csv = CsvWriter::new(&["scope", "pid", "ppid", "name", "image", "start", "running", "user", "source", "command_line"]);
    for r in &tree_rows {
        csv.row(&[
            r.scope.clone(),
            r.pid.to_string(),
            r.ppid.to_string(),
            r.name.clone(),
            r.image.clone(),
            opt_ms(r.start),
            r.running.to_string(),
            r.user.clone(),
            r.source.clone(),
            r.cmdline.clone(),
        ]);
    }
    write_text(&layout.file(SECTION_PROCESS_TREE, "process-tree.csv"), &csv.finish())?;
    written.push(format!("{} parent and child records", tree_rows.len()));

    let events = all_events(store)?;
    let mut csv = CsvWriter::new(&["time", "time_end", "category", "source", "subject", "user", "detail", "scope", "source_file"]);
    let mut by_cat: BTreeMap<String, CsvWriter> = BTreeMap::new();
    for e in &events {
        let row = [
            opt_ms(e.ts),
            opt_ms(e.ts_end),
            e.category.clone(),
            e.source.clone(),
            e.subject.clone(),
            e.user.clone().unwrap_or_default(),
            e.detail.clone(),
            e.scope.clone(),
            e.source_file.clone().unwrap_or_default(),
        ];
        csv.row(&row);
        by_cat
            .entry(e.category.clone())
            .or_insert_with(|| {
                CsvWriter::new(&["time", "time_end", "category", "source", "subject", "user", "detail", "scope", "source_file"])
            })
            .row(&row);
    }
    write_text(&layout.file(SECTION_EVENTS, "events.csv"), &csv.finish())?;
    write_json(&layout.file(SECTION_EVENTS, "events.json"), &events)?;
    for (cat, w) in by_cat {
        let name = format!("{}.csv", sanitize_name(&cat));
        write_text(&layout.file(SECTION_EVENTS, &name), &w.finish())?;
    }
    written.push(format!("{} events", events.len()));

    let mut timeline: Vec<TimelineRow> = Vec::new();
    for p in &data.processes {
        if let Some(t) = p.first_start {
            timeline.push(TimelineRow {
                ts: t,
                kind: "process".into(),
                subject: p.image.clone(),
                detail: format!(
                    "{}; evidence {}; sources {}",
                    p.relation.as_str(),
                    p.best_evidence.as_str(),
                    p.sources.join(", ")
                ),
                scope: p.scope.clone(),
            });
        }
    }
    for e in &events {
        if let Some(t) = e.ts {
            timeline.push(TimelineRow {
                ts: t,
                kind: e.category.clone(),
                subject: e.subject.clone(),
                detail: e.detail.clone(),
                scope: e.scope.clone(),
            });
        }
    }
    timeline.sort_by_key(|r| r.ts);
    let mut csv = CsvWriter::new(&["time", "kind", "subject", "detail", "scope"]);
    for r in &timeline {
        csv.row(&[
            fmt_ms_short(r.ts),
            r.kind.clone(),
            r.subject.clone(),
            r.detail.clone(),
            r.scope.clone(),
        ]);
    }
    write_text(&layout.file(SECTION_TIMELINE, "timeline.csv"), &csv.finish())?;
    write_json(&layout.file(SECTION_TIMELINE, "timeline.json"), &timeline)?;
    if let (Some(a), Some(b)) = (data.case.window_start, data.case.window_end) {
        let win: Vec<&TimelineRow> = timeline.iter().filter(|r| r.ts >= a && r.ts <= b).collect();
        let mut csv = CsvWriter::new(&["time", "kind", "subject", "detail", "scope"]);
        for r in &win {
            csv.row(&[
                fmt_ms_short(r.ts),
                r.kind.clone(),
                r.subject.clone(),
                r.detail.clone(),
                r.scope.clone(),
            ]);
        }
        write_text(&layout.file(SECTION_TIMELINE, "timeline-in-window.csv"), &csv.finish())?;
    }
    written.push(format!("{} timeline rows", timeline.len()));

    let visits: Vec<&crate::report::KeyEvent> = data
        .key_events
        .iter()
        .filter(|e| e.category == "ai_site_visit")
        .collect();
    let mut csv = CsvWriter::new(&["time", "url", "host", "matched", "user", "source", "scope"]);
    for v in &visits {
        csv.row(&[
            opt_ms(v.ts),
            v.subject.clone(),
            crate::win::browser::host_of(&v.subject),
            v.detail.clone(),
            v.user.clone().unwrap_or_default(),
            v.source.clone(),
            v.scope.clone(),
        ]);
    }
    write_text(&layout.file(SECTION_BROWSER, "ai-site-visits.csv"), &csv.finish())?;
    let web = browser_rows(store)?;
    let mut csv = CsvWriter::new(&["time", "url", "host", "ai_match", "user", "source", "scope"]);
    for v in &web {
        csv.row(&[
            opt_ms(v.ts),
            v.subject.clone(),
            crate::win::browser::host_of(&v.subject),
            v.detail.clone(),
            v.user.clone().unwrap_or_default(),
            v.source.clone(),
            v.scope.clone(),
        ]);
    }
    write_text(&layout.file(SECTION_BROWSER, "all-visits.csv"), &csv.finish())?;
    write_json(&layout.file(SECTION_BROWSER, "ai-site-visits.json"), &visits)?;
    written.push(format!("{} browser visits, {} to ai services", web.len(), visits.len()));

    let mut csv = CsvWriter::new(&["scope", "source", "status", "note"]);
    for c in &data.coverage {
        csv.row(&[c.scope.clone(), c.artifact.clone(), c.status.clone(), c.note.clone()]);
    }
    write_text(&layout.file(SECTION_COVERAGE, "coverage.csv"), &csv.finish())?;
    write_json(&layout.file(SECTION_COVERAGE, "coverage.json"), &data.coverage)?;
    let mut csv = CsvWriter::new(&["scope", "stage", "target", "message"]);
    for e in &data.errors {
        csv.row(&[e.scope.clone(), e.stage.clone(), e.target.clone(), e.message.clone()]);
    }
    write_text(&layout.file(SECTION_COVERAGE, "errors.csv"), &csv.finish())?;
    written.push(format!("{} coverage notes", data.coverage.len()));

    let mut csv = CsvWriter::new(&["logical_path", "stored_copy", "size", "sha256", "collected_at", "status", "scope", "note"]);
    for a in &data.artifacts {
        csv.row(&[
            a.logical.clone(),
            a.stored.clone().unwrap_or_default(),
            a.size.to_string(),
            a.sha256.clone().unwrap_or_default(),
            fmt_ms_short(a.collected_at),
            a.status.clone(),
            a.scope.clone(),
            a.note.clone(),
        ]);
    }
    write_text(&layout.file(SECTION_ARTIFACTS, "artifact-index.csv"), &csv.finish())?;
    write_json(&layout.file(SECTION_ARTIFACTS, "artifact-index.json"), &data.artifacts)?;
    written.push(format!("{} artifacts copied", data.artifacts.len()));

    let vms: Vec<&crate::report::KeyEvent> = data
        .key_events
        .iter()
        .filter(|e| matches!(e.category.as_str(), "vm_lifecycle" | "vm_disk" | "vhd_mount" | "container"))
        .collect();
    let mut csv = CsvWriter::new(&["time", "category", "subject", "detail", "source", "scope"]);
    for v in &vms {
        csv.row(&[
            opt_ms(v.ts),
            v.category.clone(),
            v.subject.clone(),
            v.detail.clone(),
            v.source.clone(),
            v.scope.clone(),
        ]);
    }
    write_text(&layout.file(SECTION_VM, "virtual-machines.csv"), &csv.finish())?;
    write_json(&layout.file(SECTION_VM, "virtual-machines.json"), &vms)?;
    write_json(&layout.file(SECTION_VM, "scopes.json"), &data.scopes)?;
    written.push(format!("{} virtual machine records", vms.len()));

    Ok(written)
}

#[derive(serde::Serialize, Clone)]
pub struct TimelineRow {
    pub ts: i64,
    pub kind: String,
    pub subject: String,
    pub detail: String,
    pub scope: String,
}

#[derive(serde::Serialize, Clone)]
pub struct TreeRow {
    pub scope: String,
    pub pid: i64,
    pub ppid: i64,
    pub name: String,
    pub image: String,
    pub start: Option<i64>,
    pub running: bool,
    pub user: String,
    pub source: String,
    pub cmdline: String,
}

fn join_i64(v: &[i64]) -> String {
    v.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(" ")
}

fn store_score(data: &ReportJson, image: &str) -> i64 {
    let key = crate::model::normalize_path(image);
    data.alerts
        .iter()
        .filter(|a| crate::model::normalize_path(&a.subject) == key)
        .map(|a| a.score)
        .max()
        .unwrap_or(0)
}

pub fn tree_rows(store: &Store) -> Result<Vec<TreeRow>> {
    let mut out: Vec<TreeRow> = Vec::new();
    for r in store.all_exec()? {
        if let (Some(pid), Some(ppid)) = (r.pid, r.ppid) {
            out.push(TreeRow {
                scope: r.scope.clone(),
                pid,
                ppid,
                name: r.name.clone(),
                image: r.image.clone(),
                start: r.start,
                running: r.running_now,
                user: r.user.clone().unwrap_or_default(),
                source: r.source.clone(),
                cmdline: r.cmdline.clone().unwrap_or_default(),
            });
        }
    }
    out.sort_by_key(|t| (t.scope.clone(), t.ppid, t.pid, t.start.unwrap_or(0)));
    out.dedup_by(|a, b| a.pid == b.pid && a.scope == b.scope && a.image == b.image);
    Ok(out)
}

pub fn render_tree(rows: &[TreeRow]) -> String {
    let mut children: BTreeMap<(String, i64), Vec<&TreeRow>> = BTreeMap::new();
    let mut pids: Vec<(String, i64)> = Vec::new();
    for r in rows {
        children
            .entry((r.scope.clone(), r.ppid))
            .or_default()
            .push(r);
        pids.push((r.scope.clone(), r.pid));
    }
    pids.sort();
    pids.dedup();
    let mut out = String::new();
    let mut scopes: Vec<String> = rows.iter().map(|r| r.scope.clone()).collect();
    scopes.sort();
    scopes.dedup();
    for scope in scopes {
        let _ = writeln!(out, "scope {scope}");
        let mut roots: Vec<i64> = children
            .keys()
            .filter(|(s, p)| *s == scope && pids.binary_search(&(scope.clone(), *p)).is_err())
            .map(|(_, p)| *p)
            .collect();
        roots.sort_unstable();
        for root in roots {
            branch(&mut out, &children, &scope, root, 1);
        }
        out.push('\n');
    }
    out
}

fn branch(
    out: &mut String,
    children: &BTreeMap<(String, i64), Vec<&TreeRow>>,
    scope: &str,
    pid: i64,
    depth: usize,
) {
    if depth > 32 {
        return;
    }
    let list = match children.get(&(scope.to_string(), pid)) {
        Some(l) => l,
        None => return,
    };
    for r in list {
        let _ = writeln!(
            out,
            "{}{} (pid {}) {} {}{}",
            "  ".repeat(depth),
            r.name,
            r.pid,
            r.start.map(fmt_ms_short).unwrap_or_default(),
            if r.running { "running " } else { "" },
            r.image
        );
        branch(out, children, scope, r.pid, depth + 1);
    }
}

pub fn render_gantt(rows: &[&ProcessView], ws: Option<i64>, we: Option<i64>) -> String {
    let mut out = String::new();
    let (start, end) = match (ws, we) {
        (Some(a), Some(b)) => (a, b),
        _ => {
            let mut lo = i64::MAX;
            let mut hi = i64::MIN;
            for r in rows {
                if let Some(s) = r.first_start {
                    lo = lo.min(s);
                    hi = hi.max(s);
                }
                if let Some(e) = r.last_end {
                    hi = hi.max(e);
                }
            }
            if lo == i64::MAX {
                return "no timed records\n".to_string();
            }
            (lo, hi.max(lo + 1000))
        }
    };
    let width = 80usize;
    let span = (end - start).max(1) as f64;
    let _ = writeln!(out, "window {} to {}", fmt_ms_short(start), fmt_ms_short(end));
    let _ = writeln!(out, "{:<44} {:<80} {}", "program", "activity", "relation");
    for r in rows {
        let s = r.first_start.unwrap_or(start);
        let e = if r.running_now {
            end
        } else {
            r.last_end.unwrap_or(s)
        };
        let a = (((s - start) as f64 / span) * width as f64).clamp(0.0, width as f64 - 1.0) as usize;
        let b = (((e - start) as f64 / span) * width as f64).clamp(0.0, width as f64 - 1.0) as usize;
        let mut bar = vec![' '; width];
        for cell in bar.iter_mut().take(b.max(a) + 1).skip(a) {
            *cell = '=';
        }
        bar[a] = '[';
        if r.running_now {
            bar[width - 1] = '>';
        } else {
            bar[b.max(a)] = ']';
        }
        let name: String = r.name.chars().take(43).collect();
        let _ = writeln!(
            out,
            "{:<44} {} {}",
            name,
            bar.into_iter().collect::<String>(),
            r.relation.as_str()
        );
    }
    out
}

fn all_events(store: &Store) -> Result<Vec<crate::model::TimelineEvent>> {
    let mut st = store.conn.prepare(
        "SELECT scope, ts, ts_end, category, source, subject, detail, user, source_file
         FROM events ORDER BY COALESCE(ts, 0) LIMIT 500000",
    )?;
    let rows = st.query_map([], |r| {
        Ok(crate::model::TimelineEvent {
            scope: r.get(0)?,
            ts: r.get(1)?,
            ts_end: r.get(2)?,
            category: r.get(3)?,
            source: r.get(4)?,
            subject: r.get(5)?,
            detail: r.get(6)?,
            user: r.get(7)?,
            source_file: r.get(8)?,
        })
    })?;
    Ok(rows.filter_map(|x| x.ok()).collect())
}

fn browser_rows(store: &Store) -> Result<Vec<crate::model::TimelineEvent>> {
    let mut st = store.conn.prepare(
        "SELECT scope, ts, ts_end, category, source, subject, detail, user, source_file
         FROM events WHERE category IN ('web_visit','ai_site_visit') ORDER BY COALESCE(ts, 0) LIMIT 500000",
    )?;
    let rows = st.query_map([], |r| {
        Ok(crate::model::TimelineEvent {
            scope: r.get(0)?,
            ts: r.get(1)?,
            ts_end: r.get(2)?,
            category: r.get(3)?,
            source: r.get(4)?,
            subject: r.get(5)?,
            detail: r.get(6)?,
            user: r.get(7)?,
            source_file: r.get(8)?,
        })
    })?;
    Ok(rows.filter_map(|x| x.ok()).collect())
}

pub fn relation_label(r: WindowRelation) -> &'static str {
    r.as_str()
}
