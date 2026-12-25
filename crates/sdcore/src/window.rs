use crate::model::{normalize_path, EvidenceKind};
use crate::store::{ExecRow, Store};
use anyhow::Result;
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowRelation {
    StartedInWindow,
    StartedBeforeStillRunning,
    StartedBeforeEndUnknown,
    StartedBeforeEndedInWindow,
    ActiveInWindow,
    EndedInWindow,
    OutsideWindow,
    Untimed,
}

impl WindowRelation {
    pub fn as_str(&self) -> &'static str {
        match self {
            WindowRelation::StartedInWindow => "started_in_window",
            WindowRelation::StartedBeforeStillRunning => "started_before_still_running",
            WindowRelation::StartedBeforeEndUnknown => "started_before_end_unknown",
            WindowRelation::StartedBeforeEndedInWindow => "started_before_ended_in_window",
            WindowRelation::ActiveInWindow => "active_in_window",
            WindowRelation::EndedInWindow => "ended_in_window",
            WindowRelation::OutsideWindow => "outside_window",
            WindowRelation::Untimed => "untimed",
        }
    }
    pub fn counts_in_window(&self) -> bool {
        !matches!(self, WindowRelation::OutsideWindow | WindowRelation::Untimed)
    }
}

#[derive(Serialize, Clone, Debug)]
pub struct ProcessView {
    pub key: String,
    pub scope: String,
    pub image: String,
    pub name: String,
    pub pids: Vec<i64>,
    pub ppids: Vec<i64>,
    pub users: Vec<String>,
    pub cmdlines: Vec<String>,
    pub first_start: Option<i64>,
    pub last_end: Option<i64>,
    pub running_now: bool,
    pub best_evidence: EvidenceKind,
    pub sources: Vec<String>,
    pub relation: WindowRelation,
    pub confidence: u8,
    pub run_count: Option<i64>,
    pub sha256: Option<String>,
    pub rows: Vec<i64>,
    pub intervals: Vec<(Option<i64>, Option<i64>)>,
    pub notes: Vec<String>,
}

pub fn relation_for(
    start: Option<i64>,
    end: Option<i64>,
    running_now: bool,
    evidence: EvidenceKind,
    ws: Option<i64>,
    we: Option<i64>,
) -> WindowRelation {
    if !evidence.is_timed() {
        return WindowRelation::Untimed;
    }
    let (ws, we) = match (ws, we) {
        (Some(a), Some(b)) => (a, b),
        (Some(a), None) => (a, i64::MAX / 4),
        (None, Some(b)) => (i64::MIN / 4, b),
        (None, None) => return WindowRelation::ActiveInWindow,
    };
    let eff_end = if running_now { i64::MAX / 4 } else { end.unwrap_or(i64::MAX / 4) };
    match start {
        Some(s) => {
            if s > we {
                return WindowRelation::OutsideWindow;
            }
            if eff_end < ws {
                return WindowRelation::OutsideWindow;
            }
            if s >= ws {
                WindowRelation::StartedInWindow
            } else if running_now {
                WindowRelation::StartedBeforeStillRunning
            } else if end.is_none() {
                WindowRelation::StartedBeforeEndUnknown
            } else if eff_end <= we {
                WindowRelation::StartedBeforeEndedInWindow
            } else {
                WindowRelation::ActiveInWindow
            }
        }
        None => match end {
            Some(e) if e >= ws && e <= we => WindowRelation::EndedInWindow,
            Some(_) => WindowRelation::OutsideWindow,
            None => WindowRelation::Untimed,
        },
    }
}

fn pick_better(a: WindowRelation, b: WindowRelation) -> WindowRelation {
    let rank = |r: WindowRelation| match r {
        WindowRelation::StartedInWindow => 6,
        WindowRelation::StartedBeforeStillRunning => 5,
        WindowRelation::StartedBeforeEndUnknown => 5,
        WindowRelation::ActiveInWindow => 4,
        WindowRelation::StartedBeforeEndedInWindow => 3,
        WindowRelation::EndedInWindow => 2,
        WindowRelation::OutsideWindow => 1,
        WindowRelation::Untimed => 0,
    };
    if rank(a) >= rank(b) {
        a
    } else {
        b
    }
}

pub fn build_views(rows: &[ExecRow], ws: Option<i64>, we: Option<i64>) -> Vec<ProcessView> {
    let mut map: BTreeMap<(String, String), ProcessView> = BTreeMap::new();
    for r in rows {
        let ev = EvidenceKind::from_str(r.evidence.as_deref().unwrap_or("existence_only"));
        let rel = relation_for(r.start, r.end, r.running_now, ev, ws, we);
        let key = if r.key.is_empty() {
            normalize_path(&r.image)
        } else {
            r.key.clone()
        };
        let entry = map.entry((r.scope.clone(), key.clone())).or_insert_with(|| ProcessView {
            key: key.clone(),
            scope: r.scope.clone(),
            image: r.image.clone(),
            name: r.name.clone(),
            pids: vec![],
            ppids: vec![],
            users: vec![],
            cmdlines: vec![],
            first_start: None,
            last_end: None,
            running_now: false,
            best_evidence: ev,
            sources: vec![],
            relation: WindowRelation::Untimed,
            confidence: 0,
            run_count: None,
            sha256: None,
            rows: vec![],
            intervals: vec![],
            notes: vec![],
        });
        entry.rows.push(r.id);
        if let Some(p) = r.pid {
            if !entry.pids.contains(&p) {
                entry.pids.push(p);
            }
        }
        if let Some(p) = r.ppid {
            if !entry.ppids.contains(&p) {
                entry.ppids.push(p);
            }
        }
        if let Some(u) = &r.user {
            if !u.is_empty() && !entry.users.contains(u) {
                entry.users.push(u.clone());
            }
        }
        if let Some(c) = &r.cmdline {
            if !c.is_empty() && !entry.cmdlines.contains(c) {
                entry.cmdlines.push(c.clone());
            }
        }
        if !entry.sources.contains(&r.source) {
            entry.sources.push(r.source.clone());
        }
        if r.sha256.is_some() && entry.sha256.is_none() {
            entry.sha256 = r.sha256.clone();
        }
        if let Some(rc) = r.run_count {
            entry.run_count = Some(entry.run_count.unwrap_or(0).max(rc));
        }
        if r.running_now {
            entry.running_now = true;
        }
        if let Some(s) = r.start {
            entry.first_start = Some(match entry.first_start {
                Some(c) => c.min(s),
                None => s,
            });
        }
        if let Some(e) = r.end {
            entry.last_end = Some(match entry.last_end {
                Some(c) => c.max(e),
                None => e,
            });
        }
        if r.start.is_some() || r.end.is_some() {
            entry.intervals.push((r.start, r.end));
        }
        if ev.weight() > entry.best_evidence.weight() {
            entry.best_evidence = ev;
        }
        entry.relation = pick_better(entry.relation, rel);
        if let Some(d) = &r.detail {
            if !d.is_empty() && !entry.notes.contains(d) {
                entry.notes.push(d.clone());
            }
        }
    }
    let mut out: Vec<ProcessView> = map.into_values().collect();
    for v in out.iter_mut() {
        v.confidence = confidence_for(v);
        v.intervals.sort();
    }
    out.sort_by(|a, b| {
        b.relation
            .counts_in_window()
            .cmp(&a.relation.counts_in_window())
            .then(a.first_start.unwrap_or(i64::MAX).cmp(&b.first_start.unwrap_or(i64::MAX)))
    });
    out
}

fn confidence_for(v: &ProcessView) -> u8 {
    let mut c = v.best_evidence.weight();
    let extra = (v.sources.len().saturating_sub(1) as u8).saturating_mul(5);
    c = c.saturating_add(extra).min(100);
    if v.running_now {
        c = 100;
    }
    c
}

pub fn load_views(store: &Store, scope: Option<&str>) -> Result<Vec<ProcessView>> {
    let case = store.get_case();
    let rows = match scope {
        Some(s) => store.query_exec("scope = ?1", &[&s])?,
        None => store.all_exec()?,
    };
    Ok(build_views(&rows, case.window_start, case.window_end))
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct WindowSummary {
    pub started_in_window: usize,
    pub started_before_still_running: usize,
    pub started_before_end_unknown: usize,
    pub started_before_ended_in_window: usize,
    pub active_in_window: usize,
    pub ended_in_window: usize,
    pub outside_window: usize,
    pub untimed: usize,
}

pub fn summarize(views: &[ProcessView]) -> WindowSummary {
    let mut s = WindowSummary::default();
    for v in views {
        match v.relation {
            WindowRelation::StartedInWindow => s.started_in_window += 1,
            WindowRelation::StartedBeforeStillRunning => s.started_before_still_running += 1,
            WindowRelation::StartedBeforeEndUnknown => s.started_before_end_unknown += 1,
            WindowRelation::StartedBeforeEndedInWindow => s.started_before_ended_in_window += 1,
            WindowRelation::ActiveInWindow => s.active_in_window += 1,
            WindowRelation::EndedInWindow => s.ended_in_window += 1,
            WindowRelation::OutsideWindow => s.outside_window += 1,
            WindowRelation::Untimed => s.untimed += 1,
        }
    }
    s
}
