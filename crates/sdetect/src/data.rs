use anyhow::Result;
use sdcore::model::{Alert, ArtifactRecord, CaseMeta, CoverageNote, ScopeInfo};
use sdcore::store::Store;
use sdcore::window::{build_views, summarize, ProcessView, WindowSummary};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Clone)]
pub struct EventRow {
    pub scope: String,
    pub ts: Option<i64>,
    pub ts_end: Option<i64>,
    pub category: String,
    pub source: String,
    pub subject: String,
    pub detail: String,
    pub user: String,
}

#[derive(Clone)]
pub struct TreeNode {
    pub pid: i64,
    pub ppid: i64,
    pub name: String,
    pub image: String,
    pub start: Option<i64>,
    pub running: bool,
    pub scope: String,
    pub source: String,
}

pub struct CaseData {
    pub path: PathBuf,
    pub case: CaseMeta,
    pub scopes: Vec<ScopeInfo>,
    pub processes: Vec<ProcessView>,
    pub summary: WindowSummary,
    pub alerts: Vec<Alert>,
    pub coverage: Vec<CoverageNote>,
    pub artifacts: Vec<ArtifactRecord>,
    pub events: Vec<EventRow>,
    pub tree: Vec<TreeNode>,
    pub alert_by_key: BTreeMap<String, i64>,
    pub event_categories: Vec<String>,
    pub errors: Vec<(String, String, String, String)>,
    pub system_info: Vec<(String, String)>,
    pub workstation: Option<sdcore::workstation::WorkstationProfile>,
}

impl CaseData {
    pub fn load(path: &Path) -> Result<CaseData> {
        let store = Store::open_ro(path)?;
        let case = store.get_case();
        let rows = store.all_exec()?;
        let processes = build_views(&rows, case.window_start, case.window_end);
        let summary = summarize(&processes);
        let alerts = store.alerts()?;
        let coverage = store.coverage()?;
        let artifacts = store.artifacts()?;
        let scopes = store.scopes()?;

        let mut tree: Vec<TreeNode> = Vec::new();
        for r in &rows {
            if let (Some(pid), Some(ppid)) = (r.pid, r.ppid) {
                tree.push(TreeNode {
                    pid,
                    ppid,
                    name: r.name.clone(),
                    image: r.image.clone(),
                    start: r.start,
                    running: r.running_now,
                    scope: r.scope.clone(),
                    source: r.source.clone(),
                });
            }
        }
        tree.sort_by_key(|t| (t.scope.clone(), t.ppid, t.pid, t.start.unwrap_or(0)));
        tree.dedup_by(|a, b| a.pid == b.pid && a.scope == b.scope && a.image == b.image);

        let mut alert_by_key: BTreeMap<String, i64> = BTreeMap::new();
        for a in &alerts {
            let k = sdcore::model::normalize_path(&a.subject);
            let e = alert_by_key.entry(k).or_insert(0);
            if a.score > *e {
                *e = a.score;
            }
        }

        let mut events = Vec::new();
        let mut st = store.conn.prepare(
            "SELECT scope, ts, ts_end, category, source, subject, detail, user FROM events
             ORDER BY COALESCE(ts, 0) LIMIT 200000",
        )?;
        let it = st.query_map([], |r| {
            Ok(EventRow {
                scope: r.get(0)?,
                ts: r.get(1)?,
                ts_end: r.get(2)?,
                category: r.get(3)?,
                source: r.get(4)?,
                subject: r.get(5)?,
                detail: r.get(6)?,
                user: r.get::<_, Option<String>>(7)?.unwrap_or_default(),
            })
        })?;
        for e in it.flatten() {
            events.push(e);
        }
        let mut event_categories: Vec<String> =
            events.iter().map(|e| e.category.clone()).collect();
        event_categories.sort();
        event_categories.dedup();

        let errors = store.errors()?;

        let mut system_info = Vec::new();
        let mut st = store
            .conn
            .prepare("SELECT k, v FROM case_meta WHERE k LIKE '%system_info' OR k = 'host_virtualization'")?;
        let it = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in it.flatten() {
            system_info.push(row);
        }

        let workstation = store
            .get_meta("workstation_profile")
            .and_then(|v| serde_json::from_str(&v).ok());

        Ok(CaseData {
            workstation,
            path: path.to_path_buf(),
            case,
            scopes,
            processes,
            summary,
            alerts,
            coverage,
            artifacts,
            events,
            tree,
            alert_by_key,
            event_categories,
            errors,
            system_info,
        })
    }

    pub fn alert_score_for(&self, image: &str) -> i64 {
        let k = sdcore::model::normalize_path(image);
        self.alert_by_key.get(&k).copied().unwrap_or(0)
    }

    pub fn scope_ids(&self) -> Vec<String> {
        let mut v: Vec<String> = self.processes.iter().map(|p| p.scope.clone()).collect();
        for s in &self.scopes {
            v.push(s.id.clone());
        }
        v.sort();
        v.dedup();
        v
    }

    pub fn time_bounds(&self) -> (i64, i64) {
        let mut min = i64::MAX;
        let mut max = i64::MIN;
        for p in &self.processes {
            if let Some(s) = p.first_start {
                min = min.min(s);
                max = max.max(s);
            }
            if let Some(e) = p.last_end {
                max = max.max(e);
            }
        }
        if let Some(a) = self.case.window_start {
            min = min.min(a);
        }
        if let Some(b) = self.case.window_end {
            max = max.max(b);
        }
        if min == i64::MAX || max == i64::MIN {
            let now = sdcore::timeconv::now_ms();
            return (now - 3_600_000, now);
        }
        if max <= min {
            max = min + 3_600_000;
        }
        (min, max)
    }
}
