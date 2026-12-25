use crate::model::*;
use anyhow::Result;
use rusqlite::{params, Connection};
use std::path::Path;

pub struct Store {
    pub conn: Connection,
}

const SCHEMA: &str = r#"
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;

CREATE TABLE IF NOT EXISTS case_meta (
  k TEXT PRIMARY KEY,
  v TEXT
);

CREATE TABLE IF NOT EXISTS scopes (
  id TEXT PRIMARY KEY,
  kind TEXT,
  os TEXT,
  label TEXT,
  source TEXT,
  parent TEXT,
  detail TEXT
);

CREATE TABLE IF NOT EXISTS artifacts (
  id INTEGER PRIMARY KEY,
  scope TEXT,
  logical TEXT,
  stored TEXT,
  size INTEGER,
  sha256 TEXT,
  collected_at INTEGER,
  status TEXT,
  note TEXT
);

CREATE TABLE IF NOT EXISTS coverage (
  id INTEGER PRIMARY KEY,
  scope TEXT,
  artifact TEXT,
  status TEXT,
  note TEXT
);

CREATE TABLE IF NOT EXISTS exec (
  id INTEGER PRIMARY KEY,
  scope TEXT,
  image TEXT,
  key TEXT,
  name TEXT,
  pid INTEGER,
  ppid INTEGER,
  user TEXT,
  cmdline TEXT,
  sha1 TEXT,
  sha256 TEXT,
  size INTEGER,
  start INTEGER,
  end INTEGER,
  running_now INTEGER,
  evidence TEXT,
  source TEXT,
  source_file TEXT,
  run_count INTEGER,
  detail TEXT
);
CREATE INDEX IF NOT EXISTS exec_key ON exec(key);
CREATE INDEX IF NOT EXISTS exec_start ON exec(start);
CREATE INDEX IF NOT EXISTS exec_scope ON exec(scope);

CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY,
  scope TEXT,
  ts INTEGER,
  ts_end INTEGER,
  category TEXT,
  source TEXT,
  subject TEXT,
  detail TEXT,
  user TEXT,
  source_file TEXT
);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS events_cat ON events(category);

CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY,
  scope TEXT,
  kind TEXT,
  severity TEXT,
  score INTEGER,
  title TEXT,
  subject TEXT,
  in_window INTEGER,
  new_vs_baseline INTEGER,
  evidence TEXT,
  first_seen INTEGER,
  last_seen INTEGER
);

CREATE TABLE IF NOT EXISTS errors (
  id INTEGER PRIMARY KEY,
  scope TEXT,
  stage TEXT,
  target TEXT,
  message TEXT
);
"#;

impl Store {
    pub fn open(path: &Path) -> Result<Store> {
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p).ok();
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(SCHEMA)?;
        Ok(Store { conn })
    }

    pub fn open_ro(path: &Path) -> Result<Store> {
        let conn = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
        )?;
        Ok(Store { conn })
    }

    pub fn set_meta(&self, k: &str, v: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO case_meta(k,v) VALUES(?1,?2) ON CONFLICT(k) DO UPDATE SET v=?2",
            params![k, v],
        )?;
        Ok(())
    }

    pub fn get_meta(&self, k: &str) -> Option<String> {
        self.conn
            .query_row("SELECT v FROM case_meta WHERE k=?1", params![k], |r| r.get(0))
            .ok()
    }

    pub fn put_case(&self, m: &CaseMeta) -> Result<()> {
        self.set_meta("case_id", &m.case_id)?;
        self.set_meta("operator", &m.operator)?;
        self.set_meta("tool_version", &m.tool_version)?;
        self.set_meta("started_at", &m.started_at.to_string())?;
        if let Some(f) = m.finished_at {
            self.set_meta("finished_at", &f.to_string())?;
        }
        self.set_meta("host_name", &m.host_name)?;
        self.set_meta("host_os", &m.host_os)?;
        if let Some(w) = m.window_start {
            self.set_meta("window_start", &w.to_string())?;
        }
        if let Some(w) = m.window_end {
            self.set_meta("window_end", &w.to_string())?;
        }
        self.set_meta("notes", &m.notes)?;
        Ok(())
    }

    pub fn get_case(&self) -> CaseMeta {
        let g = |k: &str| self.get_meta(k).unwrap_or_default();
        let gi = |k: &str| self.get_meta(k).and_then(|v| v.parse::<i64>().ok());
        CaseMeta {
            case_id: g("case_id"),
            operator: g("operator"),
            tool_version: g("tool_version"),
            started_at: gi("started_at").unwrap_or(0),
            finished_at: gi("finished_at"),
            host_name: g("host_name"),
            host_os: g("host_os"),
            window_start: gi("window_start"),
            window_end: gi("window_end"),
            notes: g("notes"),
        }
    }

    pub fn put_scope(&self, s: &ScopeInfo) -> Result<()> {
        self.conn.execute(
            "INSERT INTO scopes(id,kind,os,label,source,parent,detail) VALUES(?1,?2,?3,?4,?5,?6,?7)
             ON CONFLICT(id) DO UPDATE SET kind=?2,os=?3,label=?4,source=?5,parent=?6,detail=?7",
            params![s.id, s.kind, s.os, s.label, s.source, s.parent, s.detail],
        )?;
        Ok(())
    }

    pub fn scopes(&self) -> Result<Vec<ScopeInfo>> {
        let mut st = self
            .conn
            .prepare("SELECT id,kind,os,label,source,parent,detail FROM scopes ORDER BY id")?;
        let rows = st.query_map([], |r| {
            Ok(ScopeInfo {
                id: r.get(0)?,
                kind: r.get(1)?,
                os: r.get(2)?,
                label: r.get(3)?,
                source: r.get(4)?,
                parent: r.get(5)?,
                detail: r.get(6)?,
            })
        })?;
        Ok(rows.filter_map(|x| x.ok()).collect())
    }

    pub fn put_exec(&self, e: &ExecRecord) -> Result<()> {
        self.conn.execute(
            "INSERT INTO exec(scope,image,key,name,pid,ppid,user,cmdline,sha1,sha256,size,start,end,running_now,evidence,source,source_file,run_count,detail)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19)",
            params![
                e.scope,
                e.image,
                e.key(),
                e.name,
                e.pid,
                e.ppid,
                e.user,
                e.cmdline,
                e.sha1,
                e.sha256,
                e.size,
                e.start,
                e.end,
                e.running_now as i32,
                e.evidence.map(|x| x.as_str().to_string()),
                e.source,
                e.source_file,
                e.run_count,
                e.detail
            ],
        )?;
        Ok(())
    }

    pub fn put_execs(&mut self, list: &[ExecRecord]) -> Result<()> {
        let tx = self.conn.transaction()?;
        {
            let mut st = tx.prepare(
                "INSERT INTO exec(scope,image,key,name,pid,ppid,user,cmdline,sha1,sha256,size,start,end,running_now,evidence,source,source_file,run_count,detail)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19)",
            )?;
            for e in list {
                st.execute(params![
                    e.scope,
                    e.image,
                    e.key(),
                    e.name,
                    e.pid,
                    e.ppid,
                    e.user,
                    e.cmdline,
                    e.sha1,
                    e.sha256,
                    e.size,
                    e.start,
                    e.end,
                    e.running_now as i32,
                    e.evidence.map(|x| x.as_str().to_string()),
                    e.source,
                    e.source_file,
                    e.run_count,
                    e.detail
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn put_events(&mut self, list: &[TimelineEvent]) -> Result<()> {
        let tx = self.conn.transaction()?;
        {
            let mut st = tx.prepare(
                "INSERT INTO events(scope,ts,ts_end,category,source,subject,detail,user,source_file)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            )?;
            for e in list {
                st.execute(params![
                    e.scope, e.ts, e.ts_end, e.category, e.source, e.subject, e.detail, e.user,
                    e.source_file
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn put_alert(&self, a: &Alert) -> Result<()> {
        self.conn.execute(
            "INSERT INTO alerts(scope,kind,severity,score,title,subject,in_window,new_vs_baseline,evidence,first_seen,last_seen)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
            params![
                a.scope,
                a.kind,
                a.severity.as_str(),
                a.score,
                a.title,
                a.subject,
                a.in_window as i32,
                a.new_vs_baseline as i32,
                serde_json::to_string(&a.evidence).unwrap_or_default(),
                a.first_seen,
                a.last_seen
            ],
        )?;
        Ok(())
    }

    pub fn put_artifact(&self, a: &ArtifactRecord) -> Result<()> {
        self.conn.execute(
            "INSERT INTO artifacts(scope,logical,stored,size,sha256,collected_at,status,note)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            params![a.scope, a.logical, a.stored, a.size, a.sha256, a.collected_at, a.status, a.note],
        )?;
        Ok(())
    }

    pub fn put_coverage(&self, c: &CoverageNote) -> Result<()> {
        self.conn.execute(
            "INSERT INTO coverage(scope,artifact,status,note) VALUES(?1,?2,?3,?4)",
            params![c.scope, c.artifact, c.status, c.note],
        )?;
        Ok(())
    }

    pub fn put_error(&self, scope: &str, stage: &str, target: &str, message: &str) {
        let _ = self.conn.execute(
            "INSERT INTO errors(scope,stage,target,message) VALUES(?1,?2,?3,?4)",
            params![scope, stage, target, message],
        );
    }

    pub fn count_alerts(&self) -> Result<i64> {
        let n: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM alerts", [], |r| r.get(0))
            .unwrap_or(0);
        Ok(n)
    }

    pub fn alerts(&self) -> Result<Vec<Alert>> {
        let mut st = self.conn.prepare(
            "SELECT scope,kind,severity,score,title,subject,in_window,new_vs_baseline,evidence,first_seen,last_seen
             FROM alerts ORDER BY score DESC",
        )?;
        let rows = st.query_map([], |r| {
            let ev: String = r.get(8)?;
            Ok(Alert {
                scope: r.get(0)?,
                kind: r.get(1)?,
                severity: Severity::from_str(&r.get::<_, String>(2)?),
                score: r.get(3)?,
                title: r.get(4)?,
                subject: r.get(5)?,
                in_window: r.get::<_, i32>(6)? != 0,
                new_vs_baseline: r.get::<_, i32>(7)? != 0,
                evidence: serde_json::from_str(&ev).unwrap_or_default(),
                first_seen: r.get(9)?,
                last_seen: r.get(10)?,
            })
        })?;
        Ok(rows.filter_map(|x| x.ok()).collect())
    }

    pub fn coverage(&self) -> Result<Vec<CoverageNote>> {
        let mut st = self
            .conn
            .prepare("SELECT scope,artifact,status,note FROM coverage ORDER BY scope,artifact")?;
        let rows = st.query_map([], |r| {
            Ok(CoverageNote {
                scope: r.get(0)?,
                artifact: r.get(1)?,
                status: r.get(2)?,
                note: r.get(3)?,
            })
        })?;
        Ok(rows.filter_map(|x| x.ok()).collect())
    }

    pub fn artifacts(&self) -> Result<Vec<ArtifactRecord>> {
        let mut st = self.conn.prepare(
            "SELECT scope,logical,stored,size,sha256,collected_at,status,note FROM artifacts ORDER BY logical",
        )?;
        let rows = st.query_map([], |r| {
            Ok(ArtifactRecord {
                scope: r.get(0)?,
                logical: r.get(1)?,
                stored: r.get(2)?,
                size: r.get(3)?,
                sha256: r.get(4)?,
                collected_at: r.get(5)?,
                status: r.get(6)?,
                note: r.get(7)?,
            })
        })?;
        Ok(rows.filter_map(|x| x.ok()).collect())
    }

    pub fn events_in(&self, start: Option<i64>, end: Option<i64>) -> Result<Vec<TimelineEvent>> {
        let s = start.unwrap_or(i64::MIN / 4);
        let e = end.unwrap_or(i64::MAX / 4);
        let mut st = self.conn.prepare(
            "SELECT scope,ts,ts_end,category,source,subject,detail,user,source_file FROM events
             WHERE ts IS NOT NULL AND ts <= ?2 AND (COALESCE(ts_end, ts) >= ?1)
             ORDER BY ts",
        )?;
        let rows = st.query_map(params![s, e], |r| {
            Ok(TimelineEvent {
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

    pub fn all_exec(&self) -> Result<Vec<ExecRow>> {
        self.query_exec("1=1", &[])
    }

    pub fn query_exec(&self, where_sql: &str, p: &[&dyn rusqlite::ToSql]) -> Result<Vec<ExecRow>> {
        let sql = format!(
            "SELECT id,scope,image,key,name,pid,ppid,user,cmdline,sha256,start,end,running_now,evidence,source,source_file,run_count,detail
             FROM exec WHERE {where_sql} ORDER BY COALESCE(start, 0)"
        );
        let mut st = self.conn.prepare(&sql)?;
        let rows = st.query_map(p, |r| {
            Ok(ExecRow {
                id: r.get(0)?,
                scope: r.get(1)?,
                image: r.get(2)?,
                key: r.get(3)?,
                name: r.get(4)?,
                pid: r.get(5)?,
                ppid: r.get(6)?,
                user: r.get(7)?,
                cmdline: r.get(8)?,
                sha256: r.get(9)?,
                start: r.get(10)?,
                end: r.get(11)?,
                running_now: r.get::<_, i32>(12)? != 0,
                evidence: r.get(13)?,
                source: r.get(14)?,
                source_file: r.get(15)?,
                run_count: r.get(16)?,
                detail: r.get(17)?,
            })
        })?;
        Ok(rows.filter_map(|x| x.ok()).collect())
    }

    pub fn errors(&self) -> Result<Vec<(String, String, String, String)>> {
        let mut st = self
            .conn
            .prepare("SELECT scope,stage,target,message FROM errors ORDER BY id")?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
        Ok(rows.filter_map(|x| x.ok()).collect())
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ExecRow {
    pub id: i64,
    pub scope: String,
    pub image: String,
    pub key: String,
    pub name: String,
    pub pid: Option<i64>,
    pub ppid: Option<i64>,
    pub user: Option<String>,
    pub cmdline: Option<String>,
    pub sha256: Option<String>,
    pub start: Option<i64>,
    pub end: Option<i64>,
    pub running_now: bool,
    pub evidence: Option<String>,
    pub source: String,
    pub source_file: Option<String>,
    pub run_count: Option<i64>,
    pub detail: Option<String>,
}
