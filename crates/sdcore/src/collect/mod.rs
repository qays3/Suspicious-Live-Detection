pub mod nixart;
pub mod winart;

use crate::ai::Signatures;
use crate::hashutil::{sha256_bytes, write_and_hash};
use crate::model::{ArtifactRecord, CoverageNote, ExecRecord, TimelineEvent};
use crate::store::Store;
use crate::timeconv::now_ms;
use std::path::{Path, PathBuf};

pub struct Ctx<'a> {
    pub store: &'a mut Store,
    pub out_dir: PathBuf,
    pub scope: String,
    pub sigs: &'a Signatures,
    pub window: (Option<i64>, Option<i64>),
    pub copy_raw: bool,
    pub max_events: usize,
    pub deep: bool,
    pub execs: Vec<ExecRecord>,
    pub events: Vec<TimelineEvent>,
    pub progress: Option<crate::host::ProgressFn>,
    pub sources: Sources,
}

impl<'a> Ctx<'a> {
    pub fn stage<T>(&self, label: &str, f: impl FnOnce() -> T) -> T {
        let began = std::time::Instant::now();
        let out = f();
        let ms = began.elapsed().as_millis();
        if ms >= 250 {
            if let Some(p) = &self.progress {
                p(&format!("    {label}: {:.1} s", ms as f64 / 1000.0));
            }
        }
        out
    }
}

impl<'a> Ctx<'a> {
    pub fn new(
        store: &'a mut Store,
        out_dir: &Path,
        scope: &str,
        sigs: &'a Signatures,
        window: (Option<i64>, Option<i64>),
    ) -> Ctx<'a> {
        Ctx {
            store,
            out_dir: out_dir.to_path_buf(),
            scope: scope.to_string(),
            sigs,
            window,
            copy_raw: true,
            max_events: 400_000,
            deep: false,
            execs: Vec::new(),
            events: Vec::new(),
            progress: None,
            sources: Sources::default(),
        }
    }

    pub fn sanitize(logical: &str) -> String {
        logical
            .replace([':', '*', '?', '"', '<', '>', '|'], "_")
            .replace('\\', "/")
            .trim_start_matches('/')
            .to_string()
    }

    pub fn save_raw(&mut self, logical: &str, data: &[u8], note: &str) -> Option<String> {
        let rel = format!("{}/{}", Self::sanitize(&self.scope), Self::sanitize(logical));
        let dest = self.out_dir.join("artifacts").join(&rel);
        let hash = if self.copy_raw {
            write_and_hash(&dest, data).ok()?
        } else {
            sha256_bytes(data)
        };
        let rec = ArtifactRecord {
            scope: self.scope.clone(),
            logical: logical.to_string(),
            stored: if self.copy_raw { Some(rel.clone()) } else { None },
            size: data.len() as i64,
            sha256: Some(hash.clone()),
            collected_at: now_ms(),
            status: "collected".to_string(),
            note: note.to_string(),
        };
        let _ = self.store.put_artifact(&rec);
        Some(hash)
    }

    pub fn coverage(&mut self, artifact: &str, status: &str, note: &str) {
        let _ = self.store.put_coverage(&CoverageNote {
            scope: self.scope.clone(),
            artifact: artifact.to_string(),
            status: status.to_string(),
            note: note.to_string(),
        });
    }

    pub fn error(&mut self, stage: &str, target: &str, message: &str) {
        self.store.put_error(&self.scope, stage, target, message);
    }

    pub fn push_exec(&mut self, e: ExecRecord) {
        self.execs.push(e);
    }

    pub fn push_execs(&mut self, list: Vec<ExecRecord>) {
        self.execs.extend(list);
    }

    pub fn push_event(&mut self, e: TimelineEvent) {
        if self.events.len() < self.max_events {
            self.events.push(e);
        }
    }

    pub fn push_events(&mut self, list: Vec<TimelineEvent>) {
        for e in list {
            self.push_event(e);
        }
    }

    pub fn flush(&mut self) -> anyhow::Result<()> {
        let execs = std::mem::take(&mut self.execs);
        let events = std::mem::take(&mut self.events);
        self.store.put_execs(&execs)?;
        self.store.put_events(&events)?;
        Ok(())
    }

    pub fn in_window(&self, ts: Option<i64>) -> bool {
        match (ts, self.window.0, self.window.1) {
            (Some(t), Some(a), Some(b)) => t >= a && t <= b,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sources {
    pub live: bool,
    pub registry: bool,
    pub amcache: bool,
    pub prefetch: bool,
    pub srum: bool,
    pub event_logs: bool,
    pub tasks: bool,
    pub users: bool,
    pub browser: bool,
    pub recycle: bool,
    pub filesystem: bool,
    pub raw_volume: bool,
    pub vms: bool,
}

impl Default for Sources {
    fn default() -> Self {
        Sources {
            live: true,
            registry: true,
            amcache: true,
            prefetch: true,
            srum: true,
            event_logs: true,
            tasks: true,
            users: true,
            browser: true,
            recycle: true,
            filesystem: true,
            raw_volume: true,
            vms: true,
        }
    }
}

impl Sources {
    pub fn all() -> Sources {
        Sources::default()
    }

    pub fn none() -> Sources {
        Sources {
            live: false,
            registry: false,
            amcache: false,
            prefetch: false,
            srum: false,
            event_logs: false,
            tasks: false,
            users: false,
            browser: false,
            recycle: false,
            filesystem: false,
            raw_volume: false,
            vms: false,
        }
    }

    pub fn labelled(&self) -> Vec<(&'static str, bool)> {
        vec![
            ("live processes and sockets", self.live),
            ("registry hives", self.registry),
            ("amcache", self.amcache),
            ("prefetch", self.prefetch),
            ("srum", self.srum),
            ("event logs", self.event_logs),
            ("scheduled tasks", self.tasks),
            ("user profiles", self.users),
            ("browsers", self.browser),
            ("recycle bin", self.recycle),
            ("file walk", self.filesystem),
            ("raw volume: mft and usn journal", self.raw_volume),
            ("virtual machines", self.vms),
        ]
    }

    pub fn chosen(&self) -> Vec<&'static str> {
        self.labelled()
            .into_iter()
            .filter(|(_, on)| *on)
            .map(|(n, _)| n)
            .collect()
    }
}
