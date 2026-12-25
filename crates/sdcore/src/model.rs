use serde::{Deserialize, Serialize};

pub const SCOPE_HOST: &str = "host";

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EvidenceKind {
    Interval,
    StartOnly,
    EndOnly,
    RunTimes,
    LastRunOnly,
    FirstSeenOnDisk,
    BucketPresence,
    ExistenceOnly,
    Reference,
}

impl EvidenceKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            EvidenceKind::Interval => "interval",
            EvidenceKind::StartOnly => "start_only",
            EvidenceKind::EndOnly => "end_only",
            EvidenceKind::RunTimes => "run_times",
            EvidenceKind::LastRunOnly => "last_run_only",
            EvidenceKind::FirstSeenOnDisk => "first_seen_on_disk",
            EvidenceKind::BucketPresence => "bucket_presence",
            EvidenceKind::ExistenceOnly => "existence_only",
            EvidenceKind::Reference => "reference",
        }
    }
    pub fn from_str(s: &str) -> EvidenceKind {
        match s {
            "interval" => EvidenceKind::Interval,
            "start_only" => EvidenceKind::StartOnly,
            "end_only" => EvidenceKind::EndOnly,
            "run_times" => EvidenceKind::RunTimes,
            "last_run_only" => EvidenceKind::LastRunOnly,
            "first_seen_on_disk" => EvidenceKind::FirstSeenOnDisk,
            "bucket_presence" => EvidenceKind::BucketPresence,
            "reference" => EvidenceKind::Reference,
            _ => EvidenceKind::ExistenceOnly,
        }
    }
    pub fn is_timed(&self) -> bool {
        !matches!(self, EvidenceKind::ExistenceOnly | EvidenceKind::Reference)
    }
    pub fn weight(&self) -> u8 {
        match self {
            EvidenceKind::Interval => 100,
            EvidenceKind::StartOnly => 90,
            EvidenceKind::BucketPresence => 80,
            EvidenceKind::RunTimes => 75,
            EvidenceKind::EndOnly => 60,
            EvidenceKind::LastRunOnly => 55,
            EvidenceKind::FirstSeenOnDisk => 45,
            EvidenceKind::Reference => 20,
            EvidenceKind::ExistenceOnly => 10,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct ExecRecord {
    pub scope: String,
    pub image: String,
    pub name: String,
    pub pid: Option<i64>,
    pub ppid: Option<i64>,
    pub user: Option<String>,
    pub cmdline: Option<String>,
    pub sha1: Option<String>,
    pub sha256: Option<String>,
    pub size: Option<i64>,
    pub start: Option<i64>,
    pub end: Option<i64>,
    pub running_now: bool,
    pub evidence: Option<EvidenceKind>,
    pub source: String,
    pub source_file: Option<String>,
    pub run_count: Option<i64>,
    pub detail: Option<String>,
}

impl ExecRecord {
    pub fn new(scope: &str, source: &str, image: &str, evidence: EvidenceKind) -> ExecRecord {
        let name = basename(image);
        ExecRecord {
            scope: scope.to_string(),
            image: image.to_string(),
            name,
            evidence: Some(evidence),
            source: source.to_string(),
            ..Default::default()
        }
    }
    pub fn with_start(mut self, ts: i64) -> Self {
        self.start = Some(ts);
        self
    }
    pub fn with_end(mut self, ts: i64) -> Self {
        self.end = Some(ts);
        self
    }
    pub fn with_pid(mut self, pid: i64) -> Self {
        self.pid = Some(pid);
        self
    }
    pub fn with_ppid(mut self, ppid: i64) -> Self {
        self.ppid = Some(ppid);
        self
    }
    pub fn with_user(mut self, u: &str) -> Self {
        if !u.is_empty() {
            self.user = Some(u.to_string());
        }
        self
    }
    pub fn with_cmd(mut self, c: &str) -> Self {
        if !c.is_empty() {
            self.cmdline = Some(c.to_string());
        }
        self
    }
    pub fn with_source_file(mut self, f: &str) -> Self {
        self.source_file = Some(f.to_string());
        self
    }
    pub fn with_detail(mut self, d: &str) -> Self {
        self.detail = Some(d.to_string());
        self
    }
    pub fn key(&self) -> String {
        normalize_path(&self.image)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct TimelineEvent {
    pub scope: String,
    pub ts: Option<i64>,
    pub ts_end: Option<i64>,
    pub category: String,
    pub source: String,
    pub subject: String,
    pub detail: String,
    pub user: Option<String>,
    pub source_file: Option<String>,
}

impl TimelineEvent {
    pub fn new(scope: &str, category: &str, source: &str, subject: &str) -> TimelineEvent {
        TimelineEvent {
            scope: scope.to_string(),
            category: category.to_string(),
            source: source.to_string(),
            subject: subject.to_string(),
            ..Default::default()
        }
    }
    pub fn at(mut self, ts: i64) -> Self {
        self.ts = Some(ts);
        self
    }
    pub fn until(mut self, ts: i64) -> Self {
        self.ts_end = Some(ts);
        self
    }
    pub fn detail(mut self, d: &str) -> Self {
        self.detail = d.to_string();
        self
    }
    pub fn user(mut self, u: &str) -> Self {
        if !u.is_empty() {
            self.user = Some(u.to_string());
        }
        self
    }
    pub fn file(mut self, f: &str) -> Self {
        self.source_file = Some(f.to_string());
        self
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
    pub fn from_str(s: &str) -> Severity {
        match s {
            "critical" => Severity::Critical,
            "high" => Severity::High,
            "medium" => Severity::Medium,
            "low" => Severity::Low,
            _ => Severity::Info,
        }
    }
    pub fn from_score(score: i64) -> Severity {
        match score {
            s if s >= 90 => Severity::Critical,
            s if s >= 65 => Severity::High,
            s if s >= 40 => Severity::Medium,
            s if s >= 15 => Severity::Low,
            _ => Severity::Info,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Alert {
    pub scope: String,
    pub kind: String,
    pub severity: Severity,
    pub score: i64,
    pub title: String,
    pub subject: String,
    pub in_window: bool,
    pub new_vs_baseline: bool,
    pub evidence: Vec<String>,
    pub first_seen: Option<i64>,
    pub last_seen: Option<i64>,
}

impl Alert {
    pub fn new(scope: &str, kind: &str, title: &str, subject: &str) -> Alert {
        Alert {
            scope: scope.to_string(),
            kind: kind.to_string(),
            severity: Severity::Info,
            score: 0,
            title: title.to_string(),
            subject: subject.to_string(),
            in_window: false,
            new_vs_baseline: false,
            evidence: Vec::new(),
            first_seen: None,
            last_seen: None,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ArtifactRecord {
    pub scope: String,
    pub logical: String,
    pub stored: Option<String>,
    pub size: i64,
    pub sha256: Option<String>,
    pub collected_at: i64,
    pub status: String,
    pub note: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CoverageNote {
    pub scope: String,
    pub artifact: String,
    pub status: String,
    pub note: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct ScopeInfo {
    pub id: String,
    pub kind: String,
    pub os: String,
    pub label: String,
    pub source: String,
    pub parent: Option<String>,
    pub detail: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct CaseMeta {
    pub case_id: String,
    pub operator: String,
    pub tool_version: String,
    pub started_at: i64,
    pub finished_at: Option<i64>,
    pub host_name: String,
    pub host_os: String,
    pub window_start: Option<i64>,
    pub window_end: Option<i64>,
    pub notes: String,
}

pub fn basename(p: &str) -> String {
    let p = p.trim_end_matches(['/', '\\']);
    match p.rfind(['/', '\\']) {
        Some(i) => p[i + 1..].to_string(),
        None => p.to_string(),
    }
}

pub fn normalize_path(p: &str) -> String {
    let mut s = p.replace('/', "\\").to_lowercase();
    for (from, to) in [
        ("\\??\\", ""),
        ("\\device\\harddiskvolume1\\", "c:\\"),
        ("\\device\\harddiskvolume2\\", "c:\\"),
        ("\\device\\harddiskvolume3\\", "c:\\"),
        ("\\systemroot\\", "c:\\windows\\"),
        ("%systemroot%\\", "c:\\windows\\"),
    ] {
        if s.starts_with(from) {
            s = format!("{}{}", to, &s[from.len()..]);
        }
    }
    s
}
