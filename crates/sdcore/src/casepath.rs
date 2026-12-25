use anyhow::Result;
use std::path::{Path, PathBuf};

pub const SECTION_ARTIFACTS: &str = "artifacts";
pub const SECTION_PROCESS_MAP: &str = "process-map";
pub const SECTION_PROCESS_TREE: &str = "process-tree";
pub const SECTION_PROCESSES: &str = "processes";
pub const SECTION_EVENTS: &str = "events";
pub const SECTION_COVERAGE: &str = "coverage";
pub const SECTION_ALERTS: &str = "alerts";
pub const SECTION_BROWSER: &str = "browser";
pub const SECTION_VM: &str = "virtual-machines";
pub const SECTION_WORKSTATION: &str = "workstation";
pub const SECTION_LIVE: &str = "live";
pub const SECTION_TIMELINE: &str = "timeline";

pub const ALL_SECTIONS: &[&str] = &[
    SECTION_ARTIFACTS,
    SECTION_WORKSTATION,
    SECTION_LIVE,
    SECTION_PROCESS_MAP,
    SECTION_PROCESS_TREE,
    SECTION_PROCESSES,
    SECTION_TIMELINE,
    SECTION_EVENTS,
    SECTION_BROWSER,
    SECTION_VM,
    SECTION_ALERTS,
    SECTION_COVERAGE,
];

#[derive(Debug, Clone)]
pub struct CaseLayout {
    root: PathBuf,
    workstation: String,
}

pub fn sanitize_name(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "unknown-workstation".to_string()
    } else {
        trimmed
    }
}

pub fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|v| v.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn run_stamp() -> String {
    crate::timeconv::fmt_ms_local(crate::timeconv::now_ms())
        .chars()
        .map(|c| match c {
            '0'..='9' => c,
            '-' => '-',
            _ => '_',
        })
        .collect::<String>()
        .split('_')
        .filter(|p| !p.is_empty())
        .take(4)
        .collect::<Vec<_>>()
        .join("-")
}

impl CaseLayout {
    pub fn new(base: &Path, workstation: &str) -> CaseLayout {
        CaseLayout::for_run(base, workstation, &run_stamp())
    }

    pub fn for_run(base: &Path, workstation: &str, run: &str) -> CaseLayout {
        let name = sanitize_name(workstation);
        let run = sanitize_name(run);
        let root = base
            .join("case")
            .join(&name)
            .join(&run)
            .join("findings");
        CaseLayout { root, workstation: name }
    }

    pub fn beside_executable(workstation: &str) -> CaseLayout {
        CaseLayout::new(&exe_dir(), workstation)
    }

    pub fn from_existing(root: &Path) -> CaseLayout {
        let workstation = root
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.file_name())
            .map(|v| v.to_string_lossy().to_string())
            .unwrap_or_else(|| "unknown-workstation".into());
        CaseLayout { root: root.to_path_buf(), workstation }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn workstation(&self) -> &str {
        &self.workstation
    }

    pub fn case_dir(&self) -> PathBuf {
        self.root.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| self.root.clone())
    }

    pub fn prepare(&self) -> Result<()> {
        std::fs::create_dir_all(&self.root)?;
        for s in ALL_SECTIONS {
            std::fs::create_dir_all(self.root.join(s))?;
        }
        Ok(())
    }

    pub fn section(&self, name: &str) -> PathBuf {
        let p = self.root.join(name);
        std::fs::create_dir_all(&p).ok();
        p
    }

    pub fn file(&self, section: &str, name: &str) -> PathBuf {
        self.section(section).join(name)
    }

    pub fn db_path(&self) -> PathBuf {
        self.root.join("case.db")
    }

    pub fn report_html(&self) -> PathBuf {
        self.root.join("report.html")
    }

    pub fn report_json(&self) -> PathBuf {
        self.root.join("report.json")
    }
}
