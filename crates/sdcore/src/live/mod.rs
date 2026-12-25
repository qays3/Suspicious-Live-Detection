pub mod nix;
pub mod wincmd;
pub mod win;

use serde::Serialize;

#[derive(Debug, Clone, Serialize, Default)]
pub struct LiveProcess {
    pub pid: i64,
    pub ppid: i64,
    pub name: String,
    pub image: String,
    pub cmdline: String,
    pub user: String,
    pub start_ms: Option<i64>,
    pub cwd: String,
    pub exe_deleted: bool,
    pub container: String,
    pub threads: i64,
    pub rss_bytes: i64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct LiveSocket {
    pub protocol: String,
    pub local: String,
    pub remote: String,
    pub state: String,
    pub pid: i64,
    pub process: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct LiveSystem {
    pub hostname: String,
    pub os: String,
    pub kernel: String,
    pub boot_time_ms: Option<i64>,
    pub uptime_seconds: i64,
    pub logged_in: Vec<String>,
    pub mounts: Vec<String>,
    pub modules: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct LiveSnapshot {
    pub system: LiveSystem,
    pub processes: Vec<LiveProcess>,
    pub sockets: Vec<LiveSocket>,
    pub listeners: Vec<u16>,
    pub errors: Vec<String>,
}

pub fn collect() -> LiveSnapshot {
    #[cfg(windows)]
    {
        win::collect()
    }
    #[cfg(not(windows))]
    {
        nix::collect()
    }
}
