#![allow(dead_code)]
use super::{LiveProcess, LiveSnapshot, LiveSocket, LiveSystem};
use std::collections::BTreeMap;
use std::fs;

fn read_trim(p: &str) -> String {
    fs::read_to_string(p).unwrap_or_default().trim().to_string()
}

fn clock_ticks() -> f64 {
    100.0
}

fn boot_time_ms() -> Option<i64> {
    let stat = fs::read_to_string("/proc/stat").ok()?;
    for line in stat.lines() {
        if let Some(v) = line.strip_prefix("btime ") {
            return v.trim().parse::<i64>().ok().map(|s| s * 1000);
        }
    }
    None
}

fn uid_map() -> BTreeMap<u32, String> {
    let mut m = BTreeMap::new();
    if let Ok(passwd) = fs::read_to_string("/etc/passwd") {
        for line in passwd.lines() {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() > 2 {
                if let Ok(uid) = f[2].parse::<u32>() {
                    m.insert(uid, f[0].to_string());
                }
            }
        }
    }
    m
}

fn hex_endpoint(s: &str) -> String {
    let (addr, port) = match s.split_once(':') {
        Some(v) => v,
        None => return s.to_string(),
    };
    let port = u16::from_str_radix(port, 16).unwrap_or(0);
    let ip = if addr.len() == 8 {
        let v = u32::from_str_radix(addr, 16).unwrap_or(0);
        let b = v.to_le_bytes();
        format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
    } else if addr.len() == 32 {
        let mut parts = Vec::new();
        for i in 0..8 {
            let chunk = &addr[i * 4..i * 4 + 4];
            let v = u16::from_str_radix(chunk, 16).unwrap_or(0);
            parts.push(format!("{:x}", v.swap_bytes()));
        }
        parts.join(":")
    } else {
        addr.to_string()
    };
    format!("{ip}:{port}")
}

fn tcp_state(code: &str) -> &'static str {
    match code {
        "01" => "established",
        "02" => "syn_sent",
        "03" => "syn_recv",
        "04" => "fin_wait1",
        "05" => "fin_wait2",
        "06" => "time_wait",
        "07" => "close",
        "08" => "close_wait",
        "09" => "last_ack",
        "0A" => "listen",
        "0B" => "closing",
        _ => "unknown",
    }
}

fn socket_inodes_for_pid(pid: i64) -> Vec<u64> {
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir(format!("/proc/{pid}/fd")) {
        for e in entries.flatten() {
            if let Ok(target) = fs::read_link(e.path()) {
                let t = target.to_string_lossy().to_string();
                if let Some(rest) = t.strip_prefix("socket:[") {
                    if let Ok(ino) = rest.trim_end_matches(']').parse::<u64>() {
                        out.push(ino);
                    }
                }
            }
        }
    }
    out
}

pub fn collect() -> LiveSnapshot {
    let mut snap = LiveSnapshot::default();
    let users = uid_map();
    let btime = boot_time_ms();
    snap.system = LiveSystem {
        hostname: read_trim("/proc/sys/kernel/hostname"),
        os: {
            let r = fs::read_to_string("/etc/os-release").unwrap_or_default();
            r.lines()
                .find_map(|l| l.strip_prefix("PRETTY_NAME=").map(|v| v.trim_matches('"').to_string()))
                .unwrap_or_else(|| "linux".into())
        },
        kernel: read_trim("/proc/sys/kernel/osrelease"),
        boot_time_ms: btime,
        uptime_seconds: read_trim("/proc/uptime")
            .split_whitespace()
            .next()
            .and_then(|v| v.parse::<f64>().ok())
            .unwrap_or(0.0) as i64,
        logged_in: Vec::new(),
        mounts: fs::read_to_string("/proc/mounts")
            .unwrap_or_default()
            .lines()
            .map(|s| s.to_string())
            .collect(),
        modules: fs::read_to_string("/proc/modules")
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.split_whitespace().next().map(String::from))
            .collect(),
    };

    let mut inode_to_pid: BTreeMap<u64, (i64, String)> = BTreeMap::new();

    if let Ok(entries) = fs::read_dir("/proc") {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let pid: i64 = match name.parse() {
                Ok(p) => p,
                Err(_) => continue,
            };
            let stat = match fs::read_to_string(format!("/proc/{pid}/stat")) {
                Ok(s) => s,
                Err(_) => continue,
            };
            let close = stat.rfind(')').unwrap_or(0);
            let comm = stat
                .find('(')
                .map(|a| stat[a + 1..close.max(a + 1)].to_string())
                .unwrap_or_default();
            let rest: Vec<&str> = stat[close.saturating_add(2)..].split_whitespace().collect();
            let ppid = rest.get(1).and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
            let threads = rest.get(17).and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
            let starttime = rest.get(19).and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0);
            let start_ms = btime.map(|b| b + (starttime / clock_ticks() * 1000.0) as i64);
            let exe_link = fs::read_link(format!("/proc/{pid}/exe"));
            let (image, exe_deleted) = match exe_link {
                Ok(p) => {
                    let s = p.to_string_lossy().to_string();
                    let deleted = s.ends_with(" (deleted)");
                    (s.trim_end_matches(" (deleted)").to_string(), deleted)
                }
                Err(_) => (format!("[{comm}]"), false),
            };
            let cmdline = fs::read(format!("/proc/{pid}/cmdline"))
                .map(|b| {
                    String::from_utf8_lossy(&b)
                        .split('\0')
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .unwrap_or_default();
            let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
            let uid = status
                .lines()
                .find_map(|l| l.strip_prefix("Uid:"))
                .and_then(|v| v.split_whitespace().next().and_then(|x| x.parse::<u32>().ok()))
                .unwrap_or(0);
            let rss = status
                .lines()
                .find_map(|l| l.strip_prefix("VmRSS:"))
                .and_then(|v| v.split_whitespace().next().and_then(|x| x.parse::<i64>().ok()))
                .unwrap_or(0)
                * 1024;
            let cgroup = fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_default();
            let container = if cgroup.contains("docker") {
                "docker".to_string()
            } else if cgroup.contains("libpod") || cgroup.contains("podman") {
                "podman".to_string()
            } else if cgroup.contains("lxc") {
                "lxc".to_string()
            } else {
                String::new()
            };
            let cwd = fs::read_link(format!("/proc/{pid}/cwd"))
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default();
            for ino in socket_inodes_for_pid(pid) {
                inode_to_pid.insert(ino, (pid, image.clone()));
            }
            snap.processes.push(LiveProcess {
                pid,
                ppid,
                name: comm,
                image,
                cmdline,
                user: users.get(&uid).cloned().unwrap_or_else(|| uid.to_string()),
                start_ms,
                cwd,
                exe_deleted,
                container,
                threads,
                rss_bytes: rss,
            });
        }
    }

    for (file, proto) in [
        ("/proc/net/tcp", "tcp"),
        ("/proc/net/tcp6", "tcp6"),
        ("/proc/net/udp", "udp"),
        ("/proc/net/udp6", "udp6"),
    ] {
        let text = match fs::read_to_string(file) {
            Ok(t) => t,
            Err(_) => continue,
        };
        for line in text.lines().skip(1) {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 10 {
                continue;
            }
            let local = hex_endpoint(f[1]);
            let remote = hex_endpoint(f[2]);
            let state = if proto.starts_with("tcp") {
                tcp_state(f[3]).to_string()
            } else {
                "stateless".to_string()
            };
            let inode: u64 = f[9].parse().unwrap_or(0);
            let (pid, process) = inode_to_pid
                .get(&inode)
                .cloned()
                .unwrap_or((0, String::new()));
            if state == "listen" {
                if let Some(p) = local.rsplit(':').next().and_then(|v| v.parse::<u16>().ok()) {
                    if !snap.listeners.contains(&p) {
                        snap.listeners.push(p);
                    }
                }
            }
            snap.sockets.push(LiveSocket {
                protocol: proto.to_string(),
                local,
                remote,
                state,
                pid,
                process,
            });
        }
    }

    if let Ok(data) = fs::read("/var/run/utmp") {
        for ev in crate::nix::utmp::parse(&data, "host", "utmp", "utmp") {
            if ev.category == "logon" {
                snap.system.logged_in.push(format!("{} {}", ev.subject, ev.detail));
            }
        }
    }

    snap.listeners.sort_unstable();
    snap.processes.sort_by_key(|p| p.pid);
    snap
}
