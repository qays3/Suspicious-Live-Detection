use crate::timeconv::now_ms;
use serde::{Deserialize, Serialize};
use sysinfo::{Disks, Networks, System, Users};

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct DiskInfo {
    pub name: String,
    pub mount_point: String,
    pub file_system: String,
    pub kind: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub removable: bool,
    pub read_only: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct NetworkInfo {
    pub interface: String,
    pub mac_address: String,
    pub addresses: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct UserInfo {
    pub name: String,
    pub id: String,
    pub groups: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct WorkstationProfile {
    pub collected_at: i64,
    pub host_name: String,
    pub operating_system: String,
    pub os_version: String,
    pub kernel_version: String,
    pub distribution: String,
    pub cpu_architecture: String,
    pub cpu_brand: String,
    pub cpu_vendor: String,
    pub cpu_cores: usize,
    pub cpu_frequency_mhz: u64,
    pub total_memory_bytes: u64,
    pub used_memory_bytes: u64,
    pub total_swap_bytes: u64,
    pub boot_time_ms: Option<i64>,
    pub uptime_seconds: u64,
    pub disks: Vec<DiskInfo>,
    pub removable_disks: Vec<String>,
    pub networks: Vec<NetworkInfo>,
    pub users: Vec<UserInfo>,
    pub current_user: String,
    pub current_directory: String,
    pub executable_path: String,
    pub elevated: bool,
    pub environment: Vec<(String, String)>,
}

const ENV_KEEP: &[&str] = &[
    "COMPUTERNAME",
    "USERNAME",
    "USERDOMAIN",
    "USERPROFILE",
    "LOGONSERVER",
    "SESSIONNAME",
    "PROCESSOR_IDENTIFIER",
    "PROCESSOR_ARCHITECTURE",
    "NUMBER_OF_PROCESSORS",
    "OS",
    "SystemRoot",
    "windir",
    "HOMEDRIVE",
    "HOMEPATH",
    "TEMP",
    "USER",
    "HOME",
    "SHELL",
    "LANG",
    "DISPLAY",
    "WSL_DISTRO_NAME",
    "container",
];

pub fn hostname() -> String {
    if let Ok(h) = System::host_name() {
        if !h.trim().is_empty() {
            return h;
        }
    }
    for key in ["COMPUTERNAME", "HOSTNAME"] {
        if let Ok(v) = std::env::var(key) {
            if !v.trim().is_empty() {
                return v;
            }
        }
    }
    if let Ok(v) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
        if !v.trim().is_empty() {
            return v.trim().to_string();
        }
    }
    "unknown-workstation".to_string()
}

pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        std::fs::File::open("\\\\.\\C:").is_ok()
    }
    #[cfg(not(windows))]
    {
        unsafe extern "C" {
            fn geteuid() -> u32;
        }
        unsafe { geteuid() == 0 }
    }
}

pub fn collect() -> WorkstationProfile {
    let sys = System::new_all().ok();
    let cpus: &[sysinfo::Cpu] = sys.as_ref().map(|s| s.cpus()).unwrap_or(&[]);
    let first = cpus.first();

    let mut disks_out = Vec::new();
    let mut removable = Vec::new();
    if let Ok(disks) = Disks::new_with_refreshed_list() {
        for d in disks.iter() {
            let info = DiskInfo {
                name: d.name().to_string_lossy().to_string(),
                mount_point: d.mount_point().to_string_lossy().to_string(),
                file_system: d.file_system().to_string_lossy().to_string(),
                kind: format!("{:?}", d.kind()),
                total_bytes: d.total_space(),
                available_bytes: d.available_space(),
                removable: d.is_removable(),
                read_only: d.is_read_only(),
            };
            if info.removable {
                removable.push(format!("{} at {}", info.name, info.mount_point));
            }
            disks_out.push(info);
        }
    }

    let mut networks_out = Vec::new();
    if let Ok(nets) = Networks::new_with_refreshed_list() {
        for (name, data) in nets.iter() {
            networks_out.push(NetworkInfo {
                interface: name.to_string_lossy().to_string(),
                mac_address: data.mac_address().to_string(),
                addresses: data
                    .ip_networks()
                    .iter()
                    .map(|n| n.to_string())
                    .collect(),
            });
        }
    }

    let mut users_out = Vec::new();
    if let Ok(users) = Users::new_with_refreshed_list() {
        for u in users.iter() {
            users_out.push(UserInfo {
                name: u.name().to_string(),
                id: u.id().to_string(),
                groups: u.groups().iter().map(|g| g.name().to_string()).collect(),
            });
        }
    }

    let boot = System::boot_time().ok().map(|s| (s as i64) * 1000);
    let environment = ENV_KEEP
        .iter()
        .filter_map(|k| std::env::var(k).ok().map(|v| (k.to_string(), v)))
        .collect();

    WorkstationProfile {
        collected_at: now_ms(),
        host_name: hostname(),
        operating_system: System::name().unwrap_or_else(|_| "unknown".into()),
        os_version: System::long_os_version()
            .or_else(|_| System::os_version())
            .unwrap_or_else(|_| "unknown".into()),
        kernel_version: System::kernel_version().unwrap_or_default(),
        distribution: System::distribution_id(),
        cpu_architecture: System::cpu_arch(),
        cpu_brand: first.map(|c| c.brand().to_string()).unwrap_or_default(),
        cpu_vendor: first.map(|c| c.vendor_id().to_string()).unwrap_or_default(),
        cpu_cores: cpus.len(),
        cpu_frequency_mhz: first.map(|c| c.frequency()).unwrap_or(0),
        total_memory_bytes: sys.as_ref().map(|s| s.total_memory()).unwrap_or(0),
        used_memory_bytes: sys.as_ref().map(|s| s.used_memory()).unwrap_or(0),
        total_swap_bytes: sys.as_ref().map(|s| s.total_swap()).unwrap_or(0),
        boot_time_ms: boot,
        uptime_seconds: System::uptime().unwrap_or(0),
        disks: disks_out,
        removable_disks: removable,
        networks: networks_out,
        users: users_out,
        current_user: std::env::var("USERNAME")
            .or_else(|_| std::env::var("USER"))
            .unwrap_or_default(),
        current_directory: std::env::current_dir()
            .map(|p| p.display().to_string())
            .unwrap_or_default(),
        executable_path: std::env::current_exe()
            .map(|p| p.display().to_string())
            .unwrap_or_default(),
        elevated: is_elevated(),
        environment,
    }
}

pub fn render_text(p: &WorkstationProfile) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    let gib = |b: u64| format!("{:.1} GiB", b as f64 / (1u64 << 30) as f64);
    let _ = writeln!(s, "workstation          {}", p.host_name);
    let _ = writeln!(s, "collected            {}", crate::timeconv::fmt_ms(p.collected_at));
    let _ = writeln!(s, "operating system     {} {}", p.operating_system, p.os_version);
    let _ = writeln!(s, "kernel               {}", p.kernel_version);
    let _ = writeln!(s, "architecture         {}", p.cpu_architecture);
    let _ = writeln!(s, "processor            {} ({} logical cores, {} MHz)", p.cpu_brand, p.cpu_cores, p.cpu_frequency_mhz);
    let _ = writeln!(s, "memory               {} total, {} in use", gib(p.total_memory_bytes), gib(p.used_memory_bytes));
    let _ = writeln!(s, "swap                 {}", gib(p.total_swap_bytes));
    let _ = writeln!(
        s,
        "booted               {}",
        p.boot_time_ms.map(crate::timeconv::fmt_ms).unwrap_or_else(|| "unknown".into())
    );
    let _ = writeln!(s, "uptime               {} hours", p.uptime_seconds / 3600);
    let _ = writeln!(s, "collector elevated   {}", p.elevated);
    let _ = writeln!(s, "collector path       {}", p.executable_path);
    let _ = writeln!(s, "current user         {}", p.current_user);
    let _ = writeln!(s);
    let _ = writeln!(s, "disks");
    for d in &p.disks {
        let _ = writeln!(
            s,
            "  {:<12} {:<28} {:<8} {:>10} total {:>10} free{}",
            d.name,
            d.mount_point,
            d.file_system,
            gib(d.total_bytes),
            gib(d.available_bytes),
            if d.removable { "  REMOVABLE" } else { "" }
        );
    }
    let _ = writeln!(s);
    let _ = writeln!(s, "network interfaces");
    for n in &p.networks {
        let _ = writeln!(s, "  {:<22} {:<20} {}", n.interface, n.mac_address, n.addresses.join(", "));
    }
    let _ = writeln!(s);
    let _ = writeln!(s, "accounts");
    for u in &p.users {
        let _ = writeln!(s, "  {:<24} id {:<12} groups {}", u.name, u.id, u.groups.join(","));
    }
    if !p.environment.is_empty() {
        let _ = writeln!(s);
        let _ = writeln!(s, "environment");
        for (k, v) in &p.environment {
            let _ = writeln!(s, "  {k}={v}");
        }
    }
    s
}
