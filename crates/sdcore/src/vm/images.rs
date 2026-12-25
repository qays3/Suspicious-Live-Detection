use super::VmFinding;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub const DISK_EXTS: &[&str] = &[
    "vmdk", "vdi", "qcow2", "qcow", "vhd", "vhdx", "avhdx", "hdd", "img", "raw", "ova", "ovf", "iso",
];

#[derive(Debug, Clone)]
pub struct DiskCandidate {
    pub path: PathBuf,
    pub size: u64,
    pub modified: Option<i64>,
    pub accessed: Option<i64>,
}

fn mtime_ms(meta: &std::fs::Metadata) -> Option<i64> {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
}

fn atime_ms(meta: &std::fs::Metadata) -> Option<i64> {
    meta.accessed()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
}

pub fn search_disks(roots: &[PathBuf], max_depth: usize, min_bytes: u64) -> Vec<DiskCandidate> {
    let mut out = Vec::new();
    for root in roots {
        if !root.exists() {
            continue;
        }
        for entry in WalkDir::new(root)
            .max_depth(max_depth)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| !is_noise(e.path()))
            .filter_map(|e| e.ok())
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let ext = entry
                .path()
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_lowercase();
            if !DISK_EXTS.contains(&ext.as_str()) {
                continue;
            }
            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.len() < min_bytes {
                continue;
            }
            out.push(DiskCandidate {
                path: entry.path().to_path_buf(),
                size: meta.len(),
                modified: mtime_ms(&meta),
                accessed: atime_ms(&meta),
            });
        }
    }
    out.sort_by_key(|d| d.path.clone());
    out.dedup_by(|a, b| a.path == b.path);
    out
}

fn is_noise(p: &Path) -> bool {
    let s = p.to_string_lossy().to_lowercase();
    s.contains("/proc/")
        || s.contains("/sys/")
        || s.contains("/dev/")
        || s.contains("\\windows\\winsxs")
        || s.contains("/snap/")
        || s.ends_with("/.git")
}

pub fn parse_virtualbox_xml(text: &str, config_path: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for chunk in text.split("MachineEntry") {
        if let Some(src) = extract_attr(chunk, "src") {
            out.push(resolve(&src, config_path));
        }
    }
    out
}

pub fn parse_vbox_machine(text: &str, config_path: &Path) -> VmFinding {
    let name = extract_tag_attr(text, "Machine", "name").unwrap_or_else(|| {
        config_path
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "virtualbox vm".into())
    });
    let mut f = VmFinding::new("configured_vm", "virtualbox", &name);
    f.config_file = Some(config_path.display().to_string());
    f.confidence = 85;
    let os_type = extract_tag_attr(text, "Machine", "OSType").unwrap_or_default();
    let last_state = extract_tag_attr(text, "Machine", "lastStateChange").unwrap_or_default();
    f.detail = format!("guest_os_type={os_type}; last_state_change={last_state}");
    f.power_off = chrono::DateTime::parse_from_rfc3339(&last_state)
        .ok()
        .map(|d| d.timestamp_millis());
    for chunk in text.split("<HardDisk").skip(1) {
        if let Some(loc) = extract_attr(chunk, "location") {
            f.disks.push(resolve(&loc, config_path).display().to_string());
        }
    }
    for chunk in text.split("<Image").skip(1) {
        if let Some(loc) = extract_attr(chunk, "location") {
            let p = resolve(&loc, config_path).display().to_string();
            if !f.disks.contains(&p) {
                f.disks.push(p);
            }
        }
    }
    f
}

pub fn parse_vmx(text: &str, config_path: &Path) -> VmFinding {
    let mut name = config_path
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "vmware vm".into());
    let mut guest_os = String::new();
    let mut disks = Vec::new();
    for line in text.lines() {
        let (k, v) = match line.split_once('=') {
            Some((a, b)) => (a.trim().to_lowercase(), b.trim().trim_matches('"').to_string()),
            None => continue,
        };
        if k == "displayname" {
            name = v;
        } else if k == "guestos" {
            guest_os = v;
        } else if k.ends_with(".filename") && (v.to_lowercase().ends_with(".vmdk")) {
            disks.push(resolve(&v, config_path).display().to_string());
        }
    }
    let mut f = VmFinding::new("configured_vm", "vmware", &name);
    f.config_file = Some(config_path.display().to_string());
    f.confidence = 85;
    f.detail = format!("guest_os={guest_os}");
    f.disks = disks;
    f
}

pub fn parse_libvirt_xml(text: &str, config_path: &Path) -> VmFinding {
    let name = extract_tag_text(text, "name").unwrap_or_else(|| "libvirt domain".into());
    let mut f = VmFinding::new("configured_vm", "qemu", &name);
    f.config_file = Some(config_path.display().to_string());
    f.confidence = 85;
    for chunk in text.split("<source").skip(1) {
        if let Some(file) = extract_attr(chunk, "file") {
            f.disks.push(file);
        }
        if let Some(dev) = extract_attr(chunk, "dev") {
            if dev.starts_with("/dev/") {
                f.disks.push(dev);
            }
        }
    }
    let os_type = extract_tag_text(text, "type").unwrap_or_default();
    f.detail = format!("os_type={os_type}");
    f
}

fn resolve(p: &str, config_path: &Path) -> PathBuf {
    let pb = PathBuf::from(p);
    if pb.is_absolute() {
        pb
    } else {
        config_path
            .parent()
            .unwrap_or(Path::new("."))
            .join(p)
    }
}

fn extract_attr(chunk: &str, attr: &str) -> Option<String> {
    let pat = format!("{attr}=\"");
    let s = chunk.find(&pat)? + pat.len();
    let e = chunk[s..].find('"')? + s;
    Some(chunk[s..e].to_string())
}

fn extract_tag_attr(text: &str, tag: &str, attr: &str) -> Option<String> {
    let pat = format!("<{tag}");
    let s = text.find(&pat)?;
    let end = text[s..].find('>')? + s;
    extract_attr(&text[s..end], attr)
}

fn extract_tag_text(text: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let s = text.find(&open)? + open.len();
    let e = text[s..].find(&close)? + s;
    Some(text[s..e].trim().to_string())
}

pub fn wsl_distro_disks(roots: &[PathBuf]) -> Vec<DiskCandidate> {
    let mut out = Vec::new();
    for root in roots {
        if !root.exists() {
            continue;
        }
        for entry in WalkDir::new(root)
            .max_depth(4)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            let name = entry.file_name().to_string_lossy().to_lowercase();
            if name == "ext4.vhdx" || name.ends_with(".vhdx") {
                if let Ok(meta) = entry.metadata() {
                    out.push(DiskCandidate {
                        path: entry.path().to_path_buf(),
                        size: meta.len(),
                        modified: mtime_ms(&meta),
                        accessed: atime_ms(&meta),
                    });
                }
            }
        }
    }
    out
}
