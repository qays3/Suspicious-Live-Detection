use crate::ai::sigs::Signatures;
use anyhow::{bail, Result};
use std::path::{Path, PathBuf};

pub const BUILTIN_NAME: &str = "ai tooling";

pub const BUILTIN: &[(&str, &str)] = &[
    (BUILTIN_NAME, include_str!("../../../../config/profiles/ai-tooling.json")),
    ("malware", include_str!("../../../../config/profiles/malware.json")),
    (
        "remote access",
        include_str!("../../../../config/profiles/remote-access.json"),
    ),
    (
        "hacking tools",
        include_str!("../../../../config/profiles/hacking-tools.json"),
    ),
    (
        "data movement",
        include_str!("../../../../config/profiles/data-movement.json"),
    ),
];

pub fn builtin(name: &str) -> Option<Signatures> {
    BUILTIN
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name.trim()))
        .and_then(|(_, text)| serde_json::from_str::<Signatures>(text).ok())
}

pub fn is_builtin(name: &str) -> bool {
    BUILTIN.iter().any(|(n, _)| n.eq_ignore_ascii_case(name.trim()))
}

#[derive(Debug, Clone)]
pub struct ProfileInfo {
    pub name: String,
    pub path: Option<PathBuf>,
    pub builtin: bool,
    pub count: usize,
    pub error: Option<String>,
}

pub fn profiles_dir() -> PathBuf {
    crate::casepath::exe_dir().join("profiles")
}

fn active_file() -> PathBuf {
    profiles_dir().join("active.txt")
}

pub fn file_name_for(name: &str) -> String {
    format!("{}.json", crate::casepath::sanitize_name(&name.to_lowercase()))
}

pub fn path_for(name: &str) -> PathBuf {
    profiles_dir().join(file_name_for(name))
}

pub fn list() -> Vec<ProfileInfo> {
    let mut out: Vec<ProfileInfo> = BUILTIN
        .iter()
        .map(|(name, text)| {
            let count = serde_json::from_str::<Signatures>(text)
                .map(|s| s.total())
                .unwrap_or(0);
            ProfileInfo {
                name: name.to_string(),
                path: None,
                builtin: true,
                count,
                error: None,
            }
        })
        .collect();
    let dir = profiles_dir();
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return out;
    };
    let mut found: Vec<ProfileInfo> = Vec::new();
    for e in entries.flatten() {
        let p = e.path();
        if !p.is_file() || p.extension().map(|x| x != "json").unwrap_or(true) {
            continue;
        }
        let stem = p
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        if stem.is_empty() || is_builtin(&stem) {
            continue;
        }
        match Signatures::load(Some(&p)) {
            Ok(s) => found.push(ProfileInfo {
                name: stem,
                path: Some(p),
                builtin: false,
                count: s.total(),
                error: None,
            }),
            Err(err) => found.push(ProfileInfo {
                name: stem,
                path: Some(p),
                builtin: false,
                count: 0,
                error: Some(err.to_string()),
            }),
        }
    }
    found.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    out.extend(found);
    out
}

pub fn active_names() -> Vec<String> {
    let text = std::fs::read_to_string(active_file()).unwrap_or_default();
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let v = line.trim();
        if v.is_empty() {
            continue;
        }
        if !out.iter().any(|x: &String| x.eq_ignore_ascii_case(v)) {
            out.push(v.to_string());
        }
    }
    if out.is_empty() {
        out.push(BUILTIN_NAME.to_string());
    }
    out
}

pub fn active_name() -> String {
    active_names()
        .into_iter()
        .next()
        .unwrap_or_else(|| BUILTIN_NAME.to_string())
}

pub fn set_active_names(names: &[String]) -> Result<()> {
    std::fs::create_dir_all(profiles_dir())?;
    let mut list: Vec<String> = names
        .iter()
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .collect();
    if list.is_empty() {
        list.push(BUILTIN_NAME.to_string());
    }
    std::fs::write(active_file(), list.join("\n"))?;
    Ok(())
}

pub fn set_active(name: &str) -> Result<()> {
    set_active_names(&[name.to_string()])
}

fn merge_sigs(into: &mut Vec<crate::ai::sigs::Sig>, from: &[crate::ai::sigs::Sig]) {
    for s in from {
        match into
            .iter_mut()
            .find(|x| x.name.eq_ignore_ascii_case(&s.name))
        {
            Some(existing) => {
                if s.weight > existing.weight {
                    existing.weight = s.weight;
                    existing.label = s.label.clone();
                }
            }
            None => into.push(s.clone()),
        }
    }
}

fn merge_strings(into: &mut Vec<String>, from: &[String]) {
    for s in from {
        if !into.iter().any(|x| x.eq_ignore_ascii_case(s)) {
            into.push(s.clone());
        }
    }
}

pub fn merge(parts: &[Signatures]) -> Signatures {
    let mut out = empty_profile();
    out.model_min_bytes = u64::MAX;
    out.ai_domain_weight = 0;
    for p in parts {
        merge_sigs(&mut out.process_names, &p.process_names);
        merge_sigs(&mut out.path_fragments, &p.path_fragments);
        merge_sigs(&mut out.config_paths, &p.config_paths);
        merge_sigs(&mut out.packages, &p.packages);
        merge_sigs(&mut out.browser_extension_ids, &p.browser_extension_ids);
        merge_sigs(&mut out.remote_access_tools, &p.remote_access_tools);
        merge_sigs(&mut out.screen_share_tools, &p.screen_share_tools);
        merge_sigs(&mut out.virtualization_tools, &p.virtualization_tools);
        merge_sigs(&mut out.portable_launcher_hints, &p.portable_launcher_hints);
        merge_strings(&mut out.ai_domains, &p.ai_domains);
        merge_strings(&mut out.model_extensions, &p.model_extensions);
        merge_strings(&mut out.allowlist_paths, &p.allowlist_paths);
        for port in &p.listener_ports {
            match out.listener_ports.iter_mut().find(|x| x.port == port.port) {
                Some(existing) => {
                    if port.weight > existing.weight {
                        existing.weight = port.weight;
                        existing.label = port.label.clone();
                    }
                }
                None => out.listener_ports.push(port.clone()),
            }
        }
        if p.model_min_bytes > 0 && p.model_min_bytes < out.model_min_bytes {
            out.model_min_bytes = p.model_min_bytes;
        }
        if p.ai_domain_weight > out.ai_domain_weight {
            out.ai_domain_weight = p.ai_domain_weight;
        }
        if p.version > out.version {
            out.version = p.version;
        }
    }
    if out.model_min_bytes == u64::MAX {
        out.model_min_bytes = 52428800;
    }
    if out.ai_domain_weight == 0 {
        out.ai_domain_weight = 70;
    }
    out.ai_domains.sort();
    out.listener_ports.sort_by_key(|x| x.port);
    out
}

pub fn load_selected() -> (Signatures, Vec<String>, Vec<String>) {
    let names = active_names();
    let mut parts: Vec<Signatures> = Vec::new();
    let mut used: Vec<String> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for n in &names {
        match load(n) {
            Ok(s) => {
                parts.push(s);
                used.push(n.clone());
            }
            Err(e) => errors.push(format!("{n} could not be read: {e}")),
        }
    }
    if parts.is_empty() {
        parts.push(Signatures::embedded());
        used.push(BUILTIN_NAME.to_string());
    }
    let merged = if parts.len() == 1 {
        parts.remove(0)
    } else {
        merge(&parts)
    };
    (merged, used, errors)
}

pub fn load(name: &str) -> Result<Signatures> {
    if let Some(s) = builtin(name) {
        return Ok(s);
    }
    let p = path_for(name);
    if !p.is_file() {
        bail!("profile {name} was not found at {}", p.display());
    }
    Signatures::load(Some(&p))
}

pub fn load_active() -> (Signatures, String, Option<String>) {
    let name = active_name();
    match load(&name) {
        Ok(s) => (s, name, None),
        Err(e) => (
            Signatures::embedded(),
            BUILTIN_NAME.to_string(),
            Some(format!("{name} could not be read, using the built in list: {e}")),
        ),
    }
}

pub fn save(name: &str, sigs: &Signatures) -> Result<PathBuf> {
    let clean = name.trim();
    if clean.is_empty() {
        bail!("a profile needs a name");
    }
    if is_builtin(clean) {
        bail!("{clean} is a built in profile and cannot be overwritten, save it under another name");
    }
    let p = path_for(clean);
    std::fs::create_dir_all(profiles_dir())?;
    sigs.save(&p)?;
    Ok(p)
}

pub fn import(name: &str, source: &Path) -> Result<(PathBuf, usize)> {
    let clean = name.trim();
    if clean.is_empty() {
        bail!("a profile needs a name");
    }
    if is_builtin(clean) {
        bail!("{clean} is the name of a built in profile, pick another");
    }
    if !source.is_file() {
        bail!("{} is not a file", source.display());
    }
    let sigs = Signatures::load(Some(source))?;
    let p = save(clean, &sigs)?;
    Ok((p, sigs.total()))
}

pub fn remove(name: &str) -> Result<()> {
    if is_builtin(name) {
        bail!("a built in profile cannot be removed");
    }
    let p = path_for(name);
    if p.is_file() {
        std::fs::remove_file(&p)?;
    }
    let left: Vec<String> = active_names()
        .into_iter()
        .filter(|x| !x.eq_ignore_ascii_case(name.trim()))
        .collect();
    set_active_names(&left)?;
    Ok(())
}

pub fn empty_profile() -> Signatures {
    let mut s = Signatures::embedded();
    s.process_names.clear();
    s.path_fragments.clear();
    s.config_paths.clear();
    s.ai_domains.clear();
    s.listener_ports.clear();
    s.packages.clear();
    s.browser_extension_ids.clear();
    s.remote_access_tools.clear();
    s.screen_share_tools.clear();
    s.virtualization_tools.clear();
    s.portable_launcher_hints.clear();
    s.allowlist_paths.clear();
    s
}
