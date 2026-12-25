use super::hive::{Data, Hive};
use crate::disk::{read_u16, read_u32, read_u64};
use crate::model::{EvidenceKind, ExecRecord, TimelineEvent};
use crate::timeconv::filetime_to_ms;

fn rot13(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='z' => (((c as u8 - b'a' + 13) % 26) + b'a') as char,
            'A'..='Z' => (((c as u8 - b'A' + 13) % 26) + b'A') as char,
            _ => c,
        })
        .collect()
}

fn systemtime_to_ms(b: &[u8]) -> Option<i64> {
    if b.len() < 16 {
        return None;
    }
    let year = read_u16(b, 0) as i32;
    let month = read_u16(b, 2) as u32;
    let day = read_u16(b, 6) as u32;
    let hour = read_u16(b, 8) as u32;
    let min = read_u16(b, 10) as u32;
    let sec = read_u16(b, 12) as u32;
    if !(1980..=2100).contains(&year) || month == 0 || month > 12 || day == 0 || day > 31 {
        return None;
    }
    chrono::NaiveDate::from_ymd_opt(year, month, day)?
        .and_hms_opt(hour.min(23), min.min(59), sec.min(59))
        .map(|d| d.and_utc().timestamp_millis())
}

pub struct UserAssistEntry {
    pub name: String,
    pub run_count: u32,
    pub focus_count: u32,
    pub focus_time_ms: u32,
    pub last_executed: Option<i64>,
}

pub fn user_assist(hive: &Hive, scope: &str, user: &str, source_file: &str) -> Vec<ExecRecord> {
    let mut out = Vec::new();
    let base = match hive
        .open("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist")
    {
        Some(k) => k,
        None => return out,
    };
    for guid in hive.subkeys(&base) {
        let count = match hive.open_from(&guid, "Count") {
            Some(k) => k,
            None => continue,
        };
        for v in hive.values(&count) {
            let name = rot13(&v.name);
            let b = match v.data.as_bytes() {
                Some(b) => b,
                None => continue,
            };
            let (run_count, focus_count, focus_time, last) = if b.len() >= 68 {
                (
                    read_u32(b, 4),
                    read_u32(b, 8),
                    read_u32(b, 12),
                    filetime_to_ms(read_u64(b, 60)),
                )
            } else if b.len() >= 16 {
                (read_u32(b, 4), 0, 0, filetime_to_ms(read_u64(b, 8)))
            } else {
                continue;
            };
            if name.trim().is_empty() {
                continue;
            }
            let mut r = ExecRecord::new(scope, "userassist", &name, EvidenceKind::LastRunOnly)
                .with_source_file(source_file)
                .with_user(user)
                .with_detail(&format!(
                    "focus_count={focus_count}; focus_time_ms={focus_time}; guid={}",
                    guid.name
                ));
            r.start = last;
            r.run_count = Some(run_count as i64);
            out.push(r);
        }
    }
    out
}

pub fn mui_cache(hive: &Hive, scope: &str, user: &str, source_file: &str) -> Vec<ExecRecord> {
    let mut out = Vec::new();
    for path in [
        "Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache",
        "Local Settings\\MuiCache",
        "Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache",
    ] {
        if let Some(k) = hive.open(path) {
            for v in hive.values(&k) {
                if v.name.ends_with(".FriendlyAppName") || v.name.ends_with(".ApplicationCompany") {
                    let img = v.name.rsplit_once('.').map(|(a, _)| a).unwrap_or(&v.name);
                    let mut r = ExecRecord::new(scope, "muicache", img, EvidenceKind::ExistenceOnly)
                        .with_source_file(source_file)
                        .with_user(user)
                        .with_detail(&v.data.as_string().unwrap_or_default());
                    r.start = None;
                    out.push(r);
                }
            }
        }
    }
    out
}

pub fn compat_assistant(hive: &Hive, scope: &str, user: &str, source_file: &str) -> Vec<ExecRecord> {
    let mut out = Vec::new();
    for path in [
        "Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store",
        "Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store",
    ] {
        if let Some(k) = hive.open(path) {
            for v in hive.values(&k) {
                if !v.name.contains('\\') {
                    continue;
                }
                let mut r = ExecRecord::new(scope, "compat_assistant_store", &v.name, EvidenceKind::ExistenceOnly)
                    .with_source_file(source_file)
                    .with_user(user);
                r.start = None;
                out.push(r);
            }
        }
    }
    out
}

pub fn search_terms(hive: &Hive, scope: &str, user: &str, source_file: &str) -> Vec<TimelineEvent> {
    let mut out = Vec::new();
    if let Some(k) = hive.open("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\WordWheelQuery") {
        for v in hive.values(&k) {
            if let Some(b) = v.data.as_bytes() {
                let u: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                let term = String::from_utf16_lossy(&u).trim_end_matches('\0').to_string();
                if term.is_empty() {
                    continue;
                }
                let mut ev = TimelineEvent::new(scope, "search_term", "registry:WordWheelQuery", &term)
                    .user(user)
                    .file(source_file);
                ev.ts = k.last_written;
                out.push(ev);
            }
        }
    }
    for (path, label) in [
        ("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU", "run_dialog"),
        ("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths", "typed_path"),
        ("Software\\Microsoft\\Internet Explorer\\TypedURLs", "typed_url"),
    ] {
        if let Some(k) = hive.open(path) {
            for v in hive.values(&k) {
                if let Some(s) = v.data.as_string() {
                    if s.trim().is_empty() {
                        continue;
                    }
                    let mut ev = TimelineEvent::new(scope, label, &format!("registry:{}", k.name), &s)
                        .user(user)
                        .detail(&format!("entry={}", v.name))
                        .file(source_file);
                    ev.ts = k.last_written;
                    out.push(ev);
                }
            }
        }
    }
    out
}

pub fn recent_docs(hive: &Hive, scope: &str, user: &str, source_file: &str) -> Vec<TimelineEvent> {
    let mut out = Vec::new();
    if let Some(k) = hive.open("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs") {
        let mut walk = |key: &super::hive::KeyNode| {
            for v in hive.values(key) {
                if let Some(b) = v.data.as_bytes() {
                    let end = b.windows(2).position(|w| w == [0, 0]).unwrap_or(b.len());
                    let u: Vec<u16> = b[..end]
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .collect();
                    let name = String::from_utf16_lossy(&u);
                    if name.trim().is_empty() || name.len() < 2 {
                        continue;
                    }
                    let mut ev = TimelineEvent::new(scope, "recent_doc", "registry:RecentDocs", &name)
                        .user(user)
                        .detail(&format!("key={}", key.name))
                        .file(source_file);
                    ev.ts = key.last_written;
                    out.push(ev);
                }
            }
        };
        walk(&k);
        for sub in hive.subkeys(&k) {
            walk(&sub);
        }
    }
    out
}

pub fn autoruns(hive: &Hive, scope: &str, user: &str, source_file: &str) -> Vec<ExecRecord> {
    let mut out = Vec::new();
    let paths = [
        "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
        "Microsoft\\Windows\\CurrentVersion\\Run",
        "Microsoft\\Windows\\CurrentVersion\\RunOnce",
        "Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run",
        "Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
    ];
    for p in paths {
        if let Some(k) = hive.open(p) {
            for v in hive.values(&k) {
                if let Some(s) = v.data.as_string() {
                    if s.trim().is_empty() {
                        continue;
                    }
                    let mut r = ExecRecord::new(scope, "autorun", &s, EvidenceKind::Reference)
                        .with_source_file(source_file)
                        .with_user(user)
                        .with_detail(&format!("autorun_name={}; key={p}", v.name));
                    r.start = k.last_written;
                    out.push(r);
                }
            }
        }
    }
    out
}

pub fn services(hive: &Hive, scope: &str, source_file: &str) -> Vec<ExecRecord> {
    let mut out = Vec::new();
    let cs = match hive.current_control_set() {
        Some(k) => k,
        None => return out,
    };
    if let Some(svc) = hive.open_from(&cs, "Services") {
        for s in hive.subkeys(&svc) {
            let image = hive
                .get_value(&s, "ImagePath")
                .and_then(|v| v.data.as_string())
                .unwrap_or_default();
            if image.trim().is_empty() {
                continue;
            }
            let start = hive.get_value(&s, "Start").and_then(|v| v.data.as_u32()).unwrap_or(9);
            let stype = hive.get_value(&s, "Type").and_then(|v| v.data.as_u32()).unwrap_or(0);
            let mut r = ExecRecord::new(scope, "service", &image, EvidenceKind::Reference)
                .with_source_file(source_file)
                .with_detail(&format!("service_name={}; start_type={start}; service_type={stype}", s.name));
            r.start = s.last_written;
            out.push(r);
        }
    }
    out
}

pub struct SystemInfo {
    pub computer_name: String,
    pub product_name: String,
    pub build: String,
    pub install_date: Option<i64>,
    pub registered_owner: String,
    pub timezone_name: String,
    pub timezone_bias_minutes: i32,
    pub last_shutdown: Option<i64>,
}

pub fn system_info(system: Option<&Hive>, software: Option<&Hive>) -> SystemInfo {
    let mut info = SystemInfo {
        computer_name: String::new(),
        product_name: String::new(),
        build: String::new(),
        install_date: None,
        registered_owner: String::new(),
        timezone_name: String::new(),
        timezone_bias_minutes: 0,
        last_shutdown: None,
    };
    if let Some(h) = system {
        if let Some(cs) = h.current_control_set() {
            if let Some(k) = h.open_from(&cs, "Control\\ComputerName\\ComputerName") {
                info.computer_name = h
                    .get_value(&k, "ComputerName")
                    .and_then(|v| v.data.as_string())
                    .unwrap_or_default();
            }
            if let Some(k) = h.open_from(&cs, "Control\\TimeZoneInformation") {
                info.timezone_name = h
                    .get_value(&k, "TimeZoneKeyName")
                    .and_then(|v| v.data.as_string())
                    .unwrap_or_default();
                info.timezone_bias_minutes = h
                    .get_value(&k, "Bias")
                    .and_then(|v| v.data.as_u32())
                    .map(|v| v as i32)
                    .unwrap_or(0);
            }
            if let Some(k) = h.open_from(&cs, "Control\\Windows") {
                if let Some(v) = h.get_value(&k, "ShutdownTime") {
                    if let Some(b) = v.data.as_bytes() {
                        if b.len() >= 8 {
                            info.last_shutdown = filetime_to_ms(read_u64(b, 0));
                        }
                    }
                }
            }
        }
    }
    if let Some(h) = software {
        if let Some(k) = h.open("Microsoft\\Windows NT\\CurrentVersion") {
            info.product_name = h
                .get_value(&k, "ProductName")
                .and_then(|v| v.data.as_string())
                .unwrap_or_default();
            let build = h
                .get_value(&k, "CurrentBuild")
                .and_then(|v| v.data.as_string())
                .unwrap_or_default();
            let ubr = h.get_value(&k, "UBR").and_then(|v| v.data.as_u32());
            info.build = match ubr {
                Some(u) => format!("{build}.{u}"),
                None => build,
            };
            info.registered_owner = h
                .get_value(&k, "RegisteredOwner")
                .and_then(|v| v.data.as_string())
                .unwrap_or_default();
            info.install_date = h
                .get_value(&k, "InstallDate")
                .and_then(|v| v.data.as_u32())
                .and_then(|v| crate::timeconv::unix_s_to_ms(v as i64));
        }
    }
    info
}

pub fn network_profiles(software: &Hive, scope: &str, source_file: &str) -> Vec<TimelineEvent> {
    let mut out = Vec::new();
    if let Some(k) = software.open("Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles") {
        for p in software.subkeys(&k) {
            let name = software
                .get_value(&p, "ProfileName")
                .and_then(|v| v.data.as_string())
                .unwrap_or_else(|| p.name.clone());
            let created = software
                .get_value(&p, "DateCreated")
                .and_then(|v| v.data.as_bytes().and_then(systemtime_to_ms));
            let last = software
                .get_value(&p, "DateLastConnected")
                .and_then(|v| v.data.as_bytes().and_then(systemtime_to_ms));
            let mut ev = TimelineEvent::new(scope, "network_profile", "registry:NetworkList", &name)
                .detail(&format!(
                    "created={}",
                    created.map(crate::timeconv::fmt_ms_short).unwrap_or_default()
                ))
                .file(source_file);
            ev.ts = last.or(created).or(p.last_written);
            out.push(ev);
        }
    }
    out
}

pub fn rdp_clients(hive: &Hive, scope: &str, user: &str, source_file: &str) -> Vec<TimelineEvent> {
    let mut out = Vec::new();
    if let Some(k) = hive.open("Software\\Microsoft\\Terminal Server Client\\Servers") {
        for s in hive.subkeys(&k) {
            let hint = hive
                .get_value(&s, "UsernameHint")
                .and_then(|v| v.data.as_string())
                .unwrap_or_default();
            let mut ev = TimelineEvent::new(scope, "remote_session", "registry:TerminalServerClient", &s.name)
                .user(user)
                .detail(&format!("username_hint={hint}; outbound rdp target"))
                .file(source_file);
            ev.ts = s.last_written;
            out.push(ev);
        }
    }
    if let Some(k) = hive.open("Software\\Microsoft\\Terminal Server Client\\Default") {
        for v in hive.values(&k) {
            if let Some(s) = v.data.as_string() {
                let mut ev = TimelineEvent::new(scope, "remote_session", "registry:TerminalServerClient", &s)
                    .user(user)
                    .detail("recent rdp target")
                    .file(source_file);
                ev.ts = k.last_written;
                out.push(ev);
            }
        }
    }
    out
}

pub fn installed_software(software: &Hive, scope: &str, source_file: &str) -> Vec<TimelineEvent> {
    let mut out = Vec::new();
    for base in [
        "Microsoft\\Windows\\CurrentVersion\\Uninstall",
        "Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
    ] {
        if let Some(k) = software.open(base) {
            for app in software.subkeys(&k) {
                let name = software
                    .get_value(&app, "DisplayName")
                    .and_then(|v| v.data.as_string())
                    .unwrap_or_default();
                if name.trim().is_empty() {
                    continue;
                }
                let loc = software
                    .get_value(&app, "InstallLocation")
                    .and_then(|v| v.data.as_string())
                    .unwrap_or_default();
                let date = software
                    .get_value(&app, "InstallDate")
                    .and_then(|v| v.data.as_string())
                    .unwrap_or_default();
                let publisher = software
                    .get_value(&app, "Publisher")
                    .and_then(|v| v.data.as_string())
                    .unwrap_or_default();
                let mut ev = TimelineEvent::new(scope, "software_inventory", "registry:Uninstall", &name)
                    .detail(&format!("publisher={publisher}; install_date={date}; location={loc}"))
                    .file(source_file);
                ev.ts = app.last_written;
                out.push(ev);
            }
        }
    }
    out
}

pub fn profile_list(software: &Hive) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(k) = software.open("Microsoft\\Windows NT\\CurrentVersion\\ProfileList") {
        for p in software.subkeys(&k) {
            if let Some(path) = software
                .get_value(&p, "ProfileImagePath")
                .and_then(|v| v.data.as_string())
            {
                out.push((p.name.clone(), path));
            }
        }
    }
    out
}

pub fn value_string(d: &Data) -> String {
    d.as_string().unwrap_or_default()
}
