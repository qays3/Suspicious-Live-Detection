use crate::model::TimelineEvent;

pub fn parse_dpkg_log(text: &str, scope: &str, source_file: &str) -> Vec<TimelineEvent> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let date = parts.next().unwrap_or("");
        let time = parts.next().unwrap_or("");
        let action = parts.next().unwrap_or("");
        if !matches!(action, "install" | "upgrade" | "remove" | "purge" | "status") {
            continue;
        }
        if action == "status" {
            continue;
        }
        let pkg = parts.next().unwrap_or("");
        let ver = parts.last().unwrap_or("");
        let ts = crate::timeconv::parse_time(&format!("{date} {time}")).ok();
        let mut ev = TimelineEvent::new(scope, "software_change", "dpkg.log", pkg)
            .detail(&format!("action={action}; version={ver}"))
            .file(source_file);
        ev.ts = ts;
        out.push(ev);
    }
    out
}

pub fn parse_apt_history(text: &str, scope: &str, source_file: &str) -> Vec<TimelineEvent> {
    let mut out = Vec::new();
    let mut start: Option<i64> = None;
    let mut cmd = String::new();
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("Start-Date: ") {
            start = crate::timeconv::parse_time(v.trim()).ok();
        } else if let Some(v) = line.strip_prefix("Commandline: ") {
            cmd = v.trim().to_string();
        } else if line.starts_with("End-Date:") {
            if !cmd.is_empty() {
                let mut ev = TimelineEvent::new(scope, "software_change", "apt/history.log", &cmd)
                    .file(source_file);
                ev.ts = start;
                out.push(ev);
            }
            cmd.clear();
        } else if let Some(v) = line.strip_prefix("Install: ").or_else(|| line.strip_prefix("Remove: ")) {
            let mut ev = TimelineEvent::new(scope, "software_change", "apt/history.log", v.trim())
                .detail(&format!("commandline={cmd}"))
                .file(source_file);
            ev.ts = start;
            out.push(ev);
        }
    }
    out
}

pub fn parse_pacman_log(text: &str, scope: &str, source_file: &str) -> Vec<TimelineEvent> {
    let mut out = Vec::new();
    for line in text.lines() {
        if !line.contains("installed") && !line.contains("removed") && !line.contains("upgraded") {
            continue;
        }
        let ts = line
            .strip_prefix('[')
            .and_then(|s| s.split(']').next())
            .and_then(|s| crate::timeconv::parse_time(s).ok());
        let mut ev = TimelineEvent::new(scope, "software_change", "pacman.log", line.trim())
            .file(source_file);
        ev.ts = ts;
        out.push(ev);
    }
    out
}

pub fn parse_dnf_log(text: &str, scope: &str, source_file: &str) -> Vec<TimelineEvent> {
    let mut out = Vec::new();
    for line in text.lines() {
        let l = line.to_lowercase();
        if !l.contains("installed:") && !l.contains("erase") && !l.contains("upgrade") {
            continue;
        }
        let ts = line
            .split_whitespace()
            .next()
            .and_then(|s| crate::timeconv::parse_time(s).ok());
        let mut ev = TimelineEvent::new(scope, "software_change", "dnf.log", line.trim())
            .file(source_file);
        ev.ts = ts;
        out.push(ev);
    }
    out
}
