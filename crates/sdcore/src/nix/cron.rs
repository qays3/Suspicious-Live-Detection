use crate::model::{EvidenceKind, ExecRecord};

pub fn parse_crontab(text: &str, scope: &str, source_file: &str, owner: &str) -> Vec<ExecRecord> {
    let mut out = Vec::new();
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') || l.contains('=') && !l.starts_with('*') && !l.starts_with(|c: char| c.is_ascii_digit()) && !l.starts_with('@') {
            continue;
        }
        let (schedule, rest) = if l.starts_with('@') {
            match l.split_once(char::is_whitespace) {
                Some((a, b)) => (a.to_string(), b.trim().to_string()),
                None => continue,
            }
        } else {
            let fields: Vec<&str> = l.split_whitespace().collect();
            if fields.len() < 6 {
                continue;
            }
            (fields[..5].join(" "), fields[5..].join(" "))
        };
        let (user, command) = if source_file.contains("/etc/cron") && !owner.is_empty() {
            let mut it = rest.splitn(2, char::is_whitespace);
            let u = it.next().unwrap_or("").to_string();
            let c = it.next().unwrap_or("").trim().to_string();
            if c.is_empty() {
                (owner.to_string(), rest.clone())
            } else {
                (u, c)
            }
        } else {
            (owner.to_string(), rest.clone())
        };
        let image = command.split_whitespace().next().unwrap_or("").to_string();
        if image.is_empty() {
            continue;
        }
        out.push(
            ExecRecord::new(scope, "cron", &image, EvidenceKind::Reference)
                .with_source_file(source_file)
                .with_cmd(&command)
                .with_user(&user)
                .with_detail(&format!("schedule={schedule}")),
        );
    }
    out
}

pub fn parse_systemd_timer(text: &str, unit: &str, scope: &str, source_file: &str) -> Vec<ExecRecord> {
    let mut out = Vec::new();
    let mut on_calendar = Vec::new();
    for line in text.lines() {
        let l = line.trim();
        if let Some(v) = l.strip_prefix("OnCalendar=") {
            on_calendar.push(v.trim().to_string());
        }
        if let Some(v) = l.strip_prefix("OnBootSec=").or_else(|| l.strip_prefix("OnUnitActiveSec=")) {
            on_calendar.push(format!("relative:{}", v.trim()));
        }
    }
    if !on_calendar.is_empty() {
        out.push(
            ExecRecord::new(scope, "systemd_timer", unit, EvidenceKind::Reference)
                .with_source_file(source_file)
                .with_detail(&format!("schedule={}", on_calendar.join(","))),
        );
    }
    out
}

pub fn parse_systemd_service(text: &str, unit: &str, scope: &str, source_file: &str) -> Vec<ExecRecord> {
    let mut out = Vec::new();
    for line in text.lines() {
        let l = line.trim();
        for prefix in ["ExecStart=", "ExecStartPre=", "ExecStartPost="] {
            if let Some(v) = l.strip_prefix(prefix) {
                let cmd = v.trim().trim_start_matches(['-', '@', '+', '!']).to_string();
                let image = cmd.split_whitespace().next().unwrap_or("").to_string();
                if image.is_empty() {
                    continue;
                }
                out.push(
                    ExecRecord::new(scope, "systemd_unit", &image, EvidenceKind::Reference)
                        .with_source_file(source_file)
                        .with_cmd(&cmd)
                        .with_detail(&format!("unit={unit}; directive={}", prefix.trim_end_matches('='))),
                );
            }
        }
    }
    out
}
