use crate::model::{EvidenceKind, ExecRecord, TimelineEvent};
use chrono::{Datelike, TimeZone, Utc};

fn parse_syslog_ts(line: &str, year_hint: i32) -> Option<i64> {
    if line.len() > 20 {
        if let Some(sp) = line.find(' ') {
            let cand = &line[..sp.min(32)];
            if cand.contains('T') && cand.contains('-') {
                if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(cand) {
                    return Some(dt.timestamp_millis());
                }
            }
        }
    }
    if line.len() < 15 {
        return None;
    }
    let month_str = &line[0..3];
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let month = months.iter().position(|m| *m == month_str)? as u32 + 1;
    let day: u32 = line[4..6].trim().parse().ok()?;
    let hh: u32 = line[7..9].parse().ok()?;
    let mm: u32 = line[10..12].parse().ok()?;
    let ss: u32 = line[13..15].parse().ok()?;
    Utc.with_ymd_and_hms(year_hint, month, day, hh, mm, ss)
        .single()
        .map(|d| d.timestamp_millis())
}

pub fn parse_auth_log(
    text: &str,
    scope: &str,
    source_file: &str,
    year_hint: Option<i32>,
) -> (Vec<ExecRecord>, Vec<TimelineEvent>) {
    let year = year_hint.unwrap_or_else(|| Utc::now().year());
    let mut execs = Vec::new();
    let mut events = Vec::new();
    for line in text.lines() {
        let ts = parse_syslog_ts(line, year);
        let l = line.to_lowercase();
        if l.contains("sudo:") && line.contains("COMMAND=") {
            let cmd = line.split("COMMAND=").nth(1).unwrap_or("").trim().to_string();
            let user = line
                .split("sudo:")
                .nth(1)
                .and_then(|s| s.split_whitespace().next())
                .unwrap_or("")
                .to_string();
            let target = line
                .split("USER=")
                .nth(1)
                .and_then(|s| s.split_whitespace().next())
                .unwrap_or("")
                .to_string();
            let image = cmd.split_whitespace().next().unwrap_or("").to_string();
            if !image.is_empty() {
                let mut e = ExecRecord::new(scope, "sudo", &image, EvidenceKind::StartOnly)
                    .with_source_file(source_file)
                    .with_cmd(&cmd)
                    .with_user(&user)
                    .with_detail(&format!("ran_as={target}"));
                e.start = ts;
                execs.push(e);
            }
            let mut ev = TimelineEvent::new(scope, "privilege", "auth_log:sudo", &user)
                .detail(&format!("command={cmd}; ran_as={target}"))
                .file(source_file);
            ev.ts = ts;
            events.push(ev);
            continue;
        }
        let cat = if l.contains("accepted password") || l.contains("accepted publickey") {
            Some("logon")
        } else if l.contains("failed password") || l.contains("authentication failure") {
            Some("logon_failed")
        } else if l.contains("session opened") {
            Some("logon")
        } else if l.contains("session closed") {
            Some("logoff")
        } else if l.contains("new session") || l.contains("removed session") {
            Some("session")
        } else if l.contains("su:") || l.contains("useradd") || l.contains("usermod") {
            Some("privilege")
        } else {
            None
        };
        if let Some(cat) = cat {
            let user = line
                .split(" for ")
                .nth(1)
                .and_then(|s| s.split_whitespace().next())
                .unwrap_or("")
                .to_string();
            let mut ev = TimelineEvent::new(scope, cat, "auth_log", &user)
                .detail(line.trim())
                .file(source_file);
            ev.ts = ts;
            events.push(ev);
        }
    }
    (execs, events)
}

pub fn parse_syslog(
    text: &str,
    scope: &str,
    source_file: &str,
    year_hint: Option<i32>,
) -> Vec<TimelineEvent> {
    let year = year_hint.unwrap_or_else(|| Utc::now().year());
    let mut out = Vec::new();
    for line in text.lines() {
        let l = line.to_lowercase();
        let cat = if l.contains("usb") && (l.contains("new ") || l.contains("disconnect")) {
            "usb_device"
        } else if l.contains("cron") {
            "scheduled_task"
        } else if l.contains("systemd") && (l.contains("started") || l.contains("stopped")) {
            "service_state"
        } else if l.contains("kernel") && l.contains("kvm") {
            "vm_lifecycle"
        } else if l.contains("nvidia") || l.contains("amdgpu") {
            "gpu"
        } else if l.contains("bluetooth") {
            "device"
        } else {
            continue;
        };
        let ts = parse_syslog_ts(line, year);
        let mut ev = TimelineEvent::new(scope, cat, "syslog", line.trim())
            .file(source_file);
        ev.ts = ts;
        out.push(ev);
    }
    out
}
