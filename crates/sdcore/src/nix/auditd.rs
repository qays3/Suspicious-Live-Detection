use crate::model::{EvidenceKind, ExecRecord, TimelineEvent};
use std::collections::BTreeMap;

#[derive(Default, Debug, Clone)]
struct AuditEvent {
    ts: Option<i64>,
    syscall: String,
    success: String,
    exe: String,
    comm: String,
    pid: Option<i64>,
    ppid: Option<i64>,
    auid: String,
    uid: String,
    tty: String,
    key: String,
    cwd: String,
    argv: Vec<String>,
    types: Vec<String>,
    proctitle: String,
}

fn unquote(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        return t[1..t.len() - 1].to_string();
    }
    if t.len() >= 2 && t.chars().all(|c| c.is_ascii_hexdigit()) && t.len() % 2 == 0 {
        if let Ok(b) = hex_decode(t) {
            if let Ok(s) = String::from_utf8(b) {
                return s.replace('\0', " ").trim().to_string();
            }
        }
    }
    t.to_string()
}

fn hex_decode(s: &str) -> Result<Vec<u8>, ()> {
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    let mut i = 0;
    while i + 1 < b.len() {
        let hi = (b[i] as char).to_digit(16).ok_or(())?;
        let lo = (b[i + 1] as char).to_digit(16).ok_or(())?;
        out.push((hi * 16 + lo) as u8);
        i += 2;
    }
    Ok(out)
}

fn parse_kv(line: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let mut rest = line;
    while let Some(eq) = rest.find('=') {
        let key_start = rest[..eq]
            .rfind(|c: char| c.is_whitespace())
            .map(|i| i + 1)
            .unwrap_or(0);
        let key = rest[key_start..eq].to_string();
        let after = &rest[eq + 1..];
        let (val, consumed) = if after.starts_with('"') {
            match after[1..].find('"') {
                Some(e) => (after[1..1 + e].to_string(), e + 2),
                None => (after.to_string(), after.len()),
            }
        } else {
            let e = after
                .find(|c: char| c.is_whitespace())
                .unwrap_or(after.len());
            (after[..e].to_string(), e)
        };
        if !key.is_empty() {
            map.insert(key, val);
        }
        rest = &after[consumed.min(after.len())..];
    }
    map
}

fn event_id(line: &str) -> Option<(i64, String)> {
    let s = line.find("audit(")? + 6;
    let e = line[s..].find(')')? + s;
    let inner = &line[s..e];
    let (tsp, serial) = inner.split_once(':')?;
    let secs: f64 = tsp.parse().ok()?;
    Some(((secs * 1000.0) as i64, format!("{}:{}", tsp, serial)))
}

pub fn parse(
    text: &str,
    scope: &str,
    source_file: &str,
) -> (Vec<ExecRecord>, Vec<TimelineEvent>, usize) {
    let mut events: BTreeMap<String, AuditEvent> = BTreeMap::new();
    let mut other: Vec<TimelineEvent> = Vec::new();
    let mut lines_seen = 0usize;

    for line in text.lines() {
        if !line.contains("audit(") {
            continue;
        }
        lines_seen += 1;
        let (ts, id) = match event_id(line) {
            Some(v) => v,
            None => continue,
        };
        let kv = parse_kv(line);
        let rtype = kv.get("type").cloned().unwrap_or_default();
        let e = events.entry(id.clone()).or_default();
        e.ts = Some(ts);
        if !e.types.contains(&rtype) {
            e.types.push(rtype.clone());
        }
        match rtype.as_str() {
            "SYSCALL" => {
                e.syscall = kv.get("syscall").cloned().unwrap_or_default();
                e.success = kv.get("success").cloned().unwrap_or_default();
                e.exe = unquote(kv.get("exe").map(|s| s.as_str()).unwrap_or(""));
                e.comm = unquote(kv.get("comm").map(|s| s.as_str()).unwrap_or(""));
                e.pid = kv.get("pid").and_then(|v| v.parse().ok());
                e.ppid = kv.get("ppid").and_then(|v| v.parse().ok());
                e.auid = kv.get("auid").cloned().unwrap_or_default();
                e.uid = kv.get("uid").cloned().unwrap_or_default();
                e.tty = kv.get("tty").cloned().unwrap_or_default();
                e.key = unquote(kv.get("key").map(|s| s.as_str()).unwrap_or(""));
            }
            "EXECVE" => {
                let argc: usize = kv.get("argc").and_then(|v| v.parse().ok()).unwrap_or(0);
                for i in 0..argc.min(64) {
                    if let Some(v) = kv.get(&format!("a{i}")) {
                        e.argv.push(unquote(v));
                    }
                }
            }
            "CWD" => {
                e.cwd = unquote(kv.get("cwd").map(|s| s.as_str()).unwrap_or(""));
            }
            "PROCTITLE" => {
                e.proctitle = unquote(kv.get("proctitle").map(|s| s.as_str()).unwrap_or(""));
            }
            "USER_LOGIN" | "USER_START" | "USER_END" | "USER_AUTH" | "CRED_ACQ" | "USER_CMD"
            | "SERVICE_START" | "SERVICE_STOP" | "LOGIN" | "USER_ACCT" => {
                let subject = unquote(
                    kv.get("acct")
                        .or_else(|| kv.get("unit"))
                        .or_else(|| kv.get("uid"))
                        .map(|s| s.as_str())
                        .unwrap_or(""),
                );
                let detail = kv
                    .iter()
                    .filter(|(k, _)| {
                        matches!(
                            k.as_str(),
                            "res" | "terminal" | "addr" | "hostname" | "exe" | "cmd" | "unit" | "op"
                        )
                    })
                    .map(|(k, v)| format!("{k}={}", unquote(v)))
                    .collect::<Vec<_>>()
                    .join("; ");
                other.push(
                    TimelineEvent::new(scope, "auth", &format!("auditd:{rtype}"), &subject)
                        .at(ts)
                        .detail(&detail)
                        .file(source_file),
                );
            }
            "ANOM_ABEND" | "AVC" | "SECCOMP" => {
                other.push(
                    TimelineEvent::new(scope, "security", &format!("auditd:{rtype}"), line.trim())
                        .at(ts)
                        .file(source_file),
                );
            }
            _ => {}
        }
    }

    let mut execs = Vec::new();
    for (_, e) in events {
        let is_exec = e.types.iter().any(|t| t == "EXECVE") || e.syscall == "59" || e.syscall == "322";
        if !is_exec {
            continue;
        }
        let image = if !e.exe.is_empty() {
            e.exe.clone()
        } else if !e.argv.is_empty() {
            e.argv[0].clone()
        } else {
            e.comm.clone()
        };
        if image.trim().is_empty() {
            continue;
        }
        let cmd = if !e.argv.is_empty() {
            e.argv.join(" ")
        } else {
            e.proctitle.clone()
        };
        let mut r = ExecRecord::new(scope, "auditd:execve", &image, EvidenceKind::StartOnly)
            .with_source_file(source_file)
            .with_cmd(&cmd)
            .with_user(&e.auid)
            .with_detail(&format!(
                "uid={}; auid={}; tty={}; cwd={}; key={}; success={}; comm={}",
                e.uid, e.auid, e.tty, e.cwd, e.key, e.success, e.comm
            ));
        r.start = e.ts;
        r.pid = e.pid;
        r.ppid = e.ppid;
        execs.push(r);
    }
    (execs, other, lines_seen)
}
