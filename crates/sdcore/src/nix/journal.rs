use crate::disk::{read_u32, read_u64};
use crate::model::{EvidenceKind, ExecRecord, TimelineEvent};
use anyhow::{bail, Result};
use std::collections::BTreeMap;

const OBJ_DATA: u8 = 1;
const OBJ_ENTRY: u8 = 3;

pub struct JournalResult {
    pub events: Vec<TimelineEvent>,
    pub execs: Vec<ExecRecord>,
    pub entry_count: usize,
    pub first_ts: Option<i64>,
    pub last_ts: Option<i64>,
}

fn payload_of(data: &[u8], off: usize) -> Option<String> {
    if off + 64 > data.len() {
        return None;
    }
    let otype = data[off];
    let oflags = data[off + 1];
    let osize = read_u64(data, off + 8) as usize;
    if otype != OBJ_DATA || osize < 64 || off + osize > data.len() {
        return None;
    }
    let body = &data[off + 64..off + osize];
    let raw: Vec<u8> = if oflags & 0x1 != 0 {
        return None;
    } else if oflags & 0x2 != 0 {
        if body.len() < 8 {
            return None;
        }
        let size = u64::from_le_bytes(body[0..8].try_into().ok()?) as usize;
        lz4_flex::block::decompress(&body[8..], size).ok()?
    } else if oflags & 0x4 != 0 {
        return None;
    } else {
        body.to_vec()
    };
    Some(String::from_utf8_lossy(&raw).to_string())
}

pub fn parse(data: &[u8], scope: &str, source_file: &str, max_events: usize) -> Result<JournalResult> {
    if data.len() < 240 || &data[0..8] != b"LPKSHHRH" {
        bail!("not a systemd journal file");
    }
    let header_size = read_u64(data, 88) as usize;
    let arena_size = read_u64(data, 96) as usize;
    let mut res = JournalResult {
        events: Vec::new(),
        execs: Vec::new(),
        entry_count: 0,
        first_ts: None,
        last_ts: None,
    };
    let end = (header_size + arena_size).min(data.len());
    let mut off = header_size;
    let mut guard = 0usize;
    while off + 64 <= end {
        guard += 1;
        if guard > 5_000_000 {
            break;
        }
        let otype = data[off];
        let osize = read_u64(data, off + 8) as usize;
        if osize < 16 || off + osize > end {
            break;
        }
        if otype == OBJ_ENTRY && osize >= 64 {
            res.entry_count += 1;
            let realtime = read_u64(data, off + 16) as i64 / 1000;
            if realtime > 0 {
                res.first_ts = Some(res.first_ts.map_or(realtime, |v: i64| v.min(realtime)));
                res.last_ts = Some(res.last_ts.map_or(realtime, |v: i64| v.max(realtime)));
            }
            if res.events.len() < max_events {
                let items = (osize - 64) / 16;
                let mut fields: BTreeMap<String, String> = BTreeMap::new();
                for i in 0..items.min(80) {
                    let io = off + 64 + i * 16;
                    if io + 8 > end {
                        break;
                    }
                    let dobj = read_u64(data, io) as usize;
                    if let Some(p) = payload_of(data, dobj) {
                        if let Some((k, v)) = p.split_once('=') {
                            fields.insert(k.to_string(), v.to_string());
                        }
                    }
                }
                let message = fields.get("MESSAGE").cloned().unwrap_or_default();
                let comm = fields.get("_COMM").cloned().unwrap_or_default();
                let exe = fields.get("_EXE").cloned().unwrap_or_default();
                let unit = fields
                    .get("_SYSTEMD_UNIT")
                    .or_else(|| fields.get("UNIT"))
                    .cloned()
                    .unwrap_or_default();
                let cmdline = fields.get("_CMDLINE").cloned().unwrap_or_default();
                let pid = fields.get("_PID").and_then(|v| v.parse::<i64>().ok());
                let uid = fields.get("_UID").cloned().unwrap_or_default();
                let ident = fields
                    .get("SYSLOG_IDENTIFIER")
                    .cloned()
                    .unwrap_or_else(|| comm.clone());

                if !exe.is_empty() {
                    let mut e = ExecRecord::new(scope, "journal:_EXE", &exe, EvidenceKind::Reference)
                        .with_source_file(source_file)
                        .with_cmd(&cmdline)
                        .with_user(&uid)
                        .with_detail(&format!("unit={unit}; comm={comm}"));
                    e.start = Some(realtime);
                    e.pid = pid;
                    res.execs.push(e);
                }

                let short: String = message.chars().take(500).collect();
                let cat = if message.contains("session opened") || message.contains("Accepted")
                    || message.contains("session closed")
                {
                    "auth"
                } else if unit.ends_with(".service") && (message.contains("Started") || message.contains("Stopped")) {
                    "service_state"
                } else {
                    "log"
                };
                let mut ev = TimelineEvent::new(scope, cat, "journal", &ident)
                    .at(realtime)
                    .user(&uid)
                    .detail(&format!("unit={unit}; pid={}; message={short}", pid.unwrap_or(0)))
                    .file(source_file);
                if !exe.is_empty() {
                    ev.detail = format!("exe={exe}; {}", ev.detail);
                }
                res.events.push(ev);
            }
        }
        let aligned = osize.div_ceil(8) * 8;
        off += aligned.max(8);
        let _ = read_u32;
    }
    Ok(res)
}

pub fn parse_journalctl_json(text: &str, scope: &str, source_file: &str) -> JournalResult {
    let mut res = JournalResult {
        events: Vec::new(),
        execs: Vec::new(),
        entry_count: 0,
        first_ts: None,
        last_ts: None,
    };
    for line in text.lines() {
        let v: serde_json::Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => continue,
        };
        res.entry_count += 1;
        let get = |k: &str| -> String {
            v.get(k)
                .and_then(|x| x.as_str())
                .unwrap_or_default()
                .to_string()
        };
        let realtime = get("__REALTIME_TIMESTAMP").parse::<i64>().unwrap_or(0) / 1000;
        if realtime > 0 {
            res.first_ts = Some(res.first_ts.map_or(realtime, |x: i64| x.min(realtime)));
            res.last_ts = Some(res.last_ts.map_or(realtime, |x: i64| x.max(realtime)));
        }
        let exe = get("_EXE");
        let cmdline = get("_CMDLINE");
        let unit = get("_SYSTEMD_UNIT");
        let uid = get("_UID");
        let pid = get("_PID").parse::<i64>().ok();
        let message = get("MESSAGE");
        if !exe.is_empty() {
            let mut e = ExecRecord::new(scope, "journal:_EXE", &exe, EvidenceKind::Reference)
                .with_source_file(source_file)
                .with_cmd(&cmdline)
                .with_user(&uid)
                .with_detail(&format!("unit={unit}"));
            e.start = Some(realtime);
            e.pid = pid;
            res.execs.push(e);
        }
        let ident = get("SYSLOG_IDENTIFIER");
        let short: String = message.chars().take(500).collect();
        res.events.push(
            TimelineEvent::new(scope, "log", "journalctl", &ident)
                .at(realtime)
                .user(&uid)
                .detail(&format!("unit={unit}; exe={exe}; message={short}"))
                .file(source_file),
        );
    }
    res
}
