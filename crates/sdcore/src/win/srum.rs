use super::ese::{CellValue, EseDb, Record};
use crate::disk::{read_u32, read_u32_be};
use crate::model::{EvidenceKind, ExecRecord, TimelineEvent};
use crate::timeconv::{filetime_to_ms, ole_to_ms};
use std::collections::BTreeMap;

pub const T_APP_RESOURCE: &str = "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}";
pub const T_NETWORK_DATA: &str = "{973F5D5C-1D90-4944-BE8E-24B94231A174}";
pub const T_NETWORK_CONN: &str = "{DD6636C4-8929-4683-974E-22C046A43763}";
pub const T_ENERGY: &str = "{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}";
pub const T_TIMELINE: &str = "{5C8CF1C7-7257-4F13-B223-970EF5939312}";
pub const T_PUSH: &str = "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA86}";
pub const T_VFU: &str = "{7ACBBAA3-D029-4BE4-9A7A-0885927F1D8F}";

pub struct SrumResult {
    pub execs: Vec<ExecRecord>,
    pub events: Vec<TimelineEvent>,
    pub tables_seen: Vec<String>,
    pub id_map_size: usize,
}

fn decode_sid(b: &[u8]) -> String {
    if b.len() < 8 {
        return hex::encode(b);
    }
    let revision = b[0];
    let sub_count = b[1] as usize;
    let authority = ((b[2] as u64) << 40)
        | ((b[3] as u64) << 32)
        | ((b[4] as u64) << 24)
        | ((b[5] as u64) << 16)
        | ((b[6] as u64) << 8)
        | (b[7] as u64);
    let mut s = format!("S-{revision}-{authority}");
    for i in 0..sub_count {
        let o = 8 + i * 4;
        if o + 4 > b.len() {
            break;
        }
        s.push_str(&format!("-{}", read_u32(b, o)));
    }
    s
}

fn utf16le(b: &[u8]) -> String {
    let u: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&u).trim_end_matches('\0').to_string()
}

fn ts_of(rec: &Record, key: &str) -> Option<i64> {
    match rec.get(key) {
        Some(CellValue::Float(f)) => ole_to_ms(*f),
        Some(CellValue::Int(v)) if *v > 1_000_000_000_000_000 => filetime_to_ms(*v as u64),
        Some(CellValue::Int(v)) if *v > 0 => ole_to_ms(*v as f64),
        Some(CellValue::UInt(v)) if *v > 1_000_000_000_000_000 => filetime_to_ms(*v),
        _ => None,
    }
}

fn num(rec: &Record, key: &str) -> i64 {
    rec.get(key).and_then(|v| v.as_i64()).unwrap_or(0)
}

pub fn build_id_map(db: &EseDb) -> BTreeMap<i64, (i64, String)> {
    let mut map = BTreeMap::new();
    let t = match db.table("SruDbIdMapTable") {
        Some(t) => t,
        None => return map,
    };
    for r in db.rows(t, 2_000_000) {
        let id_type = num(&r, "IdType");
        let idx = num(&r, "IdIndex");
        let blob = match r.get("IdBlob") {
            Some(CellValue::Binary(b)) => b.clone(),
            Some(CellValue::Text(s)) => s.as_bytes().to_vec(),
            _ => continue,
        };
        let value = if id_type == 3 {
            decode_sid(&blob)
        } else {
            let s = utf16le(&blob);
            if s.trim().is_empty() {
                hex::encode(&blob)
            } else {
                s
            }
        };
        map.insert(idx, (id_type, value));
    }
    map
}

fn lookup(map: &BTreeMap<i64, (i64, String)>, id: i64) -> String {
    map.get(&id).map(|(_, v)| v.clone()).unwrap_or_else(|| format!("id:{id}"))
}

pub fn parse(db: &EseDb, scope: &str, source_file: &str) -> SrumResult {
    let id_map = build_id_map(db);
    let mut execs = Vec::new();
    let mut events = Vec::new();
    let tables_seen = db.table_names();

    if let Some(t) = db.table(T_APP_RESOURCE) {
        for r in db.rows(t, 2_000_000) {
            let ts = match ts_of(&r, "TimeStamp") {
                Some(v) => v,
                None => continue,
            };
            let app = lookup(&id_map, num(&r, "AppId"));
            let user = lookup(&id_map, num(&r, "UserId"));
            let fg_cycles = num(&r, "ForegroundCycleTime");
            let bg_cycles = num(&r, "BackgroundCycleTime");
            let face_time = num(&r, "FaceTime");
            let bytes_read = num(&r, "ForegroundBytesRead") + num(&r, "BackgroundBytesRead");
            let bytes_written = num(&r, "ForegroundBytesWritten") + num(&r, "BackgroundBytesWritten");
            let mut e = ExecRecord::new(scope, "srum:AppResourceUsage", &app, EvidenceKind::BucketPresence)
                .with_source_file(source_file)
                .with_user(&user)
                .with_detail(&format!(
                    "fg_cycles={fg_cycles}; bg_cycles={bg_cycles}; face_time={face_time}; bytes_read={bytes_read}; bytes_written={bytes_written}"
                ));
            e.start = Some(ts - 3_600_000);
            e.end = Some(ts);
            execs.push(e);
        }
    }

    if let Some(t) = db.table(T_TIMELINE) {
        for r in db.rows(t, 2_000_000) {
            let ts = match ts_of(&r, "TimeStamp") {
                Some(v) => v,
                None => continue,
            };
            let app = lookup(&id_map, num(&r, "AppId"));
            let user = lookup(&id_map, num(&r, "UserId"));
            let duration = num(&r, "DurationMS");
            let end_time = ts_of(&r, "EndTime");
            let in_focus = num(&r, "InFocusTimeline");
            let mut e = ExecRecord::new(scope, "srum:AppTimelineProvider", &app, EvidenceKind::Interval)
                .with_source_file(source_file)
                .with_user(&user)
                .with_detail(&format!("duration_ms={duration}; in_focus_timeline={in_focus}"));
            e.start = Some(ts);
            e.end = end_time.or(if duration > 0 { Some(ts + duration) } else { None });
            execs.push(e);
        }
    }

    if let Some(t) = db.table(T_NETWORK_DATA) {
        for r in db.rows(t, 2_000_000) {
            let ts = match ts_of(&r, "TimeStamp") {
                Some(v) => v,
                None => continue,
            };
            let app = lookup(&id_map, num(&r, "AppId"));
            let user = lookup(&id_map, num(&r, "UserId"));
            let sent = num(&r, "BytesSent");
            let recv = num(&r, "BytesRecvd");
            let luid = num(&r, "InterfaceLuid");
            let profile = num(&r, "L2ProfileId");
            events.push(
                TimelineEvent::new(scope, "network_usage", "srum:NetworkDataUsage", &app)
                    .at(ts)
                    .user(&user)
                    .detail(&format!(
                        "bytes_sent={sent}; bytes_received={recv}; interface_luid={luid}; l2_profile={profile}"
                    ))
                    .file(source_file),
            );
            let mut e = ExecRecord::new(scope, "srum:NetworkDataUsage", &app, EvidenceKind::BucketPresence)
                .with_source_file(source_file)
                .with_user(&user)
                .with_detail(&format!("bytes_sent={sent}; bytes_received={recv}"));
            e.start = Some(ts - 3_600_000);
            e.end = Some(ts);
            execs.push(e);
        }
    }

    if let Some(t) = db.table(T_NETWORK_CONN) {
        for r in db.rows(t, 500_000) {
            let ts = match ts_of(&r, "TimeStamp") {
                Some(v) => v,
                None => continue,
            };
            let app = lookup(&id_map, num(&r, "AppId"));
            let connected = num(&r, "ConnectedTime");
            let start = ts_of(&r, "ConnectStartTime");
            let mut ev = TimelineEvent::new(scope, "network_connection", "srum:NetworkConnectivity", &app)
                .at(start.unwrap_or(ts))
                .detail(&format!("connected_seconds={connected}"))
                .file(source_file);
            if connected > 0 {
                ev = ev.until(start.unwrap_or(ts) + connected * 1000);
            }
            events.push(ev);
        }
    }

    if let Some(t) = db.table(T_ENERGY) {
        for r in db.rows(t, 500_000) {
            if let Some(ts) = ts_of(&r, "TimeStamp") {
                let app = lookup(&id_map, num(&r, "AppId"));
                events.push(
                    TimelineEvent::new(scope, "energy_usage", "srum:EnergyUsage", &app)
                        .at(ts)
                        .file(source_file),
                );
            }
        }
    }

    for extra in [T_PUSH, T_VFU] {
        if let Some(t) = db.table(extra) {
            for r in db.rows(t, 200_000) {
                if let Some(ts) = ts_of(&r, "TimeStamp") {
                    let app = lookup(&id_map, num(&r, "AppId"));
                    events.push(
                        TimelineEvent::new(scope, "srum_other", extra, &app)
                            .at(ts)
                            .file(source_file),
                    );
                }
            }
        }
    }

    let _ = read_u32_be;
    SrumResult {
        execs,
        events,
        tables_seen,
        id_map_size: id_map.len(),
    }
}
