use crate::model::{EvidenceKind, ExecRecord, TimelineEvent};
use anyhow::Result;
use evtx::EvtxParser;
use serde_json::Value;
use std::collections::BTreeMap;

pub struct EvtxResult {
    pub execs: Vec<ExecRecord>,
    pub events: Vec<TimelineEvent>,
    pub record_count: usize,
    pub first_ts: Option<i64>,
    pub last_ts: Option<i64>,
    pub recovered: usize,
    pub skipped: usize,
}

fn flat(v: &Value, out: &mut BTreeMap<String, String>, prefix: &str, depth: usize) {
    if depth > 6 {
        return;
    }
    match v {
        Value::Object(m) => {
            for (k, val) in m {
                let key = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                flat(val, out, &key, depth + 1);
            }
        }
        Value::Array(a) => {
            for (i, val) in a.iter().enumerate() {
                flat(val, out, &format!("{prefix}[{i}]"), depth + 1);
            }
        }
        Value::String(s) => {
            out.insert(prefix.to_string(), s.clone());
        }
        Value::Number(n) => {
            out.insert(prefix.to_string(), n.to_string());
        }
        Value::Bool(b) => {
            out.insert(prefix.to_string(), b.to_string());
        }
        Value::Null => {}
    }
}

fn pick(map: &BTreeMap<String, String>, names: &[&str]) -> String {
    for n in names {
        for (k, v) in map.iter() {
            if k.eq_ignore_ascii_case(n) || k.to_lowercase().ends_with(&format!(".{}", n.to_lowercase())) {
                if !v.is_empty() {
                    return v.clone();
                }
            }
        }
    }
    String::new()
}

fn parse_pid(s: &str) -> Option<i64> {
    let s = s.trim();
    if let Some(h) = s.strip_prefix("0x") {
        return i64::from_str_radix(h, 16).ok();
    }
    s.parse::<i64>().ok()
}

fn describe(map: &BTreeMap<String, String>, keys: &[&str]) -> String {
    let mut parts = Vec::new();
    for k in keys {
        let v = pick(map, &[k]);
        if !v.is_empty() {
            parts.push(format!("{k}={v}"));
        }
    }
    parts.join("; ")
}

pub const LEAD_IN_MS: i64 = 7 * 24 * 60 * 60 * 1000;

pub fn parse_file(path: &std::path::Path, scope: &str) -> Result<EvtxResult> {
    let data = std::fs::read(path)?;
    parse_bytes(
        data,
        scope,
        &path.file_name().unwrap_or_default().to_string_lossy(),
        (None, None),
    )
}

pub fn parse_bytes(
    data: Vec<u8>,
    scope: &str,
    source_file: &str,
    window: (Option<i64>, Option<i64>),
) -> Result<EvtxResult> {
    let keep_from = window.0.map(|a| a - LEAD_IN_MS);
    let keep_to = window.1.map(|b| b + LEAD_IN_MS);
    let settings = evtx::ParserSettings::new()
        .num_threads(1)
        .separate_json_attributes(true)
        .recover_records(true);
    let mut parser = EvtxParser::from_buffer(data)?.with_configuration(settings);
    let mut res = EvtxResult {
        execs: Vec::new(),
        events: Vec::new(),
        record_count: 0,
        first_ts: None,
        last_ts: None,
        recovered: 0,
        skipped: 0,
    };

    for rec in parser.records_json_value() {
        let rec = match rec {
            Ok(r) => r,
            Err(_) => continue,
        };
        res.record_count += 1;
        if rec.recovered {
            res.recovered += 1;
        }
        let ts = rec.timestamp.as_millisecond();
        res.first_ts = Some(res.first_ts.map_or(ts, |v: i64| v.min(ts)));
        res.last_ts = Some(res.last_ts.map_or(ts, |v: i64| v.max(ts)));

        if keep_from.map(|a| ts < a).unwrap_or(false) || keep_to.map(|b| ts > b).unwrap_or(false) {
            res.skipped += 1;
            continue;
        }

        let mut map: BTreeMap<String, String> = BTreeMap::new();
        flat(&rec.data, &mut map, "", 0);

        let eid = pick(&map, &["EventID", "EventID.#text"])
            .parse::<i64>()
            .unwrap_or(-1);
        let provider = pick(&map, &["Provider_attributes.Name", "Provider.Name", "Name"]);
        let channel = pick(&map, &["Channel"]);
        let computer = pick(&map, &["Computer"]);
        let user_sid = pick(&map, &["Security_attributes.UserID", "Security.UserID"]);
        let src = format!("evtx:{channel}:{eid}");

        let prov_l = provider.to_lowercase();
        let is_sysmon = prov_l.contains("sysmon");

        match (is_sysmon, eid) {
            (true, 1) => {
                let image = pick(&map, &["Image"]);
                let cmd = pick(&map, &["CommandLine"]);
                let pid = parse_pid(&pick(&map, &["ProcessId"]));
                let ppid = parse_pid(&pick(&map, &["ParentProcessId"]));
                let user = pick(&map, &["User"]);
                let hashes = pick(&map, &["Hashes"]);
                let parent_image = pick(&map, &["ParentImage"]);
                let mut e = ExecRecord::new(scope, "sysmon:1", &image, EvidenceKind::StartOnly)
                    .with_source_file(source_file)
                    .with_cmd(&cmd)
                    .with_user(&user)
                    .with_detail(&format!("parent_image={parent_image}; hashes={hashes}"));
                e.start = Some(ts);
                e.pid = pid;
                e.ppid = ppid;
                for part in hashes.split(',') {
                    if let Some(v) = part.trim().strip_prefix("SHA256=") {
                        e.sha256 = Some(v.to_lowercase());
                    }
                    if let Some(v) = part.trim().strip_prefix("SHA1=") {
                        e.sha1 = Some(v.to_lowercase());
                    }
                }
                res.execs.push(e);
                continue;
            }
            (true, 5) => {
                let image = pick(&map, &["Image"]);
                let pid = parse_pid(&pick(&map, &["ProcessId"]));
                let mut e = ExecRecord::new(scope, "sysmon:5", &image, EvidenceKind::EndOnly)
                    .with_source_file(source_file);
                e.end = Some(ts);
                e.pid = pid;
                res.execs.push(e);
                continue;
            }
            (true, 3) => {
                let image = pick(&map, &["Image"]);
                let dest = pick(&map, &["DestinationIp"]);
                let dport = pick(&map, &["DestinationPort"]);
                let dhost = pick(&map, &["DestinationHostname"]);
                res.events.push(
                    TimelineEvent::new(scope, "network_connect", "sysmon:3", &image)
                        .at(ts)
                        .detail(&format!("dest={dest}:{dport}; host={dhost}"))
                        .file(source_file),
                );
                continue;
            }
            (true, 22) => {
                let image = pick(&map, &["Image"]);
                let q = pick(&map, &["QueryName"]);
                let r = pick(&map, &["QueryResults"]);
                res.events.push(
                    TimelineEvent::new(scope, "dns_query", "sysmon:22", &q)
                        .at(ts)
                        .detail(&format!("image={image}; results={r}"))
                        .file(source_file),
                );
                continue;
            }
            (true, 11) | (true, 23) | (true, 26) => {
                let target = pick(&map, &["TargetFilename"]);
                let image = pick(&map, &["Image"]);
                let cat = if eid == 11 { "file_create" } else { "file_delete" };
                res.events.push(
                    TimelineEvent::new(scope, cat, &format!("sysmon:{eid}"), &target)
                        .at(ts)
                        .detail(&format!("image={image}"))
                        .file(source_file),
                );
                continue;
            }
            _ => {}
        }

        match eid {
            4688 => {
                let image = pick(&map, &["NewProcessName"]);
                let cmd = pick(&map, &["CommandLine"]);
                let pid = parse_pid(&pick(&map, &["NewProcessId"]));
                let ppid = parse_pid(&pick(&map, &["ProcessId"]));
                let user = pick(&map, &["SubjectUserName"]);
                let parent = pick(&map, &["ParentProcessName"]);
                let mut e = ExecRecord::new(scope, "security:4688", &image, EvidenceKind::StartOnly)
                    .with_source_file(source_file)
                    .with_cmd(&cmd)
                    .with_user(&user)
                    .with_detail(&format!("parent_image={parent}"));
                e.start = Some(ts);
                e.pid = pid;
                e.ppid = ppid;
                res.execs.push(e);
            }
            4689 => {
                let image = pick(&map, &["ProcessName"]);
                let pid = parse_pid(&pick(&map, &["ProcessId"]));
                let status = pick(&map, &["Status"]);
                let mut e = ExecRecord::new(scope, "security:4689", &image, EvidenceKind::EndOnly)
                    .with_source_file(source_file)
                    .with_detail(&format!("exit_status={status}"));
                e.end = Some(ts);
                e.pid = pid;
                res.execs.push(e);
            }
            4624 | 4625 | 4634 | 4647 | 4648 | 4672 | 4778 | 4779 => {
                let cat = match eid {
                    4624 => "logon",
                    4625 => "logon_failed",
                    4634 | 4647 => "logoff",
                    4648 => "explicit_credentials",
                    4672 => "special_privileges",
                    _ => "session",
                };
                res.events.push(
                    TimelineEvent::new(scope, cat, &src, &pick(&map, &["TargetUserName", "SubjectUserName"]))
                        .at(ts)
                        .detail(&describe(
                            &map,
                            &["LogonType", "IpAddress", "WorkstationName", "LogonProcessName", "AuthenticationPackageName", "ProcessName"],
                        ))
                        .file(source_file),
                );
            }
            1102 => {
                res.events.push(
                    TimelineEvent::new(scope, "log_cleared", &src, "security log cleared")
                        .at(ts)
                        .detail(&describe(&map, &["SubjectUserName", "SubjectDomainName"]))
                        .file(source_file),
                );
            }
            104 => {
                res.events.push(
                    TimelineEvent::new(scope, "log_cleared", &src, &pick(&map, &["Channel", "SubjectUserName"]))
                        .at(ts)
                        .detail(&describe(&map, &["Channel", "SubjectUserName", "BackupPath"]))
                        .file(source_file),
                );
            }
            7045 => {
                let name = pick(&map, &["ServiceName"]);
                let image = pick(&map, &["ImagePath"]);
                let mut e = ExecRecord::new(scope, "system:7045", &image, EvidenceKind::FirstSeenOnDisk)
                    .with_source_file(source_file)
                    .with_detail(&format!("service_installed={name}"));
                e.start = Some(ts);
                res.execs.push(e);
                res.events.push(
                    TimelineEvent::new(scope, "service_installed", &src, &name)
                        .at(ts)
                        .detail(&describe(&map, &["ImagePath", "ServiceType", "StartType", "AccountName"]))
                        .file(source_file),
                );
            }
            7036 | 7040 => {
                res.events.push(
                    TimelineEvent::new(scope, "service_state", &src, &pick(&map, &["param1", "ServiceName"]))
                        .at(ts)
                        .detail(&describe(&map, &["param1", "param2"]))
                        .file(source_file),
                );
            }
            4698 | 4699 | 4700 | 4701 | 4702 => {
                res.events.push(
                    TimelineEvent::new(scope, "scheduled_task", &src, &pick(&map, &["TaskName"]))
                        .at(ts)
                        .detail(&describe(&map, &["TaskName", "SubjectUserName", "TaskContent"]))
                        .file(source_file),
                );
            }
            129 => {
                let image = pick(&map, &["Path", "TaskName"]);
                let mut e = ExecRecord::new(scope, "taskscheduler:129", &image, EvidenceKind::StartOnly)
                    .with_source_file(source_file)
                    .with_detail(&describe(&map, &["TaskName", "Path", "ProcessID"]));
                e.start = Some(ts);
                e.pid = parse_pid(&pick(&map, &["ProcessID"]));
                res.execs.push(e);
            }
            4104 | 4103 => {
                let text = pick(&map, &["ScriptBlockText", "Payload"]);
                let short: String = text.chars().take(600).collect();
                res.events.push(
                    TimelineEvent::new(scope, "powershell", &src, "script block")
                        .at(ts)
                        .detail(&short)
                        .file(source_file),
                );
            }
            2003 | 2100 | 2101 | 2102 | 2105 | 2106 => {
                res.events.push(
                    TimelineEvent::new(scope, "usb_device", &src, &pick(&map, &["lifetime", "instance", "DeviceInstanceId"]))
                        .at(ts)
                        .detail(&describe(&map, &["DeviceInstanceId", "instance", "lifetime"]))
                        .file(source_file),
                );
            }
            400 | 410 | 420 | 430 => {
                if prov_l.contains("pnp") {
                    res.events.push(
                        TimelineEvent::new(scope, "device_install", &src, &pick(&map, &["DeviceInstanceId"]))
                            .at(ts)
                            .detail(&describe(&map, &["DeviceInstanceId", "DriverName", "DriverProvider"]))
                            .file(source_file),
                    );
                }
            }
            1 | 2 | 4 | 5 | 12 | 14 | 23 if prov_l.contains("vhdmp") => {
                res.events.push(
                    TimelineEvent::new(scope, "vhd_mount", &src, &pick(&map, &["VhdFileName", "FileName"]))
                        .at(ts)
                        .detail(&describe(&map, &["VhdFileName", "FileName", "Status"]))
                        .file(source_file),
                );
            }
            21 | 22 | 23 | 24 | 25 | 39 | 40 => {
                if prov_l.contains("terminalservices") || channel.to_lowercase().contains("terminalservices") {
                    res.events.push(
                        TimelineEvent::new(scope, "remote_session", &src, &pick(&map, &["User", "Param1"]))
                            .at(ts)
                            .detail(&describe(&map, &["User", "Address", "SessionID", "Param1", "Param2", "Param3"]))
                            .file(source_file),
                    );
                }
            }
            131 | 98 | 1149 => {
                res.events.push(
                    TimelineEvent::new(scope, "remote_session", &src, &pick(&map, &["Param1", "ClientIP", "ClientName"]))
                        .at(ts)
                        .detail(&describe(&map, &["ClientIP", "Param1", "Param3", "ConnType"]))
                        .file(source_file),
                );
            }
            8001 | 8003 => {
                res.events.push(
                    TimelineEvent::new(scope, "wifi", &src, &pick(&map, &["SSID", "ProfileName"]))
                        .at(ts)
                        .detail(&describe(&map, &["SSID", "ProfileName", "BSSID", "AuthenticationAlgorithm"]))
                        .file(source_file),
                );
            }
            6005 | 6006 | 6008 | 6013 | 1074 | 41 | 42 | 107 | 506 | 507 => {
                res.events.push(
                    TimelineEvent::new(scope, "system_power", &src, &provider)
                        .at(ts)
                        .detail(&describe(&map, &["param1", "param2", "Reason", "SleepTime", "WakeTime"]))
                        .file(source_file),
                );
            }
            1116 | 1117 | 1006 | 1007 => {
                if prov_l.contains("defender") {
                    res.events.push(
                        TimelineEvent::new(scope, "av_detection", &src, &pick(&map, &["Threat Name", "ThreatName"]))
                            .at(ts)
                            .detail(&describe(&map, &["Threat Name", "Path", "Action Name", "Process Name"]))
                            .file(source_file),
                    );
                }
            }
            18500 | 18501 | 18502 | 18503 => {
                res.events.push(
                    TimelineEvent::new(scope, "vm_lifecycle", &src, &pick(&map, &["VmName"]))
                        .at(ts)
                        .detail(&describe(&map, &["VmName", "VmId"]))
                        .file(source_file),
                );
            }
            _ => {
                if prov_l.contains("hyper-v") {
                    res.events.push(
                        TimelineEvent::new(scope, "vm_lifecycle", &src, &pick(&map, &["VmName", "VmId"]))
                            .at(ts)
                            .detail(&describe(&map, &["VmName", "VmId", "State"]))
                            .file(source_file),
                    );
                }
            }
        }
        let _ = (computer, user_sid);
    }

    Ok(res)
}

pub fn pair_intervals(execs: Vec<ExecRecord>) -> Vec<ExecRecord> {
    let mut starts: Vec<ExecRecord> = Vec::new();
    let mut ends: Vec<ExecRecord> = Vec::new();
    let mut others: Vec<ExecRecord> = Vec::new();
    for e in execs {
        match e.evidence {
            Some(EvidenceKind::StartOnly) if e.pid.is_some() => starts.push(e),
            Some(EvidenceKind::EndOnly) if e.pid.is_some() => ends.push(e),
            _ => others.push(e),
        }
    }
    starts.sort_by_key(|e| e.start.unwrap_or(0));
    ends.sort_by_key(|e| e.end.unwrap_or(0));
    let mut used = vec![false; ends.len()];
    let mut out = Vec::with_capacity(starts.len() + ends.len() + others.len());
    for mut s in starts {
        let skey = crate::model::normalize_path(&s.image);
        let st = s.start.unwrap_or(0);
        let mut matched = None;
        for (i, e) in ends.iter().enumerate() {
            if used[i] {
                continue;
            }
            if e.pid != s.pid || e.scope != s.scope {
                continue;
            }
            let ekey = crate::model::normalize_path(&e.image);
            if !ekey.is_empty() && !skey.is_empty() && ekey != skey && !skey.ends_with(&ekey) && !ekey.ends_with(&skey) {
                continue;
            }
            if e.end.unwrap_or(0) < st {
                continue;
            }
            matched = Some(i);
            break;
        }
        if let Some(i) = matched {
            used[i] = true;
            s.end = ends[i].end;
            s.evidence = Some(EvidenceKind::Interval);
            let extra = ends[i].detail.clone().unwrap_or_default();
            if !extra.is_empty() {
                s.detail = Some(format!(
                    "{}; {}",
                    s.detail.clone().unwrap_or_default(),
                    extra
                ));
            }
            s.source = format!("{} + {}", s.source, ends[i].source);
        }
        out.push(s);
    }
    for (i, e) in ends.into_iter().enumerate() {
        if !used[i] {
            out.push(e);
        }
    }
    out.extend(others);
    out
}
