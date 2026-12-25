use crate::model::{EvidenceKind, ExecRecord, TimelineEvent};
use serde_json::Value;

fn ts_of(v: Option<&str>) -> Option<i64> {
    let s = v?;
    if s.starts_with("0001-01-01") {
        return None;
    }
    chrono::DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|d| d.timestamp_millis())
}

pub fn parse_docker_config(
    json: &str,
    scope: &str,
    source_file: &str,
) -> (Vec<ExecRecord>, Vec<TimelineEvent>) {
    let mut execs = Vec::new();
    let mut events = Vec::new();
    let v: Value = match serde_json::from_str(json) {
        Ok(v) => v,
        Err(_) => return (execs, events),
    };
    let name = v
        .get("Name")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim_start_matches('/')
        .to_string();
    let image = v
        .get("Config")
        .and_then(|c| c.get("Image"))
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let path = v.get("Path").and_then(|x| x.as_str()).unwrap_or("").to_string();
    let args: Vec<String> = v
        .get("Args")
        .and_then(|a| a.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let state = v.get("State");
    let started = ts_of(state.and_then(|s| s.get("StartedAt")).and_then(|x| x.as_str()));
    let finished = ts_of(state.and_then(|s| s.get("FinishedAt")).and_then(|x| x.as_str()));
    let running = state
        .and_then(|s| s.get("Running"))
        .and_then(|x| x.as_bool())
        .unwrap_or(false);
    let pid = state.and_then(|s| s.get("Pid")).and_then(|x| x.as_i64());
    let created = ts_of(v.get("Created").and_then(|x| x.as_str()));

    if !path.is_empty() {
        let mut e = ExecRecord::new(scope, "container:docker", &path, EvidenceKind::Interval)
            .with_source_file(source_file)
            .with_cmd(&format!("{} {}", path, args.join(" ")).trim().to_string())
            .with_detail(&format!("container={name}; image={image}; running={running}"));
        e.start = started.or(created);
        e.end = if running { None } else { finished };
        e.running_now = running;
        e.pid = pid.filter(|p| *p > 0);
        execs.push(e);
    }
    let mut ev = TimelineEvent::new(scope, "container", "docker", &name)
        .detail(&format!(
            "image={image}; command={path} {}; running={running}; created={}",
            args.join(" "),
            created.map(crate::timeconv::fmt_ms_short).unwrap_or_default()
        ))
        .file(source_file);
    ev.ts = started.or(created);
    ev.ts_end = finished;
    events.push(ev);
    (execs, events)
}

pub fn parse_podman_containers(
    json: &str,
    scope: &str,
    source_file: &str,
) -> (Vec<ExecRecord>, Vec<TimelineEvent>) {
    let mut execs = Vec::new();
    let mut events = Vec::new();
    let v: Value = match serde_json::from_str(json) {
        Ok(v) => v,
        Err(_) => return (execs, events),
    };
    let arr = match v.as_array() {
        Some(a) => a.clone(),
        None => vec![v],
    };
    for c in arr {
        let id = c.get("id").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let names: Vec<String> = c
            .get("names")
            .and_then(|n| n.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_default();
        let image = c
            .get("image")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let created = ts_of(c.get("created").and_then(|x| x.as_str()));
        let name = names.first().cloned().unwrap_or(id.clone());
        let mut ev = TimelineEvent::new(scope, "container", "podman", &name)
            .detail(&format!("image={image}; id={id}"))
            .file(source_file);
        ev.ts = created;
        events.push(ev);
        if !image.is_empty() {
            let mut e = ExecRecord::new(scope, "container:podman", &image, EvidenceKind::Reference)
                .with_source_file(source_file)
                .with_detail(&format!("container={name}; id={id}"));
            e.start = created;
            execs.push(e);
        }
    }
    (execs, events)
}
