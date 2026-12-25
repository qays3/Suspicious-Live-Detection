use crate::model::{EvidenceKind, ExecRecord, TimelineEvent};

fn tag(xml: &str, name: &str) -> Option<String> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    let s = xml.find(&open)? + open.len();
    let e = xml[s..].find(&close)? + s;
    Some(xml[s..e].trim().to_string())
}

fn tag_all(xml: &str, name: &str) -> Vec<String> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    let mut out = Vec::new();
    let mut pos = 0usize;
    while let Some(s) = xml[pos..].find(&open) {
        let start = pos + s + open.len();
        match xml[start..].find(&close) {
            Some(e) => {
                out.push(xml[start..start + e].trim().to_string());
                pos = start + e + close.len();
            }
            None => break,
        }
    }
    out
}

pub fn parse_task_xml(
    xml: &str,
    task_name: &str,
    scope: &str,
    source_file: &str,
) -> (Vec<ExecRecord>, Vec<TimelineEvent>) {
    let mut execs = Vec::new();
    let mut events = Vec::new();
    let commands = tag_all(xml, "Command");
    let args = tag_all(xml, "Arguments");
    let user = tag(xml, "UserId").unwrap_or_default();
    let author = tag(xml, "Author").unwrap_or_default();
    let date = tag(xml, "Date").unwrap_or_default();
    let enabled = tag(xml, "Enabled").unwrap_or_else(|| "true".into());
    let reg_ms = chrono::DateTime::parse_from_rfc3339(&date)
        .ok()
        .map(|d| d.timestamp_millis())
        .or_else(|| crate::timeconv::parse_time(&date).ok());
    let triggers = ["BootTrigger", "LogonTrigger", "TimeTrigger", "CalendarTrigger", "EventTrigger", "IdleTrigger", "RegistrationTrigger"]
        .iter()
        .filter(|t| xml.contains(&format!("<{t}")))
        .map(|t| t.to_string())
        .collect::<Vec<_>>()
        .join(",");

    for (i, cmd) in commands.iter().enumerate() {
        if cmd.trim().is_empty() {
            continue;
        }
        let a = args.get(i).cloned().unwrap_or_default();
        let mut r = ExecRecord::new(scope, "scheduled_task", cmd, EvidenceKind::Reference)
            .with_source_file(source_file)
            .with_cmd(&format!("{cmd} {a}").trim().to_string())
            .with_user(&user)
            .with_detail(&format!(
                "task={task_name}; author={author}; enabled={enabled}; triggers={triggers}"
            ));
        r.start = reg_ms;
        execs.push(r);
    }
    let mut ev = TimelineEvent::new(scope, "scheduled_task", "tasks_xml", task_name)
        .user(&user)
        .detail(&format!(
            "author={author}; enabled={enabled}; triggers={triggers}; commands={}",
            commands.join(" | ")
        ))
        .file(source_file);
    ev.ts = reg_ms;
    events.push(ev);
    (execs, events)
}
