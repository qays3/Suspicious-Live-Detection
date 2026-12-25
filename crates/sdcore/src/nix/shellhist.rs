use crate::model::{EvidenceKind, ExecRecord};

pub fn parse(text: &str, scope: &str, user: &str, source_file: &str, shell: &str) -> Vec<ExecRecord> {
    let mut out = Vec::new();
    let mut pending_ts: Option<i64> = None;
    let mut order = 0usize;
    for line in text.lines() {
        let l = line.trim_end();
        if l.is_empty() {
            continue;
        }
        if let Some(rest) = l.strip_prefix('#') {
            if let Ok(secs) = rest.trim().parse::<i64>() {
                if (1_000_000_000..4_000_000_000).contains(&secs) {
                    pending_ts = Some(secs * 1000);
                    continue;
                }
            }
        }
        let (ts, cmd) = if let Some(rest) = l.strip_prefix(": ") {
            match rest.split_once(';') {
                Some((meta, c)) => {
                    let secs = meta
                        .split(':')
                        .next()
                        .and_then(|v| v.trim().parse::<i64>().ok());
                    (secs.map(|s| s * 1000), c.to_string())
                }
                None => (pending_ts.take(), l.to_string()),
            }
        } else {
            (pending_ts.take(), l.to_string())
        };
        let cmd = cmd.trim().to_string();
        if cmd.is_empty() {
            continue;
        }
        let image = cmd
            .split_whitespace()
            .find(|t| !t.contains('=') && !t.starts_with('-'))
            .unwrap_or("")
            .to_string();
        if image.is_empty() {
            continue;
        }
        order += 1;
        let mut e = ExecRecord::new(scope, &format!("shell_history:{shell}"), &image, if ts.is_some() {
            EvidenceKind::LastRunOnly
        } else {
            EvidenceKind::Reference
        })
        .with_source_file(source_file)
        .with_cmd(&cmd)
        .with_user(user)
        .with_detail(&format!("history_order={order}; shell={shell}"));
        e.start = ts;
        out.push(e);
    }
    out
}
