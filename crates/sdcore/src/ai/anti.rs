use crate::model::{Alert, Severity, TimelineEvent};
use crate::store::Store;
use crate::timeconv::fmt_ms_short;
use anyhow::Result;

fn alert(scope: &str, kind: &str, title: &str, subject: &str, score: i64, evidence: Vec<String>) -> Alert {
    let mut a = Alert::new(scope, kind, title, subject);
    a.score = score;
    a.severity = Severity::from_score(score);
    a.evidence = evidence;
    a
}

pub fn check(store: &Store) -> Result<Vec<Alert>> {
    let case = store.get_case();
    let ws = case.window_start;
    let we = case.window_end;
    let mut out = Vec::new();

    let cleared = store
        .conn
        .prepare("SELECT scope, ts, source, subject, detail FROM events WHERE category = 'log_cleared' ORDER BY ts")?
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<i64>>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
            ))
        })?
        .filter_map(|x| x.ok())
        .collect::<Vec<_>>();
    for (scope, ts, source, subject, detail) in cleared {
        let in_window = match (ts, ws, we) {
            (Some(t), Some(a), Some(b)) => t >= a && t <= b,
            _ => true,
        };
        let mut a = alert(
            &scope,
            "anti_forensics",
            "An event log was cleared",
            &subject,
            if in_window { 95 } else { 70 },
            vec![
                format!("source={source}"),
                format!("detail={detail}"),
                format!("time={}", ts.map(fmt_ms_short).unwrap_or_else(|| "unknown".into())),
            ],
        );
        a.in_window = in_window;
        a.first_seen = ts;
        a.last_seen = ts;
        out.push(a);
    }

    let coverage = store.coverage()?;
    for c in &coverage {
        let (score, title) = match c.status.as_str() {
            "disabled" => (65, "A forensic source is disabled on this host"),
            "empty" => (70, "A forensic source exists but holds no records"),
            "missing" => (35, "A forensic source is missing"),
            "parse_failed" => (20, "A forensic source could not be parsed"),
            "truncated" => (55, "A forensic source starts after the exam window began"),
            _ => continue,
        };
        out.push(alert(
            &c.scope,
            "coverage_gap",
            title,
            &c.artifact,
            score,
            vec![format!("status={}", c.status), format!("note={}", c.note)],
        ));
    }

    let anomalies: Vec<(String, Option<i64>, String)> = store
        .conn
        .prepare(
            "SELECT scope, ts, subject FROM events WHERE detail LIKE '%timestamp_anomaly=true%' LIMIT 500",
        )?
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<i64>>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?
        .filter_map(|x| x.ok())
        .collect();
    if !anomalies.is_empty() {
        let sample: Vec<String> = anomalies
            .iter()
            .take(10)
            .map(|(_, t, s)| format!("{s} at {}", t.map(fmt_ms_short).unwrap_or_default()))
            .collect();
        out.push(alert(
            &anomalies[0].0,
            "anti_forensics",
            "File timestamps look altered",
            &format!("{} files with standard information older than file name information", anomalies.len()),
            60,
            sample,
        ));
    }

    if let (Some(a), Some(b)) = (ws, we) {
        let mut st = store.conn.prepare(
            "SELECT scope, ts, subject, detail, source FROM events
             WHERE category IN ('file_deleted') AND ts BETWEEN ?1 AND ?2 LIMIT 2000",
        )?;
        let rows: Vec<(String, i64, String, String, String)> = st
            .query_map([a, b], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                ))
            })?
            .filter_map(|x| x.ok())
            .collect();
        let interesting: Vec<&(String, i64, String, String, String)> = rows
            .iter()
            .filter(|(_, _, subject, _, _)| {
                let s = subject.to_lowercase();
                s.ends_with(".exe")
                    || s.ends_with(".dll")
                    || s.ends_with(".ps1")
                    || s.ends_with(".py")
                    || s.ends_with(".sh")
                    || s.contains("history")
                    || s.contains("prefetch")
                    || s.ends_with(".evtx")
                    || s.ends_with(".gguf")
            })
            .collect();
        if !interesting.is_empty() {
            out.push(alert(
                &interesting[0].0,
                "anti_forensics",
                "Executables or history files were deleted during the exam window",
                &format!("{} deletions of interest", interesting.len()),
                75,
                interesting
                    .iter()
                    .take(15)
                    .map(|(_, t, s, d, src)| format!("{} at {} via {src} ({d})", s, fmt_ms_short(*t)))
                    .collect(),
            ));
        }
    }

    let clock: Vec<(String, Option<i64>, String)> = store
        .conn
        .prepare(
            "SELECT scope, ts, detail FROM events WHERE category = 'system_power' AND (detail LIKE '%time change%' OR source LIKE '%Kernel-General%') LIMIT 100",
        )?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .filter_map(|x| x.ok())
        .collect();
    if !clock.is_empty() {
        out.push(alert(
            &clock[0].0,
            "anti_forensics",
            "The system clock was changed",
            &format!("{} clock change events", clock.len()),
            55,
            clock
                .iter()
                .take(10)
                .map(|(_, t, d)| format!("{} {}", t.map(fmt_ms_short).unwrap_or_default(), d))
                .collect(),
        ));
    }

    Ok(out)
}

pub fn history_wipe_alerts(
    scope: &str,
    profile: &str,
    rows: usize,
    last_modified: Option<i64>,
    window: (Option<i64>, Option<i64>),
) -> Option<Alert> {
    if rows > 0 {
        return None;
    }
    let touched_in_window = match (last_modified, window.0, window.1) {
        (Some(m), Some(a), Some(b)) => m >= a && m <= b,
        _ => false,
    };
    let score = if touched_in_window { 80 } else { 45 };
    let mut a = alert(
        scope,
        "anti_forensics",
        "A browser history database is present but empty",
        profile,
        score,
        vec![
            format!("rows={rows}"),
            format!(
                "database_modified={}",
                last_modified.map(fmt_ms_short).unwrap_or_else(|| "unknown".into())
            ),
        ],
    );
    a.in_window = touched_in_window;
    a.last_seen = last_modified;
    Some(a)
}

pub fn prefetch_state_event(scope: &str, enabled: bool, count: usize) -> TimelineEvent {
    TimelineEvent::new(scope, "coverage", "prefetch", "prefetch state").detail(&format!(
        "enabled={enabled}; files={count}"
    ))
}
