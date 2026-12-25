use crate::ai::sigs::Category;
use crate::ai::Signatures;
use crate::baseline::Baseline;
use crate::model::{Alert, Severity};
use crate::store::Store;
use crate::timeconv::fmt_ms_short;
use crate::window::{build_views, relation_for, summarize, WindowRelation};
use anyhow::Result;
use std::collections::BTreeMap;

pub struct AnalyzeOptions {
    pub min_score: i64,
    pub only_new: bool,
}

impl Default for AnalyzeOptions {
    fn default() -> Self {
        AnalyzeOptions {
            min_score: 15,
            only_new: false,
        }
    }
}

pub fn run(
    store: &mut Store,
    sigs: &Signatures,
    baseline: Option<&Baseline>,
    opts: &AnalyzeOptions,
) -> Result<Vec<Alert>> {
    let case = store.get_case();
    let ws = case.window_start;
    let we = case.window_end;
    let rows = store.all_exec()?;
    let views = build_views(&rows, ws, we);
    let mut alerts: Vec<Alert> = Vec::new();

    for v in &views {
        let cmd = v.cmdlines.first().map(|s| s.as_str());
        let hits = sigs.match_image(&v.image, cmd);
        if hits.is_empty() {
            continue;
        }
        let top = &hits[0];
        let mut score = top.weight;
        if v.relation.counts_in_window() {
            score += 20;
        }
        if v.running_now {
            score += 15;
        }
        match v.best_evidence {
            crate::model::EvidenceKind::Interval | crate::model::EvidenceKind::StartOnly => score += 10,
            crate::model::EvidenceKind::ExistenceOnly => score -= 20,
            _ => {}
        }
        let new_vs_baseline = baseline
            .map(|b| !b.knows_image(&v.key) && !b.knows_name(&v.name))
            .unwrap_or(false);
        if new_vs_baseline {
            score += 20;
        }
        if baseline.is_some() && !new_vs_baseline {
            score -= 25;
        }
        let score = score.clamp(0, 100);
        if score < opts.min_score {
            continue;
        }
        if opts.only_new && baseline.is_some() && !new_vs_baseline {
            continue;
        }
        let kind = match top.category {
            Category::AiTool | Category::AiPackage | Category::AiConfig | Category::ModelFile => "ai_tool",
            Category::AiChatSite => "ai_chat",
            Category::RemoteAccess => "remote_access",
            Category::ScreenShare => "screen_share",
            Category::Virtualization => "virtualization",
            Category::BrowserExtension => "browser_extension",
            Category::SuspiciousLocation => "suspicious_location",
        };
        let title = match top.category {
            Category::AiTool => format!("An ai tool was present: {}", top.label),
            Category::AiChatSite => format!("An ai service was referenced: {}", top.label),
            Category::RemoteAccess => format!("Remote access software was present: {}", top.label),
            Category::ScreenShare => format!("Screen sharing software was present: {}", top.label),
            Category::Virtualization => format!("Virtualization software was present: {}", top.label),
            Category::ModelFile => format!("A local model file was present: {}", top.label),
            Category::AiConfig => format!("Ai tool configuration was present: {}", top.label),
            Category::AiPackage => format!("An ai package was installed: {}", top.label),
            Category::BrowserExtension => format!("An ai browser extension was present: {}", top.label),
            Category::SuspiciousLocation => format!("A program ran from an unusual location: {}", top.label),
        };
        let mut evidence: Vec<String> = Vec::new();
        evidence.push(format!("image={}", v.image));
        evidence.push(format!("window_relation={}", v.relation.as_str()));
        evidence.push(format!("evidence_strength={}", v.best_evidence.as_str()));
        evidence.push(format!("confidence={}", v.confidence));
        evidence.push(format!("sources={}", v.sources.join(", ")));
        if let Some(s) = v.first_start {
            evidence.push(format!("first_seen={}", fmt_ms_short(s)));
        }
        if let Some(e) = v.last_end {
            evidence.push(format!("last_seen={}", fmt_ms_short(e)));
        }
        if v.running_now {
            evidence.push("the process was running when the tool ran".to_string());
        }
        if let Some(rc) = v.run_count {
            evidence.push(format!("run_count={rc}"));
        }
        for c in v.cmdlines.iter().take(3) {
            evidence.push(format!("command_line={c}"));
        }
        for u in v.users.iter().take(5) {
            evidence.push(format!("user={u}"));
        }
        for h in hits.iter().take(5) {
            evidence.push(format!("matched={} via {}", h.label, h.pattern));
        }
        if baseline.is_some() {
            evidence.push(format!("new_compared_to_baseline={new_vs_baseline}"));
        }
        for n in v.notes.iter().take(3) {
            evidence.push(format!("note={n}"));
        }
        let mut a = Alert::new(&v.scope, kind, &title, &v.image);
        a.score = score;
        a.severity = Severity::from_score(score);
        a.in_window = v.relation.counts_in_window();
        a.new_vs_baseline = new_vs_baseline;
        a.evidence = evidence;
        a.first_seen = v.first_start;
        a.last_seen = v.last_end.or(v.first_start);
        alerts.push(a);
    }

    let mut discovered = url_alerts(store, sigs, baseline, ws, we)?;
    discovered.extend(event_alerts(store, sigs, baseline, ws, we)?);
    discovered.retain(|a| {
        a.score >= opts.min_score
            && !(opts.only_new && baseline.is_some() && !a.new_vs_baseline)
    });
    alerts.extend(discovered);
    alerts.extend(crate::ai::anti::check(store)?);

    alerts.sort_by(|a, b| b.score.cmp(&a.score));
    for a in &alerts {
        store.put_alert(a)?;
    }

    let summary = summarize(&views);
    store.set_meta("summary_processes", &serde_json::to_string(&summary)?)?;
    store.set_meta("summary_alert_count", &alerts.len().to_string())?;
    store.set_meta(
        "summary_alert_high",
        &alerts
            .iter()
            .filter(|a| a.severity >= Severity::High)
            .count()
            .to_string(),
    )?;
    Ok(alerts)
}

fn url_alerts(
    store: &Store,
    sigs: &Signatures,
    baseline: Option<&Baseline>,
    ws: Option<i64>,
    we: Option<i64>,
) -> Result<Vec<Alert>> {
    let mut st = store.conn.prepare(
        "SELECT scope, ts, subject, detail, user, source FROM events WHERE category = 'ai_site_visit'",
    )?;
    let rows: Vec<(String, Option<i64>, String, String, Option<String>, String)> = st
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ))
        })?
        .filter_map(|x| x.ok())
        .collect();

    #[derive(Default)]
    struct Agg {
        count: usize,
        in_window: usize,
        first: Option<i64>,
        last: Option<i64>,
        samples: Vec<String>,
        users: Vec<String>,
        sources: Vec<String>,
        label: String,
    }
    let mut map: BTreeMap<(String, String), Agg> = BTreeMap::new();
    for (scope, ts, url, detail, user, source) in rows {
        let host = crate::win::browser::host_of(&url);
        let label = sigs
            .match_url(&url)
            .map(|h| h.label)
            .unwrap_or_else(|| format!("Visited {host}"));
        let e = map.entry((scope.clone(), host.clone())).or_default();
        e.count += 1;
        e.label = label;
        let inw = match (ts, ws, we) {
            (Some(t), Some(a), Some(b)) => t >= a && t <= b,
            _ => false,
        };
        if inw {
            e.in_window += 1;
        }
        if let Some(t) = ts {
            e.first = Some(e.first.map_or(t, |v: i64| v.min(t)));
            e.last = Some(e.last.map_or(t, |v: i64| v.max(t)));
        }
        if e.samples.len() < 8 {
            let short: String = url.chars().take(300).collect();
            e.samples.push(format!(
                "{} at {}{}",
                short,
                ts.map(fmt_ms_short).unwrap_or_else(|| "unknown time".into()),
                if detail.is_empty() { String::new() } else { format!(" ({detail})") }
            ));
        }
        if let Some(u) = user {
            if !u.is_empty() && !e.users.contains(&u) {
                e.users.push(u);
            }
        }
        if !e.sources.contains(&source) {
            e.sources.push(source);
        }
    }

    let mut out = Vec::new();
    for ((scope, host), agg) in map {
        let new_vs_baseline = baseline.map(|b| !b.knows_host(&host)).unwrap_or(false);
        let mut score = sigs.ai_domain_weight;
        if agg.in_window > 0 {
            score += 25;
        }
        if new_vs_baseline {
            score += 15;
        }
        if baseline.is_some() && !new_vs_baseline {
            score -= 20;
        }
        if agg.first.is_none() {
            score -= 15;
        }
        let score = score.clamp(0, 100);
        let mut a = Alert::new(
            &scope,
            "ai_chat",
            &format!("An ai service website was visited: {host}"),
            &host,
        );
        a.score = score;
        a.severity = Severity::from_score(score);
        a.in_window = agg.in_window > 0;
        a.new_vs_baseline = new_vs_baseline;
        a.first_seen = agg.first;
        a.last_seen = agg.last;
        let mut evidence = vec![
            format!("visits={}", agg.count),
            format!("visits_in_window={}", agg.in_window),
            format!("sources={}", agg.sources.join(", ")),
            format!("matched={}", agg.label),
        ];
        if !agg.users.is_empty() {
            evidence.push(format!("users={}", agg.users.join(", ")));
        }
        evidence.extend(agg.samples);
        a.evidence = evidence;
        out.push(a);
    }
    Ok(out)
}

fn event_alerts(
    store: &Store,
    sigs: &Signatures,
    baseline: Option<&Baseline>,
    ws: Option<i64>,
    we: Option<i64>,
) -> Result<Vec<Alert>> {
    let mut out = Vec::new();
    let categories = [
        ("ai_artifact", "ai_tool", 0i64),
        ("browser_extension", "browser_extension", 0),
        ("remote_session", "remote_access", 45),
        ("vm_lifecycle", "virtualization", 40),
        ("vm_disk", "virtualization", 35),
        ("vhd_mount", "virtualization", 45),
        ("container", "virtualization", 30),
        ("signature_reference", "ai_tool", 30),
        ("ai_package", "ai_tool", 40),
        ("installed_path", "ai_tool", 25),
    ];
    for (cat, kind, base_score) in categories {
        let mut st = store.conn.prepare(
            "SELECT scope, ts, ts_end, subject, detail, user, source FROM events WHERE category = ?1 LIMIT 20000",
        )?;
        let rows: Vec<(String, Option<i64>, Option<i64>, String, String, Option<String>, String)> = st
            .query_map([cat], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            })?
            .filter_map(|x| x.ok())
            .collect();
        let mut seen: BTreeMap<(String, String), Alert> = BTreeMap::new();
        for (scope, ts, ts_end, subject, detail, user, source) in rows {
            let size = detail
                .split("size=")
                .nth(1)
                .and_then(|v| v.split(|c: char| !c.is_ascii_digit()).next())
                .and_then(|v| v.parse::<u64>().ok());
            let hits = sigs.match_path(&subject, size);
            let image_hits = sigs.match_image(&subject, None);
            let weight = hits
                .first()
                .map(|h| h.weight)
                .or_else(|| image_hits.first().map(|h| h.weight))
                .unwrap_or(base_score);
            if weight <= 0 && base_score <= 0 {
                continue;
            }
            let label = hits
                .first()
                .map(|h| h.label.clone())
                .or_else(|| image_hits.first().map(|h| h.label.clone()))
                .unwrap_or_else(|| cat.replace('_', " "));
            let in_window = match (ts.or(ts_end), ws, we) {
                (Some(t), Some(a), Some(b)) => t >= a && t <= b,
                _ => false,
            };
            let new_vs_baseline = baseline
                .map(|b| !b.knows_path(&subject) && !b.knows_extension(&subject) && !b.knows_device(&subject))
                .unwrap_or(false);
            let mut score = weight.max(base_score);
            if in_window {
                score += 20;
            }
            if new_vs_baseline {
                score += 15;
            }
            if baseline.is_some() && !new_vs_baseline {
                score -= 20;
            }
            let score = score.clamp(0, 100);
            let key = (scope.clone(), subject.clone());
            let entry = seen.entry(key).or_insert_with(|| {
                let mut a = Alert::new(&scope, kind, &format!("{label}"), &subject);
                a.score = score;
                a.severity = Severity::from_score(score);
                a.in_window = in_window;
                a.new_vs_baseline = new_vs_baseline;
                a.first_seen = ts;
                a.last_seen = ts_end.or(ts);
                a
            });
            if score > entry.score {
                entry.score = score;
                entry.severity = Severity::from_score(score);
            }
            if in_window {
                entry.in_window = true;
            }
            if entry.evidence.len() < 12 {
                entry.evidence.push(format!(
                    "{} at {} via {}{}",
                    detail.chars().take(300).collect::<String>(),
                    ts.map(fmt_ms_short).unwrap_or_else(|| "unknown time".into()),
                    source,
                    user.map(|u| format!(" for {u}")).unwrap_or_default()
                ));
            }
        }
        out.extend(seen.into_values());
    }
    out.retain(|a| a.score >= 15);
    Ok(out)
}

pub fn window_relation_label(r: WindowRelation) -> &'static str {
    match r {
        WindowRelation::StartedInWindow => "started inside the window",
        WindowRelation::StartedBeforeStillRunning => "started before the window and was still running when the tool ran",
        WindowRelation::StartedBeforeEndUnknown => "started before the window with no recorded end, so it may have still been running",
        WindowRelation::StartedBeforeEndedInWindow => "started before the window and ended inside it",
        WindowRelation::ActiveInWindow => "active across the window",
        WindowRelation::EndedInWindow => "ended inside the window",
        WindowRelation::OutsideWindow => "outside the window",
        WindowRelation::Untimed => "no usable time",
    }
}

pub fn relation_of(
    start: Option<i64>,
    end: Option<i64>,
    running: bool,
    evidence: &str,
    ws: Option<i64>,
    we: Option<i64>,
) -> WindowRelation {
    relation_for(
        start,
        end,
        running,
        crate::model::EvidenceKind::from_str(evidence),
        ws,
        we,
    )
}
