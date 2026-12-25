use crate::model::TimelineEvent;
use anyhow::Result;
use rusqlite::{Connection, OpenFlags};
use std::path::Path;

pub const WEBKIT_UNIX_DIFF_US: i64 = 11_644_473_600_000_000;

#[derive(Debug, Clone)]
pub struct Visit {
    pub url: String,
    pub title: String,
    pub ts: Option<i64>,
    pub visit_count: i64,
    pub transition: String,
    pub source: String,
}

fn open_ro(path: &Path) -> Result<Connection> {
    let c = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_URI,
    );
    match c {
        Ok(c) => Ok(c),
        Err(_) => {
            let uri = format!("file:{}?immutable=1", path.display());
            Ok(Connection::open_with_flags(
                uri,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
            )?)
        }
    }
}

fn webkit_to_ms(v: i64) -> Option<i64> {
    if v <= 0 {
        return None;
    }
    Some((v - WEBKIT_UNIX_DIFF_US) / 1000)
}

fn unix_us_to_ms(v: i64) -> Option<i64> {
    if v <= 0 {
        return None;
    }
    Some(v / 1000)
}

fn transition_name(core: i64) -> String {
    match core & 0xFF {
        0 => "link".into(),
        1 => "typed".into(),
        2 => "auto_bookmark".into(),
        3 => "auto_subframe".into(),
        4 => "manual_subframe".into(),
        5 => "generated".into(),
        6 => "auto_toplevel".into(),
        7 => "form_submit".into(),
        8 => "reload".into(),
        9 => "keyword".into(),
        10 => "keyword_generated".into(),
        other => format!("transition_{other}"),
    }
}

pub fn chromium_history(path: &Path, browser: &str) -> Result<Vec<Visit>> {
    let conn = open_ro(path)?;
    let mut out = Vec::new();
    let mut st = conn.prepare(
        "SELECT u.url, u.title, v.visit_time, u.visit_count, v.transition
         FROM visits v JOIN urls u ON u.id = v.url ORDER BY v.visit_time",
    )?;
    let rows = st.query_map([], |r| {
        Ok((
            r.get::<_, String>(0).unwrap_or_default(),
            r.get::<_, String>(1).unwrap_or_default(),
            r.get::<_, i64>(2).unwrap_or(0),
            r.get::<_, i64>(3).unwrap_or(0),
            r.get::<_, i64>(4).unwrap_or(0),
        ))
    })?;
    for row in rows.flatten() {
        out.push(Visit {
            url: row.0,
            title: row.1,
            ts: webkit_to_ms(row.2),
            visit_count: row.3,
            transition: transition_name(row.4),
            source: format!("{browser}:history"),
        });
    }
    if out.is_empty() {
        let mut st = conn.prepare("SELECT url, title, last_visit_time, visit_count FROM urls")?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0).unwrap_or_default(),
                r.get::<_, String>(1).unwrap_or_default(),
                r.get::<_, i64>(2).unwrap_or(0),
                r.get::<_, i64>(3).unwrap_or(0),
            ))
        })?;
        for row in rows.flatten() {
            out.push(Visit {
                url: row.0,
                title: row.1,
                ts: webkit_to_ms(row.2),
                visit_count: row.3,
                transition: "unknown".into(),
                source: format!("{browser}:urls"),
            });
        }
    }
    Ok(out)
}

pub fn chromium_downloads(path: &Path, browser: &str, scope: &str) -> Result<Vec<TimelineEvent>> {
    let conn = open_ro(path)?;
    let mut out = Vec::new();
    let mut st = conn.prepare(
        "SELECT target_path, tab_url, start_time, end_time, total_bytes, state FROM downloads",
    )?;
    let rows = st.query_map([], |r| {
        Ok((
            r.get::<_, String>(0).unwrap_or_default(),
            r.get::<_, String>(1).unwrap_or_default(),
            r.get::<_, i64>(2).unwrap_or(0),
            r.get::<_, i64>(3).unwrap_or(0),
            r.get::<_, i64>(4).unwrap_or(0),
            r.get::<_, i64>(5).unwrap_or(0),
        ))
    })?;
    for row in rows.flatten() {
        let mut ev = TimelineEvent::new(scope, "download", &format!("{browser}:downloads"), &row.0)
            .detail(&format!("source_url={}; bytes={}; state={}", row.1, row.4, row.5));
        ev.ts = webkit_to_ms(row.2);
        ev.ts_end = webkit_to_ms(row.3);
        out.push(ev);
    }
    Ok(out)
}

pub fn chromium_search_terms(path: &Path, browser: &str, scope: &str) -> Result<Vec<TimelineEvent>> {
    let conn = open_ro(path)?;
    let mut out = Vec::new();
    let mut st = conn.prepare(
        "SELECT k.term, u.url, u.last_visit_time FROM keyword_search_terms k
         JOIN urls u ON u.id = k.url_id",
    )?;
    let rows = st.query_map([], |r| {
        Ok((
            r.get::<_, String>(0).unwrap_or_default(),
            r.get::<_, String>(1).unwrap_or_default(),
            r.get::<_, i64>(2).unwrap_or(0),
        ))
    })?;
    for row in rows.flatten() {
        let mut ev = TimelineEvent::new(scope, "search_term", &format!("{browser}:search"), &row.0)
            .detail(&format!("url={}", row.1));
        ev.ts = webkit_to_ms(row.2);
        out.push(ev);
    }
    Ok(out)
}

pub fn firefox_places(path: &Path, browser: &str) -> Result<Vec<Visit>> {
    let conn = open_ro(path)?;
    let mut out = Vec::new();
    let mut st = conn.prepare(
        "SELECT p.url, p.title, v.visit_date, p.visit_count, v.visit_type
         FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id ORDER BY v.visit_date",
    )?;
    let rows = st.query_map([], |r| {
        Ok((
            r.get::<_, String>(0).unwrap_or_default(),
            r.get::<_, String>(1).unwrap_or_default(),
            r.get::<_, i64>(2).unwrap_or(0),
            r.get::<_, i64>(3).unwrap_or(0),
            r.get::<_, i64>(4).unwrap_or(0),
        ))
    })?;
    for row in rows.flatten() {
        out.push(Visit {
            url: row.0,
            title: row.1,
            ts: unix_us_to_ms(row.2),
            visit_count: row.3,
            transition: format!("visit_type_{}", row.4),
            source: format!("{browser}:places"),
        });
    }
    if out.is_empty() {
        let mut st = conn.prepare("SELECT url, title, last_visit_date, visit_count FROM moz_places")?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0).unwrap_or_default(),
                r.get::<_, String>(1).unwrap_or_default(),
                r.get::<_, i64>(2).unwrap_or(0),
                r.get::<_, i64>(3).unwrap_or(0),
            ))
        })?;
        for row in rows.flatten() {
            out.push(Visit {
                url: row.0,
                title: row.1,
                ts: unix_us_to_ms(row.2),
                visit_count: row.3,
                transition: "unknown".into(),
                source: format!("{browser}:places"),
            });
        }
    }
    Ok(out)
}

pub fn firefox_downloads(path: &Path, browser: &str, scope: &str) -> Result<Vec<TimelineEvent>> {
    let conn = open_ro(path)?;
    let mut out = Vec::new();
    let mut st = conn.prepare(
        "SELECT a.content, a.dateAdded, p.url FROM moz_annos a
         JOIN moz_places p ON p.id = a.place_id
         JOIN moz_anno_attributes t ON t.id = a.anno_attribute_id
         WHERE t.name LIKE 'downloads%'",
    )?;
    let rows = st.query_map([], |r| {
        Ok((
            r.get::<_, String>(0).unwrap_or_default(),
            r.get::<_, i64>(1).unwrap_or(0),
            r.get::<_, String>(2).unwrap_or_default(),
        ))
    })?;
    for row in rows.flatten() {
        let mut ev = TimelineEvent::new(scope, "download", &format!("{browser}:downloads"), &row.0)
            .detail(&format!("source_url={}", row.2));
        ev.ts = unix_us_to_ms(row.1);
        out.push(ev);
    }
    Ok(out)
}

pub fn decompress_mozlz4(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 12 || &data[0..8] != b"mozLz40\0" {
        return None;
    }
    let size = u32::from_le_bytes([data[8], data[9], data[10], data[11]]) as usize;
    lz4_flex::block::decompress(&data[12..], size).ok()
}

pub fn scan_urls(data: &[u8]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let ok = |c: u8| {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                b':' | b'/' | b'.' | b'-' | b'_' | b'?' | b'=' | b'&' | b'%' | b'#' | b'+' | b'~' | b',' | b'@' | b'!' | b'$' | b'*' | b';' | b'(' | b')' | b'['
            )
    };
    let mut i = 0usize;
    while i + 8 < data.len() {
        if &data[i..i + 7] == b"http://" || &data[i..i + 8] == b"https://" {
            let mut j = i;
            let mut s = String::new();
            while j < data.len() && ok(data[j]) && s.len() < 2048 {
                s.push(data[j] as char);
                j += 1;
            }
            if s.len() > 10 {
                out.push(s);
            }
            i = j.max(i + 1);
            continue;
        }
        if i + 16 < data.len()
            && data[i + 1] == 0
            && (&[data[i], data[i + 2], data[i + 4], data[i + 6]] == b"http")
        {
            let mut j = i;
            let mut s = String::new();
            while j + 1 < data.len() && data[j + 1] == 0 && ok(data[j]) && s.len() < 2048 {
                s.push(data[j] as char);
                j += 2;
            }
            if s.len() > 10 {
                out.push(s);
            }
            i = j.max(i + 1);
            continue;
        }
        i += 1;
    }
    out.sort();
    out.dedup();
    out
}

pub fn host_of(url: &str) -> String {
    let rest = url
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(url);
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit('@').next().unwrap_or(host);
    host.split(':').next().unwrap_or(host).to_lowercase()
}

pub fn extension_names(preferences_json: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(preferences_json) {
        if let Some(settings) = v
            .pointer("/extensions/settings")
            .and_then(|s| s.as_object())
        {
            for (id, info) in settings {
                let name = info
                    .pointer("/manifest/name")
                    .and_then(|n| n.as_str())
                    .unwrap_or("")
                    .to_string();
                out.push((id.clone(), name));
            }
        }
    }
    out
}
