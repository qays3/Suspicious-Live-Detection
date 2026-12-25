use chrono::{DateTime, NaiveDate, TimeZone, Utc};
#[allow(unused_imports)]
use chrono::Timelike;

pub const FILETIME_UNIX_DIFF_MS: i64 = 11_644_473_600_000;

pub fn filetime_to_ms(ft: u64) -> Option<i64> {
    if ft == 0 {
        return None;
    }
    let ms = (ft / 10_000) as i64 - FILETIME_UNIX_DIFF_MS;
    if !(-2_208_988_800_000..=4_102_444_800_000).contains(&ms) {
        return None;
    }
    Some(ms)
}

pub fn unix_s_to_ms(s: i64) -> Option<i64> {
    if s <= 0 {
        return None;
    }
    Some(s * 1000)
}

pub fn ole_to_ms(d: f64) -> Option<i64> {
    if d <= 0.0 {
        return None;
    }
    let base = NaiveDate::from_ymd_opt(1899, 12, 30)?
        .and_hms_opt(0, 0, 0)?
        .and_utc()
        .timestamp_millis();
    Some(base + (d * 86_400_000.0) as i64)
}

pub fn now_ms() -> i64 {
    Utc::now().timestamp_millis()
}

pub fn fmt_ms(ms: i64) -> String {
    match Utc.timestamp_millis_opt(ms).single() {
        Some(dt) => dt.format("%Y-%m-%d %H:%M:%S%.3f UTC").to_string(),
        None => format!("invalid({ms})"),
    }
}

pub fn fmt_ms_short(ms: i64) -> String {
    match Utc.timestamp_millis_opt(ms).single() {
        Some(dt) => dt.format("%Y-%m-%d %H:%M:%S").to_string(),
        None => format!("invalid({ms})"),
    }
}

pub fn parse_time(s: &str) -> anyhow::Result<i64> {
    let s = s.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Ok(dt.timestamp_millis());
    }
    let patterns = [
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y-%m-%dT%H:%M",
        "%Y-%m-%d_%H:%M",
        "%Y/%m/%d %H:%M:%S",
        "%Y/%m/%d %H:%M",
    ];
    for p in patterns {
        if let Ok(nd) = chrono::NaiveDateTime::parse_from_str(s, p) {
            return Ok(nd.and_utc().timestamp_millis());
        }
    }
    if let Ok(nd) = NaiveDate::parse_from_str(s, "%Y-%m-%d") {
        return Ok(nd.and_hms_opt(0, 0, 0).unwrap().and_utc().timestamp_millis());
    }
    if let Ok(v) = s.parse::<i64>() {
        if v > 1_000_000_000_000 {
            return Ok(v);
        }
        if v > 1_000_000_000 {
            return Ok(v * 1000);
        }
    }
    anyhow::bail!("cannot parse time value: {s}")
}

pub fn dos_date_time_to_ms(date: u16, time: u16) -> Option<i64> {
    if date == 0 {
        return None;
    }
    let year = 1980 + ((date >> 9) & 0x7f) as i32;
    let month = ((date >> 5) & 0x0f) as u32;
    let day = (date & 0x1f) as u32;
    let hour = ((time >> 11) & 0x1f) as u32;
    let min = ((time >> 5) & 0x3f) as u32;
    let sec = ((time & 0x1f) * 2) as u32;
    let nd = NaiveDate::from_ymd_opt(year, month.max(1), day.max(1))?;
    Some(nd.and_hms_opt(hour, min, sec.min(59))?.and_utc().timestamp_millis())
}

pub fn parse_time_local(s: &str) -> anyhow::Result<i64> {
    use chrono::{Local, NaiveDate, TimeZone};
    let s = s.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Ok(dt.timestamp_millis());
    }
    let patterns = [
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y-%m-%dT%H:%M",
        "%Y-%m-%d_%H:%M",
        "%Y/%m/%d %H:%M:%S",
        "%Y/%m/%d %H:%M",
    ];
    for p in patterns {
        if let Ok(nd) = chrono::NaiveDateTime::parse_from_str(s, p) {
            if let Some(dt) = Local.from_local_datetime(&nd).single() {
                return Ok(dt.timestamp_millis());
            }
        }
    }
    if let Ok(nd) = NaiveDate::parse_from_str(s, "%Y-%m-%d") {
        if let Some(dt) = Local.from_local_datetime(&nd.and_hms_opt(0, 0, 0).unwrap()).single() {
            return Ok(dt.timestamp_millis());
        }
    }
    parse_time(s)
}

pub fn fmt_ms_local(ms: i64) -> String {
    use chrono::Local;
    match Local.timestamp_millis_opt(ms).single() {
        Some(dt) => dt.format("%Y-%m-%d %H:%M:%S %Z").to_string(),
        None => format!("invalid({ms})"),
    }
}

pub fn fmt_ms_local_short(ms: i64) -> String {
    use chrono::Local;
    match Local.timestamp_millis_opt(ms).single() {
        Some(dt) => dt.format("%Y-%m-%d %H:%M").to_string(),
        None => format!("invalid({ms})"),
    }
}

pub fn now_local_input() -> String {
    fmt_ms_local_short(now_ms())
}

pub fn local_input_offset(minutes: i64) -> String {
    fmt_ms_local_short(now_ms() + minutes * 60_000)
}
