use crate::disk::{read_u16, read_u32, read_u64};
use crate::model::TimelineEvent;
use crate::timeconv::filetime_to_ms;
use anyhow::Result;

pub struct UsnResult {
    pub events: Vec<TimelineEvent>,
    pub record_count: usize,
    pub first_ts: Option<i64>,
    pub last_ts: Option<i64>,
}

pub fn reason_names(reason: u32) -> String {
    const NAMES: &[(u32, &str)] = &[
        (0x0000_0001, "data_overwrite"),
        (0x0000_0002, "data_extend"),
        (0x0000_0004, "data_truncation"),
        (0x0000_0010, "named_data_overwrite"),
        (0x0000_0020, "named_data_extend"),
        (0x0000_0040, "named_data_truncation"),
        (0x0000_0100, "file_create"),
        (0x0000_0200, "file_delete"),
        (0x0000_0400, "ea_change"),
        (0x0000_0800, "security_change"),
        (0x0000_1000, "rename_old_name"),
        (0x0000_2000, "rename_new_name"),
        (0x0000_4000, "indexable_change"),
        (0x0000_8000, "basic_info_change"),
        (0x0001_0000, "hard_link_change"),
        (0x0002_0000, "compression_change"),
        (0x0004_0000, "encryption_change"),
        (0x0008_0000, "object_id_change"),
        (0x0010_0000, "reparse_point_change"),
        (0x0020_0000, "stream_change"),
        (0x0040_0000, "transacted_change"),
        (0x0080_0000, "integrity_change"),
        (0x8000_0000, "close"),
    ];
    let mut out = Vec::new();
    for (bit, name) in NAMES {
        if reason & bit != 0 {
            out.push(*name);
        }
    }
    if out.is_empty() {
        format!("0x{reason:08x}")
    } else {
        out.join("|")
    }
}

fn category(reason: u32) -> &'static str {
    if reason & 0x0000_0200 != 0 {
        "file_deleted"
    } else if reason & 0x0000_0100 != 0 {
        "file_create"
    } else if reason & 0x0000_3000 != 0 {
        "file_renamed"
    } else {
        "file_change"
    }
}

pub fn parse_bytes(
    data: &[u8],
    scope: &str,
    source_file: &str,
    max_events: usize,
) -> Result<UsnResult> {
    let mut res = UsnResult {
        events: Vec::new(),
        record_count: 0,
        first_ts: None,
        last_ts: None,
    };
    let mut pos = 0usize;
    while pos + 4 <= data.len() {
        let len = read_u32(data, pos) as usize;
        if len == 0 {
            pos += 8;
            while pos + 8 <= data.len() && read_u64(data, pos) == 0 {
                pos += 8;
            }
            continue;
        }
        if len < 56 || len > 4096 || pos + len > data.len() {
            pos += 8;
            continue;
        }
        let major = read_u16(data, pos + 4);
        let (ts_off, reason_off, attr_off, name_len_off) = match major {
            2 => (32usize, 40usize, 52usize, 56usize),
            3 => (48, 56, 68, 72),
            4 => (48, 56, 68, 72),
            _ => {
                pos += len;
                continue;
            }
        };
        if pos + name_len_off + 4 > data.len() {
            pos += len;
            continue;
        }
        let ts = filetime_to_ms(read_u64(data, pos + ts_off));
        let reason = read_u32(data, pos + reason_off);
        let attrs = read_u32(data, pos + attr_off);
        let name_len = read_u16(data, pos + name_len_off) as usize;
        let name_off = read_u16(data, pos + name_len_off + 2) as usize;
        let name = if name_off >= 56 && pos + name_off + name_len <= data.len() && name_len > 0 {
            let u: Vec<u16> = data[pos + name_off..pos + name_off + name_len]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&u)
        } else {
            String::new()
        };
        res.record_count += 1;
        if let Some(t) = ts {
            res.first_ts = Some(res.first_ts.map_or(t, |v: i64| v.min(t)));
            res.last_ts = Some(res.last_ts.map_or(t, |v: i64| v.max(t)));
        }
        if !name.is_empty() && res.events.len() < max_events {
            let mut ev = TimelineEvent::new(scope, category(reason), "usnjrnl", &name)
                .detail(&format!(
                    "reason={}; attributes=0x{attrs:08x}; version={major}",
                    reason_names(reason)
                ))
                .file(source_file);
            ev.ts = ts;
            res.events.push(ev);
        }
        pos += len;
    }
    Ok(res)
}
