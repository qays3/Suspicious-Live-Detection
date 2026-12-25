use super::hive::Hive;
use crate::disk::{read_u32, read_u64};
use crate::model::{EvidenceKind, ExecRecord};
use crate::timeconv::filetime_to_ms;

fn utf16le(b: &[u8]) -> String {
    let u: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&u).trim_end_matches('\0').to_string()
}

#[derive(Debug, Clone)]
pub struct ShimEntry {
    pub path: String,
    pub file_modified: Option<i64>,
    pub executed_flag: Option<bool>,
    pub order: usize,
}

pub fn parse_blob(data: &[u8]) -> (Vec<ShimEntry>, &'static str) {
    if data.len() < 8 {
        return (Vec::new(), "empty");
    }
    let sig = read_u32(data, 0);
    match sig {
        0xDEAD_BEEF => (parse_xp(data), "winxp"),
        0xBADC_0FEE => (parse_win7(data), "win7"),
        0x0000_0080 => (parse_tagged(data, 0x80), "win8"),
        0x0000_0030 | 0x0000_0034 => (parse_tagged(data, sig as usize), "win10"),
        _ => {
            let off = read_u32(data, 0) as usize;
            if off > 0 && off < data.len() {
                (parse_tagged(data, off), "win10-generic")
            } else {
                (Vec::new(), "unknown")
            }
        }
    }
}

fn parse_xp(data: &[u8]) -> Vec<ShimEntry> {
    let mut out = Vec::new();
    let count = read_u32(data, 4) as usize;
    for i in 0..count.min(96) {
        let base = 400 + i * 552;
        if base + 552 > data.len() {
            break;
        }
        let path = utf16le(&data[base..base + 528]);
        if path.is_empty() {
            continue;
        }
        let ft = filetime_to_ms(read_u64(data, base + 528));
        out.push(ShimEntry { path, file_modified: ft, executed_flag: None, order: i });
    }
    out
}

fn parse_win7(data: &[u8]) -> Vec<ShimEntry> {
    let mut out = Vec::new();
    let count = read_u32(data, 4) as usize;
    let is64 = data.len() > 128 + 8;
    let entry_size = if is64 { 48 } else { 32 };
    for i in 0..count.min(1024) {
        let base = 128 + i * entry_size;
        if base + entry_size > data.len() {
            break;
        }
        let path_len = crate::disk::read_u16(data, base) as usize;
        let path_off = read_u32(data, base + 4) as usize;
        if path_off == 0 || path_off + path_len > data.len() {
            continue;
        }
        let path = utf16le(&data[path_off..path_off + path_len]);
        let ft_off = if is64 { base + 16 } else { base + 12 };
        if ft_off + 8 > data.len() {
            continue;
        }
        let ft = filetime_to_ms(read_u64(data, ft_off));
        let flags_off = if is64 { base + 24 } else { base + 20 };
        let executed = if flags_off + 4 <= data.len() {
            Some(read_u32(data, flags_off) & 0x2 != 0)
        } else {
            None
        };
        if path.is_empty() {
            continue;
        }
        out.push(ShimEntry { path, file_modified: ft, executed_flag: executed, order: i });
    }
    out
}

fn parse_tagged(data: &[u8], start: usize) -> Vec<ShimEntry> {
    let mut out = Vec::new();
    let mut pos = start;
    let mut order = 0usize;
    while pos + 12 <= data.len() {
        let tag = &data[pos..pos + 4];
        if tag != b"00ts" && tag != b"10ts" {
            break;
        }
        let entry_len = read_u32(data, pos + 8) as usize;
        let body = pos + 12;
        if body + entry_len > data.len() || entry_len < 2 {
            break;
        }
        let mut p = body;
        let path_len = crate::disk::read_u16(data, p) as usize;
        p += 2;
        if p + path_len > data.len() {
            break;
        }
        let path = utf16le(&data[p..p + path_len]);
        p += path_len;
        let ft = if p + 8 <= data.len() {
            filetime_to_ms(read_u64(data, p))
        } else {
            None
        };
        if !path.is_empty() {
            out.push(ShimEntry { path, file_modified: ft, executed_flag: None, order });
            order += 1;
        }
        pos = body + entry_len;
        if out.len() > 2048 {
            break;
        }
    }
    out
}

pub fn parse(hive: &Hive, scope: &str, source_file: &str) -> (Vec<ExecRecord>, String) {
    let mut out = Vec::new();
    let mut format = "not-found".to_string();
    let sets = if let Some(cs) = hive.current_control_set() {
        vec![cs]
    } else {
        hive.control_sets()
    };
    for cs in sets {
        let key = match hive.open_from(&cs, "Control\\Session Manager\\AppCompatCache") {
            Some(k) => k,
            None => match hive.open_from(&cs, "Control\\Session Manager\\AppCompatibility") {
                Some(k) => k,
                None => continue,
            },
        };
        let val = match hive.get_value(&key, "AppCompatCache") {
            Some(v) => v,
            None => continue,
        };
        let blob = match val.data.as_bytes() {
            Some(b) => b.to_vec(),
            None => continue,
        };
        let (entries, fmt) = parse_blob(&blob);
        format = format!("{fmt} ({} entries)", entries.len());
        for e in entries {
            let detail = format!(
                "cache_order={}; file_modified={}; executed_flag={}",
                e.order,
                e.file_modified.map(crate::timeconv::fmt_ms_short).unwrap_or_else(|| "unknown".into()),
                e.executed_flag.map(|b| b.to_string()).unwrap_or_else(|| "unknown".into())
            );
            let mut r = ExecRecord::new(scope, "shimcache", &e.path, EvidenceKind::ExistenceOnly)
                .with_source_file(source_file)
                .with_detail(&detail);
            r.run_count = None;
            r.end = None;
            r.start = None;
            out.push(r);
        }
        break;
    }
    (out, format)
}
