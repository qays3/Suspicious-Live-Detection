use crate::disk::{read_u16, read_u32, read_u64};
use crate::model::TimelineEvent;
use crate::timeconv::filetime_to_ms;

const LNK_SIG: [u8; 20] = [
    0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x46,
];

#[derive(Debug, Clone, Default)]
pub struct LnkInfo {
    pub target: String,
    pub relative_path: String,
    pub working_dir: String,
    pub arguments: String,
    pub name: String,
    pub icon: String,
    pub drive_type: u32,
    pub drive_serial: u32,
    pub volume_label: String,
    pub machine_name: String,
    pub created: Option<i64>,
    pub accessed: Option<i64>,
    pub written: Option<i64>,
    pub file_size: u32,
}

fn read_sized_string(data: &[u8], pos: &mut usize, unicode: bool) -> String {
    if *pos + 2 > data.len() {
        return String::new();
    }
    let count = read_u16(data, *pos) as usize;
    *pos += 2;
    if unicode {
        let bytes = count * 2;
        if *pos + bytes > data.len() {
            return String::new();
        }
        let u: Vec<u16> = data[*pos..*pos + bytes]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        *pos += bytes;
        String::from_utf16_lossy(&u)
    } else {
        if *pos + count > data.len() {
            return String::new();
        }
        let s = String::from_utf8_lossy(&data[*pos..*pos + count]).to_string();
        *pos += count;
        s
    }
}

fn cstr(data: &[u8], off: usize) -> String {
    if off >= data.len() {
        return String::new();
    }
    let end = data[off..]
        .iter()
        .position(|b| *b == 0)
        .map(|p| off + p)
        .unwrap_or(data.len());
    String::from_utf8_lossy(&data[off..end]).to_string()
}

fn wstr(data: &[u8], off: usize) -> String {
    if off + 2 > data.len() {
        return String::new();
    }
    let mut u: Vec<u16> = Vec::new();
    let mut i = off;
    while i + 1 < data.len() {
        let c = read_u16(data, i);
        if c == 0 {
            break;
        }
        u.push(c);
        i += 2;
    }
    String::from_utf16_lossy(&u)
}

pub fn parse(data: &[u8]) -> Option<LnkInfo> {
    if data.len() < 76 || read_u32(data, 0) != 0x4C || data[4..20] != LNK_SIG[4..20] {
        return None;
    }
    let flags = read_u32(data, 20);
    let mut info = LnkInfo {
        created: filetime_to_ms(read_u64(data, 28)),
        accessed: filetime_to_ms(read_u64(data, 36)),
        written: filetime_to_ms(read_u64(data, 44)),
        file_size: read_u32(data, 52),
        ..Default::default()
    };
    let unicode = flags & 0x80 != 0;
    let mut pos = 76usize;
    if flags & 0x01 != 0 {
        if pos + 2 > data.len() {
            return Some(info);
        }
        let size = read_u16(data, pos) as usize;
        pos += 2 + size;
    }
    if flags & 0x02 != 0 && pos + 24 <= data.len() {
        let li_start = pos;
        let li_size = read_u32(data, pos) as usize;
        let header_size = read_u32(data, pos + 4) as usize;
        let li_flags = read_u32(data, pos + 8);
        let vol_off = read_u32(data, pos + 12) as usize;
        let base_off = read_u32(data, pos + 16) as usize;
        let suffix_off = read_u32(data, pos + 24 - 4) as usize;
        let mut base = String::new();
        let mut suffix = String::new();
        if li_flags & 0x1 != 0 {
            if vol_off > 0 && li_start + vol_off + 16 <= data.len() {
                let v = li_start + vol_off;
                info.drive_type = read_u32(data, v + 4);
                info.drive_serial = read_u32(data, v + 8);
                let label_off = read_u32(data, v + 12) as usize;
                if label_off == 0x14 && v + 16 + 4 <= data.len() {
                    let uoff = read_u32(data, v + 16) as usize;
                    info.volume_label = wstr(data, v + uoff);
                } else if label_off > 0 {
                    info.volume_label = cstr(data, v + label_off);
                }
            }
            if base_off > 0 {
                base = cstr(data, li_start + base_off);
            }
            if header_size >= 0x24 && li_start + 32 <= data.len() {
                let base_u = read_u32(data, li_start + 28) as usize;
                if base_u > 0 {
                    let b = wstr(data, li_start + base_u);
                    if !b.is_empty() {
                        base = b;
                    }
                }
            }
        }
        if suffix_off > 0 {
            suffix = cstr(data, li_start + suffix_off);
        }
        info.target = format!("{base}{suffix}");
        pos = li_start + li_size.max(4);
    }
    if flags & 0x04 != 0 {
        info.name = read_sized_string(data, &mut pos, unicode);
    }
    if flags & 0x08 != 0 {
        info.relative_path = read_sized_string(data, &mut pos, unicode);
    }
    if flags & 0x10 != 0 {
        info.working_dir = read_sized_string(data, &mut pos, unicode);
    }
    if flags & 0x20 != 0 {
        info.arguments = read_sized_string(data, &mut pos, unicode);
    }
    if flags & 0x40 != 0 {
        info.icon = read_sized_string(data, &mut pos, unicode);
    }
    while pos + 8 <= data.len() {
        let bsize = read_u32(data, pos) as usize;
        if bsize < 8 || pos + bsize > data.len() {
            break;
        }
        let sig = read_u32(data, pos + 4);
        if sig == 0xA000_0003 && pos + 0x60 <= data.len() {
            info.machine_name = cstr(data, pos + 16);
        }
        pos += bsize;
    }
    if info.target.trim().is_empty() && !info.relative_path.is_empty() {
        info.target = info.relative_path.clone();
    }
    Some(info)
}

pub fn scan_embedded(data: &[u8]) -> Vec<LnkInfo> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 76 < data.len() {
        if data[i..i + 20] == LNK_SIG {
            if let Some(l) = parse(&data[i..]) {
                if !l.target.trim().is_empty() || !l.relative_path.trim().is_empty() {
                    out.push(l);
                }
            }
            i += 76;
        } else {
            i += 1;
        }
    }
    out
}

pub fn to_event(l: &LnkInfo, scope: &str, source: &str, source_file: &str, user: &str) -> TimelineEvent {
    let mut ev = TimelineEvent::new(scope, "shortcut", source, &l.target)
        .user(user)
        .detail(&format!(
            "arguments={}; working_dir={}; drive_type={}; drive_serial={:08x}; volume_label={}; machine={}; target_created={}; target_written={}; target_size={}",
            l.arguments,
            l.working_dir,
            l.drive_type,
            l.drive_serial,
            l.volume_label,
            l.machine_name,
            l.created.map(crate::timeconv::fmt_ms_short).unwrap_or_default(),
            l.written.map(crate::timeconv::fmt_ms_short).unwrap_or_default(),
            l.file_size
        ))
        .file(source_file);
    ev.ts = l.accessed.or(l.written).or(l.created);
    ev
}
