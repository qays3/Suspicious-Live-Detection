use crate::disk::{read_u32, read_u64};
use crate::model::TimelineEvent;
use crate::timeconv::filetime_to_ms;

pub fn parse_i_file(data: &[u8], scope: &str, source_file: &str, sid: &str) -> Option<TimelineEvent> {
    if data.len() < 24 {
        return None;
    }
    let version = read_u64(data, 0);
    let size = read_u64(data, 8);
    let deleted = filetime_to_ms(read_u64(data, 16));
    let name = if version >= 2 {
        if data.len() < 28 {
            return None;
        }
        let chars = read_u32(data, 24) as usize;
        let end = (28 + chars * 2).min(data.len());
        let u: Vec<u16> = data[28..end]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&u).trim_end_matches('\0').to_string()
    } else {
        let end = data.len().min(24 + 520);
        let u: Vec<u16> = data[24..end]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&u).trim_end_matches('\0').to_string()
    };
    if name.trim().is_empty() {
        return None;
    }
    let mut ev = TimelineEvent::new(scope, "file_deleted", "recycle_bin", &name)
        .detail(&format!("original_size={size}; sid={sid}"))
        .file(source_file);
    ev.ts = deleted;
    Some(ev)
}
