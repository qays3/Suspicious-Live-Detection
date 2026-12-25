use crate::disk::read_u32;
use crate::model::TimelineEvent;

const RECORD_SIZE: usize = 384;

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|c| *c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).trim().to_string()
}

fn type_name(t: u16) -> &'static str {
    match t {
        0 => "empty",
        1 => "run_level",
        2 => "boot_time",
        3 => "new_time",
        4 => "old_time",
        5 => "init_process",
        6 => "login_process",
        7 => "user_process",
        8 => "dead_process",
        9 => "accounting",
        _ => "unknown",
    }
}

pub fn parse(data: &[u8], scope: &str, source_file: &str, kind: &str) -> Vec<TimelineEvent> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + RECORD_SIZE <= data.len() {
        let r = &data[pos..pos + RECORD_SIZE];
        pos += RECORD_SIZE;
        let ut_type = u16::from_le_bytes([r[0], r[1]]);
        if ut_type == 0 {
            continue;
        }
        let pid = read_u32(r, 4);
        let line = cstr(&r[8..40]);
        let user = cstr(&r[44..76]);
        let host = cstr(&r[76..332]);
        let sec = read_u32(r, 340) as i64;
        if sec <= 0 {
            continue;
        }
        let ip = {
            let a = read_u32(r, 348);
            if a == 0 {
                String::new()
            } else {
                let b = a.to_le_bytes();
                format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
            }
        };
        let cat = match ut_type {
            2 => "system_power",
            7 | 6 => "logon",
            8 => "logoff",
            _ => "session",
        };
        out.push(
            TimelineEvent::new(scope, cat, &format!("{kind}:{}", type_name(ut_type)), &user)
                .at(sec * 1000)
                .detail(&format!("line={line}; host={host}; ip={ip}; pid={pid}"))
                .file(source_file),
        );
    }
    out
}

pub fn parse_lastlog(data: &[u8], scope: &str, source_file: &str) -> Vec<TimelineEvent> {
    let mut out = Vec::new();
    let size = 292usize;
    let mut uid = 0u32;
    let mut pos = 0usize;
    while pos + size <= data.len() {
        let r = &data[pos..pos + size];
        let sec = read_u32(r, 0) as i64;
        let line = cstr(&r[4..36]);
        let host = cstr(&r[36..292]);
        if sec > 0 {
            out.push(
                TimelineEvent::new(scope, "logon", "lastlog", &format!("uid:{uid}"))
                    .at(sec * 1000)
                    .detail(&format!("line={line}; host={host}"))
                    .file(source_file),
            );
        }
        uid += 1;
        pos += size;
    }
    out
}
