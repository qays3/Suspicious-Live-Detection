use crate::disk::{read_u16, read_u32};
use crate::model::{EvidenceKind, ExecRecord};

fn comp_t_to_u64(v: u16) -> u64 {
    let exp = (v >> 13) as u32;
    let mant = (v & 0x1FFF) as u64;
    mant << (3 * exp)
}

pub struct PacctResult {
    pub execs: Vec<ExecRecord>,
    pub record_count: usize,
    pub version: u8,
}

pub fn parse(data: &[u8], scope: &str, source_file: &str) -> PacctResult {
    let mut res = PacctResult { execs: Vec::new(), record_count: 0, version: 0 };
    if data.len() < 64 {
        return res;
    }
    let version = data[1];
    res.version = version;
    let (rec_size, v3) = match version {
        3 => (64usize, true),
        2 => (64, false),
        _ => (64, data[1] == 3),
    };
    let mut pos = 0usize;
    while pos + rec_size <= data.len() {
        let r = &data[pos..pos + rec_size];
        pos += rec_size;
        let flag = r[0];
        let ver = r[1];
        if ver != 3 && v3 {
            continue;
        }
        res.record_count += 1;
        let exitcode = read_u32(r, 4);
        let uid = read_u32(r, 8);
        let gid = read_u32(r, 12);
        let pid = read_u32(r, 16);
        let ppid = read_u32(r, 20);
        let btime = read_u32(r, 24) as i64;
        let etime = f32::from_le_bytes([r[28], r[29], r[30], r[31]]);
        let utime = comp_t_to_u64(read_u16(r, 32));
        let stime = comp_t_to_u64(read_u16(r, 34));
        let mem = comp_t_to_u64(read_u16(r, 36));
        let comm_raw = &r[48..64];
        let comm = String::from_utf8_lossy(comm_raw)
            .trim_end_matches('\0')
            .trim()
            .to_string();
        if comm.is_empty() || btime <= 0 {
            continue;
        }
        let start = btime * 1000;
        let dur = if etime.is_finite() && etime >= 0.0 {
            (etime * 1000.0) as i64
        } else {
            0
        };
        let flags_desc = format!(
            "fork={}; superuser={}; core={}; signal={}",
            flag & 0x01 != 0,
            flag & 0x04 != 0,
            flag & 0x08 != 0,
            flag & 0x10 != 0
        );
        let mut e = ExecRecord::new(scope, "process_accounting", &comm, EvidenceKind::Interval)
            .with_source_file(source_file)
            .with_user(&uid.to_string())
            .with_detail(&format!(
                "gid={gid}; exit_code={exitcode}; user_time={utime}; sys_time={stime}; mem={mem}; elapsed_ms={dur}; {flags_desc}"
            ));
        e.start = Some(start);
        e.end = Some(start + dur);
        e.pid = Some(pid as i64);
        e.ppid = Some(ppid as i64);
        res.execs.push(e);
    }
    res
}
