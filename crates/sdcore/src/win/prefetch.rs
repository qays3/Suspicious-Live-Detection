use super::xpress;
use crate::disk::{read_u32, read_u64};
use crate::timeconv::filetime_to_ms;
use anyhow::{bail, Result};

#[derive(Debug, Clone)]
pub struct VolumeEntry {
    pub device_path: String,
    pub creation_time: Option<i64>,
    pub serial: u32,
}

#[derive(Debug, Clone)]
pub struct Prefetch {
    pub version: u32,
    pub executable: String,
    pub path_hash: u32,
    pub run_count: u32,
    pub run_times: Vec<i64>,
    pub referenced_files: Vec<String>,
    pub volumes: Vec<VolumeEntry>,
    pub compressed: bool,
}

fn utf16_at(data: &[u8], off: usize, char_count: usize) -> String {
    let end = (off + char_count * 2).min(data.len());
    if off >= end {
        return String::new();
    }
    let u: Vec<u16> = data[off..end]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&u).trim_end_matches('\0').to_string()
}

fn split_utf16_strings(data: &[u8]) -> Vec<String> {
    let u: Vec<u16> = data
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let mut out = Vec::new();
    let mut cur: Vec<u16> = Vec::new();
    for ch in u {
        if ch == 0 {
            if !cur.is_empty() {
                out.push(String::from_utf16_lossy(&cur));
                cur.clear();
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        out.push(String::from_utf16_lossy(&cur));
    }
    out
}

fn plausible_run_count(v: u32) -> bool {
    v < 10_000_000
}

fn run_time_layout(version: u32) -> (usize, usize, usize) {
    match version {
        17 => (120, 1, 144),
        23 => (128, 1, 152),
        26 => (128, 8, 208),
        30 => (128, 8, 200),
        _ => (128, 8, 200),
    }
}

pub fn parse(raw: &[u8]) -> Result<Prefetch> {
    let compressed = raw.len() > 8 && &raw[0..3] == b"MAM";
    let data = if compressed {
        xpress::decompress_mam(raw)?
    } else {
        raw.to_vec()
    };
    if data.len() < 116 {
        bail!("prefetch too small: {} bytes", data.len());
    }
    if &data[4..8] != b"SCCA" {
        bail!("SCCA signature not found");
    }
    let version = read_u32(&data, 0);
    let executable = utf16_at(&data, 16, 29);
    let path_hash = read_u32(&data, 76);

    let filenames_offset = read_u32(&data, 100) as usize;
    let filenames_size = read_u32(&data, 104) as usize;
    let volumes_offset = read_u32(&data, 108) as usize;
    let volumes_count = read_u32(&data, 112) as usize;

    let mut referenced_files = Vec::new();
    if filenames_offset > 0
        && filenames_size > 0
        && filenames_offset + filenames_size <= data.len()
        && filenames_size < 64 << 20
    {
        referenced_files =
            split_utf16_strings(&data[filenames_offset..filenames_offset + filenames_size]);
    }

    let (rt_off, rt_count, rc_off) = run_time_layout(version);
    let mut run_times = Vec::new();
    for i in 0..rt_count {
        let o = rt_off + i * 8;
        if o + 8 > data.len() {
            break;
        }
        if let Some(ms) = filetime_to_ms(read_u64(&data, o)) {
            run_times.push(ms);
        }
    }
    if run_times.is_empty() {
        let mut o = 84;
        while o + 8 <= data.len().min(400) {
            if let Some(ms) = filetime_to_ms(read_u64(&data, o)) {
                run_times.push(ms);
                if run_times.len() >= 8 {
                    break;
                }
            }
            o += 8;
        }
    }
    run_times.sort_unstable();
    run_times.dedup();

    let mut run_count = if rc_off + 4 <= data.len() {
        read_u32(&data, rc_off)
    } else {
        0
    };
    if !plausible_run_count(run_count) {
        run_count = 0;
        for cand in [144usize, 152, 200, 204, 208] {
            if cand + 4 <= data.len() {
                let v = read_u32(&data, cand);
                if v > 0 && plausible_run_count(v) {
                    run_count = v;
                    break;
                }
            }
        }
    }

    let mut volumes = Vec::new();
    if volumes_offset > 0 && volumes_count > 0 && volumes_count < 64 {
        let entry_size = if version == 17 { 40 } else { 96 };
        for i in 0..volumes_count {
            let base = volumes_offset + i * entry_size;
            if base + 20 > data.len() {
                break;
            }
            let dp_off = read_u32(&data, base) as usize;
            let dp_chars = read_u32(&data, base + 4) as usize;
            let ctime = filetime_to_ms(read_u64(&data, base + 8));
            let serial = read_u32(&data, base + 16);
            let device_path = if dp_chars > 0 && dp_chars < 1024 {
                utf16_at(&data, volumes_offset + dp_off, dp_chars)
            } else {
                String::new()
            };
            volumes.push(VolumeEntry { device_path, creation_time: ctime, serial });
        }
    }

    Ok(Prefetch {
        version,
        executable,
        path_hash,
        run_count,
        run_times,
        referenced_files,
        volumes,
        compressed,
    })
}

pub fn resolve_image_path(pf: &Prefetch) -> String {
    let exe = pf.executable.to_lowercase();
    if exe.is_empty() {
        return String::new();
    }
    for f in &pf.referenced_files {
        let fl = f.to_lowercase();
        if fl.ends_with(&format!("\\{exe}")) && (fl.contains(".exe") || fl.contains(".com")) {
            return f.clone();
        }
    }
    pf.executable.clone()
}
