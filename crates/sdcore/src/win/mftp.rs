use crate::model::{EvidenceKind, ExecRecord, TimelineEvent};
use anyhow::Result;
use mft::attribute::MftAttributeContent;
use mft::MftParser;

pub struct MftResult {
    pub events: Vec<TimelineEvent>,
    pub execs: Vec<ExecRecord>,
    pub entries_seen: usize,
    pub deleted_seen: usize,
}

const INTERESTING_EXT: &[&str] = &[
    ".exe", ".dll", ".sys", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".py", ".jar", ".msi", ".scr",
    ".lnk", ".gguf", ".safetensors", ".bin", ".onnx", ".pt", ".ggml", ".zip", ".7z", ".rar",
    ".vmdk", ".vdi", ".vhd", ".vhdx", ".qcow2", ".ova", ".ovf", ".iso", ".sqlite", ".db", ".json",
    ".txt", ".docx", ".pdf", ".md", ".c", ".cpp", ".h", ".rs", ".go", ".java", ".cs", ".sln",
];

fn interesting(name: &str) -> bool {
    let n = name.to_lowercase();
    INTERESTING_EXT.iter().any(|e| n.ends_with(e))
}

pub fn parse_bytes(
    data: Vec<u8>,
    scope: &str,
    source_file: &str,
    window: (Option<i64>, Option<i64>),
    max_events: usize,
) -> Result<MftResult> {
    let size = data.len() as u64;
    let mut parser = MftParser::from_buffer(data)?;
    let mut res = MftResult {
        events: Vec::new(),
        execs: Vec::new(),
        entries_seen: 0,
        deleted_seen: 0,
    };
    let total = parser.get_entry_count();
    let mut cache: Vec<(u64, String, bool, u64, bool)> = Vec::with_capacity(total as usize);

    for i in 0..total {
        let entry = match parser.get_entry(i) {
            Ok(e) => e,
            Err(_) => continue,
        };
        if !entry.header.is_valid() {
            continue;
        }
        res.entries_seen += 1;
        let allocated = entry.is_allocated();
        if !allocated {
            res.deleted_seen += 1;
        }
        let name_attr = entry.find_best_name_attribute();
        let (name, parent, logical) = match &name_attr {
            Some(n) => (n.name.to_string(), n.parent.entry, n.logical_size),
            None => (String::new(), 0u64, 0u64),
        };
        cache.push((i, name, entry.is_dir(), parent, allocated));
    }

    let path_of = |idx: u64, cache: &Vec<(u64, String, bool, u64, bool)>| -> String {
        let mut parts: Vec<String> = Vec::new();
        let mut cur = idx;
        for _ in 0..64 {
            let rec = cache.iter().find(|(i, _, _, _, _)| *i == cur);
            match rec {
                Some((_, name, _, parent, _)) => {
                    if name.is_empty() {
                        break;
                    }
                    parts.push(name.clone());
                    if *parent == cur || *parent == 5 {
                        break;
                    }
                    cur = *parent;
                }
                None => break,
            }
        }
        parts.reverse();
        format!("\\{}", parts.join("\\"))
    };

    for i in 0..total {
        if res.events.len() >= max_events {
            break;
        }
        let entry = match parser.get_entry(i) {
            Ok(e) => e,
            Err(_) => continue,
        };
        if !entry.header.is_valid() {
            continue;
        }
        let name = match entry.find_best_name_attribute() {
            Some(n) => n.name.to_string(),
            None => continue,
        };
        if name.is_empty() {
            continue;
        }
        let allocated = entry.is_allocated();
        let keep = interesting(&name) || !allocated;
        if !keep {
            continue;
        }
        let mut created = None;
        let mut modified = None;
        let mut accessed = None;
        let mut mft_modified = None;
        let mut fn_created = None;
        for a in entry.iter_attributes().flatten() {
            match a.data {
                MftAttributeContent::AttrX10(si) => {
                    created = Some(si.created.as_millisecond());
                    modified = Some(si.modified.as_millisecond());
                    accessed = Some(si.accessed.as_millisecond());
                    mft_modified = Some(si.mft_modified.as_millisecond());
                }
                MftAttributeContent::AttrX30(fna) => {
                    fn_created = Some(fna.created.as_millisecond());
                }
                _ => {}
            }
        }
        let path = path_of(i, &cache);
        let in_window = match window {
            (Some(a), Some(b)) => [created, modified, accessed]
                .iter()
                .flatten()
                .any(|t| *t >= a && *t <= b),
            _ => true,
        };
        let stomped = match (created, fn_created) {
            (Some(si), Some(fnc)) => (si - fnc).abs() > 60_000 && si < fnc,
            _ => false,
        };
        if !in_window && allocated && !stomped {
            continue;
        }
        let detail = format!(
            "created={}; modified={}; accessed={}; mft_modified={}; allocated={}; timestamp_anomaly={}",
            created.map(crate::timeconv::fmt_ms_short).unwrap_or_default(),
            modified.map(crate::timeconv::fmt_ms_short).unwrap_or_default(),
            accessed.map(crate::timeconv::fmt_ms_short).unwrap_or_default(),
            mft_modified.map(crate::timeconv::fmt_ms_short).unwrap_or_default(),
            allocated,
            stomped
        );
        let cat = if allocated { "file" } else { "file_deleted" };
        let mut ev = TimelineEvent::new(scope, cat, "mft", &path)
            .detail(&detail)
            .file(source_file);
        ev.ts = created.or(modified);
        res.events.push(ev);

        let lower = name.to_lowercase();
        if lower.ends_with(".exe") || lower.ends_with(".dll") || lower.ends_with(".sys") {
            let mut e = ExecRecord::new(scope, "mft:file_created", &path, EvidenceKind::FirstSeenOnDisk)
                .with_source_file(source_file)
                .with_detail(&detail);
            e.start = created;
            res.execs.push(e);
        }
    }
    let _ = size;
    Ok(res)
}
