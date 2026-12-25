use super::hive::Hive;
use crate::disk::read_u64;
use crate::model::{EvidenceKind, ExecRecord};
use crate::timeconv::filetime_to_ms;

pub fn parse(hive: &Hive, scope: &str, source_file: &str) -> Vec<ExecRecord> {
    let mut out = Vec::new();
    let sets = if let Some(cs) = hive.current_control_set() {
        vec![cs]
    } else {
        hive.control_sets()
    };
    for cs in sets {
        for service in ["bam", "dam"] {
            let base = match hive.open_from(&cs, &format!("Services\\{service}\\State\\UserSettings")) {
                Some(k) => k,
                None => match hive.open_from(&cs, &format!("Services\\{service}\\UserSettings")) {
                    Some(k) => k,
                    None => continue,
                },
            };
            for sid_key in hive.subkeys(&base) {
                let sid = sid_key.name.clone();
                for v in hive.values(&sid_key) {
                    let bytes = match v.data.as_bytes() {
                        Some(b) if b.len() >= 8 => b.to_vec(),
                        _ => continue,
                    };
                    let ts = match filetime_to_ms(read_u64(&bytes, 0)) {
                        Some(t) => t,
                        None => continue,
                    };
                    if v.name.starts_with("Sequence") || v.name.starts_with("Version") {
                        continue;
                    }
                    let mut r = ExecRecord::new(
                        scope,
                        &format!("{service}:UserSettings"),
                        &v.name,
                        EvidenceKind::LastRunOnly,
                    )
                    .with_source_file(source_file)
                    .with_user(&sid);
                    r.start = Some(ts);
                    out.push(r);
                }
            }
        }
        break;
    }
    out
}
