use super::hive::{Data, Hive};
use crate::model::{EvidenceKind, ExecRecord, TimelineEvent};

pub struct AmcacheResult {
    pub execs: Vec<ExecRecord>,
    pub events: Vec<TimelineEvent>,
    pub entry_count: usize,
}

fn sha1_from_fileid(v: &Data) -> Option<String> {
    let s = v.as_string()?;
    let s = s.trim().to_lowercase();
    let s = s.trim_start_matches("0000");
    if s.len() == 40 && s.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(s.to_string())
    } else {
        None
    }
}

pub fn parse(hive: &Hive, scope: &str, source_file: &str) -> AmcacheResult {
    let mut execs = Vec::new();
    let mut events = Vec::new();
    let mut entry_count = 0usize;

    if let Some(root) = hive.open("Root\\InventoryApplicationFile") {
        for k in hive.subkeys(&root) {
            entry_count += 1;
            let path = hive
                .get_value(&k, "LowerCaseLongPath")
                .and_then(|v| v.data.as_string())
                .unwrap_or_default();
            if path.is_empty() {
                continue;
            }
            let sha1 = hive.get_value(&k, "FileId").and_then(|v| sha1_from_fileid(&v.data));
            let size = hive
                .get_value(&k, "Size")
                .and_then(|v| v.data.as_u64())
                .map(|v| v as i64);
            let publisher = hive
                .get_value(&k, "Publisher")
                .and_then(|v| v.data.as_string())
                .unwrap_or_default();
            let product = hive
                .get_value(&k, "ProductName")
                .and_then(|v| v.data.as_string())
                .unwrap_or_default();
            let link_date = hive
                .get_value(&k, "LinkDate")
                .and_then(|v| v.data.as_string())
                .unwrap_or_default();
            let bin_type = hive
                .get_value(&k, "BinaryType")
                .and_then(|v| v.data.as_string())
                .unwrap_or_default();
            let is_os = hive
                .get_value(&k, "IsOsComponent")
                .and_then(|v| v.data.as_u32())
                .unwrap_or(0);
            let mut e = ExecRecord::new(scope, "amcache:InventoryApplicationFile", &path, EvidenceKind::FirstSeenOnDisk)
                .with_source_file(source_file)
                .with_detail(&format!(
                    "publisher={publisher}; product={product}; link_date={link_date}; binary_type={bin_type}; os_component={is_os}"
                ));
            e.sha1 = sha1;
            e.size = size;
            e.start = k.last_written;
            execs.push(e);
        }
    }

    if let Some(root) = hive.open("Root\\InventoryApplication") {
        for k in hive.subkeys(&root) {
            let name = hive
                .get_value(&k, "Name")
                .and_then(|v| v.data.as_string())
                .unwrap_or_default();
            let install = hive
                .get_value(&k, "InstallDate")
                .and_then(|v| v.data.as_string())
                .unwrap_or_default();
            let publisher = hive
                .get_value(&k, "Publisher")
                .and_then(|v| v.data.as_string())
                .unwrap_or_default();
            let root_dir = hive
                .get_value(&k, "RootDirPath")
                .and_then(|v| v.data.as_string())
                .unwrap_or_default();
            if name.is_empty() {
                continue;
            }
            let mut ev = TimelineEvent::new(scope, "software_inventory", "amcache:InventoryApplication", &name)
                .detail(&format!("publisher={publisher}; install_date={install}; root={root_dir}"))
                .file(source_file);
            ev.ts = k.last_written;
            events.push(ev);
        }
    }

    if let Some(root) = hive.open("Root\\InventoryApplicationShortcut") {
        for k in hive.subkeys(&root) {
            let target = hive
                .values(&k)
                .into_iter()
                .find_map(|v| v.data.as_string())
                .unwrap_or_else(|| k.name.clone());
            let mut ev = TimelineEvent::new(scope, "shortcut", "amcache:Shortcut", &target).file(source_file);
            ev.ts = k.last_written;
            events.push(ev);
        }
    }

    if let Some(root) = hive.open("Root\\InventoryDriverBinary") {
        for k in hive.subkeys(&root) {
            let name = hive
                .get_value(&k, "DriverName")
                .and_then(|v| v.data.as_string())
                .unwrap_or_else(|| k.name.clone());
            let signed = hive
                .get_value(&k, "DriverIsKernelMode")
                .and_then(|v| v.data.as_u32())
                .unwrap_or(0);
            let company = hive
                .get_value(&k, "DriverCompany")
                .and_then(|v| v.data.as_string())
                .unwrap_or_default();
            let mut e = ExecRecord::new(scope, "amcache:InventoryDriverBinary", &name, EvidenceKind::FirstSeenOnDisk)
                .with_source_file(source_file)
                .with_detail(&format!("driver; kernel_mode={signed}; company={company}"));
            e.start = k.last_written;
            execs.push(e);
            entry_count += 1;
        }
    }

    if let Some(root) = hive.open("Root\\File") {
        for vol in hive.subkeys(&root) {
            for k in hive.subkeys(&vol) {
                entry_count += 1;
                let path = hive
                    .get_value(&k, "15")
                    .and_then(|v| v.data.as_string())
                    .unwrap_or_default();
                if path.is_empty() {
                    continue;
                }
                let sha1 = hive.get_value(&k, "101").and_then(|v| sha1_from_fileid(&v.data));
                let mut e = ExecRecord::new(scope, "amcache:File", &path, EvidenceKind::FirstSeenOnDisk)
                    .with_source_file(source_file)
                    .with_detail("legacy amcache file entry");
                e.sha1 = sha1;
                e.start = k.last_written;
                execs.push(e);
            }
        }
    }

    if let Some(root) = hive.open("Root\\InventoryDeviceContainer") {
        for k in hive.subkeys(&root) {
            let model = hive
                .get_value(&k, "ModelName")
                .and_then(|v| v.data.as_string())
                .unwrap_or_default();
            let manufacturer = hive
                .get_value(&k, "Manufacturer")
                .and_then(|v| v.data.as_string())
                .unwrap_or_default();
            if model.is_empty() {
                continue;
            }
            let mut ev = TimelineEvent::new(scope, "device", "amcache:DeviceContainer", &model)
                .detail(&format!("manufacturer={manufacturer}"))
                .file(source_file);
            ev.ts = k.last_written;
            events.push(ev);
        }
    }

    AmcacheResult { execs, events, entry_count }
}
