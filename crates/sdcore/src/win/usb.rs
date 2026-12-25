use super::hive::{Hive, KeyNode};
use crate::disk::read_u64;
use crate::model::TimelineEvent;
use crate::timeconv::filetime_to_ms;

const PROP_GUID: &str = "{83da6326-97a6-4088-9453-a1923f573b29}";

fn prop_time(hive: &Hive, dev: &KeyNode, code: &str) -> Option<i64> {
    let k = hive.open_from(dev, &format!("Properties\\{PROP_GUID}\\{code}"))?;
    for sub in hive.subkeys(&k) {
        for v in hive.values(&sub) {
            if let Some(b) = v.data.as_bytes() {
                if b.len() >= 8 {
                    if let Some(ms) = filetime_to_ms(read_u64(b, 0)) {
                        return Some(ms);
                    }
                }
            }
        }
    }
    for v in hive.values(&k) {
        if let Some(b) = v.data.as_bytes() {
            if b.len() >= 8 {
                if let Some(ms) = filetime_to_ms(read_u64(b, 0)) {
                    return Some(ms);
                }
            }
        }
    }
    None
}

pub fn parse_system(hive: &Hive, scope: &str, source_file: &str) -> Vec<TimelineEvent> {
    let mut out = Vec::new();
    let sets = if let Some(cs) = hive.current_control_set() {
        vec![cs]
    } else {
        hive.control_sets()
    };
    for cs in sets {
        for class in ["USBSTOR", "USB", "SCSI", "SD"] {
            let root = match hive.open_from(&cs, &format!("Enum\\{class}")) {
                Some(k) => k,
                None => continue,
            };
            for model in hive.subkeys(&root) {
                for inst in hive.subkeys(&model) {
                    let friendly = hive
                        .get_value(&inst, "FriendlyName")
                        .and_then(|v| v.data.as_string())
                        .unwrap_or_default();
                    let desc = hive
                        .get_value(&inst, "DeviceDesc")
                        .and_then(|v| v.data.as_string())
                        .unwrap_or_default();
                    let container = hive
                        .get_value(&inst, "ContainerID")
                        .and_then(|v| v.data.as_string())
                        .unwrap_or_default();
                    let install = prop_time(hive, &inst, "0064");
                    let first_install = prop_time(hive, &inst, "0065");
                    let last_arrival = prop_time(hive, &inst, "0066");
                    let last_removal = prop_time(hive, &inst, "0067");
                    let subject = format!("{class}\\{}\\{}", model.name, inst.name);
                    let detail = format!(
                        "friendly={friendly}; desc={desc}; container={container}; install={}; first_install={}; last_arrival={}; last_removal={}",
                        install.map(crate::timeconv::fmt_ms_short).unwrap_or_default(),
                        first_install.map(crate::timeconv::fmt_ms_short).unwrap_or_default(),
                        last_arrival.map(crate::timeconv::fmt_ms_short).unwrap_or_default(),
                        last_removal.map(crate::timeconv::fmt_ms_short).unwrap_or_default()
                    );
                    let ts = last_arrival.or(first_install).or(install).or(inst.last_written);
                    let mut ev = TimelineEvent::new(scope, "usb_device", &format!("registry:Enum\\{class}"), &subject)
                        .detail(&detail)
                        .file(source_file);
                    ev.ts = ts;
                    ev.ts_end = last_removal;
                    out.push(ev);
                }
            }
        }
        break;
    }

    if let Some(md) = hive.open("MountedDevices") {
        for v in hive.values(&md) {
            let bytes = v.data.as_bytes().unwrap_or_default();
            let decoded = if bytes.len() >= 12 && bytes.len() % 2 == 0 {
                let u: Vec<u16> = bytes
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                String::from_utf16_lossy(&u)
            } else {
                hex::encode(bytes)
            };
            let mut ev = TimelineEvent::new(scope, "mounted_device", "registry:MountedDevices", &v.name)
                .detail(&decoded)
                .file(source_file);
            ev.ts = md.last_written;
            out.push(ev);
        }
    }

    out
}

pub fn parse_software(hive: &Hive, scope: &str, source_file: &str) -> Vec<TimelineEvent> {
    let mut out = Vec::new();
    if let Some(k) = hive.open("Microsoft\\Windows Portable Devices\\Devices") {
        for dev in hive.subkeys(&k) {
            let friendly = hive
                .get_value(&dev, "FriendlyName")
                .and_then(|v| v.data.as_string())
                .unwrap_or_default();
            let mut ev = TimelineEvent::new(scope, "usb_device", "registry:PortableDevices", &dev.name)
                .detail(&format!("friendly={friendly}"))
                .file(source_file);
            ev.ts = dev.last_written;
            out.push(ev);
        }
    }
    out
}

pub fn parse_ntuser(hive: &Hive, scope: &str, user: &str, source_file: &str) -> Vec<TimelineEvent> {
    let mut out = Vec::new();
    if let Some(k) = hive.open("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2") {
        for mp in hive.subkeys(&k) {
            let mut ev = TimelineEvent::new(scope, "mounted_device", "registry:MountPoints2", &mp.name)
                .user(user)
                .file(source_file);
            ev.ts = mp.last_written;
            out.push(ev);
        }
    }
    out
}
