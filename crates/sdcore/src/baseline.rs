use crate::store::Store;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Baseline {
    pub created_at: i64,
    pub tool_version: String,
    pub host_name: String,
    pub host_os: String,
    pub note: String,
    pub image_keys: BTreeSet<String>,
    pub process_names: BTreeSet<String>,
    pub installed_paths: BTreeSet<String>,
    pub browser_extensions: BTreeSet<String>,
    pub visited_hosts: BTreeSet<String>,
    pub services: BTreeSet<String>,
    pub scheduled_tasks: BTreeSet<String>,
    pub usb_devices: BTreeSet<String>,
    pub ai_artifact_paths: BTreeSet<String>,
}

impl Baseline {
    pub fn from_store(store: &Store, note: &str) -> Result<Baseline> {
        let case = store.get_case();
        let mut b = Baseline {
            created_at: crate::timeconv::now_ms(),
            tool_version: crate::TOOL_VERSION.to_string(),
            host_name: case.host_name.clone(),
            host_os: case.host_os.clone(),
            note: note.to_string(),
            ..Default::default()
        };
        for row in store.all_exec()? {
            b.image_keys.insert(row.key.clone());
            b.process_names.insert(row.name.to_lowercase());
            if row.source == "service" {
                b.services.insert(row.key.clone());
            }
            if row.source == "scheduled_task" {
                b.scheduled_tasks.insert(row.key.clone());
            }
        }
        let mut st = store
            .conn
            .prepare("SELECT category, subject, detail FROM events")?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        for (cat, subject, _detail) in rows.flatten() {
            match cat.as_str() {
                "browser_extension" | "browser_extension_inventory" => {
                    b.browser_extensions.insert(subject.to_lowercase());
                }
                "web_visit" | "ai_site_visit" => {
                    b.visited_hosts
                        .insert(crate::win::browser::host_of(&subject));
                }
                "usb_device" | "mounted_device" => {
                    b.usb_devices.insert(subject.to_lowercase());
                }
                "ai_artifact" | "installed_path" => {
                    b.ai_artifact_paths.insert(subject.to_lowercase());
                }
                "software_inventory" => {
                    b.installed_paths.insert(subject.to_lowercase());
                }
                _ => {}
            }
        }
        Ok(b)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p).ok();
        }
        std::fs::write(path, serde_json::to_vec_pretty(self)?)?;
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Baseline> {
        let text = std::fs::read_to_string(path)?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn knows_image(&self, key: &str) -> bool {
        self.image_keys.contains(key)
    }
    pub fn knows_name(&self, name: &str) -> bool {
        self.process_names.contains(&name.to_lowercase())
    }
    pub fn knows_host(&self, host: &str) -> bool {
        self.visited_hosts.contains(host)
    }
    pub fn knows_extension(&self, subject: &str) -> bool {
        self.browser_extensions.contains(&subject.to_lowercase())
    }
    pub fn knows_path(&self, path: &str) -> bool {
        self.ai_artifact_paths.contains(&path.to_lowercase())
    }
    pub fn knows_device(&self, subject: &str) -> bool {
        self.usb_devices.contains(&subject.to_lowercase())
    }
}
