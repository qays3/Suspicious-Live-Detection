pub mod detect;
pub mod guest;
pub mod images;
pub mod logs;

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct VmFinding {
    pub kind: String,
    pub name: String,
    pub hypervisor: String,
    pub detail: String,
    pub disks: Vec<String>,
    pub config_file: Option<String>,
    pub running: bool,
    pub confidence: u8,
    pub power_on: Option<i64>,
    pub power_off: Option<i64>,
}

impl VmFinding {
    pub fn new(kind: &str, hypervisor: &str, name: &str) -> VmFinding {
        VmFinding {
            kind: kind.to_string(),
            name: name.to_string(),
            hypervisor: hypervisor.to_string(),
            detail: String::new(),
            disks: Vec::new(),
            config_file: None,
            running: false,
            confidence: 50,
            power_on: None,
            power_off: None,
        }
    }
    pub fn scope_id(&self) -> String {
        let safe: String = self
            .name
            .chars()
            .map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .collect();
        format!("vm:{}:{}", self.hypervisor.to_lowercase(), safe.to_lowercase())
    }
}
