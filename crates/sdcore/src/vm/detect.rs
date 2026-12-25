use super::VmFinding;
use crate::model::TimelineEvent;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct HostVirtState {
    pub inside_vm: bool,
    pub inside_vm_reason: Vec<String>,
    pub hypervisors_present: Vec<String>,
    pub kernel_modules: Vec<String>,
    pub notes: Vec<String>,
}

impl Default for HostVirtState {
    fn default() -> Self {
        HostVirtState {
            inside_vm: false,
            inside_vm_reason: Vec::new(),
            hypervisors_present: Vec::new(),
            kernel_modules: Vec::new(),
            notes: Vec::new(),
        }
    }
}

pub fn detect_linux_host() -> HostVirtState {
    let mut st = HostVirtState::default();
    if let Ok(s) = std::fs::read_to_string("/proc/cpuinfo") {
        if s.contains("hypervisor") {
            st.inside_vm = true;
            st.inside_vm_reason
                .push("cpuinfo reports the hypervisor flag".into());
        }
    }
    for (p, label) in [
        ("/sys/class/dmi/id/sys_vendor", "dmi sys_vendor"),
        ("/sys/class/dmi/id/product_name", "dmi product_name"),
        ("/sys/class/dmi/id/board_vendor", "dmi board_vendor"),
        ("/sys/class/dmi/id/bios_vendor", "dmi bios_vendor"),
    ] {
        if let Ok(s) = std::fs::read_to_string(p) {
            let l = s.trim().to_lowercase();
            for v in [
                "vmware", "virtualbox", "innotek", "qemu", "kvm", "bochs", "xen", "parallels",
                "microsoft corporation", "hyper-v",
            ] {
                if l.contains(v) {
                    st.inside_vm = true;
                    st.inside_vm_reason.push(format!("{label} reports {}", s.trim()));
                }
            }
        }
    }
    if let Ok(s) = std::fs::read_to_string("/proc/modules") {
        for line in s.lines() {
            let m = line.split_whitespace().next().unwrap_or("");
            if matches!(
                m,
                "kvm" | "kvm_intel" | "kvm_amd" | "vboxdrv" | "vboxnetflt" | "vboxnetadp"
                    | "vmmon" | "vmnet" | "hv_vmbus"
            ) {
                st.kernel_modules.push(m.to_string());
                let hv = match m {
                    "kvm" | "kvm_intel" | "kvm_amd" => "kvm",
                    "vboxdrv" | "vboxnetflt" | "vboxnetadp" => "virtualbox",
                    "vmmon" | "vmnet" => "vmware",
                    _ => "hyper-v guest",
                };
                if !st.hypervisors_present.iter().any(|h| h == hv) {
                    st.hypervisors_present.push(hv.to_string());
                }
            }
        }
    }
    for (p, hv) in [
        ("/dev/kvm", "kvm"),
        ("/dev/vboxdrv", "virtualbox"),
        ("/dev/vmmon", "vmware"),
    ] {
        if Path::new(p).exists() && !st.hypervisors_present.iter().any(|h| h == hv) {
            st.hypervisors_present.push(hv.to_string());
        }
    }
    if Path::new("/var/run/libvirt").exists() || Path::new("/run/libvirt").exists() {
        if !st.hypervisors_present.iter().any(|h| h == "libvirt") {
            st.hypervisors_present.push("libvirt".to_string());
        }
    }
    if st.inside_vm {
        st.notes.push(
            "This host reports as virtualized. On a workstation with nested virtualization or a hypervisor platform feature enabled this can be a false positive.".into(),
        );
    }
    st
}

pub fn detect_windows_host_files() -> HostVirtState {
    let mut st = HostVirtState::default();
    let candidates = [
        ("C:\\Windows\\System32\\drivers\\VBoxDrv.sys", "virtualbox"),
        ("C:\\Windows\\System32\\drivers\\vmnet.sys", "vmware"),
        ("C:\\Windows\\System32\\drivers\\vmci.sys", "vmware"),
        ("C:\\Windows\\System32\\vmms.exe", "hyper-v"),
        ("C:\\Windows\\System32\\vmwp.exe", "hyper-v"),
        ("C:\\Program Files\\Oracle\\VirtualBox", "virtualbox"),
        ("C:\\Program Files\\VMware", "vmware"),
        ("C:\\Program Files\\qemu", "qemu"),
        ("C:\\Windows\\System32\\lxss", "wsl"),
    ];
    for (p, hv) in candidates {
        if Path::new(p).exists() && !st.hypervisors_present.iter().any(|h| h == hv) {
            st.hypervisors_present.push(hv.to_string());
        }
    }
    for (p, label) in [
        ("C:\\Windows\\System32\\drivers\\VBoxGuest.sys", "VirtualBox guest additions"),
        ("C:\\Windows\\System32\\drivers\\vmhgfs.sys", "VMware tools"),
        ("C:\\Windows\\System32\\drivers\\vmbus.sys", "Hyper-V guest integration"),
    ] {
        if Path::new(p).exists() {
            st.inside_vm = true;
            st.inside_vm_reason.push(format!("{label} driver present"));
        }
    }
    st
}

pub fn findings_from_processes(
    procs: &[(String, Option<i64>, Option<i64>, String)],
    sigs: &crate::ai::Signatures,
) -> Vec<VmFinding> {
    let mut out = Vec::new();
    for (image, pid, start, cmdline) in procs {
        let name = crate::model::basename(image).to_lowercase();
        let hv = if name.contains("vmware-vmx") {
            Some("vmware")
        } else if name.contains("virtualboxvm") || name.contains("vboxheadless") {
            Some("virtualbox")
        } else if name.starts_with("qemu-system") {
            Some("qemu")
        } else if name.contains("vmwp") {
            Some("hyper-v")
        } else if name.contains("wslhost") || name.contains("vmmemwsl") || name == "vmmem" {
            Some("wsl")
        } else {
            None
        };
        if let Some(hv) = hv {
            let vm_name = extract_vm_name(cmdline, hv).unwrap_or_else(|| format!("{hv} instance pid {}", pid.unwrap_or(0)));
            let mut f = VmFinding::new("running_vm", hv, &vm_name);
            f.running = true;
            f.confidence = 95;
            f.power_on = *start;
            f.detail = format!("process={image}; pid={}; command_line={cmdline}", pid.unwrap_or(0));
            f.disks = extract_disks_from_cmdline(cmdline);
            out.push(f);
        }
        let _ = sigs;
    }
    out
}

fn extract_vm_name(cmdline: &str, hv: &str) -> Option<String> {
    let lower = cmdline.to_lowercase();
    match hv {
        "virtualbox" => {
            let idx = lower.find("--comment")?;
            let rest = &cmdline[idx + 9..];
            let tok = rest.trim().trim_start_matches('=').trim();
            let name = tok.split_whitespace().next()?;
            Some(name.trim_matches('"').to_string())
        }
        "vmware" => {
            let idx = lower.find(".vmx")?;
            let start = cmdline[..idx].rfind(['\\', '/', '"']).map(|i| i + 1).unwrap_or(0);
            Some(cmdline[start..idx].to_string())
        }
        "qemu" => {
            let idx = lower.find("-name ")?;
            let rest = &cmdline[idx + 6..];
            Some(rest.split_whitespace().next()?.to_string())
        }
        _ => None,
    }
}

fn extract_disks_from_cmdline(cmdline: &str) -> Vec<String> {
    let mut out = Vec::new();
    for token in cmdline.split(|c: char| c.is_whitespace() || c == ',' || c == '=') {
        let t = token.trim_matches(['"', '\'']);
        let l = t.to_lowercase();
        if l.ends_with(".vmdk")
            || l.ends_with(".vdi")
            || l.ends_with(".qcow2")
            || l.ends_with(".vhd")
            || l.ends_with(".vhdx")
            || l.ends_with(".img")
            || l.ends_with(".raw")
        {
            out.push(t.to_string());
        }
        if let Some(rest) = l.strip_prefix("file=") {
            out.push(rest.to_string());
        }
    }
    out.sort();
    out.dedup();
    out
}

pub fn to_events(findings: &[VmFinding], scope: &str) -> Vec<TimelineEvent> {
    findings
        .iter()
        .map(|f| {
            let mut ev = TimelineEvent::new(scope, "vm_lifecycle", &format!("vm:{}", f.hypervisor), &f.name)
                .detail(&format!(
                    "kind={}; running={}; confidence={}; disks={}; {}",
                    f.kind,
                    f.running,
                    f.confidence,
                    f.disks.join(","),
                    f.detail
                ));
            ev.ts = f.power_on;
            ev.ts_end = f.power_off;
            ev
        })
        .collect()
}
