use crate::ai::Signatures;
use crate::collect::{nixart, winart, Ctx};
use crate::fsread::{localfs::LocalFs, FileSystem};
use crate::live::{self, LiveSnapshot};
use crate::model::{CaseMeta, EvidenceKind, ExecRecord, ScopeInfo, TimelineEvent, SCOPE_HOST};
use crate::store::Store;
use crate::timeconv::now_ms;
use crate::vm::{detect, guest, images, logs as vmlogs, VmFinding};
use anyhow::Result;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub type ProgressFn = Arc<dyn Fn(&str) + Send + Sync>;

pub struct HostOptions {
    pub out_dir: PathBuf,
    pub window: (Option<i64>, Option<i64>),
    pub copy_raw: bool,
    pub deep: bool,
    pub skip_vms: bool,
    pub vm_search_roots: Vec<PathBuf>,
    pub max_vm_disk_gib: u64,
    pub vms_touching_window_only: bool,
    pub sources: crate::collect::Sources,
    pub operator: String,
    pub case_id: String,
    pub notes: String,
    pub progress: Option<ProgressFn>,
}

impl HostOptions {
    pub fn note(&self, message: &str) {
        if let Some(p) = &self.progress {
            p(message);
        }
    }

    pub fn timed<T>(&self, label: &str, f: impl FnOnce() -> T) -> T {
        self.note(label);
        let began = std::time::Instant::now();
        let out = f();
        let ms = began.elapsed().as_millis();
        if ms >= 250 {
            self.note(&format!("    {label}: {:.1} s", ms as f64 / 1000.0));
        }
        out
    }
}

impl Default for HostOptions {
    fn default() -> Self {
        HostOptions {
            out_dir: PathBuf::from("."),
            window: (None, None),
            copy_raw: true,
            deep: false,
            skip_vms: false,
            vm_search_roots: Vec::new(),
            max_vm_disk_gib: 512,
            vms_touching_window_only: true,
            sources: crate::collect::Sources::default(),
            operator: String::new(),
            case_id: String::new(),
            notes: String::new(),
            progress: None,
        }
    }
}

pub fn default_vm_roots() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if cfg!(windows) {
        for base in ["C:\\Users", "C:\\VMs", "C:\\ProgramData", "D:\\", "E:\\"] {
            let p = PathBuf::from(base);
            if p.exists() {
                out.push(p);
            }
        }
    } else {
        for base in [
            "/home",
            "/root",
            "/var/lib/libvirt/images",
            "/var/lib/vz",
            "/srv",
            "/opt",
            "/media",
            "/mnt",
        ] {
            let p = PathBuf::from(base);
            if p.exists() {
                out.push(p);
            }
        }
    }
    out
}

pub fn host_os_label() -> String {
    if cfg!(windows) {
        "windows".to_string()
    } else if cfg!(target_os = "macos") {
        "macos".to_string()
    } else {
        "linux".to_string()
    }
}

pub fn run(store: &mut Store, sigs: &Signatures, opts: &HostOptions) -> Result<()> {
    opts.note(&format!("scanning: {}", opts.sources.chosen().join(", ")));
    opts.note("reading the live process list, sockets and open handles");
    let snapshot = if opts.sources.live {
        live::collect()
    } else {
        LiveSnapshot::default()
    };
    opts.note(&format!(
        "live snapshot taken: {} processes, {} sockets",
        snapshot.processes.len(),
        snapshot.sockets.len()
    ));
    let case = CaseMeta {
        case_id: if opts.case_id.is_empty() {
            format!("case-{}", now_ms())
        } else {
            opts.case_id.clone()
        },
        operator: opts.operator.clone(),
        tool_version: crate::TOOL_VERSION.to_string(),
        started_at: now_ms(),
        finished_at: None,
        host_name: snapshot.system.hostname.clone(),
        host_os: format!("{} {}", host_os_label(), snapshot.system.os),
        window_start: opts.window.0,
        window_end: opts.window.1,
        notes: opts.notes.clone(),
    };
    store.put_case(&case)?;
    store.put_scope(&ScopeInfo {
        id: SCOPE_HOST.to_string(),
        kind: "host".to_string(),
        os: host_os_label(),
        label: snapshot.system.hostname.clone(),
        source: "live".to_string(),
        parent: None,
        detail: format!(
            "kernel={}; boot={}; uptime_seconds={}",
            snapshot.system.kernel,
            snapshot
                .system
                .boot_time_ms
                .map(crate::timeconv::fmt_ms_short)
                .unwrap_or_default(),
            snapshot.system.uptime_seconds
        ),
    })?;

    opts.note("profiling the workstation hardware, disks, network and accounts");
    let profile = crate::workstation::collect();
    let ws_dir = opts.out_dir.join(crate::casepath::SECTION_WORKSTATION);
    std::fs::create_dir_all(&ws_dir).ok();
    std::fs::write(
        ws_dir.join("workstation.json"),
        serde_json::to_vec_pretty(&profile)?,
    )
    .ok();
    std::fs::write(
        ws_dir.join("workstation.txt"),
        crate::workstation::render_text(&profile),
    )
    .ok();
    store.set_meta("workstation_profile", &serde_json::to_string(&profile)?)?;
    if !profile.elevated {
        store.put_coverage(&crate::model::CoverageNote {
            scope: SCOPE_HOST.to_string(),
            artifact: "elevation".to_string(),
            status: "disabled".to_string(),
            note: "the collector was not running with administrator or root rights, so locked sources such as the registry hives, prefetch, the event logs and other users' profiles were unreadable".to_string(),
        })?;
    }

    {
        let mut ctx = Ctx::new(store, &opts.out_dir, SCOPE_HOST, sigs, opts.window);
        ctx.copy_raw = opts.copy_raw;
        ctx.progress = opts.progress.clone();
        ctx.sources = opts.sources;
        ctx.deep = opts.deep;
        ingest_live(&snapshot, &mut ctx);
        ctx.flush()?;
    }

    let raw_snapshot = serde_json::to_vec_pretty(&snapshot)?;
    let live_dir = opts.out_dir.join(crate::casepath::SECTION_LIVE);
    std::fs::create_dir_all(&live_dir).ok();
    std::fs::write(live_dir.join("live-snapshot.json"), &raw_snapshot).ok();
    {
        let mut ctx = Ctx::new(store, &opts.out_dir, SCOPE_HOST, sigs, opts.window);
        ctx.copy_raw = opts.copy_raw;
        ctx.progress = opts.progress.clone();
        ctx.sources = opts.sources;
        ctx.save_raw("live/snapshot.json", &raw_snapshot, "live system snapshot");
        ctx.flush()?;
    }

    let whole = std::time::Instant::now();
    opts.timed("reading forensic artifacts from the workstation file system", || {
        collect_host_filesystem(store, sigs, opts)
    })?;

    if !opts.skip_vms && opts.sources.vms {
        let findings = opts.timed("looking for virtual machines and their disks", || {
            discover_vms(store, sigs, opts, &snapshot)
        })?;
        opts.note(&format!("{} virtual machine candidates found", findings.len()));
        for f in findings {
            let name = f.name.clone();
            let scope = f.scope_id();
            if let Err(e) = opts.timed(&format!("examining virtual machine {name}"), || {
                analyze_vm(store, sigs, opts, &f)
            }) {
                store.put_error(&scope, "vm", &name, &e.to_string());
            }
        }
    }
    opts.note(&format!(
        "collection took {:.1} s",
        whole.elapsed().as_secs_f64()
    ));

    store.set_meta("finished_at", &now_ms().to_string())?;
    Ok(())
}

pub fn ingest_live(snapshot: &LiveSnapshot, ctx: &mut Ctx) {
    for p in &snapshot.processes {
        let mut e = ExecRecord::new(
            &ctx.scope,
            "live:process_list",
            if p.image.is_empty() { &p.name } else { &p.image },
            EvidenceKind::Interval,
        )
        .with_cmd(&p.cmdline)
        .with_user(&p.user)
        .with_detail(&format!(
            "threads={}; rss_bytes={}; cwd={}; container={}; image_deleted={}",
            p.threads, p.rss_bytes, p.cwd, p.container, p.exe_deleted
        ));
        e.start = p.start_ms;
        e.end = None;
        e.running_now = true;
        e.pid = Some(p.pid);
        e.ppid = Some(p.ppid);
        ctx.push_exec(e);
    }
    for s in &snapshot.sockets {
        let cat = if s.state == "listen" {
            "listening_socket"
        } else {
            "network_connect"
        };
        ctx.push_event(
            TimelineEvent::new(&ctx.scope, cat, "live:sockets", &s.local)
                .detail(&format!(
                    "protocol={}; remote={}; state={}; pid={}; process={}",
                    s.protocol, s.remote, s.state, s.pid, s.process
                ))
                .at(crate::timeconv::now_ms()),
        );
    }
    for port in &snapshot.listeners {
        if let Some(h) = ctx.sigs.match_port(*port) {
            let owner = snapshot
                .sockets
                .iter()
                .find(|s| s.state == "listen" && s.local.ends_with(&format!(":{port}")))
                .map(|s| format!("{} pid {}", s.process, s.pid))
                .unwrap_or_default();
            ctx.push_event(
                TimelineEvent::new(&ctx.scope, "ai_artifact", "live:listener", &format!("port {port}"))
                    .detail(&format!("matched={}; owner={owner}", h.label))
                    .at(crate::timeconv::now_ms()),
            );
        }
    }
    for m in &snapshot.system.modules {
        if matches!(
            m.as_str(),
            "kvm" | "kvm_intel" | "kvm_amd" | "vboxdrv" | "vmmon" | "vmnet" | "hv_vmbus"
        ) {
            ctx.push_event(
                TimelineEvent::new(&ctx.scope, "vm_lifecycle", "live:kernel_module", m)
                    .detail("a hypervisor kernel module is loaded"),
            );
        }
    }
    for err in &snapshot.errors {
        ctx.error("live", "snapshot", err);
    }
    ctx.coverage(
        "live_process_list",
        if snapshot.processes.is_empty() { "empty" } else { "collected" },
        &format!(
            "{} processes, {} sockets; live start times are exact and cover processes that began before the window and were still running",
            snapshot.processes.len(),
            snapshot.sockets.len()
        ),
    );
}

fn collect_host_filesystem(store: &mut Store, sigs: &Signatures, opts: &HostOptions) -> Result<()> {
    if cfg!(windows) {
        let mut done_raw = false;
        #[cfg(windows)]
        {
            done_raw = if opts.sources.raw_volume {
                collect_windows_raw(store, sigs, opts).unwrap_or(false)
            } else {
                false
            };
        }
        if !done_raw {
            let mut fs = LocalFs::new(Path::new("C:\\"));
            let mut ctx = Ctx::new(store, &opts.out_dir, SCOPE_HOST, sigs, opts.window);
            ctx.copy_raw = opts.copy_raw;
            ctx.progress = opts.progress.clone();
            ctx.sources = opts.sources;
        ctx.sources = opts.sources;
            ctx.deep = opts.deep;
            ctx.coverage(
                "volume_access",
                "collected",
                "raw volume access was not available, so locked files such as the registry hives, prefetch and the event logs may be unreadable",
            );
            winart::collect(&mut fs, &mut ctx);
            ctx.flush()?;
        }
    } else {
        let mut fs = LocalFs::new(Path::new("/"));
        let mut ctx = Ctx::new(store, &opts.out_dir, SCOPE_HOST, sigs, opts.window);
        ctx.copy_raw = opts.copy_raw;
        ctx.progress = opts.progress.clone();
        ctx.sources = opts.sources;
        ctx.deep = opts.deep;
        nixart::collect(&mut fs, &mut ctx);
        ctx.flush()?;
    }
    Ok(())
}

#[cfg(windows)]
fn collect_windows_raw(store: &mut Store, sigs: &Signatures, opts: &HostOptions) -> Result<bool> {
    use crate::disk::raw::{RawVolume, SectorVolume};
    use crate::fsread::ntfsfs::NtfsFs;

    let mut any = false;
    for letter in "CDEFGHIJKLMNOPQRSTUVWXYZ".chars() {
        let path = format!("\\\\.\\{letter}:");
        let vol = match RawVolume::open_device(&path, u64::MAX / 2) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let aligned = SectorVolume::new(Box::new(vol), 512, 1 << 16, 512);
        let mut fs = match NtfsFs::open(Box::new(aligned), 0, u64::MAX / 2) {
            Ok(f) => f,
            Err(_) => continue,
        };
        let is_system = fs.exists("/Windows/System32/config/SYSTEM");
        let scope = if is_system {
            SCOPE_HOST.to_string()
        } else {
            format!("volume:{letter}")
        };
        if !is_system {
            store.put_scope(&ScopeInfo {
                id: scope.clone(),
                kind: "volume".to_string(),
                os: "windows".to_string(),
                label: format!("{letter}:"),
                source: "raw volume".to_string(),
                parent: Some(SCOPE_HOST.to_string()),
                detail: format!("ntfs serial {:016x}", fs.serial()),
            })?;
        }
        {
            let mut ctx = Ctx::new(store, &opts.out_dir, &scope, sigs, opts.window);
            ctx.copy_raw = opts.copy_raw;
            ctx.progress = opts.progress.clone();
            ctx.sources = opts.sources;
        ctx.sources = opts.sources;
            ctx.deep = opts.deep;
            ctx.coverage(
                "volume_access",
                "collected",
                &format!("raw ntfs access to {letter}: succeeded, so locked files were readable"),
            );
            if is_system {
                winart::collect(&mut fs, &mut ctx);
            }
            collect_ntfs_streams(&mut fs, &mut ctx);
            ctx.flush()?;
        }
        if is_system {
            any = true;
        }
    }
    Ok(any)
}

pub fn collect_ntfs_streams(fs: &mut crate::fsread::ntfsfs::NtfsFs, ctx: &mut Ctx) {
    match fs.read_mft_raw(4 << 30) {
        Ok(data) => {
            ctx.save_raw("$MFT", &data, "master file table");
            match crate::win::mftp::parse_bytes(
                data,
                &ctx.scope,
                "$MFT",
                ctx.window,
                ctx.max_events / 2,
            ) {
                Ok(res) => {
                    ctx.coverage(
                        "mft",
                        "collected",
                        &format!(
                            "{} entries, {} unallocated",
                            res.entries_seen, res.deleted_seen
                        ),
                    );
                    ctx.push_execs(res.execs);
                    ctx.push_events(res.events);
                }
                Err(e) => ctx.coverage("mft", "parse_failed", &e.to_string()),
            }
        }
        Err(e) => ctx.coverage("mft", "missing", &e.to_string()),
    }

    match fs.read_stream("/$Extend/$UsnJrnl", "$J", 4 << 30) {
        Ok(data) => {
            ctx.save_raw("$Extend/$UsnJrnl_$J", &data, "usn change journal");
            match crate::win::usn::parse_bytes(&data, &ctx.scope, "$UsnJrnl:$J", ctx.max_events / 2) {
                Ok(res) => {
                    let truncated = match (res.first_ts, ctx.window.0) {
                        (Some(f), Some(ws)) => f > ws,
                        _ => false,
                    };
                    ctx.coverage(
                        "usn_journal",
                        if truncated { "truncated" } else { "collected" },
                        &format!(
                            "{} records; first={}; last={}",
                            res.record_count,
                            res.first_ts.map(crate::timeconv::fmt_ms_short).unwrap_or_default(),
                            res.last_ts.map(crate::timeconv::fmt_ms_short).unwrap_or_default()
                        ),
                    );
                    ctx.push_events(res.events);
                }
                Err(e) => ctx.coverage("usn_journal", "parse_failed", &e.to_string()),
            }
        }
        Err(e) => ctx.coverage("usn_journal", "missing", &e.to_string()),
    }
}

fn discover_vms(
    store: &mut Store,
    sigs: &Signatures,
    opts: &HostOptions,
    snapshot: &LiveSnapshot,
) -> Result<Vec<VmFinding>> {
    let mut findings: Vec<VmFinding> = Vec::new();

    let state = if cfg!(windows) {
        detect::detect_windows_host_files()
    } else {
        detect::detect_linux_host()
    };
    let detail = format!(
        "inside_vm={}; reasons={}; hypervisors={}; modules={}; notes={}",
        state.inside_vm,
        state.inside_vm_reason.join(" | "),
        state.hypervisors_present.join(","),
        state.kernel_modules.join(","),
        state.notes.join(" | ")
    );
    store.set_meta("host_virtualization", &detail)?;
    {
        let mut ctx = Ctx::new(store, &opts.out_dir, SCOPE_HOST, sigs, opts.window);
        ctx.push_event(
            TimelineEvent::new(SCOPE_HOST, "virtualization_state", "detect", "host virtualization state")
                .detail(&detail),
        );
        ctx.flush()?;
    }

    let procs: Vec<(String, Option<i64>, Option<i64>, String)> = snapshot
        .processes
        .iter()
        .map(|p| {
            (
                if p.image.is_empty() { p.name.clone() } else { p.image.clone() },
                Some(p.pid),
                p.start_ms,
                p.cmdline.clone(),
            )
        })
        .collect();
    findings.extend(detect::findings_from_processes(&procs, sigs));

    let roots = if opts.vm_search_roots.is_empty() {
        default_vm_roots()
    } else {
        opts.vm_search_roots.clone()
    };

    for root in &roots {
        for entry in walkdir::WalkDir::new(root)
            .max_depth(if opts.deep { 8 } else { 5 })
            .follow_links(false)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_lowercase();
            let p = entry.path().to_path_buf();
            if name == "virtualbox.xml" {
                if let Ok(text) = std::fs::read_to_string(&p) {
                    for machine in images::parse_virtualbox_xml(&text, &p) {
                        if let Ok(mt) = std::fs::read_to_string(&machine) {
                            findings.push(images::parse_vbox_machine(&mt, &machine));
                        }
                    }
                }
            } else if name.ends_with(".vbox") {
                if let Ok(text) = std::fs::read_to_string(&p) {
                    findings.push(images::parse_vbox_machine(&text, &p));
                }
            } else if name.ends_with(".vmx") {
                if let Ok(text) = std::fs::read_to_string(&p) {
                    findings.push(images::parse_vmx(&text, &p));
                }
            } else if p.to_string_lossy().contains("libvirt") && name.ends_with(".xml") {
                if let Ok(text) = std::fs::read_to_string(&p) {
                    if text.contains("<domain") {
                        findings.push(images::parse_libvirt_xml(&text, &p));
                    }
                }
            }
        }
    }

    let disks = images::search_disks(&roots, if opts.deep { 8 } else { 5 }, 16 << 20);
    for d in disks {
        let known = findings.iter().any(|f| {
            f.disks
                .iter()
                .any(|x| x.eq_ignore_ascii_case(&d.path.display().to_string()))
        });
        if known {
            continue;
        }
        let name = d
            .path
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "disk image".into());
        let hv = match d
            .path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_lowercase()
            .as_str()
        {
            "vmdk" => "vmware",
            "vdi" => "virtualbox",
            "qcow2" | "qcow" | "img" | "raw" => "qemu",
            "vhd" | "vhdx" | "avhdx" => "hyper-v",
            _ => "unknown",
        };
        let mut f = VmFinding::new("disk_image", hv, &name);
        f.confidence = 60;
        f.disks.push(d.path.display().to_string());
        f.detail = format!(
            "size_bytes={}; modified={}; accessed={}",
            d.size,
            d.modified.map(crate::timeconv::fmt_ms_short).unwrap_or_default(),
            d.accessed.map(crate::timeconv::fmt_ms_short).unwrap_or_default()
        );
        f.power_off = d.modified;
        findings.push(f);
    }

    for f in findings.iter_mut() {
        if let Some(cfg) = &f.config_file {
            let dir = Path::new(cfg).parent().map(|p| p.to_path_buf());
            if let Some(dir) = dir {
                for logname in ["VBox.log", "vmware.log"] {
                    let lp = dir.join(logname);
                    if let Ok(text) = std::fs::read_to_string(&lp) {
                        let w = if logname == "VBox.log" {
                            vmlogs::parse_vbox_log(&text)
                        } else {
                            vmlogs::parse_vmware_log(&text)
                        };
                        if f.power_on.is_none() {
                            f.power_on = w.first;
                        }
                        if f.power_off.is_none() {
                            f.power_off = w.last;
                        }
                        f.detail = format!(
                            "{}; log={}; state_changes={}",
                            f.detail,
                            lp.display(),
                            w.states
                                .iter()
                                .map(|(_, s)| s.clone())
                                .collect::<Vec<_>>()
                                .join(",")
                        );
                    }
                }
            }
        }
    }

    let mut ctx = Ctx::new(store, &opts.out_dir, SCOPE_HOST, sigs, opts.window);
    ctx.push_events(detect::to_events(&findings, SCOPE_HOST));
    ctx.coverage(
        "virtual_machines",
        if findings.is_empty() { "missing" } else { "collected" },
        &format!("{} virtual machine candidates", findings.len()),
    );
    ctx.flush()?;
    Ok(findings)
}

fn analyze_vm(
    store: &mut Store,
    sigs: &Signatures,
    opts: &HostOptions,
    finding: &VmFinding,
) -> Result<()> {
    let scope = finding.scope_id();
    store.put_scope(&ScopeInfo {
        id: scope.clone(),
        kind: "vm".to_string(),
        os: "unknown".to_string(),
        label: finding.name.clone(),
        source: finding.hypervisor.clone(),
        parent: Some(SCOPE_HOST.to_string()),
        detail: format!(
            "running={}; confidence={}; config={}; disks={}; power_on={}; power_off={}; {}",
            finding.running,
            finding.confidence,
            finding.config_file.clone().unwrap_or_default(),
            finding.disks.join(","),
            finding.power_on.map(crate::timeconv::fmt_ms_short).unwrap_or_default(),
            finding.power_off.map(crate::timeconv::fmt_ms_short).unwrap_or_default(),
            finding.detail
        ),
    })?;

    if finding.disks.is_empty() {
        let mut ctx = Ctx::new(store, &opts.out_dir, &scope, sigs, opts.window);
        ctx.coverage(
            "vm_disk",
            "missing",
            "no disk image was found for this virtual machine, so its contents could not be examined",
        );
        ctx.flush()?;
        return Ok(());
    }

    if opts.vms_touching_window_only && !finding.running {
        if let (Some(start), Some(_end)) = opts.window {
            let touched = match (finding.power_on, finding.power_off) {
                (_, Some(off)) => off >= start,
                (Some(on), None) => on >= start,
                _ => true,
            };
            if !touched {
                let when = finding
                    .power_off
                    .map(crate::timeconv::fmt_ms)
                    .unwrap_or_else(|| "an unknown time".to_string());
                let mut ctx = Ctx::new(store, &opts.out_dir, &scope, sigs, opts.window);
                ctx.coverage(
                    "vm_disk",
                    "disabled",
                    &format!(
                        "the virtual machine was last switched off at {when}, before the window, so its disk was not opened. Turn off the window limit to examine it anyway."
                    ),
                );
                ctx.flush()?;
                return Ok(());
            }
        }
    }

    for disk in &finding.disks {
        let path = PathBuf::from(disk);
        if !path.exists() {
            let mut ctx = Ctx::new(store, &opts.out_dir, &scope, sigs, opts.window);
            ctx.coverage("vm_disk", "missing", &format!("{disk} is not present on this host"));
            ctx.flush()?;
            continue;
        }
        if finding.running {
            let mut ctx = Ctx::new(store, &opts.out_dir, &scope, sigs, opts.window);
            ctx.coverage(
                "vm_disk",
                "parse_failed",
                "the virtual machine is running, so its disk is locked and in an inconsistent state; take a snapshot and point the tool at the snapshot instead",
            );
            ctx.flush()?;
            continue;
        }
        let info = match guest::inspect_image(&path) {
            Ok(i) => i,
            Err(e) => {
                let mut ctx = Ctx::new(store, &opts.out_dir, &scope, sigs, opts.window);
                ctx.coverage("vm_disk", "parse_failed", &format!("{disk}: {e}"));
                ctx.flush()?;
                continue;
            }
        };
        if info.size > opts.max_vm_disk_gib * (1 << 30) {
            let mut ctx = Ctx::new(store, &opts.out_dir, &scope, sigs, opts.window);
            ctx.coverage(
                "vm_disk",
                "parse_failed",
                &format!("{disk} is larger than the configured limit of {} GiB", opts.max_vm_disk_gib),
            );
            ctx.flush()?;
            continue;
        }
        for part in &info.partitions {
            let (os, mut fs) = match guest::open_partition_fs(&path, part) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let os = if os == guest::GuestOs::Unknown {
                guest::probe_guest_os(fs.as_mut())
            } else {
                os
            };
            if os == guest::GuestOs::Unknown {
                continue;
            }
            let label = guest::guest_label(fs.as_mut());
            let part_scope = format!("{scope}:p{}", part.index);
            store.put_scope(&ScopeInfo {
                id: part_scope.clone(),
                kind: "vm_volume".to_string(),
                os: os.as_str().to_string(),
                label: format!("{} {}", finding.name, label),
                source: format!("{} {}", info.format, part.fs.as_str()),
                parent: Some(scope.clone()),
                detail: format!(
                    "image={}; partition_start={}; partition_size={}; scheme={}; type={}",
                    disk, part.start, part.len, part.scheme, part.type_tag
                ),
            })?;
            let mut ctx = Ctx::new(store, &opts.out_dir, &part_scope, sigs, opts.window);
            ctx.copy_raw = opts.copy_raw;
            ctx.progress = opts.progress.clone();
            ctx.sources = opts.sources;
        ctx.sources = opts.sources;
            ctx.deep = opts.deep;
            ctx.coverage(
                "vm_disk",
                "collected",
                &format!("opened {} as {} ({})", disk, info.format, part.fs.as_str()),
            );
            match os {
                guest::GuestOs::Windows => winart::collect(fs.as_mut(), &mut ctx),
                guest::GuestOs::Linux => nixart::collect(fs.as_mut(), &mut ctx),
                guest::GuestOs::Unknown => {}
            }
            ctx.flush()?;
        }
    }
    Ok(())
}

pub fn run_image(
    store: &mut Store,
    sigs: &Signatures,
    opts: &HostOptions,
    image: &Path,
    scope_label: &str,
) -> Result<()> {
    let info = guest::inspect_image(image)?;
    store.put_scope(&ScopeInfo {
        id: scope_label.to_string(),
        kind: "image".to_string(),
        os: "unknown".to_string(),
        label: image.display().to_string(),
        source: info.format.clone(),
        parent: None,
        detail: format!("size={}; partitions={}", info.size, info.partitions.len()),
    })?;
    for part in &info.partitions {
        let (os, mut fs) = match guest::open_partition_fs(image, part) {
            Ok(v) => v,
            Err(e) => {
                let mut ctx = Ctx::new(store, &opts.out_dir, scope_label, sigs, opts.window);
                ctx.coverage(
                    &format!("partition:{}", part.index),
                    "parse_failed",
                    &e.to_string(),
                );
                ctx.flush()?;
                continue;
            }
        };
        let os = if os == guest::GuestOs::Unknown {
            guest::probe_guest_os(fs.as_mut())
        } else {
            os
        };
        let part_scope = format!("{scope_label}:p{}", part.index);
        store.put_scope(&ScopeInfo {
            id: part_scope.clone(),
            kind: "image_volume".to_string(),
            os: os.as_str().to_string(),
            label: guest::guest_label(fs.as_mut()),
            source: format!("{} {}", info.format, part.fs.as_str()),
            parent: Some(scope_label.to_string()),
            detail: format!(
                "partition_start={}; partition_size={}; scheme={}; type={}",
                part.start, part.len, part.scheme, part.type_tag
            ),
        })?;
        let mut ctx = Ctx::new(store, &opts.out_dir, &part_scope, sigs, opts.window);
        ctx.copy_raw = opts.copy_raw;
        ctx.progress = opts.progress.clone();
        ctx.sources = opts.sources;
        ctx.deep = opts.deep;
        match os {
            guest::GuestOs::Windows => winart::collect(fs.as_mut(), &mut ctx),
            guest::GuestOs::Linux => nixart::collect(fs.as_mut(), &mut ctx),
            guest::GuestOs::Unknown => ctx.coverage(
                &format!("partition:{}", part.index),
                "parse_failed",
                "the guest operating system could not be identified",
            ),
        }
        ctx.flush()?;
    }
    Ok(())
}
