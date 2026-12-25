use crate::fsread::DirEntry;
use super::Ctx;
use crate::fsread::{FileSystem, simple_match};
use crate::model::{EvidenceKind, ExecRecord, TimelineEvent};
use crate::win::{amcache, bam, browser, ese, evtxp, hive, lnkjl, prefetch, recycle, reg, shimcache, srum, tasks, usb};

const EVTX_WANTED: &[&str] = &[
    "Security.evtx",
    "System.evtx",
    "Application.evtx",
    "Microsoft-Windows-Sysmon%4Operational.evtx",
    "Microsoft-Windows-TaskScheduler%4Operational.evtx",
    "Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational.evtx",
    "Microsoft-Windows-TerminalServices-RemoteConnectionManager%4Operational.evtx",
    "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS%4Operational.evtx",
    "Microsoft-Windows-DriverFrameworks-UserMode%4Operational.evtx",
    "Microsoft-Windows-Kernel-PnP%4Configuration.evtx",
    "Microsoft-Windows-Partition%4Diagnostic.evtx",
    "Microsoft-Windows-Storage-ClassPnP%4Operational.evtx",
    "Microsoft-Windows-WLAN-AutoConfig%4Operational.evtx",
    "Microsoft-Windows-PowerShell%4Operational.evtx",
    "Windows PowerShell.evtx",
    "Microsoft-Windows-Windows Defender%4Operational.evtx",
    "Microsoft-Windows-VHDMP-Operational.evtx",
    "Microsoft-Windows-Hyper-V-Worker-Admin.evtx",
    "Microsoft-Windows-Hyper-V-VMMS-Admin.evtx",
    "Microsoft-Windows-SmbClient%4Connectivity.evtx",
    "Microsoft-Windows-WinRM%4Operational.evtx",
    "Microsoft-Windows-Shell-Core%4Operational.evtx",
    "Microsoft-Windows-AppLocker%4EXE and DLL.evtx",
    "Microsoft-Windows-Bits-Client%4Operational.evtx",
    "Microsoft-Windows-NetworkProfile%4Operational.evtx",
    "Microsoft-Windows-Time-Service%4Operational.evtx",
    "Microsoft-Windows-User Profile Service%4Operational.evtx",
];

const CHROMIUM_PROFILE_ROOTS: &[(&str, &str)] = &[
    ("AppData/Local/Google/Chrome/User Data", "chrome"),
    ("AppData/Local/Google/Chrome Beta/User Data", "chrome-beta"),
    ("AppData/Local/Google/Chrome Dev/User Data", "chrome-dev"),
    ("AppData/Local/Google/Chrome SxS/User Data", "chrome-canary"),
    ("AppData/Local/Microsoft/Edge/User Data", "edge"),
    ("AppData/Local/Microsoft/Edge Beta/User Data", "edge-beta"),
    ("AppData/Local/Microsoft/Edge Dev/User Data", "edge-dev"),
    ("AppData/Local/Microsoft/Edge SxS/User Data", "edge-canary"),
    ("AppData/Local/BraveSoftware/Brave-Browser/User Data", "brave"),
    ("AppData/Local/BraveSoftware/Brave-Browser-Beta/User Data", "brave-beta"),
    ("AppData/Local/BraveSoftware/Brave-Browser-Nightly/User Data", "brave-nightly"),
    ("AppData/Local/Vivaldi/User Data", "vivaldi"),
    ("AppData/Local/Chromium/User Data", "chromium"),
    ("AppData/Local/Thorium/User Data", "thorium"),
    ("AppData/Local/Yandex/YandexBrowser/User Data", "yandex"),
    ("AppData/Local/CocCoc/Browser/User Data", "coccoc"),
    ("AppData/Local/Naver/Naver Whale/User Data", "whale"),
    ("AppData/Local/Epic Privacy Browser/User Data", "epic"),
    ("AppData/Local/Iridium/User Data", "iridium"),
    ("AppData/Local/Slimjet/User Data", "slimjet"),
    ("AppData/Local/Comodo/Dragon/User Data", "comodo-dragon"),
    ("AppData/Local/Torch/User Data", "torch"),
    ("AppData/Local/Maxthon/Application/User Data", "maxthon"),
    ("AppData/Local/360Chrome/Chrome/User Data", "360-chrome"),
    ("AppData/Local/UCBrowser/User Data", "uc-browser"),
    ("AppData/Local/AVAST Software/Browser/User Data", "avast-browser"),
    ("AppData/Local/AVG/Browser/User Data", "avg-browser"),
    ("AppData/Local/CCleaner Browser/User Data", "ccleaner-browser"),
    ("AppData/Local/Opera Software/Opera Stable", "opera"),
    ("AppData/Roaming/Opera Software/Opera Stable", "opera-roaming"),
    ("AppData/Roaming/Opera Software/Opera GX Stable", "opera-gx"),
    ("AppData/Roaming/Opera Software/Opera Neon", "opera-neon"),
    ("AppData/Roaming/Opera Software/Opera Crypto Stable", "opera-crypto"),
    ("AppData/Local/Packages/Microsoft.MicrosoftEdge_8wekyb3d8bbwe/AC/MicrosoftEdge/User/Default", "edge-legacy"),
    ("AppData/Local/Arc/User Data", "arc"),
    ("AppData/Local/Perplexity/Comet/User Data", "comet"),
    ("AppData/Local/SigmaOS/User Data", "sigmaos"),
    ("AppData/Local/Wavebox/User Data", "wavebox"),
    ("AppData/Local/Island/User Data", "island"),
    ("AppData/Local/Blisk/User Data", "blisk"),
    ("AppData/Local/Sidekick/User Data", "sidekick"),
];

const GECKO_PROFILE_ROOTS: &[(&str, &str)] = &[
    ("AppData/Roaming/Mozilla/Firefox/Profiles", "firefox"),
    ("AppData/Local/Mozilla/Firefox/Profiles", "firefox-local"),
    ("AppData/Roaming/Waterfox/Profiles", "waterfox"),
    ("AppData/Roaming/LibreWolf/Profiles", "librewolf"),
    ("AppData/Roaming/Mozilla/SeaMonkey/Profiles", "seamonkey"),
    ("AppData/Roaming/Mozilla/icecat/Profiles", "icecat"),
    ("AppData/Roaming/Pale Moon/Profiles", "palemoon"),
    ("AppData/Roaming/Moonchild Productions/Pale Moon/Profiles", "palemoon-mc"),
    ("AppData/Roaming/Mullvad/MullvadBrowser/Profiles", "mullvad-browser"),
    ("AppData/Roaming/tor browser/Browser/TorBrowser/Data/Browser", "tor-browser"),
    ("Desktop/Tor Browser/Browser/TorBrowser/Data/Browser", "tor-browser-desktop"),
    ("AppData/Roaming/Zen/Profiles", "zen"),
    ("AppData/Roaming/Floorp/Profiles", "floorp"),
];

const AI_USER_PATHS: &[&str] = &[
    ".claude",
    ".claude.json",
    ".codex",
    ".cursor",
    ".windsurf",
    ".continue",
    ".ollama",
    ".aider.conf.yml",
    ".aider.chat.history.md",
    ".aider.input.history",
    ".codeium",
    ".gemini",
    ".copilot",
    "AppData/Roaming/Claude",
    "AppData/Local/Programs/Ollama",
    "AppData/Local/Programs/cursor",
    "AppData/Local/LM-Studio",
    "AppData/Roaming/LM Studio",
    "AppData/Roaming/Code/User/globalStorage/github.copilot",
    "AppData/Roaming/Code/User/globalStorage/saoudrizwan.claude-dev",
    "AppData/Roaming/Code/User/globalStorage/continue.continue",
    ".cache/huggingface",
    ".cache/lm-studio",
    "AppData/Local/Temp/ollama",
];

fn read_hive(fs: &mut dyn FileSystem, path: &str) -> Option<hive::Hive> {
    let primary = fs.read_file(path).ok()?;
    let mut logs = Vec::new();
    for ext in [".LOG1", ".LOG2", ".LOG"] {
        if let Ok(l) = fs.read_file(&format!("{path}{ext}")) {
            logs.push(l);
        }
    }
    hive::Hive::with_logs(primary, logs).ok()
}

fn user_name_from_profile(path: &str) -> String {
    crate::model::basename(path)
}

pub fn collect(fs: &mut dyn FileSystem, ctx: &mut Ctx) {
    let p = ctx.progress.clone();
    let stage = |ctx: &Ctx, label: &str, began: std::time::Instant| {
        let ms = began.elapsed().as_millis();
        if ms >= 250 {
            if let Some(h) = &ctx.progress {
                h(&format!("    {label}: {:.1} s", ms as f64 / 1000.0));
            }
        }
    };
    let _ = p;
    macro_rules! run {
        ($on:expr, $label:expr, $call:expr) => {
            if $on {
                let t = std::time::Instant::now();
                $call;
                stage(ctx, $label, t);
            }
        };
    }
    run!(ctx.sources.registry, "registry", collect_registry(fs, ctx));
    run!(ctx.sources.amcache, "amcache", collect_amcache(fs, ctx));
    run!(ctx.sources.prefetch, "prefetch", collect_prefetch(fs, ctx));
    run!(ctx.sources.srum, "srum", collect_srum(fs, ctx));
    run!(ctx.sources.event_logs, "event logs", collect_evtx(fs, ctx));
    run!(ctx.sources.tasks, "scheduled tasks", collect_tasks(fs, ctx));
    run!(
        ctx.sources.users || ctx.sources.browser,
        "user profiles and browsers",
        collect_users(fs, ctx)
    );
    run!(ctx.sources.recycle, "recycle bin", collect_recycle(fs, ctx));
    run!(ctx.sources.filesystem, "file walk", collect_misc(fs, ctx));
}

fn collect_registry(fs: &mut dyn FileSystem, ctx: &mut Ctx) {
    let system = read_hive(fs, "/Windows/System32/config/SYSTEM");
    let software = read_hive(fs, "/Windows/System32/config/SOFTWARE");

    match (&system, &software) {
        (None, None) => {
            ctx.coverage("registry", "missing", "neither SYSTEM nor SOFTWARE could be read");
            return;
        }
        _ => {}
    }

    if let Some(h) = &system {
        if let Ok(raw) = fs.read_file("/Windows/System32/config/SYSTEM") {
            ctx.save_raw("Windows/System32/config/SYSTEM", &raw, "registry hive");
        }
        let note = if h.dirty {
            format!("hive was dirty; {} log pages replayed", h.recovered_entries)
        } else {
            "hive clean".to_string()
        };
        ctx.coverage("registry:SYSTEM", "collected", &note);
        let (shim, fmt) = shimcache::parse(h, &ctx.scope, "SYSTEM");
        if shim.is_empty() {
            ctx.coverage("shimcache", "empty", &format!("format {fmt}"));
        } else {
            ctx.coverage("shimcache", "collected", &format!("format {fmt}"));
        }
        ctx.push_execs(shim);
        let bam_rows = bam::parse(h, &ctx.scope, "SYSTEM");
        if bam_rows.is_empty() {
            ctx.coverage("bam", "empty", "no bam or dam entries found");
        } else {
            ctx.coverage("bam", "collected", &format!("{} entries", bam_rows.len()));
        }
        ctx.push_execs(bam_rows);
        ctx.push_execs(reg::services(h, &ctx.scope, "SYSTEM"));
        ctx.push_events(usb::parse_system(h, &ctx.scope, "SYSTEM"));
    } else {
        ctx.coverage("registry:SYSTEM", "missing", "SYSTEM hive not readable");
    }

    if let Some(h) = &software {
        if let Ok(raw) = fs.read_file("/Windows/System32/config/SOFTWARE") {
            ctx.save_raw("Windows/System32/config/SOFTWARE", &raw, "registry hive");
        }
        ctx.coverage("registry:SOFTWARE", "collected", "");
        ctx.push_execs(reg::autoruns(h, &ctx.scope, "", "SOFTWARE"));
        ctx.push_events(reg::installed_software(h, &ctx.scope, "SOFTWARE"));
        ctx.push_events(reg::network_profiles(h, &ctx.scope, "SOFTWARE"));
        ctx.push_events(usb::parse_software(h, &ctx.scope, "SOFTWARE"));
        ctx.push_execs(reg::compat_assistant(h, &ctx.scope, "", "SOFTWARE"));
    } else {
        ctx.coverage("registry:SOFTWARE", "missing", "SOFTWARE hive not readable");
    }

    let info = reg::system_info(system.as_ref(), software.as_ref());
    let detail = format!(
        "computer_name={}; product={}; build={}; registered_owner={}; timezone={}; bias_minutes={}; install_date={}; last_shutdown={}",
        info.computer_name,
        info.product_name,
        info.build,
        info.registered_owner,
        info.timezone_name,
        info.timezone_bias_minutes,
        info.install_date.map(crate::timeconv::fmt_ms_short).unwrap_or_default(),
        info.last_shutdown.map(crate::timeconv::fmt_ms_short).unwrap_or_default()
    );
    let _ = ctx.store.set_meta(&format!("{}:system_info", ctx.scope), &detail);
    ctx.push_event(TimelineEvent::new(&ctx.scope, "system_info", "registry", &info.computer_name).detail(&detail));
    if let Some(sd) = info.last_shutdown {
        ctx.push_event(
            TimelineEvent::new(&ctx.scope, "system_power", "registry:ShutdownTime", "last shutdown").at(sd),
        );
    }
}

fn collect_amcache(fs: &mut dyn FileSystem, ctx: &mut Ctx) {
    let path = "/Windows/appcompat/Programs/Amcache.hve";
    match read_hive(fs, path) {
        Some(h) => {
            if let Ok(raw) = fs.read_file(path) {
                ctx.save_raw("Windows/appcompat/Programs/Amcache.hve", &raw, "amcache hive");
            }
            let res = amcache::parse(&h, &ctx.scope, "Amcache.hve");
            ctx.coverage(
                "amcache",
                if res.entry_count == 0 { "empty" } else { "collected" },
                &format!(
                    "{} entries; amcache records when a binary was first seen on disk, not that it ran",
                    res.entry_count
                ),
            );
            ctx.push_execs(res.execs);
            ctx.push_events(res.events);
        }
        None => ctx.coverage("amcache", "missing", "Amcache.hve not readable"),
    }
}

fn collect_prefetch(fs: &mut dyn FileSystem, ctx: &mut Ctx) {
    let dir = "/Windows/Prefetch";
    let entries = match fs.list_dir(dir) {
        Ok(e) => e,
        Err(_) => {
            ctx.coverage(
                "prefetch",
                "missing",
                "the prefetch directory could not be listed; prefetching may be disabled",
            );
            return;
        }
    };
    let pf: Vec<_> = entries
        .into_iter()
        .filter(|e| !e.is_dir && e.name.to_lowercase().ends_with(".pf"))
        .collect();
    if pf.is_empty() {
        ctx.coverage(
            "prefetch",
            "empty",
            "the prefetch directory exists but holds no .pf files; prefetching is disabled or the directory was cleared",
        );
        return;
    }
    let mut parsed = 0usize;
    let mut failed = 0usize;
    let mut loaded: Vec<(String, Vec<u8>)> = Vec::new();
    for e in &pf {
        let path = format!("{dir}/{}", e.name);
        let data = match fs.read_file_limited(&path, 32 << 20) {
            Ok(d) => d,
            Err(_) => {
                failed += 1;
                continue;
            }
        };
        ctx.save_raw(&format!("Windows/Prefetch/{}", e.name), &data, "prefetch file");
        loaded.push((e.name.clone(), data));
    }
    let decoded: Vec<(String, std::result::Result<prefetch::Prefetch, String>)> = {
        use rayon::prelude::*;
        loaded
            .into_par_iter()
            .map(|(name, data)| {
                let r = prefetch::parse(&data).map_err(|e| e.to_string());
                (name, r)
            })
            .collect()
    };
    for (name, result) in decoded {
        let e = DirEntry {
            name,
            is_dir: false,
            size: 0,
        };
        match result.map_err(anyhow::Error::msg) {
            Ok(p) => {
                parsed += 1;
                let image = prefetch::resolve_image_path(&p);
                let detail_files = p
                    .referenced_files
                    .iter()
                    .filter(|f| {
                        let l = f.to_lowercase();
                        l.ends_with(".exe") || l.ends_with(".gguf") || l.ends_with(".safetensors")
                    })
                    .take(40)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ");
                for (i, t) in p.run_times.iter().enumerate() {
                    let mut r = ExecRecord::new(
                        &ctx.scope,
                        "prefetch",
                        if image.is_empty() { &p.executable } else { &image },
                        EvidenceKind::RunTimes,
                    )
                    .with_source_file(&e.name)
                    .with_detail(&format!(
                        "run_time_index={i}; version={}; referenced_files={}; volumes={}; notable_references={}",
                        p.version,
                        p.referenced_files.len(),
                        p.volumes
                            .iter()
                            .map(|v| format!("{} serial {:08x}", v.device_path, v.serial))
                            .collect::<Vec<_>>()
                            .join(" | "),
                        detail_files
                    ));
                    r.start = Some(*t);
                    r.run_count = Some(p.run_count as i64);
                    ctx.push_exec(r);
                }
                if p.run_times.is_empty() {
                    let mut r = ExecRecord::new(
                        &ctx.scope,
                        "prefetch",
                        if image.is_empty() { &p.executable } else { &image },
                        EvidenceKind::ExistenceOnly,
                    )
                    .with_source_file(&e.name)
                    .with_detail("prefetch entry without a usable run time");
                    r.run_count = Some(p.run_count as i64);
                    ctx.push_exec(r);
                }
                for f in &p.referenced_files {
                    let hits = ctx.sigs.match_path(f, None);
                    if let Some(h) = hits.first() {
                        ctx.push_event(
                            TimelineEvent::new(
                                &ctx.scope,
                                "signature_reference",
                                "prefetch:referenced_file",
                                f,
                            )
                            .detail(&format!(
                                "matched={}; category={}; loaded_by={}",
                                h.label,
                                h.category.as_str(),
                                p.executable
                            )),
                        );
                    }
                }
            }
            Err(err) => {
                failed += 1;
                ctx.error("prefetch", &e.name, &err.to_string());
            }
        }
    }
    ctx.coverage(
        "prefetch",
        "collected",
        &format!("{parsed} parsed, {failed} failed, {} files present", pf.len()),
    );
}

fn collect_srum(fs: &mut dyn FileSystem, ctx: &mut Ctx) {
    let path = "/Windows/System32/sru/SRUDB.dat";
    let data = match fs.read_file_limited(path, 2 << 30) {
        Ok(d) => d,
        Err(_) => {
            ctx.coverage("srum", "missing", "SRUDB.dat not readable");
            return;
        }
    };
    ctx.save_raw("Windows/System32/sru/SRUDB.dat", &data, "srum database");
    match ese::EseDb::open(data) {
        Ok(db) => {
            let res = srum::parse(&db, &ctx.scope, "SRUDB.dat");
            ctx.coverage(
                "srum",
                if res.execs.is_empty() { "empty" } else { "collected" },
                &format!(
                    "tables={}; id map entries={}; srum rows are hourly summaries, so presence is to the hour not the second",
                    res.tables_seen.join(","),
                    res.id_map_size
                ),
            );
            ctx.push_execs(res.execs);
            ctx.push_events(res.events);
        }
        Err(e) => {
            ctx.coverage("srum", "parse_failed", &e.to_string());
            ctx.error("srum", path, &e.to_string());
        }
    }
}

fn collect_evtx(fs: &mut dyn FileSystem, ctx: &mut Ctx) {
    let dir = "/Windows/System32/winevt/Logs";
    let entries = match fs.list_dir(dir) {
        Ok(e) => e,
        Err(_) => {
            ctx.coverage("event_logs", "missing", "the event log directory could not be listed");
            return;
        }
    };
    let mut all_execs = Vec::new();
    let mut handled = 0usize;
    let mut loaded: Vec<(String, Vec<u8>)> = Vec::new();
    for e in entries {
        if e.is_dir || !e.name.to_lowercase().ends_with(".evtx") {
            continue;
        }
        let wanted = EVTX_WANTED.iter().any(|w| w.eq_ignore_ascii_case(&e.name))
            || (ctx.deep && e.size > 0);
        if !wanted {
            continue;
        }
        let path = format!("{dir}/{}", e.name);
        let data = match fs.read_file_limited(&path, 1 << 30) {
            Ok(d) => d,
            Err(err) => {
                ctx.error("event_logs", &e.name, &err.to_string());
                continue;
            }
        };
        ctx.save_raw(&format!("Windows/System32/winevt/Logs/{}", e.name), &data, "event log");
        loaded.push((e.name.clone(), data));
    }

    let scope = ctx.scope.clone();
    let window = ctx.window;
    let parsed: Vec<(String, Result<evtxp::EvtxResult, String>)> = {
        use rayon::prelude::*;
        loaded
            .into_par_iter()
            .map(|(name, data)| {
                let r = evtxp::parse_bytes(data, &scope, &name, window)
                    .map_err(|e| e.to_string());
                (name, r)
            })
            .collect()
    };

    for (name, result) in parsed {
        let e = DirEntry {
            name: name.clone(),
            is_dir: false,
            size: 0,
        };
        match result.map_err(anyhow::Error::msg) {
            Ok(res) => {
                handled += 1;
                let truncated = match (res.first_ts, ctx.window.0) {
                    (Some(first), Some(ws)) => first > ws,
                    _ => false,
                };
                ctx.coverage(
                    &format!("event_log:{}", e.name),
                    if res.record_count == 0 {
                        "empty"
                    } else if truncated {
                        "truncated"
                    } else {
                        "collected"
                    },
                    &format!(
                        "records={}; parsed={}; outside the window and lead in={}; recovered={}; first={}; last={}",
                        res.record_count,
                        res.record_count.saturating_sub(res.skipped),
                        res.skipped,
                        res.recovered,
                        res.first_ts.map(crate::timeconv::fmt_ms_short).unwrap_or_default(),
                        res.last_ts.map(crate::timeconv::fmt_ms_short).unwrap_or_default()
                    ),
                );
                all_execs.extend(res.execs);
                ctx.push_events(res.events);
            }
            Err(err) => {
                ctx.coverage(&format!("event_log:{}", e.name), "parse_failed", &err.to_string());
            }
        }
    }
    if handled == 0 {
        ctx.coverage("event_logs", "empty", "no expected event log files were present");
    }
    let paired = evtxp::pair_intervals(all_execs);
    ctx.push_execs(paired);
}

fn collect_tasks(fs: &mut dyn FileSystem, ctx: &mut Ctx) {
    let dir = "/Windows/System32/Tasks";
    let mut found = Vec::new();
    fs.walk(dir, 6, &mut found);
    let mut count = 0usize;
    for (path, entry) in found {
        if entry.is_dir {
            continue;
        }
        let data = match fs.read_file_limited(&path, 1 << 20) {
            Ok(d) => d,
            Err(_) => continue,
        };
        let text = if data.len() > 2 && data[0] == 0xFF && data[1] == 0xFE {
            let u: Vec<u16> = data[2..]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&u)
        } else {
            String::from_utf8_lossy(&data).to_string()
        };
        if !text.contains("<Task") {
            continue;
        }
        count += 1;
        let (execs, events) = tasks::parse_task_xml(&text, &path, &ctx.scope, "tasks_xml");
        ctx.push_execs(execs);
        ctx.push_events(events);
    }
    ctx.coverage(
        "scheduled_tasks",
        if count == 0 { "empty" } else { "collected" },
        &format!("{count} task definitions"),
    );
}

fn collect_users(fs: &mut dyn FileSystem, ctx: &mut Ctx) {
    let mut profiles: Vec<String> = Vec::new();
    if let Ok(entries) = fs.list_dir("/Users") {
        for e in entries {
            if e.is_dir && !matches!(e.name.as_str(), "Public" | "Default" | "Default User" | "All Users") {
                profiles.push(format!("/Users/{}", e.name));
            }
        }
    }
    if profiles.is_empty() {
        if let Ok(entries) = fs.list_dir("/Documents and Settings") {
            for e in entries {
                if e.is_dir {
                    profiles.push(format!("/Documents and Settings/{}", e.name));
                }
            }
        }
    }
    ctx.coverage("user_profiles", "collected", &format!("{} profiles", profiles.len()));

    for profile in profiles {
        let user = user_name_from_profile(&profile);
        collect_user_hives(fs, ctx, &profile, &user);
        collect_user_browsers(fs, ctx, &profile, &user);
        collect_user_shortcuts(fs, ctx, &profile, &user);
        collect_user_ai_paths(fs, ctx, &profile, &user);
    }
}

fn collect_user_hives(fs: &mut dyn FileSystem, ctx: &mut Ctx, profile: &str, user: &str) {
    if let Some(h) = read_hive(fs, &format!("{profile}/NTUSER.DAT")) {
        if let Ok(raw) = fs.read_file(&format!("{profile}/NTUSER.DAT")) {
            ctx.save_raw(&format!("{profile}/NTUSER.DAT"), &raw, "user registry hive");
        }
        ctx.push_execs(reg::user_assist(&h, &ctx.scope, user, "NTUSER.DAT"));
        ctx.push_execs(reg::autoruns(&h, &ctx.scope, user, "NTUSER.DAT"));
        ctx.push_execs(reg::compat_assistant(&h, &ctx.scope, user, "NTUSER.DAT"));
        ctx.push_events(reg::search_terms(&h, &ctx.scope, user, "NTUSER.DAT"));
        ctx.push_events(reg::recent_docs(&h, &ctx.scope, user, "NTUSER.DAT"));
        ctx.push_events(reg::rdp_clients(&h, &ctx.scope, user, "NTUSER.DAT"));
        ctx.push_events(usb::parse_ntuser(&h, &ctx.scope, user, "NTUSER.DAT"));
        ctx.coverage(&format!("ntuser:{user}"), "collected", "");
    } else {
        ctx.coverage(&format!("ntuser:{user}"), "missing", "NTUSER.DAT not readable");
    }
    let usrclass = format!("{profile}/AppData/Local/Microsoft/Windows/UsrClass.dat");
    if let Some(h) = read_hive(fs, &usrclass) {
        ctx.push_execs(reg::mui_cache(&h, &ctx.scope, user, "UsrClass.dat"));
    }
}

fn chromium_profile_dirs(fs: &mut dyn FileSystem, root: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if fs.stat(&format!("{root}/History")).is_ok() {
        out.push((root.to_string(), "default".to_string()));
    }
    if let Ok(entries) = fs.list_dir(root) {
        for e in entries {
            if !e.is_dir {
                continue;
            }
            let dir = format!("{root}/{}", e.name);
            if fs.stat(&format!("{dir}/History")).is_ok() {
                out.push((dir, e.name.clone()));
            }
        }
    }
    out
}

fn gecko_profile_dirs(fs: &mut dyn FileSystem, root: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if fs.stat(&format!("{root}/places.sqlite")).is_ok() {
        out.push((root.to_string(), "default".to_string()));
    }
    if let Ok(entries) = fs.list_dir(root) {
        for e in entries {
            if !e.is_dir {
                continue;
            }
            let dir = format!("{root}/{}", e.name);
            if fs.stat(&format!("{dir}/places.sqlite")).is_ok() {
                out.push((dir, e.name.clone()));
            }
        }
    }
    out
}

fn collect_user_browsers(fs: &mut dyn FileSystem, ctx: &mut Ctx, profile: &str, user: &str) {
    if !ctx.sources.browser {
        return;
    }
    let mut found = 0usize;
    let mut skipped = 0usize;

    for (rel, browser) in CHROMIUM_PROFILE_ROOTS {
        let root = format!("{profile}/{rel}");
        let profiles = chromium_profile_dirs(fs, &root);
        if profiles.is_empty() {
            skipped += 1;
            continue;
        }
        for (base, pd) in profiles {
            found += 1;
            let label = format!("{browser}:{pd}");
            collect_chromium_profile(fs, ctx, &base, user, &label);
        }
    }

    for (rel, browser) in GECKO_PROFILE_ROOTS {
        let root = format!("{profile}/{rel}");
        let profiles = gecko_profile_dirs(fs, &root);
        if profiles.is_empty() {
            skipped += 1;
            continue;
        }
        for (base, pd) in profiles {
            found += 1;
            let label = format!("{browser}:{pd}");
            collect_gecko_profile(fs, ctx, &base, user, &label);
        }
    }

    ctx.coverage(
        &format!("browsers:{user}"),
        if found == 0 { "missing" } else { "collected" },
        &format!(
            "{found} browser profiles read, {skipped} known install paths absent on this workstation"
        ),
    );
}

fn collect_chromium_profile(
    fs: &mut dyn FileSystem,
    ctx: &mut Ctx,
    base: &str,
    user: &str,
    label: &str,
) {
    let hist = format!("{base}/History");
    let data = match fs.read_file_limited(&hist, 1 << 30) {
        Ok(d) => d,
        Err(e) => {
            ctx.coverage(
                &format!("browser:{user}:{label}"),
                "parse_failed",
                &format!("the history database could not be read: {e}"),
            );
            return;
        }
    };
    ctx.save_raw(&hist, &data, "browser history");
    for side in ["-journal", "-wal", "-shm"] {
        if let Ok(d) = fs.read_file_limited(&format!("{hist}{side}"), 1 << 28) {
            ctx.save_raw(&format!("{hist}{side}"), &d, "browser history sidecar");
        }
    }
    let rel_stored = format!(
        "{}/{}",
        super::Ctx::sanitize(&ctx.scope),
        super::Ctx::sanitize(&hist)
    );
    let disk = ctx.out_dir.join("artifacts").join(&rel_stored);
    match browser::chromium_history(&disk, label) {
        Ok(visits) => {
            let count = visits.len();
            emit_visits(ctx, visits, user, label);
            let modified = fs.stat(&hist).ok().and_then(|s| s.modified);
            if count == 0 {
                if let Some(a) = crate::ai::anti::history_wipe_alerts(
                    &ctx.scope,
                    &format!("{user} {label}"),
                    0,
                    modified,
                    ctx.window,
                ) {
                    let _ = ctx.store.put_alert(&a);
                }
            }
            ctx.coverage(
                &format!("browser:{user}:{label}"),
                if count == 0 { "empty" } else { "collected" },
                &format!("{count} visits"),
            );
        }
        Err(e) => {
            ctx.coverage(&format!("browser:{user}:{label}"), "parse_failed", &e.to_string());
        }
    }
    if let Ok(evs) = browser::chromium_downloads(&disk, label, &ctx.scope) {
        ctx.push_events(evs);
    }
    if let Ok(evs) = browser::chromium_search_terms(&disk, label, &ctx.scope) {
        ctx.push_events(evs);
    }
    for extra in ["Web Data", "Shortcuts", "Top Sites", "Favicons", "Network Action Predictor"] {
        if let Ok(d) = fs.read_file_limited(&format!("{base}/{extra}"), 1 << 28) {
            ctx.save_raw(&format!("{base}/{extra}"), &d, "browser database");
        }
    }
    for prefs_name in ["Preferences", "Secure Preferences"] {
        if let Ok(prefs) = fs.read_file_limited(&format!("{base}/{prefs_name}"), 64 << 20) {
            ctx.save_raw(&format!("{base}/{prefs_name}"), &prefs, "browser preferences");
            let text = String::from_utf8_lossy(&prefs).to_string();
            for (id, name) in browser::extension_names(&text) {
                if let Some(h) = ctx.sigs.match_extension_id(&id, &name) {
                    ctx.push_event(
                        TimelineEvent::new(&ctx.scope, "browser_extension", label, &format!("{name} ({id})"))
                            .user(user)
                            .detail(&format!("matched={}; weight={}", h.label, h.weight)),
                    );
                } else {
                    ctx.push_event(
                        TimelineEvent::new(&ctx.scope, "browser_extension_inventory", label, &format!("{name} ({id})"))
                            .user(user),
                    );
                }
            }
        }
    }
    if let Ok(entries) = fs.list_dir(&format!("{base}/Extensions")) {
        for e in entries {
            if !e.is_dir {
                continue;
            }
            if let Some(h) = ctx.sigs.match_extension_id(&e.name, "") {
                ctx.push_event(
                    TimelineEvent::new(&ctx.scope, "browser_extension", label, &e.name)
                        .user(user)
                        .detail(&format!("matched={}; unpacked extension directory", h.label)),
                );
            }
        }
    }
    scan_session_urls(fs, ctx, base, user, label);
}

fn collect_gecko_profile(
    fs: &mut dyn FileSystem,
    ctx: &mut Ctx,
    base: &str,
    user: &str,
    label: &str,
) {
    let places = format!("{base}/places.sqlite");
    let data = match fs.read_file_limited(&places, 1 << 30) {
        Ok(d) => d,
        Err(e) => {
            ctx.coverage(
                &format!("browser:{user}:{label}"),
                "parse_failed",
                &format!("places.sqlite could not be read: {e}"),
            );
            return;
        }
    };
    ctx.save_raw(&places, &data, "firefox history");
    for side in ["-wal", "-shm"] {
        if let Ok(d) = fs.read_file_limited(&format!("{places}{side}"), 1 << 28) {
            ctx.save_raw(&format!("{places}{side}"), &d, "firefox history sidecar");
        }
    }
    let rel_stored = format!(
        "{}/{}",
        super::Ctx::sanitize(&ctx.scope),
        super::Ctx::sanitize(&places)
    );
    let disk = ctx.out_dir.join("artifacts").join(&rel_stored);
    match browser::firefox_places(&disk, label) {
        Ok(visits) => {
            let count = visits.len();
            emit_visits(ctx, visits, user, label);
            let modified = fs.stat(&places).ok().and_then(|s| s.modified);
            if count == 0 {
                if let Some(a) = crate::ai::anti::history_wipe_alerts(
                    &ctx.scope,
                    &format!("{user} {label}"),
                    0,
                    modified,
                    ctx.window,
                ) {
                    let _ = ctx.store.put_alert(&a);
                }
            }
            ctx.coverage(
                &format!("browser:{user}:{label}"),
                if count == 0 { "empty" } else { "collected" },
                &format!("{count} visits"),
            );
        }
        Err(e) => {
            ctx.coverage(&format!("browser:{user}:{label}"), "parse_failed", &e.to_string());
        }
    }
    if let Ok(evs) = browser::firefox_downloads(&disk, label, &ctx.scope) {
        ctx.push_events(evs);
    }
    for rel in [
        "sessionstore-backups/recovery.jsonlz4",
        "sessionstore-backups/recovery.baklz4",
        "sessionstore-backups/previous.jsonlz4",
        "sessionstore.jsonlz4",
    ] {
        if let Ok(d) = fs.read_file_limited(&format!("{base}/{rel}"), 64 << 20) {
            ctx.save_raw(&format!("{base}/{rel}"), &d, "firefox session store");
            let decoded = browser::decompress_mozlz4(&d).unwrap_or(d);
            for url in browser::scan_urls(&decoded) {
                emit_url_event(ctx, &url, user, &format!("{label}:session"), None);
            }
        }
    }
    for extra in ["formhistory.sqlite", "cookies.sqlite", "extensions.json", "addons.json"] {
        if let Ok(d) = fs.read_file_limited(&format!("{base}/{extra}"), 1 << 28) {
            ctx.save_raw(&format!("{base}/{extra}"), &d, "firefox profile data");
            if extra == "extensions.json" {
                let text = String::from_utf8_lossy(&d).to_string();
                for name in gecko_addon_names(&text) {
                    if let Some(h) = ctx.sigs.match_extension_id(&name, &name) {
                        ctx.push_event(
                            TimelineEvent::new(&ctx.scope, "browser_extension", label, &name)
                                .user(user)
                                .detail(&format!("matched={}", h.label)),
                        );
                    } else {
                        ctx.push_event(
                            TimelineEvent::new(&ctx.scope, "browser_extension_inventory", label, &name)
                                .user(user),
                        );
                    }
                }
            }
        }
    }
}

fn gecko_addon_names(json: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(json) {
        if let Some(addons) = v.get("addons").and_then(|a| a.as_array()) {
            for a in addons {
                let id = a.get("id").and_then(|x| x.as_str()).unwrap_or("");
                let name = a
                    .pointer("/defaultLocale/name")
                    .and_then(|x| x.as_str())
                    .unwrap_or("");
                if !id.is_empty() || !name.is_empty() {
                    out.push(format!("{name} ({id})").trim().to_string());
                }
            }
        }
    }
    out
}

fn scan_session_urls(fs: &mut dyn FileSystem, ctx: &mut Ctx, base: &str, user: &str, label: &str) {
    let dirs = [
        format!("{base}/Sessions"),
        format!("{base}/Local Storage/leveldb"),
        format!("{base}/Session Storage"),
        format!("{base}/IndexedDB"),
    ];
    for dir in dirs {
        let entries = match fs.list_dir(&dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for e in entries.into_iter().take(400) {
            if e.is_dir || e.size > (64 << 20) {
                continue;
            }
            let p = format!("{dir}/{}", e.name);
            if let Ok(d) = fs.read_file_limited(&p, 64 << 20) {
                for url in browser::scan_urls(&d).into_iter().take(5000) {
                    emit_url_event(ctx, &url, user, &format!("{label}:{}", crate::model::basename(&dir)), None);
                }
            }
        }
    }
}

fn emit_visits(ctx: &mut Ctx, visits: Vec<browser::Visit>, user: &str, label: &str) {
    for v in visits {
        emit_url_event(ctx, &v.url, user, label, v.ts);
        let _ = (&v.title, v.visit_count, &v.transition);
    }
}

fn emit_url_event(ctx: &mut Ctx, url: &str, user: &str, label: &str, ts: Option<i64>) {
    let hit = ctx.sigs.match_url(url);
    let category = if hit.is_some() { "ai_site_visit" } else { "web_visit" };
    let mut ev = TimelineEvent::new(&ctx.scope, category, &format!("browser:{label}"), url).user(user);
    if let Some(h) = &hit {
        ev = ev.detail(&format!("matched={}; pattern={}", h.label, h.pattern));
    }
    ev.ts = ts;
    ctx.push_event(ev);
}

fn collect_user_shortcuts(fs: &mut dyn FileSystem, ctx: &mut Ctx, profile: &str, user: &str) {
    let recent = format!("{profile}/AppData/Roaming/Microsoft/Windows/Recent");
    if let Ok(entries) = fs.list_dir(&recent) {
        for e in entries.into_iter().take(4000) {
            if e.is_dir || !e.name.to_lowercase().ends_with(".lnk") {
                continue;
            }
            if let Ok(d) = fs.read_file_limited(&format!("{recent}/{}", e.name), 4 << 20) {
                if let Some(l) = lnkjl::parse(&d) {
                    ctx.push_event(lnkjl::to_event(&l, &ctx.scope, "lnk", &e.name, user));
                }
            }
        }
    }
    for sub in ["AutomaticDestinations", "CustomDestinations"] {
        let dir = format!("{recent}/{sub}");
        if let Ok(entries) = fs.list_dir(&dir) {
            for e in entries.into_iter().take(2000) {
                if e.is_dir {
                    continue;
                }
                if let Ok(d) = fs.read_file_limited(&format!("{dir}/{}", e.name), 32 << 20) {
                    for l in lnkjl::scan_embedded(&d) {
                        ctx.push_event(lnkjl::to_event(
                            &l,
                            &ctx.scope,
                            &format!("jumplist:{sub}"),
                            &e.name,
                            user,
                        ));
                    }
                }
            }
        }
    }
}

fn collect_user_ai_paths(fs: &mut dyn FileSystem, ctx: &mut Ctx, profile: &str, user: &str) {
    for rel in AI_USER_PATHS {
        let p = format!("{profile}/{rel}");
        if let Ok(st) = fs.stat(&p) {
            let hits = ctx.sigs.match_path(&p, Some(st.size));
            let label = hits
                .first()
                .map(|h| h.label.clone())
                .unwrap_or_else(|| "ai tooling path".to_string());
            let mut ev = TimelineEvent::new(&ctx.scope, "ai_artifact", "filesystem", &p)
                .user(user)
                .detail(&format!(
                    "matched={label}; is_dir={}; size={}; created={}; modified={}",
                    st.is_dir,
                    st.size,
                    st.created.map(crate::timeconv::fmt_ms_short).unwrap_or_default(),
                    st.modified.map(crate::timeconv::fmt_ms_short).unwrap_or_default()
                ));
            ev.ts = st.modified.or(st.created);
            ctx.push_event(ev);
        }
    }
    let scan_roots = [
        format!("{profile}/Downloads"),
        format!("{profile}/Desktop"),
        format!("{profile}/Documents"),
        format!("{profile}/AppData/Local/Temp"),
        format!("{profile}/.ollama/models"),
        format!("{profile}/.cache/lm-studio/models"),
    ];
    for root in scan_roots {
        let mut found = Vec::new();
        fs.walk(&root, if ctx.deep { 5 } else { 3 }, &mut found);
        for (path, entry) in found.into_iter().take(20000) {
            if entry.is_dir {
                continue;
            }
            let st = fs.stat(&path).ok();
            let size = if entry.size > 0 {
                entry.size
            } else {
                st.as_ref().map(|s| s.size).unwrap_or(0)
            };
            let hits = ctx.sigs.match_path(&path, Some(size));
            if hits.is_empty() {
                continue;
            }
            let mut ev = TimelineEvent::new(&ctx.scope, "ai_artifact", "filesystem", &path)
                .user(user)
                .detail(&format!(
                    "matched={}; category={}; size={}",
                    hits[0].label,
                    hits[0].category.as_str(),
                    size
                ));
            ev.ts = st.as_ref().and_then(|s| s.created.or(s.modified));
            ctx.push_event(ev);
        }
    }
}

fn collect_recycle(fs: &mut dyn FileSystem, ctx: &mut Ctx) {
    let entries = match fs.list_dir("/$Recycle.Bin") {
        Ok(e) => e,
        Err(_) => {
            ctx.coverage("recycle_bin", "missing", "the recycle bin could not be listed");
            return;
        }
    };
    let mut count = 0usize;
    for sid_dir in entries {
        if !sid_dir.is_dir {
            continue;
        }
        let dir = format!("/$Recycle.Bin/{}", sid_dir.name);
        if let Ok(files) = fs.list_dir(&dir) {
            for f in files {
                if !f.name.starts_with("$I") {
                    continue;
                }
                if let Ok(d) = fs.read_file_limited(&format!("{dir}/{}", f.name), 1 << 20) {
                    if let Some(ev) = recycle::parse_i_file(&d, &ctx.scope, &f.name, &sid_dir.name) {
                        count += 1;
                        ctx.push_event(ev);
                    }
                }
            }
        }
    }
    ctx.coverage(
        "recycle_bin",
        if count == 0 { "empty" } else { "collected" },
        &format!("{count} deleted item records"),
    );
}

fn collect_misc(fs: &mut dyn FileSystem, ctx: &mut Ctx) {
    if let Ok(d) = fs.read_file_limited("/Windows/System32/drivers/etc/hosts", 1 << 20) {
        ctx.save_raw("Windows/System32/drivers/etc/hosts", &d, "hosts file");
        let text = String::from_utf8_lossy(&d).to_string();
        for line in text.lines() {
            let l = line.trim();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            ctx.push_event(TimelineEvent::new(&ctx.scope, "hosts_entry", "hosts", l));
        }
    }
    if let Ok(d) = fs.read_file_limited("/Windows/INF/setupapi.dev.log", 64 << 20) {
        ctx.save_raw("Windows/INF/setupapi.dev.log", &d, "device setup log");
        let text = String::from_utf8_lossy(&d).to_string();
        for (i, line) in text.lines().enumerate() {
            if line.contains("USBSTOR") || line.contains("Device Install") || line.contains("USB\\VID") {
                ctx.push_event(
                    TimelineEvent::new(&ctx.scope, "device_install", "setupapi.dev.log", line.trim())
                        .detail(&format!("line={i}")),
                );
            }
        }
    }
    for dir in [
        "/Program Files",
        "/Program Files (x86)",
        "/ProgramData",
    ] {
        if let Ok(entries) = fs.list_dir(dir) {
            for e in entries {
                let p = format!("{dir}/{}", e.name);
                let hits = ctx.sigs.match_path(&p, None);
                let name_hits = ctx.sigs.match_image(&p, None);
                if hits.is_empty() && name_hits.is_empty() {
                    continue;
                }
                let label = hits
                    .first()
                    .map(|h| h.label.clone())
                    .or_else(|| name_hits.first().map(|h| h.label.clone()))
                    .unwrap_or_default();
                ctx.push_event(
                    TimelineEvent::new(&ctx.scope, "installed_path", "filesystem", &p)
                        .detail(&format!("matched={label}")),
                );
            }
        }
    }
    let wsl_root = "/Users";
    let mut found = Vec::new();
    fs.walk(wsl_root, 7, &mut found);
    for (path, entry) in found.into_iter().take(40000) {
        if entry.is_dir {
            continue;
        }
        let lower = entry.name.to_lowercase();
        if lower == "ext4.vhdx" || simple_match(&lower, "*.vhdx") {
            ctx.push_event(
                TimelineEvent::new(&ctx.scope, "vm_disk", "filesystem", &path)
                    .detail(&format!("size={}; likely a Windows Subsystem for Linux or Hyper-V disk", entry.size)),
            );
        }
    }
}
