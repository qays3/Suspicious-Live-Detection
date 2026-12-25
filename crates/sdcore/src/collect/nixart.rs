use super::Ctx;
use crate::fsread::FileSystem;
use crate::model::{EvidenceKind, ExecRecord, TimelineEvent};
use crate::nix::{auditd, containers, cron, journal, logs, pacct, pkg, shellhist, utmp};
use crate::win::browser;

const SHELL_HISTORIES: &[(&str, &str)] = &[
    (".bash_history", "bash"),
    (".zsh_history", "zsh"),
    (".sh_history", "sh"),
    (".ksh_history", "ksh"),
    (".local/share/fish/fish_history", "fish"),
    (".python_history", "python"),
    (".node_repl_history", "node"),
    (".psql_history", "psql"),
    (".mysql_history", "mysql"),
    (".lesshst", "less"),
    (".viminfo", "vim"),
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
    ".config/github-copilot",
    ".config/Code/User/globalStorage/github.copilot",
    ".config/Code/User/globalStorage/saoudrizwan.claude-dev",
    ".config/Code/User/globalStorage/continue.continue",
    ".cache/huggingface",
    ".cache/lm-studio",
    ".local/share/lm-studio",
    ".config/lmstudio",
    ".config/Ollama",
    ".local/bin/ollama",
    ".aws/amazonq",
];

const AUDIT_FILES: &[&str] = &[
    "/var/log/audit/audit.log",
    "/var/log/audit/audit.log.1",
    "/var/log/audit/audit.log.2",
    "/var/log/audit/audit.log.3",
    "/var/log/audit/audit.log.4",
];

const PACCT_FILES: &[&str] = &[
    "/var/log/account/pacct",
    "/var/log/account/pacct.0",
    "/var/log/pacct",
    "/var/account/pacct",
    "/var/log/acct",
];

const AUTH_FILES: &[&str] = &[
    "/var/log/auth.log",
    "/var/log/auth.log.1",
    "/var/log/secure",
    "/var/log/secure.1",
];

const SYSLOG_FILES: &[&str] = &[
    "/var/log/syslog",
    "/var/log/syslog.1",
    "/var/log/messages",
    "/var/log/messages.1",
    "/var/log/kern.log",
];

pub fn collect(fs: &mut dyn FileSystem, ctx: &mut Ctx) {
    let stage = |ctx: &Ctx, label: &str, began: std::time::Instant| {
        let ms = began.elapsed().as_millis();
        if ms >= 250 {
            if let Some(h) = &ctx.progress {
                h(&format!("    {label}: {:.1} s", ms as f64 / 1000.0));
            }
        }
    };
    macro_rules! run {
        ($on:expr, $label:expr, $call:expr) => {
            if $on {
                let t = std::time::Instant::now();
                $call;
                stage(ctx, $label, t);
            }
        };
    }
    collect_os_info(fs, ctx);
    run!(ctx.sources.event_logs, "audit log", collect_auditd(fs, ctx));
    run!(ctx.sources.event_logs, "process accounting", collect_pacct(fs, ctx));
    run!(ctx.sources.event_logs, "journal", collect_journal(fs, ctx));
    run!(ctx.sources.event_logs, "login records", collect_utmp(fs, ctx));
    run!(ctx.sources.event_logs, "text logs", collect_logs(fs, ctx));
    run!(ctx.sources.registry, "packages", collect_packages(fs, ctx));
    run!(ctx.sources.tasks, "cron", collect_cron(fs, ctx));
    run!(ctx.sources.tasks, "systemd units", collect_systemd(fs, ctx));
    run!(ctx.sources.filesystem, "containers", collect_containers(fs, ctx));
    run!(
        ctx.sources.users || ctx.sources.browser,
        "user profiles and browsers",
        collect_users(fs, ctx)
    );
    run!(ctx.sources.filesystem, "file walk", collect_misc(fs, ctx));
}

fn collect_os_info(fs: &mut dyn FileSystem, ctx: &mut Ctx) {
    let mut detail = Vec::new();
    for p in ["/etc/os-release", "/etc/hostname", "/etc/machine-id", "/etc/timezone"] {
        if let Ok(d) = fs.read_file_limited(p, 1 << 16) {
            ctx.save_raw(p, &d, "system identity");
            detail.push(format!("{p}={}", String::from_utf8_lossy(&d).trim().replace('\n', " ")));
        }
    }
    let text = detail.join("; ");
    let _ = ctx.store.set_meta(&format!("{}:system_info", ctx.scope), &text);
    ctx.push_event(TimelineEvent::new(&ctx.scope, "system_info", "etc", "linux host").detail(&text));
}

fn collect_auditd(fs: &mut dyn FileSystem, ctx: &mut Ctx) {
    let mut total_lines = 0usize;
    let mut files = 0usize;
    for p in AUDIT_FILES {
        let d = match fs.read_file_limited(p, 1 << 30) {
            Ok(d) => d,
            Err(_) => continue,
        };
        files += 1;
        ctx.save_raw(p, &d, "audit log");
        let text = String::from_utf8_lossy(&d).to_string();
        let (execs, events, lines) = auditd::parse(&text, &ctx.scope, p);
        total_lines += lines;
        ctx.push_execs(execs);
        ctx.push_events(events);
    }
    if files == 0 {
        ctx.coverage(
            "auditd",
            "missing",
            "no audit log was present, so there is no authoritative record of process execution on this host",
        );
    } else if total_lines == 0 {
        ctx.coverage("auditd", "empty", "audit log files exist but hold no records");
    } else {
        ctx.coverage("auditd", "collected", &format!("{files} files, {total_lines} audit lines"));
    }
    if let Ok(d) = fs.read_file_limited("/etc/audit/audit.rules", 1 << 20) {
        let text = String::from_utf8_lossy(&d).to_string();
        let has_exec = text.contains("execve");
        ctx.coverage(
            "auditd:rules",
            if has_exec { "collected" } else { "disabled" },
            if has_exec {
                "an execve rule is configured"
            } else {
                "no execve rule is configured, so process execution was not being recorded"
            },
        );
    }
}

fn collect_pacct(fs: &mut dyn FileSystem, ctx: &mut Ctx) {
    let mut records = 0usize;
    let mut files = 0usize;
    for p in PACCT_FILES {
        let d = match fs.read_file_limited(p, 1 << 30) {
            Ok(d) => d,
            Err(_) => continue,
        };
        files += 1;
        ctx.save_raw(p, &d, "process accounting");
        let res = pacct::parse(&d, &ctx.scope, p);
        records += res.record_count;
        ctx.push_execs(res.execs);
    }
    if files == 0 {
        ctx.coverage(
            "process_accounting",
            "missing",
            "process accounting was not enabled, so exact process start and end times are not available",
        );
    } else {
        ctx.coverage(
            "process_accounting",
            if records == 0 { "empty" } else { "collected" },
            &format!("{files} files, {records} records; accounting only records a process once it exits"),
        );
    }
}

fn collect_journal(fs: &mut dyn FileSystem, ctx: &mut Ctx) {
    let roots = ["/var/log/journal", "/run/log/journal"];
    let mut entries_total = 0usize;
    let mut files = 0usize;
    for root in roots {
        let dirs = match fs.list_dir(root) {
            Ok(d) => d,
            Err(_) => continue,
        };
        for dir in dirs {
            if !dir.is_dir {
                continue;
            }
            let sub = format!("{root}/{}", dir.name);
            let journals = match fs.list_dir(&sub) {
                Ok(j) => j,
                Err(_) => continue,
            };
            for j in journals {
                if j.is_dir || !j.name.ends_with(".journal") {
                    continue;
                }
                let p = format!("{sub}/{}", j.name);
                let d = match fs.read_file_limited(&p, 1 << 30) {
                    Ok(d) => d,
                    Err(_) => continue,
                };
                files += 1;
                ctx.save_raw(&p, &d, "systemd journal");
                match journal::parse(&d, &ctx.scope, &p, ctx.max_events / 4) {
                    Ok(res) => {
                        entries_total += res.entry_count;
                        ctx.push_execs(res.execs);
                        ctx.push_events(res.events);
                    }
                    Err(e) => ctx.error("journal", &p, &e.to_string()),
                }
            }
        }
    }
    ctx.coverage(
        "journal",
        if files == 0 {
            "missing"
        } else if entries_total == 0 {
            "empty"
        } else {
            "collected"
        },
        &format!("{files} journal files, {entries_total} entries"),
    );
}

fn collect_utmp(fs: &mut dyn FileSystem, ctx: &mut Ctx) {
    for (p, kind) in [
        ("/var/log/wtmp", "wtmp"),
        ("/var/log/btmp", "btmp"),
        ("/var/run/utmp", "utmp"),
        ("/run/utmp", "utmp"),
    ] {
        if let Ok(d) = fs.read_file_limited(p, 64 << 20) {
            ctx.save_raw(p, &d, "login record");
            ctx.push_events(utmp::parse(&d, &ctx.scope, p, kind));
        }
    }
    if let Ok(d) = fs.read_file_limited("/var/log/lastlog", 64 << 20) {
        ctx.push_events(utmp::parse_lastlog(&d, &ctx.scope, "/var/log/lastlog"));
    }
}

fn collect_logs(fs: &mut dyn FileSystem, ctx: &mut Ctx) {
    for p in AUTH_FILES {
        if let Ok(d) = fs.read_file_limited(p, 1 << 30) {
            ctx.save_raw(p, &d, "authentication log");
            let text = String::from_utf8_lossy(&d).to_string();
            let (execs, events) = logs::parse_auth_log(&text, &ctx.scope, p, None);
            ctx.push_execs(execs);
            ctx.push_events(events);
        }
    }
    for p in SYSLOG_FILES {
        if let Ok(d) = fs.read_file_limited(p, 1 << 30) {
            ctx.save_raw(p, &d, "system log");
            let text = String::from_utf8_lossy(&d).to_string();
            ctx.push_events(logs::parse_syslog(&text, &ctx.scope, p, None));
        }
    }
}

fn collect_packages(fs: &mut dyn FileSystem, ctx: &mut Ctx) {
    if let Ok(d) = fs.read_file_limited("/var/log/dpkg.log", 1 << 28) {
        ctx.save_raw("/var/log/dpkg.log", &d, "package log");
        ctx.push_events(pkg::parse_dpkg_log(&String::from_utf8_lossy(&d), &ctx.scope, "dpkg.log"));
    }
    if let Ok(d) = fs.read_file_limited("/var/log/apt/history.log", 1 << 28) {
        ctx.save_raw("/var/log/apt/history.log", &d, "package history");
        ctx.push_events(pkg::parse_apt_history(&String::from_utf8_lossy(&d), &ctx.scope, "apt/history.log"));
    }
    if let Ok(d) = fs.read_file_limited("/var/log/pacman.log", 1 << 28) {
        ctx.push_events(pkg::parse_pacman_log(&String::from_utf8_lossy(&d), &ctx.scope, "pacman.log"));
    }
    for p in ["/var/log/dnf.log", "/var/log/dnf.rpm.log", "/var/log/yum.log"] {
        if let Ok(d) = fs.read_file_limited(p, 1 << 28) {
            ctx.push_events(pkg::parse_dnf_log(&String::from_utf8_lossy(&d), &ctx.scope, p));
        }
    }
    for root in ["/usr/lib/python3/dist-packages", "/usr/lib/python3.11/site-packages"] {
        if let Ok(entries) = fs.list_dir(root) {
            for e in entries {
                if let Some(h) = ctx.sigs.match_package(e.name.trim_end_matches(".dist-info")) {
                    ctx.push_event(
                        TimelineEvent::new(&ctx.scope, "ai_package", "python", &e.name)
                            .detail(&format!("matched={}; root={root}", h.label)),
                    );
                }
            }
        }
    }
}

fn collect_cron(fs: &mut dyn FileSystem, ctx: &mut Ctx) {
    if let Ok(d) = fs.read_file_limited("/etc/crontab", 1 << 20) {
        ctx.push_execs(cron::parse_crontab(
            &String::from_utf8_lossy(&d),
            &ctx.scope,
            "/etc/crontab",
            "root",
        ));
    }
    for dir in ["/etc/cron.d", "/var/spool/cron/crontabs", "/var/spool/cron"] {
        if let Ok(entries) = fs.list_dir(dir) {
            for e in entries {
                if e.is_dir {
                    continue;
                }
                let p = format!("{dir}/{}", e.name);
                if let Ok(d) = fs.read_file_limited(&p, 1 << 20) {
                    ctx.save_raw(&p, &d, "cron definition");
                    ctx.push_execs(cron::parse_crontab(
                        &String::from_utf8_lossy(&d),
                        &ctx.scope,
                        &p,
                        &e.name,
                    ));
                }
            }
        }
    }
}

fn collect_systemd(fs: &mut dyn FileSystem, ctx: &mut Ctx) {
    let dirs = [
        "/etc/systemd/system",
        "/usr/lib/systemd/system",
        "/lib/systemd/system",
        "/run/systemd/system",
    ];
    for dir in dirs {
        let entries = match fs.list_dir(dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for e in entries.into_iter().take(4000) {
            if e.is_dir {
                continue;
            }
            let p = format!("{dir}/{}", e.name);
            let d = match fs.read_file_limited(&p, 1 << 20) {
                Ok(d) => d,
                Err(_) => continue,
            };
            let text = String::from_utf8_lossy(&d).to_string();
            if e.name.ends_with(".service") {
                ctx.push_execs(cron::parse_systemd_service(&text, &e.name, &ctx.scope, &p));
            } else if e.name.ends_with(".timer") {
                ctx.push_execs(cron::parse_systemd_timer(&text, &e.name, &ctx.scope, &p));
            }
        }
    }
}

fn collect_containers(fs: &mut dyn FileSystem, ctx: &mut Ctx) {
    let docker_root = "/var/lib/docker/containers";
    let mut count = 0usize;
    if let Ok(entries) = fs.list_dir(docker_root) {
        for e in entries {
            if !e.is_dir {
                continue;
            }
            let p = format!("{docker_root}/{}/config.v2.json", e.name);
            if let Ok(d) = fs.read_file_limited(&p, 16 << 20) {
                ctx.save_raw(&p, &d, "docker container config");
                let (execs, events) = containers::parse_docker_config(
                    &String::from_utf8_lossy(&d),
                    &ctx.scope,
                    &p,
                );
                count += 1;
                ctx.push_execs(execs);
                ctx.push_events(events);
            }
        }
    }
    for p in [
        "/var/lib/containers/storage/overlay-containers/containers.json",
        "/var/lib/containers/storage/containers.json",
    ] {
        if let Ok(d) = fs.read_file_limited(p, 64 << 20) {
            ctx.save_raw(p, &d, "podman container metadata");
            let (execs, events) =
                containers::parse_podman_containers(&String::from_utf8_lossy(&d), &ctx.scope, p);
            count += execs.len();
            ctx.push_execs(execs);
            ctx.push_events(events);
        }
    }
    ctx.coverage(
        "containers",
        if count == 0 { "missing" } else { "collected" },
        &format!("{count} container records"),
    );
}

fn collect_users(fs: &mut dyn FileSystem, ctx: &mut Ctx) {
    let mut homes: Vec<(String, String)> = Vec::new();
    if let Ok(d) = fs.read_file_limited("/etc/passwd", 1 << 20) {
        ctx.save_raw("/etc/passwd", &d, "user accounts");
        for line in String::from_utf8_lossy(&d).lines() {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() >= 6 && !f[5].is_empty() && f[5] != "/" {
                homes.push((f[0].to_string(), f[5].to_string()));
            }
        }
    }
    if homes.is_empty() {
        if let Ok(entries) = fs.list_dir("/home") {
            for e in entries {
                if e.is_dir {
                    homes.push((e.name.clone(), format!("/home/{}", e.name)));
                }
            }
        }
        homes.push(("root".into(), "/root".into()));
    }
    ctx.coverage("user_homes", "collected", &format!("{} home directories", homes.len()));

    for (user, home) in homes {
        for (rel, shell) in SHELL_HISTORIES {
            let p = format!("{home}/{rel}");
            if let Ok(d) = fs.read_file_limited(&p, 32 << 20) {
                ctx.save_raw(&p, &d, "shell history");
                if *shell == "vim" || *shell == "less" {
                    continue;
                }
                let text = String::from_utf8_lossy(&d).to_string();
                let rows = shellhist::parse(&text, &ctx.scope, &user, &p, shell);
                if rows.is_empty() {
                    ctx.coverage(
                        &format!("shell_history:{user}:{shell}"),
                        "empty",
                        "the history file exists but holds no commands",
                    );
                }
                ctx.push_execs(rows);
            }
        }
        if let Ok(st) = fs.stat(&format!("{home}/.bash_history")) {
            if let Some(t) = st.link_target {
                if t.contains("null") {
                    ctx.coverage(
                        &format!("shell_history:{user}:bash"),
                        "disabled",
                        &format!("the history file is a link to {t}"),
                    );
                }
            }
        }
        for rel in AI_USER_PATHS {
            let p = format!("{home}/{rel}");
            if let Ok(st) = fs.stat(&p) {
                let hits = ctx.sigs.match_path(&p, Some(st.size));
                let label = hits
                    .first()
                    .map(|h| h.label.clone())
                    .unwrap_or_else(|| "ai tooling path".into());
                let mut ev = TimelineEvent::new(&ctx.scope, "ai_artifact", "filesystem", &p)
                    .user(&user)
                    .detail(&format!(
                        "matched={label}; is_dir={}; size={}; modified={}",
                        st.is_dir,
                        st.size,
                        st.modified.map(crate::timeconv::fmt_ms_short).unwrap_or_default()
                    ));
                ev.ts = st.modified.or(st.created);
                ctx.push_event(ev);
            }
        }
        collect_linux_browsers(fs, ctx, &home, &user);
        let scan_roots = [
            format!("{home}/Downloads"),
            format!("{home}/Desktop"),
            format!("{home}/.ollama/models"),
            format!("{home}/.cache/lm-studio/models"),
            format!("{home}/.local/share"),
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
                    .user(&user)
                    .detail(&format!(
                        "matched={}; category={}; size={}",
                        hits[0].label,
                        hits[0].category.as_str(),
                        size
                    ));
                ev.ts = st.as_ref().and_then(|s| s.modified.or(s.created));
                ctx.push_event(ev);
            }
        }
    }
}

fn collect_linux_browsers(fs: &mut dyn FileSystem, ctx: &mut Ctx, home: &str, user: &str) {
    if !ctx.sources.browser {
        return;
    }
    let chromium_roots = [
        (".config/google-chrome", "chrome"),
        (".config/google-chrome-beta", "chrome-beta"),
        (".config/google-chrome-unstable", "chrome-dev"),
        (".config/chromium", "chromium"),
        (".config/microsoft-edge", "edge"),
        (".config/microsoft-edge-beta", "edge-beta"),
        (".config/microsoft-edge-dev", "edge-dev"),
        (".config/BraveSoftware/Brave-Browser", "brave"),
        (".config/BraveSoftware/Brave-Browser-Beta", "brave-beta"),
        (".config/vivaldi", "vivaldi"),
        (".config/vivaldi-snapshot", "vivaldi-snapshot"),
        (".config/opera", "opera"),
        (".config/opera-beta", "opera-beta"),
        (".config/yandex-browser", "yandex"),
        (".config/thorium", "thorium"),
        (".config/Epic Privacy Browser", "epic"),
        (".config/iridium", "iridium"),
        (".config/Whale", "whale"),
        ("snap/chromium/common/chromium", "chromium-snap"),
        ("snap/brave/current/.config/BraveSoftware/Brave-Browser", "brave-snap"),
        (".var/app/com.google.Chrome/config/google-chrome", "chrome-flatpak"),
        (".var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser", "brave-flatpak"),
        (".var/app/org.chromium.Chromium/config/chromium", "chromium-flatpak"),
        (".var/app/com.microsoft.Edge/config/microsoft-edge", "edge-flatpak"),
    ];
    for (rel, label) in chromium_roots {
        let root = format!("{home}/{rel}");
        let mut profiles = vec!["Default".to_string()];
        if let Ok(entries) = fs.list_dir(&root) {
            for e in entries {
                if e.is_dir && e.name.starts_with("Profile ") {
                    profiles.push(e.name);
                }
            }
        } else {
            continue;
        }
        for pd in profiles {
            let base = format!("{root}/{pd}");
            let hist = format!("{base}/History");
            let data = match fs.read_file_limited(&hist, 1 << 30) {
                Ok(d) => d,
                Err(_) => continue,
            };
            let logical = hist.clone();
            ctx.save_raw(&logical, &data, "browser history");
            let rel_stored = format!(
                "{}/{}",
                super::Ctx::sanitize(&ctx.scope),
                super::Ctx::sanitize(&logical)
            );
            let disk = ctx.out_dir.join("artifacts").join(&rel_stored);
            let full = format!("{label}:{pd}");
            if let Ok(visits) = browser::chromium_history(&disk, &full) {
                let count = visits.len();
                for v in visits {
                    let hit = ctx.sigs.match_url(&v.url);
                    let cat = if hit.is_some() { "ai_site_visit" } else { "web_visit" };
                    let mut ev = TimelineEvent::new(&ctx.scope, cat, &format!("browser:{full}"), &v.url)
                        .user(user);
                    if let Some(h) = hit {
                        ev = ev.detail(&format!("matched={}; pattern={}", h.label, h.pattern));
                    }
                    ev.ts = v.ts;
                    ctx.push_event(ev);
                }
                ctx.coverage(
                    &format!("browser:{user}:{full}"),
                    if count == 0 { "empty" } else { "collected" },
                    &format!("{count} visits"),
                );
            }
            if let Ok(evs) = browser::chromium_downloads(&disk, &full, &ctx.scope) {
                ctx.push_events(evs);
            }
        }
    }
    for root in [
        format!("{home}/.mozilla/firefox"),
        format!("{home}/.mozilla/firefox-esr"),
        format!("{home}/.waterfox"),
        format!("{home}/.librewolf"),
        format!("{home}/.moonchild productions/pale moon"),
        format!("{home}/.zen"),
        format!("{home}/.floorp"),
        format!("{home}/.tor project/firefox"),
        format!("{home}/snap/firefox/common/.mozilla/firefox"),
        format!("{home}/.var/app/org.mozilla.firefox/.mozilla/firefox"),
        format!("{home}/.var/app/io.gitlab.librewolf-community/.librewolf"),
    ] {
        let entries = match fs.list_dir(&root) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for e in entries {
            if !e.is_dir {
                continue;
            }
            let base = format!("{root}/{}", e.name);
            let places = format!("{base}/places.sqlite");
            let data = match fs.read_file_limited(&places, 1 << 30) {
                Ok(d) => d,
                Err(_) => continue,
            };
            ctx.save_raw(&places, &data, "firefox history");
            let rel_stored = format!(
                "{}/{}",
                super::Ctx::sanitize(&ctx.scope),
                super::Ctx::sanitize(&places)
            );
            let disk = ctx.out_dir.join("artifacts").join(&rel_stored);
            let label = format!("firefox:{}", e.name);
            if let Ok(visits) = browser::firefox_places(&disk, &label) {
                for v in visits {
                    let hit = ctx.sigs.match_url(&v.url);
                    let cat = if hit.is_some() { "ai_site_visit" } else { "web_visit" };
                    let mut ev = TimelineEvent::new(&ctx.scope, cat, &format!("browser:{label}"), &v.url)
                        .user(user);
                    if let Some(h) = hit {
                        ev = ev.detail(&format!("matched={}; pattern={}", h.label, h.pattern));
                    }
                    ev.ts = v.ts;
                    ctx.push_event(ev);
                }
            }
            for rel in ["sessionstore-backups/recovery.jsonlz4", "sessionstore.jsonlz4"] {
                if let Ok(d) = fs.read_file_limited(&format!("{base}/{rel}"), 64 << 20) {
                    let decoded = browser::decompress_mozlz4(&d).unwrap_or(d);
                    for url in browser::scan_urls(&decoded) {
                        let hit = ctx.sigs.match_url(&url);
                        let cat = if hit.is_some() { "ai_site_visit" } else { "web_visit" };
                        let mut ev =
                            TimelineEvent::new(&ctx.scope, cat, &format!("browser:{label}:session"), &url)
                                .user(user);
                        if let Some(h) = hit {
                            ev = ev.detail(&format!("matched={}; pattern={}", h.label, h.pattern));
                        }
                        ctx.push_event(ev);
                    }
                }
            }
        }
    }
}

fn collect_misc(fs: &mut dyn FileSystem, ctx: &mut Ctx) {
    for p in ["/etc/hosts", "/etc/resolv.conf", "/etc/fstab"] {
        if let Ok(d) = fs.read_file_limited(p, 1 << 20) {
            ctx.save_raw(p, &d, "network and mount configuration");
            for line in String::from_utf8_lossy(&d).lines() {
                let l = line.trim();
                if l.is_empty() || l.starts_with('#') {
                    continue;
                }
                ctx.push_event(TimelineEvent::new(&ctx.scope, "config_entry", p, l));
            }
        }
    }
    for dir in ["/usr/local/bin", "/opt", "/usr/share/applications"] {
        if let Ok(entries) = fs.list_dir(dir) {
            for e in entries.into_iter().take(4000) {
                let p = format!("{dir}/{}", e.name);
                let hits = ctx.sigs.match_image(&p, None);
                let phits = ctx.sigs.match_path(&p, Some(e.size));
                if hits.is_empty() && phits.is_empty() {
                    continue;
                }
                let label = hits
                    .first()
                    .map(|h| h.label.clone())
                    .or_else(|| phits.first().map(|h| h.label.clone()))
                    .unwrap_or_default();
                let mut r = ExecRecord::new(&ctx.scope, "filesystem:installed", &p, EvidenceKind::ExistenceOnly)
                    .with_detail(&format!("matched={label}"));
                r.size = Some(e.size as i64);
                ctx.push_exec(r);
            }
        }
    }
    let mut vm_disks = Vec::new();
    for dir in ["/var/lib/libvirt/images", "/var/lib/vz/images", "/srv/vm"] {
        let mut found = Vec::new();
        fs.walk(dir, 4, &mut found);
        for (path, entry) in found {
            if entry.is_dir {
                continue;
            }
            let l = path.to_lowercase();
            if crate::vm::images::DISK_EXTS
                .iter()
                .any(|e| l.ends_with(&format!(".{e}")))
            {
                vm_disks.push((path, entry.size));
            }
        }
    }
    for (path, size) in vm_disks {
        ctx.push_event(
            TimelineEvent::new(&ctx.scope, "vm_disk", "filesystem", &path)
                .detail(&format!("size={size}")),
        );
    }
}
