#![allow(dead_code)]
use super::{LiveProcess, LiveSnapshot, LiveSocket, LiveSystem};

#[cfg(not(windows))]
pub fn collect() -> LiveSnapshot {
    let mut s = LiveSnapshot::default();
    s.errors
        .push("live windows collection is only available in the windows build".into());
    s
}

#[cfg(windows)]
pub fn collect() -> LiveSnapshot {
    imp::collect()
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::collections::BTreeMap;
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, MAX_PATH};
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
        MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID,
        MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, Process32FirstW, Process32NextW,
        MODULEENTRY32W, PROCESSENTRY32W, TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::SystemInformation::{GetComputerNameExW, GetTickCount64, ComputerNameDnsHostname};
    use windows::Win32::Security::{
        GetTokenInformation, LookupAccountSidW, SID_NAME_USE, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
        PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    fn filetime_ms(ft: FILETIME) -> Option<i64> {
        let v = ((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64;
        crate::timeconv::filetime_to_ms(v)
    }

    fn wide_to_string(buf: &[u16]) -> String {
        let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..end])
    }

    fn process_image(h: HANDLE) -> String {
        let mut buf = vec![0u16; MAX_PATH as usize * 4];
        let mut len = buf.len() as u32;
        unsafe {
            if QueryFullProcessImageNameW(
                h,
                PROCESS_NAME_FORMAT(0),
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            )
            .is_ok()
            {
                return String::from_utf16_lossy(&buf[..len as usize]);
            }
        }
        String::new()
    }

    fn process_user(h: HANDLE) -> String {
        unsafe {
            let mut token = HANDLE::default();
            if OpenProcessToken(h, TOKEN_QUERY, &mut token).is_err() {
                return String::new();
            }
            let mut needed: u32 = 0;
            let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
            if needed == 0 || needed > 4096 {
                let _ = CloseHandle(token);
                return String::new();
            }
            let mut buf = vec![0u8; needed as usize];
            if GetTokenInformation(
                token,
                TokenUser,
                Some(buf.as_mut_ptr() as *mut core::ffi::c_void),
                needed,
                &mut needed,
            )
            .is_err()
            {
                let _ = CloseHandle(token);
                return String::new();
            }
            let info = &*(buf.as_ptr() as *const TOKEN_USER);
            let sid = info.User.Sid;
            let mut name = vec![0u16; 256];
            let mut name_len = name.len() as u32;
            let mut domain = vec![0u16; 256];
            let mut domain_len = domain.len() as u32;
            let mut kind = SID_NAME_USE(0);
            let ok = LookupAccountSidW(
                None::<&windows::core::PCWSTR>,
                sid,
                Some(PWSTR(name.as_mut_ptr())),
                &mut name_len,
                Some(PWSTR(domain.as_mut_ptr())),
                &mut domain_len,
                &mut kind,
            )
            .is_ok();
            let _ = CloseHandle(token);
            if !ok {
                return String::new();
            }
            let account = wide_to_string(&name[..name_len.min(name.len() as u32) as usize]);
            let dom = wide_to_string(&domain[..domain_len.min(domain.len() as u32) as usize]);
            if dom.is_empty() {
                account
            } else {
                format!("{}\\{}", dom, account)
            }
        }
    }

    fn command_line(pid: u32) -> String {
        crate::live::wincmd::command_line_of(pid).unwrap_or_default()
    }

    fn ip_string(addr: u32) -> String {
        let b = addr.to_le_bytes();
        format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
    }

    fn ip6_string(addr: &[u8; 16]) -> String {
        let mut parts = Vec::new();
        for i in 0..8 {
            parts.push(format!("{:x}", u16::from_be_bytes([addr[i * 2], addr[i * 2 + 1]])));
        }
        parts.join(":")
    }

    fn tcp_state_name(state: u32) -> &'static str {
        match state {
            1 => "closed",
            2 => "listen",
            3 => "syn_sent",
            4 => "syn_rcvd",
            5 => "established",
            6 => "fin_wait1",
            7 => "fin_wait2",
            8 => "close_wait",
            9 => "closing",
            10 => "last_ack",
            11 => "time_wait",
            12 => "delete_tcb",
            _ => "unknown",
        }
    }

    fn collect_sockets(snap: &mut LiveSnapshot, names: &BTreeMap<u32, String>) {
        unsafe {
            let mut size = 0u32;
            let _ = GetExtendedTcpTable(
                None,
                &mut size,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if size > 0 {
                let mut buf = vec![0u8; size as usize];
                if GetExtendedTcpTable(
                    Some(buf.as_mut_ptr() as *mut _),
                    &mut size,
                    false,
                    AF_INET.0 as u32,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                ) == 0
                {
                    let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                    let rows = std::slice::from_raw_parts(
                        table.table.as_ptr() as *const MIB_TCPROW_OWNER_PID,
                        table.dwNumEntries as usize,
                    );
                    for r in rows {
                        let lport = u16::from_be(r.dwLocalPort as u16);
                        let rport = u16::from_be(r.dwRemotePort as u16);
                        let state = tcp_state_name(r.dwState);
                        if state == "listen" && !snap.listeners.contains(&lport) {
                            snap.listeners.push(lport);
                        }
                        snap.sockets.push(LiveSocket {
                            protocol: "tcp".into(),
                            local: format!("{}:{}", ip_string(r.dwLocalAddr), lport),
                            remote: format!("{}:{}", ip_string(r.dwRemoteAddr), rport),
                            state: state.into(),
                            pid: r.dwOwningPid as i64,
                            process: names.get(&r.dwOwningPid).cloned().unwrap_or_default(),
                        });
                    }
                }
            }

            let mut size6 = 0u32;
            let _ = GetExtendedTcpTable(
                None,
                &mut size6,
                false,
                AF_INET6.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if size6 > 0 {
                let mut buf = vec![0u8; size6 as usize];
                if GetExtendedTcpTable(
                    Some(buf.as_mut_ptr() as *mut _),
                    &mut size6,
                    false,
                    AF_INET6.0 as u32,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                ) == 0
                {
                    let table = &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
                    let rows = std::slice::from_raw_parts(
                        table.table.as_ptr() as *const MIB_TCP6ROW_OWNER_PID,
                        table.dwNumEntries as usize,
                    );
                    for r in rows {
                        let lport = u16::from_be(r.dwLocalPort as u16);
                        let rport = u16::from_be(r.dwRemotePort as u16);
                        let state = tcp_state_name(r.dwState);
                        if state == "listen" && !snap.listeners.contains(&lport) {
                            snap.listeners.push(lport);
                        }
                        snap.sockets.push(LiveSocket {
                            protocol: "tcp6".into(),
                            local: format!("[{}]:{}", ip6_string(&r.ucLocalAddr), lport),
                            remote: format!("[{}]:{}", ip6_string(&r.ucRemoteAddr), rport),
                            state: state.into(),
                            pid: r.dwOwningPid as i64,
                            process: names.get(&r.dwOwningPid).cloned().unwrap_or_default(),
                        });
                    }
                }
            }

            let mut usize_ = 0u32;
            let _ = GetExtendedUdpTable(None, &mut usize_, false, AF_INET.0 as u32, UDP_TABLE_OWNER_PID, 0);
            if usize_ > 0 {
                let mut buf = vec![0u8; usize_ as usize];
                if GetExtendedUdpTable(
                    Some(buf.as_mut_ptr() as *mut _),
                    &mut usize_,
                    false,
                    AF_INET.0 as u32,
                    UDP_TABLE_OWNER_PID,
                    0,
                ) == 0
                {
                    let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
                    let rows = std::slice::from_raw_parts(
                        table.table.as_ptr() as *const MIB_UDPROW_OWNER_PID,
                        table.dwNumEntries as usize,
                    );
                    for r in rows {
                        let lport = u16::from_be(r.dwLocalPort as u16);
                        snap.sockets.push(LiveSocket {
                            protocol: "udp".into(),
                            local: format!("{}:{}", ip_string(r.dwLocalAddr), lport),
                            remote: String::new(),
                            state: "stateless".into(),
                            pid: r.dwOwningPid as i64,
                            process: names.get(&r.dwOwningPid).cloned().unwrap_or_default(),
                        });
                    }
                }
            }

            let mut u6 = 0u32;
            let _ = GetExtendedUdpTable(None, &mut u6, false, AF_INET6.0 as u32, UDP_TABLE_OWNER_PID, 0);
            if u6 > 0 {
                let mut buf = vec![0u8; u6 as usize];
                if GetExtendedUdpTable(
                    Some(buf.as_mut_ptr() as *mut _),
                    &mut u6,
                    false,
                    AF_INET6.0 as u32,
                    UDP_TABLE_OWNER_PID,
                    0,
                ) == 0
                {
                    let table = &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID);
                    let rows = std::slice::from_raw_parts(
                        table.table.as_ptr() as *const MIB_UDP6ROW_OWNER_PID,
                        table.dwNumEntries as usize,
                    );
                    for r in rows {
                        let lport = u16::from_be(r.dwLocalPort as u16);
                        snap.sockets.push(LiveSocket {
                            protocol: "udp6".into(),
                            local: format!("[{}]:{}", ip6_string(&r.ucLocalAddr), lport),
                            remote: String::new(),
                            state: "stateless".into(),
                            pid: r.dwOwningPid as i64,
                            process: names.get(&r.dwOwningPid).cloned().unwrap_or_default(),
                        });
                    }
                }
            }
        }
    }

    fn modules_of(pid: u32) -> Vec<String> {
        let mut out = Vec::new();
        unsafe {
            if let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) {
                let mut me: MODULEENTRY32W = std::mem::zeroed();
                me.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;
                if Module32FirstW(snap, &mut me).is_ok() {
                    loop {
                        out.push(wide_to_string(&me.szExePath));
                        if Module32NextW(snap, &mut me).is_err() {
                            break;
                        }
                        if out.len() > 512 {
                            break;
                        }
                    }
                }
                let _ = CloseHandle(snap);
            }
        }
        out
    }

    pub fn collect() -> LiveSnapshot {
        let mut snap = LiveSnapshot::default();
        let mut names: BTreeMap<u32, String> = BTreeMap::new();
        unsafe {
            let mut host = vec![0u16; 256];
            let mut hlen = host.len() as u32;
            let _ = GetComputerNameExW(ComputerNameDnsHostname, Some(PWSTR(host.as_mut_ptr())), &mut hlen);
            snap.system = LiveSystem {
                hostname: wide_to_string(&host),
                os: "windows".to_string(),
                kernel: String::new(),
                boot_time_ms: Some(crate::timeconv::now_ms() - GetTickCount64() as i64),
                uptime_seconds: (GetTickCount64() / 1000) as i64,
                logged_in: Vec::new(),
                mounts: Vec::new(),
                modules: Vec::new(),
            };

            let hsnap = match CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) {
                Ok(h) => h,
                Err(e) => {
                    snap.errors.push(format!("process snapshot failed: {e}"));
                    return snap;
                }
            };
            let mut pe: PROCESSENTRY32W = std::mem::zeroed();
            pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            if Process32FirstW(hsnap, &mut pe).is_ok() {
                loop {
                    let pid = pe.th32ProcessID;
                    let name = wide_to_string(&pe.szExeFile);
                    names.insert(pid, name.clone());
                    let mut image = String::new();
                    let mut user_name = String::new();
                    let mut start_ms = None;
                    if pid != 0 {
                        if let Ok(h) = OpenProcess(
                            PROCESS_QUERY_LIMITED_INFORMATION,
                            false,
                            pid,
                        ) {
                            image = process_image(h);
                            user_name = process_user(h);
                            let mut creation = FILETIME::default();
                            let mut exit = FILETIME::default();
                            let mut kernel = FILETIME::default();
                            let mut user = FILETIME::default();
                            if GetProcessTimes(h, &mut creation, &mut exit, &mut kernel, &mut user).is_ok() {
                                start_ms = filetime_ms(creation);
                            }
                            let _ = CloseHandle(h);
                        }
                    }
                    let cmdline = command_line(pid);
                    snap.processes.push(LiveProcess {
                        pid: pid as i64,
                        ppid: pe.th32ParentProcessID as i64,
                        name,
                        image,
                        cmdline,
                        user: user_name,
                        start_ms,
                        cwd: String::new(),
                        exe_deleted: false,
                        container: String::new(),
                        threads: pe.cntThreads as i64,
                        rss_bytes: 0,
                    });
                    if Process32NextW(hsnap, &mut pe).is_err() {
                        break;
                    }
                }
            }
            let _ = CloseHandle(hsnap);
        }
        collect_sockets(&mut snap, &names);
        snap.listeners.sort_unstable();
        snap.listeners.dedup();
        snap.processes.sort_by_key(|p| p.pid);
        snap
    }

    pub fn modules_for(pid: u32) -> Vec<String> {
        modules_of(pid)
    }
}
