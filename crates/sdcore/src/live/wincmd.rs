#![allow(dead_code)]

#[cfg(not(windows))]
pub fn command_line_of(_pid: u32) -> Option<String> {
    None
}

#[cfg(windows)]
pub fn command_line_of(pid: u32) -> Option<String> {
    imp::command_line_of(pid)
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use windows::core::PCSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
    };

    #[cfg(target_pointer_width = "64")]
    const PEB_PROCESS_PARAMETERS: usize = 0x20;
    #[cfg(target_pointer_width = "32")]
    const PEB_PROCESS_PARAMETERS: usize = 0x10;

    #[cfg(target_pointer_width = "64")]
    const PARAMS_COMMAND_LINE: usize = 0x70;
    #[cfg(target_pointer_width = "32")]
    const PARAMS_COMMAND_LINE: usize = 0x40;

    type NtQueryInformationProcessFn = unsafe extern "system" fn(
        HANDLE,
        u32,
        *mut c_void,
        u32,
        *mut u32,
    ) -> i32;

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct ProcessBasicInformation {
        exit_status: i32,
        _pad: i32,
        peb_base_address: usize,
        affinity_mask: usize,
        base_priority: i32,
        _pad2: i32,
        unique_process_id: usize,
        inherited_from_unique_process_id: usize,
    }

    fn resolve() -> Option<NtQueryInformationProcessFn> {
        unsafe {
            let module = LoadLibraryA(PCSTR(b"ntdll.dll\0".as_ptr())).ok()?;
            let addr = GetProcAddress(module, PCSTR(b"NtQueryInformationProcess\0".as_ptr()))?;
            Some(std::mem::transmute::<
                unsafe extern "system" fn() -> isize,
                NtQueryInformationProcessFn,
            >(addr))
        }
    }

    fn read_mem(h: HANDLE, addr: usize, buf: &mut [u8]) -> bool {
        unsafe {
            let mut read = 0usize;
            ReadProcessMemory(
                h,
                addr as *const c_void,
                buf.as_mut_ptr() as *mut c_void,
                buf.len(),
                Some(&mut read),
            )
            .is_ok()
                && read == buf.len()
        }
    }

    pub fn command_line_of(pid: u32) -> Option<String> {
        if pid == 0 || pid == 4 {
            return None;
        }
        let f = resolve()?;
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid).ok()?;
            let mut pbi = ProcessBasicInformation::default();
            let mut ret = 0u32;
            let status = f(
                h,
                0,
                &mut pbi as *mut _ as *mut c_void,
                std::mem::size_of::<ProcessBasicInformation>() as u32,
                &mut ret,
            );
            if status != 0 || pbi.peb_base_address == 0 {
                let _ = CloseHandle(h);
                return None;
            }
            let mut ptr_buf = [0u8; std::mem::size_of::<usize>()];
            if !read_mem(h, pbi.peb_base_address + PEB_PROCESS_PARAMETERS, &mut ptr_buf) {
                let _ = CloseHandle(h);
                return None;
            }
            let params = usize::from_le_bytes(ptr_buf);
            if params == 0 {
                let _ = CloseHandle(h);
                return None;
            }
            let mut us = [0u8; 16];
            let us_len = if std::mem::size_of::<usize>() == 8 { 16 } else { 8 };
            if !read_mem(h, params + PARAMS_COMMAND_LINE, &mut us[..us_len]) {
                let _ = CloseHandle(h);
                return None;
            }
            let length = u16::from_le_bytes([us[0], us[1]]) as usize;
            let buffer = if us_len == 16 {
                usize::from_le_bytes([us[8], us[9], us[10], us[11], us[12], us[13], us[14], us[15]])
            } else {
                u32::from_le_bytes([us[4], us[5], us[6], us[7]]) as usize
            };
            if length == 0 || length > 1 << 16 || buffer == 0 {
                let _ = CloseHandle(h);
                return None;
            }
            let mut raw = vec![0u8; length];
            let ok = read_mem(h, buffer, &mut raw);
            let _ = CloseHandle(h);
            if !ok {
                return None;
            }
            let u: Vec<u16> = raw
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            Some(String::from_utf16_lossy(&u).trim_end_matches('\0').to_string())
        }
    }
}
