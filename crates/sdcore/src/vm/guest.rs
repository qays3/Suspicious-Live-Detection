use crate::disk::part::{list_partitions, FsKind, PartitionInfo};
use crate::disk::raw::SectorVolume;
use crate::disk::{open_image, Volume};
use crate::fsread::{ext4::Ext4Fs, ntfsfs::NtfsFs, FileSystem};
use anyhow::{bail, Result};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuestOs {
    Windows,
    Linux,
    Unknown,
}

impl GuestOs {
    pub fn as_str(&self) -> &'static str {
        match self {
            GuestOs::Windows => "windows",
            GuestOs::Linux => "linux",
            GuestOs::Unknown => "unknown",
        }
    }
}

pub struct OpenedImage {
    pub path: String,
    pub format: String,
    pub size: u64,
    pub partitions: Vec<PartitionInfo>,
}

fn open_cached(path: &Path) -> Result<Box<dyn Volume>> {
    let vol = open_image(path)?;
    Ok(Box::new(SectorVolume::new(vol, 512, 1 << 16, 1024)))
}

pub fn inspect_image(path: &Path) -> Result<OpenedImage> {
    let fmt = crate::disk::sniff_format(path)?;
    let mut vol = open_cached(path)?;
    let size = vol.size();
    let parts = list_partitions(vol.as_mut())?;
    Ok(OpenedImage {
        path: path.display().to_string(),
        format: fmt.as_str().to_string(),
        size,
        partitions: parts,
    })
}

pub fn open_partition_fs(path: &Path, part: &PartitionInfo) -> Result<(GuestOs, Box<dyn FileSystem>)> {
    match part.fs {
        FsKind::Ntfs => {
            let vol = open_cached(path)?;
            let mut fs = NtfsFs::open(vol, part.start, part.len)?;
            let os = if fs.exists("/Windows/System32/config/SYSTEM")
                || fs.exists("/Windows/System32/ntoskrnl.exe")
                || fs.exists("/Windows/System32")
                || fs.exists("/WINDOWS/system32")
                || fs.exists("/Windows")
            {
                GuestOs::Windows
            } else {
                GuestOs::Unknown
            };
            Ok((os, Box::new(fs)))
        }
        FsKind::Ext => {
            let vol = open_cached(path)?;
            let mut fs = Ext4Fs::open(vol, part.start, part.len)?;
            let os = if fs.exists("/etc/os-release") || fs.exists("/etc/passwd") || fs.exists("/etc") {
                GuestOs::Linux
            } else {
                GuestOs::Unknown
            };
            Ok((os, Box::new(fs)))
        }
        _ => bail!("unsupported guest filesystem: {}", part.fs.as_str()),
    }
}

pub fn probe_guest_os(fs: &mut dyn FileSystem) -> GuestOs {
    if fs.exists("/Windows/System32/config/SYSTEM")
        || fs.exists("/WINDOWS/system32/config/system")
        || fs.exists("/Windows/System32")
        || fs.exists("/Windows")
    {
        return GuestOs::Windows;
    }
    if fs.exists("/etc/os-release") || fs.exists("/etc/fstab") || fs.exists("/etc/passwd") {
        return GuestOs::Linux;
    }
    GuestOs::Unknown
}

pub fn guest_label(fs: &mut dyn FileSystem) -> String {
    if let Ok(d) = fs.read_file_limited("/etc/os-release", 8192) {
        let text = String::from_utf8_lossy(&d);
        for line in text.lines() {
            if let Some(v) = line.strip_prefix("PRETTY_NAME=") {
                return v.trim_matches('"').to_string();
            }
        }
    }
    if fs.exists("/Windows/System32/config/SOFTWARE") {
        return "Windows (version from registry)".to_string();
    }
    "unknown".to_string()
}
