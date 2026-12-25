use super::{read_u32, read_u64, Volume};
use anyhow::Result;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsKind {
    Ntfs,
    Ext,
    Fat,
    Unknown(String),
}

impl FsKind {
    pub fn as_str(&self) -> String {
        match self {
            FsKind::Ntfs => "ntfs".to_string(),
            FsKind::Ext => "ext".to_string(),
            FsKind::Fat => "fat".to_string(),
            FsKind::Unknown(s) => format!("unknown:{s}"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct PartitionInfo {
    pub index: usize,
    pub start: u64,
    pub len: u64,
    pub scheme: String,
    pub type_tag: String,
    pub fs: FsKind,
}

pub fn sniff_fs(vol: &mut dyn Volume, base: u64) -> FsKind {
    let mut boot = [0u8; 512];
    if vol.read_at(base, &mut boot).is_err() {
        return FsKind::Unknown("unreadable".into());
    }
    if &boot[3..11] == b"NTFS    " {
        return FsKind::Ntfs;
    }
    if &boot[3..8] == b"MSDOS" || &boot[54..59] == b"FAT12" || &boot[54..59] == b"FAT16" || &boot[82..87] == b"FAT32" {
        return FsKind::Fat;
    }
    let mut sb = [0u8; 1024];
    if vol.read_at(base + 1024, &mut sb).is_ok() {
        let magic = super::read_u16(&sb, 56);
        if magic == 0xEF53 {
            return FsKind::Ext;
        }
    }
    if &boot[3..11] == b"EXFAT   " {
        return FsKind::Unknown("exfat".into());
    }
    FsKind::Unknown("none".into())
}

fn mbr_type_tag(t: u8) -> String {
    match t {
        0x07 => "ntfs/exfat".to_string(),
        0x83 => "linux".to_string(),
        0x82 => "linux-swap".to_string(),
        0x0b | 0x0c => "fat32".to_string(),
        0x05 | 0x0f => "extended".to_string(),
        0xee => "gpt-protective".to_string(),
        0x27 => "windows-recovery".to_string(),
        other => format!("0x{other:02x}"),
    }
}

fn gpt_type_tag(guid: &[u8]) -> String {
    let basic_data = [
        0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7,
    ];
    let linux_fs = [
        0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4,
    ];
    let esp = [
        0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
    ];
    let msr = [
        0x16, 0xE3, 0xC9, 0xE3, 0x5C, 0x0B, 0xB8, 0x4D, 0x81, 0x7D, 0xF9, 0x2D, 0xF0, 0x02, 0x15, 0xAE,
    ];
    if guid == basic_data {
        "windows-basic-data".to_string()
    } else if guid == linux_fs {
        "linux-filesystem".to_string()
    } else if guid == esp {
        "efi-system".to_string()
    } else if guid == msr {
        "microsoft-reserved".to_string()
    } else {
        hex::encode(guid)
    }
}

pub fn list_partitions(vol: &mut dyn Volume) -> Result<Vec<PartitionInfo>> {
    let mut out = Vec::new();
    let mut mbr = [0u8; 512];
    if vol.read_at(0, &mut mbr).is_err() {
        return Ok(out);
    }
    let has_sig = mbr[510] == 0x55 && mbr[511] == 0xAA;

    let direct = sniff_fs(vol, 0);
    if direct != FsKind::Unknown("none".into()) && !has_sig {
        out.push(PartitionInfo {
            index: 0,
            start: 0,
            len: vol.size(),
            scheme: "none".into(),
            type_tag: "whole-volume".into(),
            fs: direct,
        });
        return Ok(out);
    }
    if matches!(direct, FsKind::Ntfs | FsKind::Fat) {
        out.push(PartitionInfo {
            index: 0,
            start: 0,
            len: vol.size(),
            scheme: "none".into(),
            type_tag: "whole-volume".into(),
            fs: direct,
        });
        return Ok(out);
    }

    if !has_sig {
        return Ok(out);
    }

    let mut gpt = false;
    for i in 0..4 {
        if mbr[446 + i * 16 + 4] == 0xEE {
            gpt = true;
        }
    }

    if gpt {
        let mut hdr = [0u8; 512];
        if vol.read_at(512, &mut hdr).is_ok() && &hdr[0..8] == b"EFI PART" {
            let entries_lba = read_u64(&hdr, 72);
            let count = read_u32(&hdr, 80).min(512) as usize;
            let esize = read_u32(&hdr, 84).clamp(128, 1024) as usize;
            let mut raw = vec![0u8; count * esize];
            if vol.read_at(entries_lba * 512, &mut raw).is_ok() {
                for i in 0..count {
                    let e = &raw[i * esize..(i + 1) * esize];
                    if e[0..16].iter().all(|b| *b == 0) {
                        continue;
                    }
                    let first = read_u64(e, 32);
                    let last = read_u64(e, 40);
                    if last < first {
                        continue;
                    }
                    let start = first * 512;
                    let len = (last - first + 1) * 512;
                    let fs = sniff_fs(vol, start);
                    out.push(PartitionInfo {
                        index: out.len(),
                        start,
                        len,
                        scheme: "gpt".into(),
                        type_tag: gpt_type_tag(&e[0..16]),
                        fs,
                    });
                }
            }
        }
        return Ok(out);
    }

    let mut extended: Vec<u64> = Vec::new();
    for i in 0..4 {
        let o = 446 + i * 16;
        let ptype = mbr[o + 4];
        if ptype == 0 {
            continue;
        }
        let lba = read_u32(&mbr, o + 8) as u64;
        let sectors = read_u32(&mbr, o + 12) as u64;
        if sectors == 0 {
            continue;
        }
        if ptype == 0x05 || ptype == 0x0f {
            extended.push(lba);
            continue;
        }
        let start = lba * 512;
        let fs = sniff_fs(vol, start);
        out.push(PartitionInfo {
            index: out.len(),
            start,
            len: sectors * 512,
            scheme: "mbr".into(),
            type_tag: mbr_type_tag(ptype),
            fs,
        });
    }

    for ext_base in extended {
        let mut cur = ext_base;
        for _ in 0..64 {
            let mut ebr = [0u8; 512];
            if vol.read_at(cur * 512, &mut ebr).is_err() {
                break;
            }
            if !(ebr[510] == 0x55 && ebr[511] == 0xAA) {
                break;
            }
            let ptype = ebr[446 + 4];
            let lba = read_u32(&ebr, 446 + 8) as u64;
            let sectors = read_u32(&ebr, 446 + 12) as u64;
            if ptype != 0 && sectors > 0 {
                let start = (cur + lba) * 512;
                let fs = sniff_fs(vol, start);
                out.push(PartitionInfo {
                    index: out.len(),
                    start,
                    len: sectors * 512,
                    scheme: "mbr-logical".into(),
                    type_tag: mbr_type_tag(ptype),
                    fs,
                });
            }
            let next_type = ebr[446 + 16 + 4];
            let next_lba = read_u32(&ebr, 446 + 16 + 8) as u64;
            if next_type == 0 || next_lba == 0 {
                break;
            }
            cur = ext_base + next_lba;
        }
    }

    Ok(out)
}
