use super::{ensure, read_u32, read_u64, Volume};
use anyhow::Result;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

const BAT_GUID: [u8; 16] = [
    0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42, 0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08,
];
const META_GUID: [u8; 16] = [
    0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B, 0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E,
];
const META_FILE_PARAMS: [u8; 16] = [
    0x37, 0x67, 0xA1, 0xCA, 0x36, 0xFA, 0x43, 0x4D, 0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B,
];
const META_VDISK_SIZE: [u8; 16] = [
    0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48, 0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8,
];
const META_LOGICAL_SECTOR: [u8; 16] = [
    0xC7, 0x48, 0xA3, 0xCD, 0x5D, 0x44, 0x71, 0x44, 0x9C, 0xC9, 0xE9, 0x88, 0x52, 0x51, 0xC5, 0x56,
];

pub struct VhdxVolume {
    f: File,
    path: PathBuf,
    size: u64,
    block_size: u64,
    chunk_ratio: u64,
    bat: Vec<u64>,
}

fn find_region(h: &[u8], guid: &[u8; 16]) -> Option<(u64, u32)> {
    if &h[0..4] != b"regi" {
        return None;
    }
    let count = read_u32(h, 8) as usize;
    for i in 0..count.min(2047) {
        let o = 16 + i * 32;
        if o + 32 > h.len() {
            break;
        }
        if &h[o..o + 16] == guid {
            return Some((read_u64(h, o + 16), read_u32(h, o + 32 - 8)));
        }
    }
    None
}

impl VhdxVolume {
    pub fn open(path: &Path) -> Result<VhdxVolume> {
        let mut f = File::open(path)?;
        let mut sig = [0u8; 8];
        f.read_exact(&mut sig)?;
        ensure(&sig == b"vhdxfile", "vhdx signature not found")?;

        let mut region = vec![0u8; 64 * 1024];
        f.seek(SeekFrom::Start(192 * 1024))?;
        f.read_exact(&mut region)?;
        let mut bat_region = find_region(&region, &BAT_GUID);
        let mut meta_region = find_region(&region, &META_GUID);
        if bat_region.is_none() || meta_region.is_none() {
            f.seek(SeekFrom::Start(256 * 1024))?;
            f.read_exact(&mut region)?;
            bat_region = find_region(&region, &BAT_GUID);
            meta_region = find_region(&region, &META_GUID);
        }
        let (bat_off, bat_len) = bat_region.ok_or_else(|| anyhow::anyhow!("vhdx bat region missing"))?;
        let (meta_off, meta_len) = meta_region.ok_or_else(|| anyhow::anyhow!("vhdx metadata region missing"))?;

        let mut meta = vec![0u8; meta_len.max(64 * 1024) as usize];
        f.seek(SeekFrom::Start(meta_off))?;
        let got = f.read(&mut meta)?;
        meta.truncate(got);
        ensure(meta.len() > 32 && &meta[0..8] == b"metadata", "vhdx metadata table bad")?;
        let entries = super::read_u16(&meta, 10) as usize;
        let mut block_size = 0u64;
        let mut vdisk_size = 0u64;
        let mut logical_sector = 512u64;
        for i in 0..entries.min(2047) {
            let o = 32 + i * 32;
            if o + 32 > meta.len() {
                break;
            }
            let id: [u8; 16] = meta[o..o + 16].try_into().unwrap();
            let ioff = read_u32(&meta, o + 16) as usize;
            let ilen = read_u32(&meta, o + 20) as usize;
            if ioff + ilen > meta.len() {
                continue;
            }
            let item = &meta[ioff..ioff + ilen];
            if id == META_FILE_PARAMS && item.len() >= 8 {
                block_size = read_u32(item, 0) as u64;
            } else if id == META_VDISK_SIZE && item.len() >= 8 {
                vdisk_size = read_u64(item, 0);
            } else if id == META_LOGICAL_SECTOR && item.len() >= 4 {
                let v = read_u32(item, 0) as u64;
                if v > 0 {
                    logical_sector = v;
                }
            }
        }
        ensure(block_size > 0, "vhdx block size missing")?;
        ensure(vdisk_size > 0, "vhdx virtual disk size missing")?;
        let chunk_ratio = (1u64 << 23) * logical_sector / block_size;

        let count = (bat_len as usize / 8).max(1);
        let mut raw = vec![0u8; count * 8];
        f.seek(SeekFrom::Start(bat_off))?;
        let got = f.read(&mut raw)?;
        raw.truncate(got - got % 8);
        let bat: Vec<u64> = raw.chunks_exact(8).map(|c| read_u64(c, 0)).collect();

        Ok(VhdxVolume {
            f,
            path: path.to_path_buf(),
            size: vdisk_size,
            block_size,
            chunk_ratio,
            bat,
        })
    }

    fn bat_index(&self, block: u64) -> u64 {
        block + block / self.chunk_ratio
    }
}

impl Volume for VhdxVolume {
    fn size(&self) -> u64 {
        self.size
    }
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        let bs = self.block_size;
        let mut done = 0usize;
        while done < buf.len() {
            let cur = off + done as u64;
            let block = cur / bs;
            let in_blk = cur % bs;
            let n = ((bs - in_blk) as usize).min(buf.len() - done);
            let idx = self.bat_index(block) as usize;
            let entry = self.bat.get(idx).copied().unwrap_or(0);
            let state = entry & 0x7;
            let file_off = ((entry >> 20) & 0xFFFF_FFFF_FFF) * (1 << 20);
            if state == 6 || state == 7 {
                self.f.seek(SeekFrom::Start(file_off + in_blk))?;
                self.f.read_exact(&mut buf[done..done + n])?;
            } else {
                buf[done..done + n].fill(0);
            }
            done += n;
        }
        Ok(())
    }
    fn describe(&self) -> String {
        format!("vhdx:{}", self.path.display())
    }
}
