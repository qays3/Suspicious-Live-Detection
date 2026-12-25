use super::{split_path, DirEntry, FileStat, FileSystem};
use crate::disk::{read_u16, read_u32, read_u64, Volume};
use anyhow::{anyhow, bail, Result};

const EXT_MAGIC: u16 = 0xEF53;
const INCOMPAT_64BIT: u32 = 0x80;
const INCOMPAT_FILETYPE: u32 = 0x2;
const EXTENTS_FLAG: u32 = 0x80000;
const INLINE_DATA_FLAG: u32 = 0x10000000;
const ROOT_INODE: u64 = 2;

pub struct Ext4Fs {
    vol: Box<dyn Volume>,
    base: u64,
    block_size: u64,
    inodes_per_group: u32,
    inode_size: u16,
    blocks_per_group: u32,
    first_data_block: u32,
    desc_size: u16,
    group_count: u64,
    incompat: u32,
    label: String,
    volume_name: String,
    uuid: String,
}

#[derive(Debug, Clone)]
pub struct Inode {
    pub number: u64,
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub atime: i64,
    pub ctime: i64,
    pub mtime: i64,
    pub crtime: i64,
    pub dtime: i64,
    pub links: u16,
    pub flags: u32,
    pub raw_block: [u8; 60],
}

impl Inode {
    pub fn is_dir(&self) -> bool {
        self.mode & 0xF000 == 0x4000
    }
    pub fn is_file(&self) -> bool {
        self.mode & 0xF000 == 0x8000
    }
    pub fn is_symlink(&self) -> bool {
        self.mode & 0xF000 == 0xA000
    }
}

impl Ext4Fs {
    pub fn open(vol: Box<dyn Volume>, base: u64, _len: u64) -> Result<Ext4Fs> {
        let mut vol = vol;
        let label = vol.describe();
        let mut sb = vec![0u8; 1024];
        vol.read_at(base + 1024, &mut sb)?;
        if read_u16(&sb, 56) != EXT_MAGIC {
            bail!("ext superblock magic not found");
        }
        let log_block_size = read_u32(&sb, 24);
        let block_size = 1024u64 << log_block_size;
        let inodes_per_group = read_u32(&sb, 40);
        let blocks_per_group = read_u32(&sb, 32);
        let first_data_block = read_u32(&sb, 20);
        let inode_size = {
            let v = read_u16(&sb, 88);
            if v < 128 || v > 4096 || !v.is_power_of_two() {
                128
            } else {
                v
            }
        };
        let incompat = read_u32(&sb, 96);
        let desc_size = if incompat & INCOMPAT_64BIT != 0 {
            let v = read_u16(&sb, 254);
            if v == 0 {
                64
            } else {
                v
            }
        } else {
            32
        };
        let blocks_count = read_u32(&sb, 4) as u64 | ((read_u32(&sb, 0x150) as u64) << 32);
        if inodes_per_group == 0 || blocks_per_group == 0 {
            bail!("ext superblock values invalid");
        }
        let group_count = (blocks_count.saturating_sub(first_data_block as u64))
            .div_ceil(blocks_per_group as u64)
            .max(1);
        let volume_name = String::from_utf8_lossy(&sb[120..136])
            .trim_end_matches('\0')
            .to_string();
        let uuid = hex::encode(&sb[104..120]);
        Ok(Ext4Fs {
            vol,
            base,
            block_size,
            inodes_per_group,
            inode_size,
            blocks_per_group,
            first_data_block,
            desc_size,
            group_count,
            incompat,
            label,
            volume_name,
            uuid,
        })
    }

    pub fn volume_name(&self) -> &str {
        &self.volume_name
    }
    pub fn uuid(&self) -> &str {
        &self.uuid
    }
    pub fn label(&self) -> &str {
        &self.label
    }

    fn read_block(&mut self, block: u64, buf: &mut [u8]) -> Result<()> {
        self.vol.read_at(self.base + block * self.block_size, buf)?;
        Ok(())
    }

    fn group_desc(&mut self, group: u64) -> Result<Vec<u8>> {
        let gd_block = if self.block_size == 1024 {
            self.first_data_block as u64 + 1
        } else {
            self.first_data_block as u64 + 1
        };
        let off = self.base + gd_block * self.block_size + group * self.desc_size as u64;
        let mut d = vec![0u8; self.desc_size as usize];
        self.vol.read_at(off, &mut d)?;
        Ok(d)
    }

    fn inode_table(&mut self, group: u64) -> Result<u64> {
        let d = self.group_desc(group)?;
        let lo = read_u32(&d, 8) as u64;
        let hi = if self.desc_size >= 64 && d.len() >= 44 {
            read_u32(&d, 40) as u64
        } else {
            0
        };
        Ok(lo | (hi << 32))
    }

    pub fn read_inode(&mut self, num: u64) -> Result<Inode> {
        if num == 0 {
            bail!("inode 0 is invalid");
        }
        let group = (num - 1) / self.inodes_per_group as u64;
        let index = (num - 1) % self.inodes_per_group as u64;
        if group >= self.group_count {
            bail!("inode {num} out of range");
        }
        let table = self.inode_table(group)?;
        let off = self.base + table * self.block_size + index * self.inode_size as u64;
        let mut raw = vec![0u8; self.inode_size as usize];
        self.vol.read_at(off, &mut raw)?;
        let mode = read_u16(&raw, 0);
        let uid = read_u16(&raw, 2) as u32 | ((read_u16(&raw, 120) as u32) << 16);
        let gid = read_u16(&raw, 24) as u32 | ((read_u16(&raw, 122) as u32) << 16);
        let size = read_u32(&raw, 4) as u64 | ((read_u32(&raw, 108) as u64) << 32);
        let atime = read_u32(&raw, 8) as i64;
        let ctime = read_u32(&raw, 12) as i64;
        let mtime = read_u32(&raw, 16) as i64;
        let dtime = read_u32(&raw, 20) as i64;
        let links = read_u16(&raw, 26);
        let flags = read_u32(&raw, 32);
        let mut raw_block = [0u8; 60];
        if raw.len() >= 100 {
            raw_block.copy_from_slice(&raw[40..100]);
        } else if raw.len() > 40 {
            let n = raw.len() - 40;
            raw_block[..n].copy_from_slice(&raw[40..]);
        }
        let crtime = if self.inode_size > 128 && raw.len() >= 148 {
            let extra = read_u16(&raw, 128);
            if extra >= 24 {
                read_u32(&raw, 144) as i64
            } else {
                0
            }
        } else {
            0
        };
        Ok(Inode {
            number: num,
            mode,
            uid,
            gid,
            size,
            atime,
            ctime,
            mtime,
            crtime,
            dtime,
            links,
            flags,
            raw_block,
        })
    }

    fn extent_lookup(&mut self, node: &[u8], target: u64, depth_guard: u32) -> Result<Option<(u64, u64)>> {
        if depth_guard > 8 || node.len() < 12 {
            return Ok(None);
        }
        if read_u16(node, 0) != 0xF30A {
            return Ok(None);
        }
        let entries = read_u16(node, 2) as usize;
        let depth = read_u16(node, 6);
        if depth == 0 {
            for i in 0..entries {
                let o = 12 + i * 12;
                if o + 12 > node.len() {
                    break;
                }
                let ee_block = read_u32(node, o) as u64;
                let mut ee_len = read_u16(node, o + 4) as u64;
                let uninit = ee_len > 32768;
                if uninit {
                    ee_len -= 32768;
                }
                let start = read_u32(node, o + 8) as u64 | ((read_u16(node, o + 6) as u64) << 32);
                if target >= ee_block && target < ee_block + ee_len {
                    if uninit {
                        return Ok(Some((0, 0)));
                    }
                    return Ok(Some((start + (target - ee_block), ee_block + ee_len - target)));
                }
            }
            return Ok(None);
        }
        let mut chosen: Option<u64> = None;
        for i in 0..entries {
            let o = 12 + i * 12;
            if o + 12 > node.len() {
                break;
            }
            let ei_block = read_u32(node, o) as u64;
            let leaf = read_u32(node, o + 4) as u64 | ((read_u16(node, o + 8) as u64) << 32);
            if target >= ei_block {
                chosen = Some(leaf);
            } else {
                break;
            }
        }
        match chosen {
            Some(leaf) => {
                let mut buf = vec![0u8; self.block_size as usize];
                self.read_block(leaf, &mut buf)?;
                self.extent_lookup(&buf, target, depth_guard + 1)
            }
            None => Ok(None),
        }
    }

    fn classic_lookup(&mut self, inode: &Inode, target: u64) -> Result<Option<u64>> {
        let ppb = self.block_size / 4;
        let direct: Vec<u32> = inode.raw_block.chunks_exact(4).map(|c| read_u32(c, 0)).collect();
        if target < 12 {
            let b = direct[target as usize] as u64;
            return Ok(if b == 0 { None } else { Some(b) });
        }
        let mut t = target - 12;
        if t < ppb {
            let ind = direct[12] as u64;
            if ind == 0 {
                return Ok(None);
            }
            return self.indirect_entry(ind, t).map(|v| if v == 0 { None } else { Some(v) });
        }
        t -= ppb;
        if t < ppb * ppb {
            let dind = direct[13] as u64;
            if dind == 0 {
                return Ok(None);
            }
            let mid = self.indirect_entry(dind, t / ppb)?;
            if mid == 0 {
                return Ok(None);
            }
            let v = self.indirect_entry(mid, t % ppb)?;
            return Ok(if v == 0 { None } else { Some(v) });
        }
        t -= ppb * ppb;
        let tind = direct[14] as u64;
        if tind == 0 {
            return Ok(None);
        }
        let l1 = self.indirect_entry(tind, t / (ppb * ppb))?;
        if l1 == 0 {
            return Ok(None);
        }
        let l2 = self.indirect_entry(l1, (t / ppb) % ppb)?;
        if l2 == 0 {
            return Ok(None);
        }
        let v = self.indirect_entry(l2, t % ppb)?;
        Ok(if v == 0 { None } else { Some(v) })
    }

    fn indirect_entry(&mut self, block: u64, index: u64) -> Result<u64> {
        let mut buf = [0u8; 4];
        self.vol
            .read_at(self.base + block * self.block_size + index * 4, &mut buf)?;
        Ok(read_u32(&buf, 0) as u64)
    }

    pub fn read_inode_data(&mut self, inode: &Inode, max: u64) -> Result<Vec<u8>> {
        if inode.flags & INLINE_DATA_FLAG != 0 {
            let n = (inode.size as usize).min(60);
            return Ok(inode.raw_block[..n].to_vec());
        }
        let size = inode.size.min(max);
        let mut out = Vec::with_capacity(size as usize);
        let bs = self.block_size;
        let total_blocks = size.div_ceil(bs);
        let mut lb = 0u64;
        while lb < total_blocks {
            let mut run = 1u64;
            let phys = if inode.flags & EXTENTS_FLAG != 0 {
                let node = inode.raw_block.to_vec();
                match self.extent_lookup(&node, lb, 0)? {
                    Some((p, r)) => {
                        run = r.max(1).min(total_blocks - lb);
                        if p == 0 {
                            None
                        } else {
                            Some(p)
                        }
                    }
                    None => None,
                }
            } else {
                self.classic_lookup(inode, lb)?
            };
            let want = ((total_blocks - lb).min(run) * bs).min(size - out.len() as u64);
            match phys {
                Some(p) => {
                    let mut buf = vec![0u8; want as usize];
                    self.vol.read_at(self.base + p * bs, &mut buf)?;
                    out.extend_from_slice(&buf);
                }
                None => out.extend(std::iter::repeat_n(0u8, want as usize)),
            }
            lb += run.max(1);
        }
        out.truncate(size as usize);
        Ok(out)
    }

    pub fn read_dir_inode(&mut self, inode: &Inode) -> Result<Vec<(String, u64, u8)>> {
        let data = self.read_inode_data(inode, 64 << 20)?;
        let mut out = Vec::new();
        let mut pos = 0usize;
        let has_ft = self.incompat & INCOMPAT_FILETYPE != 0;
        while pos + 8 <= data.len() {
            let ino = read_u32(&data, pos) as u64;
            let rec_len = read_u16(&data, pos + 4) as usize;
            if rec_len < 8 || pos + rec_len > data.len() {
                break;
            }
            let name_len = if has_ft {
                data[pos + 6] as usize
            } else {
                read_u16(&data, pos + 6) as usize
            };
            let ftype = if has_ft { data[pos + 7] } else { 0 };
            if ino != 0 && name_len > 0 && pos + 8 + name_len <= data.len() {
                let name = String::from_utf8_lossy(&data[pos + 8..pos + 8 + name_len]).to_string();
                out.push((name, ino, ftype));
            }
            pos += rec_len;
        }
        Ok(out)
    }

    pub fn resolve(&mut self, path: &str) -> Result<Inode> {
        let parts = split_path(path);
        let mut cur = self.read_inode(ROOT_INODE)?;
        let mut hops = 0;
        for p in parts {
            if !cur.is_dir() {
                bail!("not a directory while resolving {p}");
            }
            let entries = self.read_dir_inode(&cur)?;
            let found = entries
                .iter()
                .find(|(n, _, _)| n.eq_ignore_ascii_case(&p) || *n == p)
                .map(|(_, i, _)| *i)
                .ok_or_else(|| anyhow!("not found: {p}"))?;
            cur = self.read_inode(found)?;
            while cur.is_symlink() && hops < 8 {
                hops += 1;
                let target = self.symlink_target(&cur)?;
                if target.starts_with('/') {
                    cur = self.resolve_nofollow(&target)?;
                } else {
                    break;
                }
            }
        }
        Ok(cur)
    }

    fn resolve_nofollow(&mut self, path: &str) -> Result<Inode> {
        let parts = split_path(path);
        let mut cur = self.read_inode(ROOT_INODE)?;
        for p in parts {
            let entries = self.read_dir_inode(&cur)?;
            let found = entries
                .iter()
                .find(|(n, _, _)| *n == p)
                .map(|(_, i, _)| *i)
                .ok_or_else(|| anyhow!("not found: {p}"))?;
            cur = self.read_inode(found)?;
        }
        Ok(cur)
    }

    pub fn symlink_target(&mut self, inode: &Inode) -> Result<String> {
        if inode.size <= 60 {
            let n = inode.size as usize;
            return Ok(String::from_utf8_lossy(&inode.raw_block[..n]).to_string());
        }
        let d = self.read_inode_data(inode, 4096)?;
        Ok(String::from_utf8_lossy(&d).trim_end_matches('\0').to_string())
    }

    pub fn group_count(&self) -> u64 {
        self.group_count
    }

    pub fn inode_count_estimate(&self) -> u64 {
        self.group_count * self.inodes_per_group as u64
    }
}

fn ts(v: i64) -> Option<i64> {
    if v <= 0 {
        None
    } else {
        Some(v * 1000)
    }
}

impl FileSystem for Ext4Fs {
    fn kind(&self) -> &'static str {
        "ext4"
    }

    fn read_file(&mut self, path: &str) -> Result<Vec<u8>> {
        self.read_file_limited(path, 2 << 30)
    }

    fn read_file_limited(&mut self, path: &str, max: u64) -> Result<Vec<u8>> {
        let inode = self.resolve(path)?;
        self.read_inode_data(&inode, max)
    }

    fn list_dir(&mut self, path: &str) -> Result<Vec<DirEntry>> {
        let inode = self.resolve(path)?;
        if !inode.is_dir() {
            bail!("not a directory: {path}");
        }
        let entries = self.read_dir_inode(&inode)?;
        let mut out = Vec::new();
        for (name, ino, ftype) in entries {
            if name == "." || name == ".." {
                continue;
            }
            let (is_dir, size) = if ftype != 0 {
                (ftype == 2, 0)
            } else {
                match self.read_inode(ino) {
                    Ok(i) => (i.is_dir(), i.size),
                    Err(_) => (false, 0),
                }
            };
            let size = if size == 0 && ftype == 1 {
                self.read_inode(ino).map(|i| i.size).unwrap_or(0)
            } else {
                size
            };
            out.push(DirEntry { name, is_dir, size });
        }
        Ok(out)
    }

    fn stat(&mut self, path: &str) -> Result<FileStat> {
        let inode = self.resolve(path)?;
        let link_target = if inode.is_symlink() {
            self.symlink_target(&inode).ok()
        } else {
            None
        };
        Ok(FileStat {
            size: inode.size,
            is_dir: inode.is_dir(),
            created: ts(inode.crtime),
            modified: ts(inode.mtime),
            accessed: ts(inode.atime),
            changed: ts(inode.ctime),
            mode: inode.mode as u32,
            uid: inode.uid,
            gid: inode.gid,
            link_target,
        })
    }
}
