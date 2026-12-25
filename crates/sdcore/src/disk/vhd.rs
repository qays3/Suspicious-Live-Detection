use super::{ensure, read_u32_be, read_u64_be, Volume};
use anyhow::Result;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

pub struct VhdVolume {
    f: File,
    path: PathBuf,
    size: u64,
    dynamic: bool,
    block_size: u32,
    bitmap_sectors: u32,
    bat: Vec<u32>,
}

impl VhdVolume {
    pub fn open(path: &Path) -> Result<VhdVolume> {
        let mut f = File::open(path)?;
        let flen = f.metadata()?.len();
        ensure(flen >= 512, "vhd too small")?;
        let mut footer = [0u8; 512];
        f.seek(SeekFrom::End(-512))?;
        f.read_exact(&mut footer)?;
        if &footer[0..8] != b"conectix" {
            f.seek(SeekFrom::Start(0))?;
            f.read_exact(&mut footer)?;
            ensure(&footer[0..8] == b"conectix", "vhd footer not found")?;
        }
        let size = read_u64_be(&footer, 48);
        let disk_type = read_u32_be(&footer, 60);
        let data_offset = read_u64_be(&footer, 16);
        if disk_type == 2 {
            return Ok(VhdVolume {
                f,
                path: path.to_path_buf(),
                size,
                dynamic: false,
                block_size: 0,
                bitmap_sectors: 0,
                bat: Vec::new(),
            });
        }
        ensure(disk_type == 3 || disk_type == 4, "unsupported vhd disk type")?;
        let mut dyn_hdr = [0u8; 1024];
        f.seek(SeekFrom::Start(data_offset))?;
        f.read_exact(&mut dyn_hdr)?;
        ensure(&dyn_hdr[0..8] == b"cxsparse", "vhd dynamic header not found")?;
        let table_offset = read_u64_be(&dyn_hdr, 16);
        let max_entries = read_u32_be(&dyn_hdr, 28);
        let block_size = read_u32_be(&dyn_hdr, 32);
        ensure(block_size > 0 && block_size % 512 == 0, "bad vhd block size")?;
        let mut raw = vec![0u8; max_entries as usize * 4];
        f.seek(SeekFrom::Start(table_offset))?;
        f.read_exact(&mut raw)?;
        let bat: Vec<u32> = raw.chunks_exact(4).map(|c| read_u32_be(c, 0)).collect();
        let sectors_per_block = block_size / 512;
        let bitmap_bytes = sectors_per_block.div_ceil(8);
        let bitmap_sectors = bitmap_bytes.div_ceil(512);
        Ok(VhdVolume {
            f,
            path: path.to_path_buf(),
            size,
            dynamic: true,
            block_size,
            bitmap_sectors,
            bat,
        })
    }
}

impl Volume for VhdVolume {
    fn size(&self) -> u64 {
        self.size
    }
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        if !self.dynamic {
            self.f.seek(SeekFrom::Start(off))?;
            return self.f.read_exact(buf);
        }
        let bs = self.block_size as u64;
        let mut done = 0usize;
        while done < buf.len() {
            let cur = off + done as u64;
            let blk = (cur / bs) as usize;
            let in_blk = cur % bs;
            let n = ((bs - in_blk) as usize).min(buf.len() - done);
            let entry = self.bat.get(blk).copied().unwrap_or(0xFFFF_FFFF);
            if entry == 0xFFFF_FFFF {
                buf[done..done + n].fill(0);
            } else {
                let data_off = (entry as u64 + self.bitmap_sectors as u64) * 512 + in_blk;
                self.f.seek(SeekFrom::Start(data_off))?;
                self.f.read_exact(&mut buf[done..done + n])?;
            }
            done += n;
        }
        Ok(())
    }
    fn describe(&self) -> String {
        format!("vhd:{}", self.path.display())
    }
}
