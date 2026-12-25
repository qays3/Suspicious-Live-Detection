use super::{ensure, read_u32, read_u64, Volume};
use anyhow::Result;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

pub struct VdiVolume {
    f: File,
    path: PathBuf,
    size: u64,
    block_size: u32,
    block_extra: u32,
    offset_data: u64,
    map: Vec<u32>,
    static_image: bool,
}

impl VdiVolume {
    pub fn open(path: &Path) -> Result<VdiVolume> {
        let mut f = File::open(path)?;
        let mut h = vec![0u8; 0x200];
        f.read_exact(&mut h)?;
        ensure(&h[0x40..0x44] == b"\x7f\x10\xda\xbe", "vdi magic not found")?;
        let image_type = read_u32(&h, 0x4c);
        let offset_blocks = read_u32(&h, 0x154) as u64;
        let offset_data = read_u32(&h, 0x158) as u64;
        let size = read_u64(&h, 0x170);
        let block_size = read_u32(&h, 0x178);
        let block_extra = read_u32(&h, 0x17c);
        let blocks_in_image = read_u32(&h, 0x180);
        ensure(block_size > 0, "bad vdi block size")?;
        let mut map = Vec::new();
        if image_type != 2 {
            let mut raw = vec![0u8; blocks_in_image as usize * 4];
            f.seek(SeekFrom::Start(offset_blocks))?;
            f.read_exact(&mut raw)?;
            map = raw.chunks_exact(4).map(|c| read_u32(c, 0)).collect();
        }
        Ok(VdiVolume {
            f,
            path: path.to_path_buf(),
            size,
            block_size,
            block_extra,
            offset_data,
            map,
            static_image: image_type == 2,
        })
    }
}

impl Volume for VdiVolume {
    fn size(&self) -> u64 {
        self.size
    }
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        if self.static_image {
            self.f.seek(SeekFrom::Start(self.offset_data + off))?;
            return self.f.read_exact(buf);
        }
        let bs = self.block_size as u64;
        let stride = bs + self.block_extra as u64;
        let mut done = 0usize;
        while done < buf.len() {
            let cur = off + done as u64;
            let blk = (cur / bs) as usize;
            let in_blk = cur % bs;
            let n = ((bs - in_blk) as usize).min(buf.len() - done);
            let entry = self.map.get(blk).copied().unwrap_or(0xFFFF_FFFF);
            if entry >= 0xFFFF_FFFE {
                buf[done..done + n].fill(0);
            } else {
                let p = self.offset_data + entry as u64 * stride + self.block_extra as u64 + in_blk;
                self.f.seek(SeekFrom::Start(p))?;
                self.f.read_exact(&mut buf[done..done + n])?;
            }
            done += n;
        }
        Ok(())
    }
    fn describe(&self) -> String {
        format!("vdi:{}", self.path.display())
    }
}
