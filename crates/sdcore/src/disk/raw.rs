use super::Volume;
use anyhow::Result;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

pub struct RawVolume {
    f: File,
    len: u64,
    path: PathBuf,
}

impl RawVolume {
    pub fn open(path: &Path) -> Result<RawVolume> {
        let f = File::open(path)?;
        let len = f.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(RawVolume { f, len, path: path.to_path_buf() })
    }

    pub fn open_device(path: &str, len_hint: u64) -> Result<RawVolume> {
        let f = File::open(path)?;
        let len = f.metadata().map(|m| m.len()).unwrap_or(0);
        let len = if len == 0 { len_hint } else { len };
        Ok(RawVolume { f, len, path: PathBuf::from(path) })
    }

    pub fn set_len(&mut self, len: u64) {
        self.len = len;
    }
}

impl Volume for RawVolume {
    fn size(&self) -> u64 {
        self.len
    }
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        self.f.seek(SeekFrom::Start(off))?;
        self.f.read_exact(buf)
    }
    fn describe(&self) -> String {
        format!("raw:{}", self.path.display())
    }
}

pub struct MemVolume {
    data: Vec<u8>,
}

impl MemVolume {
    pub fn new(data: Vec<u8>) -> MemVolume {
        MemVolume { data }
    }
}

impl Volume for MemVolume {
    fn size(&self) -> u64 {
        self.data.len() as u64
    }
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        let o = off as usize;
        if o + buf.len() > self.data.len() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "mem volume overrun"));
        }
        buf.copy_from_slice(&self.data[o..o + buf.len()]);
        Ok(())
    }
    fn describe(&self) -> String {
        "memory".to_string()
    }
}

pub struct SectorVolume {
    inner: Box<dyn Volume>,
    sector: u64,
    block: u64,
    cache: std::collections::BTreeMap<u64, Vec<u8>>,
    order: std::collections::VecDeque<u64>,
    max_blocks: usize,
    size: u64,
}

impl SectorVolume {
    pub fn new(inner: Box<dyn Volume>, sector: u64, block: u64, max_blocks: usize) -> SectorVolume {
        let size = inner.size();
        SectorVolume {
            inner,
            sector: sector.max(512),
            block: block.max(sector.max(512)),
            cache: std::collections::BTreeMap::new(),
            order: std::collections::VecDeque::new(),
            max_blocks: max_blocks.max(4),
            size,
        }
    }

    fn fetch(&mut self, block_index: u64) -> io::Result<()> {
        if self.cache.contains_key(&block_index) {
            return Ok(());
        }
        let off = block_index * self.block;
        let mut buf = vec![0u8; self.block as usize];
        match self.inner.read_at(off, &mut buf) {
            Ok(()) => {}
            Err(_) => {
                let mut got = 0usize;
                let mut tmp = vec![0u8; self.sector as usize];
                while got < buf.len() {
                    if self.inner.read_at(off + got as u64, &mut tmp).is_err() {
                        break;
                    }
                    let n = tmp.len().min(buf.len() - got);
                    buf[got..got + n].copy_from_slice(&tmp[..n]);
                    got += n;
                }
                if got == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "sector read failed",
                    ));
                }
            }
        }
        if self.order.len() >= self.max_blocks {
            if let Some(old) = self.order.pop_front() {
                self.cache.remove(&old);
            }
        }
        self.order.push_back(block_index);
        self.cache.insert(block_index, buf);
        Ok(())
    }
}

impl Volume for SectorVolume {
    fn size(&self) -> u64 {
        self.size
    }
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        let mut done = 0usize;
        while done < buf.len() {
            let cur = off + done as u64;
            let bi = cur / self.block;
            let within = (cur % self.block) as usize;
            self.fetch(bi)?;
            let blk = match self.cache.get(&bi) {
                Some(b) => b,
                None => {
                    return Err(io::Error::new(io::ErrorKind::Other, "cache miss"));
                }
            };
            let n = (self.block as usize - within).min(buf.len() - done);
            buf[done..done + n].copy_from_slice(&blk[within..within + n]);
            done += n;
        }
        Ok(())
    }
    fn describe(&self) -> String {
        format!("aligned({})", self.inner.describe())
    }
}
