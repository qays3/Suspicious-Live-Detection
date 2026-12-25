use super::{ensure, read_u32, read_u64, Volume};
use anyhow::{anyhow, Result};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

pub struct SparseVmdk {
    f: File,
    path: PathBuf,
    capacity_sectors: u64,
    grain_sectors: u64,
    gtes_per_gt: u32,
    gd_offset_sectors: u64,
    compressed: bool,
    gd: Vec<u32>,
}

impl SparseVmdk {
    pub fn open(path: &Path) -> Result<(SparseVmdk, Option<String>)> {
        let mut f = File::open(path)?;
        let mut h = [0u8; 512];
        f.read_exact(&mut h)?;
        ensure(&h[0..4] == b"KDMV", "vmdk sparse magic not found")?;
        let flags = read_u32(&h, 8);
        let capacity_sectors = read_u64(&h, 12);
        let grain_sectors = read_u64(&h, 20);
        let desc_off = read_u64(&h, 28);
        let desc_size = read_u64(&h, 36);
        let gtes_per_gt = read_u32(&h, 44);
        let gd_offset = read_u64(&h, 56);
        let rgd_offset = read_u64(&h, 48);
        let compress_algo = super::read_u16(&h, 77);
        let compressed = compress_algo != 0 || flags & 0x10000 != 0;
        ensure(grain_sectors > 0, "bad vmdk grain size")?;
        ensure(gtes_per_gt > 0, "bad vmdk grain table size")?;

        let mut descriptor = None;
        if desc_off > 0 && desc_size > 0 && desc_size < 4096 {
            let mut raw = vec![0u8; (desc_size * 512) as usize];
            f.seek(SeekFrom::Start(desc_off * 512))?;
            if f.read_exact(&mut raw).is_ok() {
                let t = String::from_utf8_lossy(&raw).trim_end_matches('\0').to_string();
                if !t.trim().is_empty() {
                    descriptor = Some(t);
                }
            }
        }

        let use_gd = if gd_offset != 0 && gd_offset != u64::MAX {
            gd_offset
        } else {
            rgd_offset
        };
        let total_grains = capacity_sectors.div_ceil(grain_sectors);
        let gd_entries = total_grains.div_ceil(gtes_per_gt as u64) as usize;
        let mut gd = Vec::new();
        if use_gd != 0 && use_gd != u64::MAX && gd_entries > 0 {
            let mut raw = vec![0u8; gd_entries * 4];
            f.seek(SeekFrom::Start(use_gd * 512))?;
            let got = f.read(&mut raw)?;
            raw.truncate(got - got % 4);
            gd = raw.chunks_exact(4).map(|c| read_u32(c, 0)).collect();
        }

        Ok((
            SparseVmdk {
                f,
                path: path.to_path_buf(),
                capacity_sectors,
                grain_sectors,
                gtes_per_gt,
                gd_offset_sectors: use_gd,
                compressed,
                gd,
            },
            descriptor,
        ))
    }

    fn grain_offset(&mut self, grain: u64) -> io::Result<u64> {
        let gd_index = (grain / self.gtes_per_gt as u64) as usize;
        let gt_index = grain % self.gtes_per_gt as u64;
        let gt_sector = match self.gd.get(gd_index) {
            Some(v) => *v as u64,
            None => return Ok(0),
        };
        if gt_sector == 0 {
            return Ok(0);
        }
        let mut raw = [0u8; 4];
        self.f.seek(SeekFrom::Start(gt_sector * 512 + gt_index * 4))?;
        self.f.read_exact(&mut raw)?;
        Ok(read_u32(&raw, 0) as u64)
    }
}

impl Volume for SparseVmdk {
    fn size(&self) -> u64 {
        self.capacity_sectors * 512
    }
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        if self.compressed {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "stream optimized or compressed vmdk is not supported",
            ));
        }
        if self.gd_offset_sectors == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "vmdk grain directory missing"));
        }
        let gsz = self.grain_sectors * 512;
        let mut done = 0usize;
        while done < buf.len() {
            let cur = off + done as u64;
            let grain = cur / gsz;
            let in_grain = cur % gsz;
            let n = ((gsz - in_grain) as usize).min(buf.len() - done);
            let sector = self.grain_offset(grain)?;
            if sector <= 1 {
                buf[done..done + n].fill(0);
            } else {
                self.f.seek(SeekFrom::Start(sector * 512 + in_grain))?;
                self.f.read_exact(&mut buf[done..done + n])?;
            }
            done += n;
        }
        Ok(())
    }
    fn describe(&self) -> String {
        format!("vmdk-sparse:{}", self.path.display())
    }
}

pub struct FlatExtent {
    f: File,
    path: PathBuf,
    base: u64,
    len: u64,
}

impl Volume for FlatExtent {
    fn size(&self) -> u64 {
        self.len
    }
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        self.f.seek(SeekFrom::Start(self.base + off))?;
        self.f.read_exact(buf)
    }
    fn describe(&self) -> String {
        format!("vmdk-flat:{}", self.path.display())
    }
}

struct Piece {
    start: u64,
    len: u64,
    vol: Box<dyn Volume>,
}

pub struct ConcatVolume {
    pieces: Vec<Piece>,
    total: u64,
    label: String,
}

impl ConcatVolume {
    pub fn new(label: &str) -> ConcatVolume {
        ConcatVolume { pieces: Vec::new(), total: 0, label: label.to_string() }
    }
    pub fn push(&mut self, vol: Box<dyn Volume>, len: u64) {
        let start = self.total;
        self.pieces.push(Piece { start, len, vol });
        self.total += len;
    }
    pub fn piece_count(&self) -> usize {
        self.pieces.len()
    }
}

impl Volume for ConcatVolume {
    fn size(&self) -> u64 {
        self.total
    }
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        let mut done = 0usize;
        while done < buf.len() {
            let cur = off + done as u64;
            let p = self
                .pieces
                .iter_mut()
                .find(|p| cur >= p.start && cur < p.start + p.len);
            let p = match p {
                Some(p) => p,
                None => {
                    buf[done..].fill(0);
                    return Ok(());
                }
            };
            let in_p = cur - p.start;
            let n = ((p.len - in_p) as usize).min(buf.len() - done);
            p.vol.read_at(in_p, &mut buf[done..done + n])?;
            done += n;
        }
        Ok(())
    }
    fn describe(&self) -> String {
        format!("vmdk-multi:{} ({} extents)", self.label, self.pieces.len())
    }
}

#[derive(Debug, Clone)]
pub struct ExtentLine {
    pub access: String,
    pub sectors: u64,
    pub kind: String,
    pub file: String,
    pub offset: u64,
}

pub fn parse_descriptor(text: &str) -> Vec<ExtentLine> {
    let mut out = Vec::new();
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let up = l.split_whitespace().next().unwrap_or("").to_uppercase();
        if !matches!(up.as_str(), "RW" | "RDONLY" | "NOACCESS") {
            continue;
        }
        let mut parts: Vec<String> = Vec::new();
        let mut cur = String::new();
        let mut inq = false;
        for ch in l.chars() {
            match ch {
                '"' => inq = !inq,
                c if c.is_whitespace() && !inq => {
                    if !cur.is_empty() {
                        parts.push(std::mem::take(&mut cur));
                    }
                }
                c => cur.push(c),
            }
        }
        if !cur.is_empty() {
            parts.push(cur);
        }
        if parts.len() < 3 {
            continue;
        }
        let sectors = parts[1].parse::<u64>().unwrap_or(0);
        let kind = parts[2].to_uppercase();
        let file = parts.get(3).cloned().unwrap_or_default();
        let offset = parts.get(4).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
        out.push(ExtentLine { access: up, sectors, kind, file, offset });
    }
    out
}

pub fn open(path: &Path) -> Result<Box<dyn Volume>> {
    let mut head = [0u8; 4];
    {
        let mut f = File::open(path)?;
        let _ = f.read(&mut head)?;
    }
    let dir = path.parent().unwrap_or(Path::new(".")).to_path_buf();

    let descriptor_text: Option<String> = if &head == b"KDMV" {
        let (sparse, desc) = SparseVmdk::open(path)?;
        match desc {
            Some(d) => {
                let ext = parse_descriptor(&d);
                let self_only = ext.len() <= 1
                    && ext
                        .first()
                        .map(|e| e.kind.contains("SPARSE"))
                        .unwrap_or(true);
                if self_only {
                    return Ok(Box::new(sparse));
                }
                Some(d)
            }
            None => return Ok(Box::new(sparse)),
        }
    } else {
        let mut t = String::new();
        File::open(path)?.take(1 << 20).read_to_string(&mut t).ok();
        Some(t)
    };

    let text = descriptor_text.ok_or_else(|| anyhow!("vmdk descriptor not readable"))?;
    let extents = parse_descriptor(&text);
    ensure(!extents.is_empty(), "vmdk descriptor has no extents")?;
    let mut concat = ConcatVolume::new(&path.display().to_string());
    for e in &extents {
        let len = e.sectors * 512;
        if e.file.is_empty() {
            concat.push(Box::new(super::raw::MemVolume::new(vec![0u8; 0])), len);
            continue;
        }
        let p = if Path::new(&e.file).is_absolute() {
            PathBuf::from(&e.file)
        } else {
            dir.join(&e.file)
        };
        if !p.exists() {
            concat.push(Box::new(super::raw::MemVolume::new(Vec::new())), len);
            continue;
        }
        if e.kind.contains("FLAT") || e.kind.contains("VMFS") {
            let f = File::open(&p)?;
            concat.push(
                Box::new(FlatExtent {
                    f,
                    path: p.clone(),
                    base: e.offset * 512,
                    len,
                }),
                len,
            );
        } else if e.kind.contains("SPARSE") {
            let (sp, _) = SparseVmdk::open(&p)?;
            let l = if len > 0 { len } else { sp.size() };
            concat.push(Box::new(sp), l);
        } else if e.kind.contains("ZERO") {
            concat.push(Box::new(super::raw::MemVolume::new(Vec::new())), len);
        } else {
            let v = super::open_image(&p)?;
            let l = if len > 0 { len } else { v.size() };
            concat.push(v, l);
        }
    }
    Ok(Box::new(concat))
}
