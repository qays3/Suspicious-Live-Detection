use super::{ensure, read_u32_be, read_u64_be, Volume};
use anyhow::Result;
use flate2::read::DeflateDecoder;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

pub struct Qcow2Volume {
    f: File,
    path: PathBuf,
    size: u64,
    cluster_bits: u32,
    cluster_size: u64,
    l2_bits: u32,
    l1: Vec<u64>,
    backing: Option<Box<Qcow2Volume>>,
    backing_raw: Option<Box<dyn Volume>>,
}

impl Qcow2Volume {
    pub fn open(path: &Path) -> Result<Qcow2Volume> {
        Self::open_depth(path, 0)
    }

    fn open_depth(path: &Path, depth: u32) -> Result<Qcow2Volume> {
        ensure(depth < 8, "qcow2 backing chain too deep")?;
        let mut f = File::open(path)?;
        let mut h = [0u8; 104];
        f.read_exact(&mut h)?;
        ensure(&h[0..4] == b"QFI\xfb", "qcow2 magic not found")?;
        let version = read_u32_be(&h, 4);
        ensure(version == 2 || version == 3, "unsupported qcow2 version")?;
        let backing_off = read_u64_be(&h, 8);
        let backing_len = read_u32_be(&h, 16);
        let cluster_bits = read_u32_be(&h, 20);
        ensure((9..=21).contains(&cluster_bits), "bad qcow2 cluster bits")?;
        let size = read_u64_be(&h, 24);
        let crypt = read_u32_be(&h, 32);
        ensure(crypt == 0, "encrypted qcow2 is not supported")?;
        let l1_size = read_u32_be(&h, 36);
        let l1_offset = read_u64_be(&h, 40);
        if version == 3 {
            let incompat = read_u64_be(&h, 72);
            ensure(incompat & 0x10 == 0, "qcow2 extended l2 entries are not supported")?;
            ensure(incompat & 0x02 == 0, "qcow2 corrupt flag is set")?;
        }
        let cluster_size = 1u64 << cluster_bits;
        let l2_bits = cluster_bits - 3;
        let mut l1 = vec![0u64; l1_size as usize];
        if l1_size > 0 {
            let mut raw = vec![0u8; l1_size as usize * 8];
            f.seek(SeekFrom::Start(l1_offset))?;
            f.read_exact(&mut raw)?;
            for (i, c) in raw.chunks_exact(8).enumerate() {
                l1[i] = read_u64_be(c, 0);
            }
        }
        let mut backing = None;
        let mut backing_raw = None;
        if backing_off != 0 && backing_len > 0 && backing_len < 4096 {
            let mut nb = vec![0u8; backing_len as usize];
            f.seek(SeekFrom::Start(backing_off))?;
            f.read_exact(&mut nb)?;
            let name = String::from_utf8_lossy(&nb).to_string();
            let bp = if Path::new(&name).is_absolute() {
                PathBuf::from(&name)
            } else {
                path.parent().unwrap_or(Path::new(".")).join(&name)
            };
            if bp.exists() {
                match super::sniff_format(&bp) {
                    Ok(super::ImageFormat::Qcow2) => {
                        backing = Some(Box::new(Self::open_depth(&bp, depth + 1)?));
                    }
                    Ok(other) => {
                        backing_raw = super::open_image_as(&bp, other).ok();
                    }
                    Err(_) => {}
                }
            }
        }
        Ok(Qcow2Volume {
            f,
            path: path.to_path_buf(),
            size,
            cluster_bits,
            cluster_size,
            l2_bits,
            l1,
            backing,
            backing_raw,
        })
    }

    fn l2_entry(&mut self, cluster: u64) -> io::Result<u64> {
        let l2_entries = 1u64 << self.l2_bits;
        let l1_index = (cluster / l2_entries) as usize;
        let l2_index = cluster % l2_entries;
        let l1e = match self.l1.get(l1_index) {
            Some(v) => *v,
            None => return Ok(0),
        };
        let l2_off = l1e & 0x00ff_ffff_ffff_fe00;
        if l2_off == 0 {
            return Ok(0);
        }
        let mut raw = [0u8; 8];
        self.f.seek(SeekFrom::Start(l2_off + l2_index * 8))?;
        self.f.read_exact(&mut raw)?;
        Ok(read_u64_be(&raw, 0))
    }

    fn read_cluster(&mut self, cluster: u64, in_cl: u64, buf: &mut [u8]) -> io::Result<()> {
        let entry = self.l2_entry(cluster)?;
        let compressed = entry & (1u64 << 62) != 0;
        if entry == 0 || (entry & !(1u64 << 63)) == 0 {
            let base = cluster * self.cluster_size + in_cl;
            if let Some(b) = self.backing.as_mut() {
                return b.read_at(base, buf);
            }
            if let Some(b) = self.backing_raw.as_mut() {
                if base + buf.len() as u64 <= b.size() {
                    return b.read_at(base, buf);
                }
            }
            buf.fill(0);
            return Ok(());
        }
        if compressed {
            let x = self.cluster_bits - 8;
            let mask = (1u64 << (62 - x)) - 1;
            let off = entry & mask;
            let nb_sectors = ((entry >> (62 - x)) & ((1u64 << x) - 1)) + 1;
            let csize = nb_sectors * 512;
            let mut craw = vec![0u8; csize as usize];
            self.f.seek(SeekFrom::Start(off))?;
            let _ = self.f.read(&mut craw)?;
            let mut dec = DeflateDecoder::new(&craw[..]);
            let mut out = Vec::with_capacity(self.cluster_size as usize);
            dec.read_to_end(&mut out).ok();
            out.resize(self.cluster_size as usize, 0);
            let s = in_cl as usize;
            buf.copy_from_slice(&out[s..s + buf.len()]);
            return Ok(());
        }
        if entry & 1 != 0 {
            buf.fill(0);
            return Ok(());
        }
        let off = entry & 0x00ff_ffff_ffff_fe00;
        self.f.seek(SeekFrom::Start(off + in_cl))?;
        self.f.read_exact(buf)
    }
}

impl Volume for Qcow2Volume {
    fn size(&self) -> u64 {
        self.size
    }
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        let cs = self.cluster_size;
        let mut done = 0usize;
        while done < buf.len() {
            let cur = off + done as u64;
            let cluster = cur / cs;
            let in_cl = cur % cs;
            let n = ((cs - in_cl) as usize).min(buf.len() - done);
            self.read_cluster(cluster, in_cl, &mut buf[done..done + n])?;
            done += n;
        }
        Ok(())
    }
    fn describe(&self) -> String {
        format!("qcow2:{}", self.path.display())
    }
}
