pub mod part;
pub mod qcow2;
pub mod raw;
pub mod vdi;
pub mod vhd;
pub mod vhdx;
pub mod vmdk;

use anyhow::{bail, Result};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

pub trait Volume: Send {
    fn size(&self) -> u64;
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> io::Result<()>;
    fn describe(&self) -> String {
        "volume".to_string()
    }
}

pub struct VolumeCursor {
    inner: Box<dyn Volume>,
    pos: u64,
    base: u64,
    len: u64,
}

impl VolumeCursor {
    pub fn new(inner: Box<dyn Volume>) -> VolumeCursor {
        let len = inner.size();
        VolumeCursor { inner, pos: 0, base: 0, len }
    }
    pub fn slice(inner: Box<dyn Volume>, base: u64, len: u64) -> VolumeCursor {
        VolumeCursor { inner, pos: 0, base, len }
    }
    pub fn len(&self) -> u64 {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn describe(&self) -> String {
        self.inner.describe()
    }
    pub fn read_exact_at(&mut self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        self.inner.read_at(self.base + off, buf)
    }
}

impl Read for VolumeCursor {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.len {
            return Ok(0);
        }
        let n = buf.len().min((self.len - self.pos) as usize);
        self.inner.read_at(self.base + self.pos, &mut buf[..n])?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for VolumeCursor {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let np = match pos {
            SeekFrom::Start(v) => v as i128,
            SeekFrom::End(v) => self.len as i128 + v as i128,
            SeekFrom::Current(v) => self.pos as i128 + v as i128,
        };
        if np < 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "negative seek"));
        }
        self.pos = np as u64;
        Ok(self.pos)
    }
}

pub struct SubVolume {
    inner: Box<dyn Volume>,
    base: u64,
    len: u64,
    label: String,
}

impl SubVolume {
    pub fn new(inner: Box<dyn Volume>, base: u64, len: u64, label: &str) -> SubVolume {
        SubVolume { inner, base, len, label: label.to_string() }
    }
}

impl Volume for SubVolume {
    fn size(&self) -> u64 {
        self.len
    }
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        if off + buf.len() as u64 > self.len {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "sub volume overrun"));
        }
        self.inner.read_at(self.base + off, buf)
    }
    fn describe(&self) -> String {
        format!("{} [{}]", self.inner.describe(), self.label)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageFormat {
    Raw,
    Vhd,
    Vhdx,
    Vdi,
    Qcow2,
    Vmdk,
}

impl ImageFormat {
    pub fn as_str(&self) -> &'static str {
        match self {
            ImageFormat::Raw => "raw",
            ImageFormat::Vhd => "vhd",
            ImageFormat::Vhdx => "vhdx",
            ImageFormat::Vdi => "vdi",
            ImageFormat::Qcow2 => "qcow2",
            ImageFormat::Vmdk => "vmdk",
        }
    }
}

pub fn sniff_format(path: &Path) -> Result<ImageFormat> {
    let mut f = std::fs::File::open(path)?;
    let mut head = [0u8; 512];
    let n = f.read(&mut head)?;
    let head = &head[..n];
    if head.len() >= 8 {
        if &head[0..8] == b"vhdxfile" {
            return Ok(ImageFormat::Vhdx);
        }
        if &head[0..4] == b"QFI\xfb" {
            return Ok(ImageFormat::Qcow2);
        }
        if &head[0..4] == b"KDMV" || &head[0..4] == b"COWD" {
            return Ok(ImageFormat::Vmdk);
        }
        if head.starts_with(b"# Disk Descriptor") || head.windows(7).any(|w| w == b"version") && head.windows(12).any(|w| w == b"createType=\"".as_ref() || w == b"# Extent des".as_ref()) {
            return Ok(ImageFormat::Vmdk);
        }
        if head.len() >= 68 && &head[64..68] == b"\x7f\x10\xda\xbe" {
            return Ok(ImageFormat::Vdi);
        }
        if head.starts_with(b"<<<") {
            return Ok(ImageFormat::Vdi);
        }
        if head.starts_with(b"conectix") {
            return Ok(ImageFormat::Vhd);
        }
    }
    let meta = f.metadata()?;
    if meta.len() >= 512 {
        let mut foot = [0u8; 512];
        f.seek(SeekFrom::End(-512))?;
        f.read_exact(&mut foot)?;
        if foot.starts_with(b"conectix") {
            return Ok(ImageFormat::Vhd);
        }
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();
    match ext.as_str() {
        "vhd" => Ok(ImageFormat::Vhd),
        "vhdx" | "avhdx" => Ok(ImageFormat::Vhdx),
        "vdi" => Ok(ImageFormat::Vdi),
        "qcow2" | "qcow" => Ok(ImageFormat::Qcow2),
        "vmdk" => Ok(ImageFormat::Vmdk),
        "img" | "raw" | "dd" | "bin" | "hdd" | "e01" => Ok(ImageFormat::Raw),
        _ => Ok(ImageFormat::Raw),
    }
}

pub fn open_image(path: &Path) -> Result<Box<dyn Volume>> {
    let fmt = sniff_format(path)?;
    open_image_as(path, fmt)
}

pub fn open_image_as(path: &Path, fmt: ImageFormat) -> Result<Box<dyn Volume>> {
    match fmt {
        ImageFormat::Raw => Ok(Box::new(raw::RawVolume::open(path)?)),
        ImageFormat::Vhd => Ok(Box::new(vhd::VhdVolume::open(path)?)),
        ImageFormat::Vhdx => Ok(Box::new(vhdx::VhdxVolume::open(path)?)),
        ImageFormat::Vdi => Ok(Box::new(vdi::VdiVolume::open(path)?)),
        ImageFormat::Qcow2 => Ok(Box::new(qcow2::Qcow2Volume::open(path)?)),
        ImageFormat::Vmdk => vmdk::open(path),
    }
}

fn take<const N: usize>(b: &[u8], o: usize) -> [u8; N] {
    let mut a = [0u8; N];
    if o < b.len() {
        let end = (o + N).min(b.len());
        let n = end - o;
        a[..n].copy_from_slice(&b[o..end]);
    }
    a
}

pub fn read_u8(b: &[u8], o: usize) -> u8 {
    b.get(o).copied().unwrap_or(0)
}
pub fn read_u16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes(take::<2>(b, o))
}
pub fn read_u32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(take::<4>(b, o))
}
pub fn read_u64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(take::<8>(b, o))
}
pub fn read_u16_be(b: &[u8], o: usize) -> u16 {
    u16::from_be_bytes(take::<2>(b, o))
}
pub fn read_u32_be(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes(take::<4>(b, o))
}
pub fn read_u64_be(b: &[u8], o: usize) -> u64 {
    u64::from_be_bytes(take::<8>(b, o))
}

pub fn ensure(cond: bool, msg: &str) -> Result<()> {
    if !cond {
        bail!("{msg}");
    }
    Ok(())
}
