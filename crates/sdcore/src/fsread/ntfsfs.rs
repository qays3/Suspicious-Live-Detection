use super::{split_path, strip_drive, DirEntry, FileStat, FileSystem};
use crate::disk::{Volume, VolumeCursor};
use crate::timeconv::filetime_to_ms;
use anyhow::{anyhow, bail, Result};
use ntfs::indexes::NtfsFileNameIndex;
use ntfs::structured_values::NtfsFileNamespace;
use ntfs::{Ntfs, NtfsFile, NtfsReadSeek};

pub struct NtfsFs {
    fs: VolumeCursor,
    ntfs: Ntfs,
    label: String,
}

impl NtfsFs {
    pub fn open(vol: Box<dyn Volume>, base: u64, len: u64) -> Result<NtfsFs> {
        let label = vol.describe();
        let mut cur = VolumeCursor::slice(vol, base, len);
        let mut ntfs = Ntfs::new(&mut cur)?;
        ntfs.read_upcase_table(&mut cur).ok();
        Ok(NtfsFs { fs: cur, ntfs, label })
    }

    pub fn label(&self) -> &str {
        &self.label
    }

    pub fn serial(&self) -> u64 {
        self.ntfs.serial_number()
    }

    fn resolve<'a>(ntfs: &'a Ntfs, fs: &mut VolumeCursor, path: &str) -> Result<NtfsFile<'a>> {
        let parts = split_path(&strip_drive(path));
        let mut cur = ntfs.root_directory(fs)?;
        for p in parts {
            let index = cur.directory_index(fs)?;
            let mut finder = index.finder();
            let found = NtfsFileNameIndex::find(&mut finder, ntfs, fs, &p);
            let entry = match found {
                Some(e) => e?,
                None => bail!("path component not found: {p}"),
            };
            cur = entry.to_file(ntfs, fs)?;
        }
        Ok(cur)
    }

    pub fn read_mft_raw(&mut self, max: u64) -> Result<Vec<u8>> {
        let mft = self.ntfs.file(&mut self.fs, 0)?;
        read_data(&self.ntfs, &mut self.fs, &mft, "", max)
    }

    pub fn read_stream(&mut self, path: &str, stream: &str, max: u64) -> Result<Vec<u8>> {
        let ntfs = &self.ntfs;
        let fs = &mut self.fs;
        let file = Self::resolve(ntfs, fs, path)?;
        read_data(ntfs, fs, &file, stream, max)
    }
}

fn read_data(
    _ntfs: &Ntfs,
    fs: &mut VolumeCursor,
    file: &NtfsFile<'_>,
    stream: &str,
    max: u64,
) -> Result<Vec<u8>> {
    let item = file
        .data(fs, stream)
        .ok_or_else(|| anyhow!("no data stream"))?;
    let item = item?;
    let attr = item.to_attribute()?;
    let mut value = attr.value(fs)?;
    let total = value.len().min(max);
    let mut out = vec![0u8; total as usize];
    let mut done = 0usize;
    while done < out.len() {
        let n = value.read(fs, &mut out[done..])?;
        if n == 0 {
            break;
        }
        done += n;
    }
    out.truncate(done);
    Ok(out)
}

impl FileSystem for NtfsFs {
    fn kind(&self) -> &'static str {
        "ntfs"
    }

    fn read_file(&mut self, path: &str) -> Result<Vec<u8>> {
        self.read_file_limited(path, 2 << 30)
    }

    fn read_file_limited(&mut self, path: &str, max: u64) -> Result<Vec<u8>> {
        let ntfs = &self.ntfs;
        let fs = &mut self.fs;
        let file = Self::resolve(ntfs, fs, path)?;
        read_data(ntfs, fs, &file, "", max)
    }

    fn list_dir(&mut self, path: &str) -> Result<Vec<DirEntry>> {
        let ntfs = &self.ntfs;
        let fs = &mut self.fs;
        let dir = Self::resolve(ntfs, fs, path)?;
        let index = dir.directory_index(fs)?;
        let mut iter = index.entries();
        let mut out = Vec::new();
        while let Some(entry) = iter.next(fs) {
            let entry = match entry {
                Ok(e) => e,
                Err(_) => continue,
            };
            let key = match entry.key() {
                Some(Ok(k)) => k,
                _ => continue,
            };
            if key.namespace() == NtfsFileNamespace::Dos {
                continue;
            }
            let name = key.name().to_string_lossy();
            if name == "." {
                continue;
            }
            out.push(DirEntry {
                name,
                is_dir: key.is_directory(),
                size: key.data_size(),
            });
        }
        Ok(out)
    }

    fn stat(&mut self, path: &str) -> Result<FileStat> {
        let ntfs = &self.ntfs;
        let fs = &mut self.fs;
        let file = Self::resolve(ntfs, fs, path)?;
        let info = file.info()?;
        let size = match file.data(fs, "") {
            Some(Ok(item)) => match item.to_attribute() {
                Ok(attr) => attr.value_length(),
                Err(_) => 0,
            },
            _ => 0,
        };
        Ok(FileStat {
            size,
            is_dir: file.is_directory(),
            created: filetime_to_ms(info.creation_time().nt_timestamp()),
            modified: filetime_to_ms(info.modification_time().nt_timestamp()),
            accessed: filetime_to_ms(info.access_time().nt_timestamp()),
            changed: filetime_to_ms(info.mft_record_modification_time().nt_timestamp()),
            mode: 0,
            uid: 0,
            gid: 0,
            link_target: None,
        })
    }
}
