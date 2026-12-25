use super::{strip_drive, DirEntry, FileStat, FileSystem};
use anyhow::Result;
use std::path::{Path, PathBuf};

pub struct LocalFs {
    root: PathBuf,
    label: String,
}

impl LocalFs {
    pub fn new(root: &Path) -> LocalFs {
        LocalFs {
            root: root.to_path_buf(),
            label: format!("local:{}", root.display()),
        }
    }
    pub fn label(&self) -> &str {
        &self.label
    }
    fn resolve(&self, path: &str) -> PathBuf {
        let p = strip_drive(path);
        let rel = p.trim_start_matches('/');
        self.root.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR))
    }
}

fn ms(t: std::io::Result<std::time::SystemTime>) -> Option<i64> {
    t.ok()
        .and_then(|v| v.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
}

impl FileSystem for LocalFs {
    fn kind(&self) -> &'static str {
        "local"
    }
    fn read_file(&mut self, path: &str) -> Result<Vec<u8>> {
        Ok(std::fs::read(self.resolve(path))?)
    }
    fn read_file_limited(&mut self, path: &str, max: u64) -> Result<Vec<u8>> {
        use std::io::Read;
        let mut f = std::fs::File::open(self.resolve(path))?;
        let mut out = Vec::new();
        f.by_ref().take(max).read_to_end(&mut out)?;
        Ok(out)
    }
    fn list_dir(&mut self, path: &str) -> Result<Vec<DirEntry>> {
        let mut out = Vec::new();
        for e in std::fs::read_dir(self.resolve(path))? {
            let e = match e {
                Ok(e) => e,
                Err(_) => continue,
            };
            let meta = e.metadata();
            out.push(DirEntry {
                name: e.file_name().to_string_lossy().to_string(),
                is_dir: meta.as_ref().map(|m| m.is_dir()).unwrap_or(false),
                size: meta.as_ref().map(|m| m.len()).unwrap_or(0),
            });
        }
        Ok(out)
    }
    fn stat(&mut self, path: &str) -> Result<FileStat> {
        let p = self.resolve(path);
        let meta = std::fs::symlink_metadata(&p)?;
        let link_target = if meta.file_type().is_symlink() {
            std::fs::read_link(&p).ok().map(|t| t.to_string_lossy().to_string())
        } else {
            None
        };
        #[cfg(unix)]
        let (mode, uid, gid) = {
            use std::os::unix::fs::MetadataExt;
            (meta.mode(), meta.uid(), meta.gid())
        };
        #[cfg(not(unix))]
        let (mode, uid, gid) = (0u32, 0u32, 0u32);
        Ok(FileStat {
            size: meta.len(),
            is_dir: meta.is_dir(),
            created: ms(meta.created()),
            modified: ms(meta.modified()),
            accessed: ms(meta.accessed()),
            changed: ms(meta.modified()),
            mode,
            uid,
            gid,
            link_target,
        })
    }
}
