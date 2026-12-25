pub mod ext4;
pub mod localfs;
pub mod ntfsfs;

use anyhow::Result;

#[derive(Debug, Clone, Default)]
pub struct FileStat {
    pub size: u64,
    pub is_dir: bool,
    pub created: Option<i64>,
    pub modified: Option<i64>,
    pub accessed: Option<i64>,
    pub changed: Option<i64>,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub link_target: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DirEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
}

pub trait FileSystem {
    fn kind(&self) -> &'static str;
    fn read_file(&mut self, path: &str) -> Result<Vec<u8>>;
    fn read_file_limited(&mut self, path: &str, max: u64) -> Result<Vec<u8>>;
    fn list_dir(&mut self, path: &str) -> Result<Vec<DirEntry>>;
    fn stat(&mut self, path: &str) -> Result<FileStat>;
    fn exists(&mut self, path: &str) -> bool {
        self.stat(path).is_ok()
    }
    fn glob_dir(&mut self, dir: &str, pattern: &str) -> Vec<String> {
        let pat = pattern.to_lowercase();
        let mut out = Vec::new();
        if let Ok(entries) = self.list_dir(dir) {
            for e in entries {
                if e.is_dir {
                    continue;
                }
                if simple_match(&e.name.to_lowercase(), &pat) {
                    out.push(format!("{}/{}", dir.trim_end_matches('/'), e.name));
                }
            }
        }
        out
    }
    fn walk(&mut self, dir: &str, max_depth: usize, out: &mut Vec<(String, DirEntry)>) {
        if max_depth == 0 {
            return;
        }
        let entries = match self.list_dir(dir) {
            Ok(e) => e,
            Err(_) => return,
        };
        for e in entries {
            if e.name == "." || e.name == ".." {
                continue;
            }
            let full = format!("{}/{}", dir.trim_end_matches('/'), e.name);
            out.push((full.clone(), e.clone()));
            if e.is_dir {
                self.walk(&full, max_depth - 1, out);
            }
        }
    }
}

pub fn simple_match(name: &str, pattern: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(rest) = pattern.strip_prefix('*') {
        if let Some(core) = rest.strip_suffix('*') {
            return name.contains(core);
        }
        return name.ends_with(rest);
    }
    if let Some(core) = pattern.strip_suffix('*') {
        return name.starts_with(core);
    }
    name == pattern
}

pub fn split_path(path: &str) -> Vec<String> {
    path.replace('\\', "/")
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .map(|s| s.to_string())
        .collect()
}

pub fn strip_drive(path: &str) -> String {
    let p = path.replace('\\', "/");
    if p.len() > 2 && p.as_bytes()[1] == b':' {
        p[2..].to_string()
    } else {
        p
    }
}
