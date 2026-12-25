use crate::disk::{read_u16, read_u32, read_u64};
use crate::timeconv::filetime_to_ms;
use anyhow::{bail, Result};

pub const BASE_BLOCK: usize = 4096;

#[derive(Debug, Clone)]
pub struct KeyNode {
    pub offset: u32,
    pub name: String,
    pub path: String,
    pub last_written: Option<i64>,
    pub subkey_count: u32,
    pub subkeys_offset: u32,
    pub values_count: u32,
    pub values_offset: u32,
    pub class_name: Option<String>,
}

#[derive(Debug, Clone)]
pub enum Data {
    None,
    String(String),
    MultiString(Vec<String>),
    Binary(Vec<u8>),
    U32(u32),
    U64(u64),
}

impl Data {
    pub fn as_string(&self) -> Option<String> {
        match self {
            Data::String(s) => Some(s.clone()),
            Data::MultiString(v) => Some(v.join(";")),
            Data::U32(v) => Some(v.to_string()),
            Data::U64(v) => Some(v.to_string()),
            _ => None,
        }
    }
    pub fn as_u32(&self) -> Option<u32> {
        match self {
            Data::U32(v) => Some(*v),
            Data::U64(v) => Some(*v as u32),
            Data::Binary(b) if b.len() >= 4 => Some(read_u32(b, 0)),
            _ => None,
        }
    }
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Data::U64(v) => Some(*v),
            Data::U32(v) => Some(*v as u64),
            Data::Binary(b) if b.len() >= 8 => Some(read_u64(b, 0)),
            _ => None,
        }
    }
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Data::Binary(b) => Some(b),
            _ => None,
        }
    }
    pub fn as_filetime_ms(&self) -> Option<i64> {
        self.as_u64().and_then(filetime_to_ms)
    }
    pub fn type_name(&self) -> &'static str {
        match self {
            Data::None => "none",
            Data::String(_) => "string",
            Data::MultiString(_) => "multi_string",
            Data::Binary(_) => "binary",
            Data::U32(_) => "u32",
            Data::U64(_) => "u64",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Value {
    pub name: String,
    pub data: Data,
    pub raw_type: u32,
}

pub struct Hive {
    data: Vec<u8>,
    root_offset: u32,
    pub file_name: String,
    pub last_written: Option<i64>,
    pub recovered_entries: u32,
    pub dirty: bool,
}

fn utf16le(b: &[u8]) -> String {
    let u: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&u).trim_end_matches('\0').to_string()
}

fn utf16le_multi(b: &[u8]) -> Vec<String> {
    let u: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let mut out = Vec::new();
    let mut cur: Vec<u16> = Vec::new();
    for ch in u {
        if ch == 0 {
            if !cur.is_empty() {
                out.push(String::from_utf16_lossy(&cur));
                cur.clear();
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        out.push(String::from_utf16_lossy(&cur));
    }
    out
}

impl Hive {
    pub fn from_bytes(data: Vec<u8>) -> Result<Hive> {
        if data.len() < BASE_BLOCK + 32 {
            bail!("hive too small");
        }
        if &data[0..4] != b"regf" {
            bail!("regf signature not found");
        }
        let seq1 = read_u32(&data, 4);
        let seq2 = read_u32(&data, 8);
        let ts = filetime_to_ms(read_u64(&data, 12));
        let root_offset = read_u32(&data, 36);
        let file_name = utf16le(&data[48..112]);
        Ok(Hive {
            data,
            root_offset,
            file_name,
            last_written: ts,
            recovered_entries: 0,
            dirty: seq1 != seq2,
        })
    }

    pub fn with_logs(primary: Vec<u8>, logs: Vec<Vec<u8>>) -> Result<Hive> {
        let mut hive = Hive::from_bytes(primary)?;
        if !hive.dirty || logs.is_empty() {
            return Ok(hive);
        }
        let primary_seq = read_u32(&hive.data, 4);
        let mut entries: Vec<(u32, usize, Vec<u8>)> = Vec::new();
        for log in &logs {
            if log.len() < BASE_BLOCK + 40 || &log[0..4] != b"regf" {
                continue;
            }
            let mut pos = BASE_BLOCK;
            while pos + 40 <= log.len() {
                if &log[pos..pos + 4] != b"HvLE" {
                    break;
                }
                let size = read_u32(log, pos + 4) as usize;
                if size < 40 || pos + size > log.len() {
                    break;
                }
                let seq = read_u32(log, pos + 12);
                entries.push((seq, pos, log.clone()));
                pos += size;
            }
        }
        entries.sort_by_key(|(seq, _, _)| *seq);
        let mut applied = 0u32;
        for (seq, pos, log) in entries {
            if seq < primary_seq {
                continue;
            }
            let count = read_u32(&log, pos + 20) as usize;
            if count > 65536 {
                continue;
            }
            let refs_start = pos + 40;
            let mut data_pos = refs_start + count * 8;
            for i in 0..count {
                let o = refs_start + i * 8;
                if o + 8 > log.len() {
                    break;
                }
                let page_off = read_u32(&log, o) as usize;
                let page_size = read_u32(&log, o + 4) as usize;
                if data_pos + page_size > log.len() {
                    break;
                }
                let dst = BASE_BLOCK + page_off;
                if dst + page_size > hive.data.len() {
                    hive.data.resize(dst + page_size, 0);
                }
                hive.data[dst..dst + page_size]
                    .copy_from_slice(&log[data_pos..data_pos + page_size]);
                data_pos += page_size;
                applied += 1;
            }
        }
        hive.recovered_entries = applied;
        Ok(hive)
    }

    pub fn cell(&self, rel: u32) -> Option<&[u8]> {
        if rel == 0xFFFF_FFFF {
            return None;
        }
        let abs = BASE_BLOCK + rel as usize;
        if abs + 4 > self.data.len() {
            return None;
        }
        let size = i32::from_le_bytes([
            self.data[abs],
            self.data[abs + 1],
            self.data[abs + 2],
            self.data[abs + 3],
        ]);
        let len = if size < 0 { (-size) as usize } else { size as usize };
        if len < 8 || abs + len > self.data.len() {
            return None;
        }
        Some(&self.data[abs + 4..abs + len])
    }

    pub fn root(&self) -> Option<KeyNode> {
        self.key_at(self.root_offset, "")
    }

    pub fn key_at(&self, rel: u32, parent_path: &str) -> Option<KeyNode> {
        let c = self.cell(rel)?;
        if c.len() < 76 || &c[0..2] != b"nk" {
            return None;
        }
        let flags = read_u16(c, 2);
        let last_written = filetime_to_ms(read_u64(c, 4));
        let subkey_count = read_u32(c, 20);
        let subkeys_offset = read_u32(c, 28);
        let values_count = read_u32(c, 36);
        let values_offset = read_u32(c, 40);
        let class_offset = read_u32(c, 48);
        let name_len = read_u16(c, 72) as usize;
        let class_len = read_u16(c, 74) as usize;
        if 76 + name_len > c.len() {
            return None;
        }
        let raw = &c[76..76 + name_len];
        let name = if flags & 0x20 != 0 {
            raw.iter().map(|b| *b as char).collect::<String>()
        } else {
            utf16le(raw)
        };
        let class_name = if class_offset != 0xFFFF_FFFF && class_len > 0 {
            self.cell(class_offset)
                .map(|cc| utf16le(&cc[..class_len.min(cc.len())]))
        } else {
            None
        };
        let path = if parent_path.is_empty() {
            name.clone()
        } else {
            format!("{parent_path}\\{name}")
        };
        Some(KeyNode {
            offset: rel,
            name,
            path,
            last_written,
            subkey_count,
            subkeys_offset,
            values_count,
            values_offset,
            class_name,
        })
    }

    fn collect_subkey_offsets(&self, list_off: u32, out: &mut Vec<u32>, depth: u32) {
        if list_off == 0xFFFF_FFFF || depth > 8 || out.len() > 1_000_000 {
            return;
        }
        let c = match self.cell(list_off) {
            Some(c) => c,
            None => return,
        };
        if c.len() < 4 {
            return;
        }
        let sig = &c[0..2];
        let count = read_u16(c, 2) as usize;
        match sig {
            b"lf" | b"lh" => {
                for i in 0..count {
                    let o = 4 + i * 8;
                    if o + 4 > c.len() {
                        break;
                    }
                    out.push(read_u32(c, o));
                }
            }
            b"li" => {
                for i in 0..count {
                    let o = 4 + i * 4;
                    if o + 4 > c.len() {
                        break;
                    }
                    out.push(read_u32(c, o));
                }
            }
            b"ri" => {
                for i in 0..count {
                    let o = 4 + i * 4;
                    if o + 4 > c.len() {
                        break;
                    }
                    self.collect_subkey_offsets(read_u32(c, o), out, depth + 1);
                }
            }
            b"nk" => out.push(list_off),
            _ => {}
        }
    }

    pub fn subkeys(&self, key: &KeyNode) -> Vec<KeyNode> {
        let mut offs = Vec::new();
        self.collect_subkey_offsets(key.subkeys_offset, &mut offs, 0);
        offs.into_iter()
            .filter_map(|o| self.key_at(o, &key.path))
            .collect()
    }

    pub fn subkey(&self, key: &KeyNode, name: &str) -> Option<KeyNode> {
        self.subkeys(key)
            .into_iter()
            .find(|k| k.name.eq_ignore_ascii_case(name))
    }

    pub fn open(&self, path: &str) -> Option<KeyNode> {
        let root = self.root()?;
        let parts: Vec<&str> = path.split('\\').filter(|p| !p.is_empty()).collect();
        let skip = parts
            .first()
            .map(|p| p.eq_ignore_ascii_case(&root.name) && self.subkey(&root, p).is_none())
            .unwrap_or(false);
        let mut cur = root;
        for part in parts.into_iter().skip(usize::from(skip)) {
            cur = self.subkey(&cur, part)?;
        }
        Some(cur)
    }

    pub fn open_from(&self, key: &KeyNode, path: &str) -> Option<KeyNode> {
        let mut cur = key.clone();
        for part in path.split('\\').filter(|p| !p.is_empty()) {
            cur = self.subkey(&cur, part)?;
        }
        Some(cur)
    }

    fn big_data(&self, rel: u32, size: usize) -> Option<Vec<u8>> {
        let c = self.cell(rel)?;
        if c.len() < 8 || &c[0..2] != b"db" {
            return None;
        }
        let seg_count = read_u16(c, 2) as usize;
        let list_off = read_u32(c, 4);
        let list = self.cell(list_off)?;
        let mut out = Vec::with_capacity(size);
        for i in 0..seg_count {
            let o = i * 4;
            if o + 4 > list.len() {
                break;
            }
            let seg = read_u32(list, o);
            if let Some(d) = self.cell(seg) {
                let take = d.len().min(16344);
                out.extend_from_slice(&d[..take]);
            }
        }
        out.truncate(size);
        Some(out)
    }

    pub fn values(&self, key: &KeyNode) -> Vec<Value> {
        let mut out = Vec::new();
        if key.values_count == 0 || key.values_offset == 0xFFFF_FFFF {
            return out;
        }
        let list = match self.cell(key.values_offset) {
            Some(l) => l,
            None => return out,
        };
        for i in 0..key.values_count as usize {
            let o = i * 4;
            if o + 4 > list.len() {
                break;
            }
            let voff = read_u32(list, o);
            if let Some(v) = self.value_at(voff) {
                out.push(v);
            }
        }
        out
    }

    pub fn value_at(&self, rel: u32) -> Option<Value> {
        let c = self.cell(rel)?;
        if c.len() < 20 || &c[0..2] != b"vk" {
            return None;
        }
        let name_len = read_u16(c, 2) as usize;
        let raw_size = read_u32(c, 4);
        let data_offset = read_u32(c, 8);
        let dtype = read_u32(c, 12);
        let flags = read_u16(c, 16);
        let name = if name_len == 0 {
            "(default)".to_string()
        } else if 20 + name_len <= c.len() {
            let raw = &c[20..20 + name_len];
            if flags & 0x1 != 0 {
                raw.iter().map(|b| *b as char).collect::<String>()
            } else {
                utf16le(raw)
            }
        } else {
            String::new()
        };
        let inline = raw_size & 0x8000_0000 != 0;
        let size = (raw_size & 0x7FFF_FFFF) as usize;
        let bytes: Vec<u8> = if inline {
            data_offset.to_le_bytes()[..size.min(4)].to_vec()
        } else if size > 16344 {
            match self.big_data(data_offset, size) {
                Some(b) => b,
                None => self
                    .cell(data_offset)
                    .map(|d| d[..size.min(d.len())].to_vec())
                    .unwrap_or_default(),
            }
        } else {
            self.cell(data_offset)
                .map(|d| d[..size.min(d.len())].to_vec())
                .unwrap_or_default()
        };
        let data = match dtype {
            1 | 2 | 6 => Data::String(utf16le(&bytes)),
            7 => Data::MultiString(utf16le_multi(&bytes)),
            4 if bytes.len() >= 4 => Data::U32(read_u32(&bytes, 0)),
            5 if bytes.len() >= 4 => Data::U32(u32::from_be_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3],
            ])),
            11 if bytes.len() >= 8 => Data::U64(read_u64(&bytes, 0)),
            0 => Data::None,
            _ => Data::Binary(bytes),
        };
        Some(Value { name, data, raw_type: dtype })
    }

    pub fn get_value(&self, key: &KeyNode, name: &str) -> Option<Value> {
        self.values(key)
            .into_iter()
            .find(|v| v.name.eq_ignore_ascii_case(name))
    }

    pub fn walk<F: FnMut(&KeyNode)>(&self, key: &KeyNode, max_depth: u32, f: &mut F) {
        f(key);
        if max_depth == 0 {
            return;
        }
        for sk in self.subkeys(key) {
            self.walk(&sk, max_depth - 1, f);
        }
    }

    pub fn control_sets(&self) -> Vec<KeyNode> {
        let mut out = Vec::new();
        if let Some(root) = self.root() {
            for k in self.subkeys(&root) {
                if k.name.to_lowercase().starts_with("controlset") {
                    out.push(k);
                }
            }
        }
        out
    }

    pub fn current_control_set(&self) -> Option<KeyNode> {
        let root = self.root()?;
        let select = self.subkey(&root, "Select");
        if let Some(sel) = select {
            if let Some(cur) = self.get_value(&sel, "Current").and_then(|v| v.data.as_u32()) {
                let name = format!("ControlSet{cur:03}");
                if let Some(k) = self.subkey(&root, &name) {
                    return Some(k);
                }
            }
        }
        self.control_sets().into_iter().next()
    }
}
