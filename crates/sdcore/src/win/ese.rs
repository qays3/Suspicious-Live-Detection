use super::xpress;
use crate::disk::{read_u16, read_u32, read_u64};
use anyhow::{bail, Result};
use std::collections::BTreeMap;

pub const COL_BIT: u32 = 1;
pub const COL_UBYTE: u32 = 2;
pub const COL_SHORT: u32 = 3;
pub const COL_LONG: u32 = 4;
pub const COL_CURRENCY: u32 = 5;
pub const COL_SINGLE: u32 = 6;
pub const COL_DOUBLE: u32 = 7;
pub const COL_DATETIME: u32 = 8;
pub const COL_BINARY: u32 = 9;
pub const COL_TEXT: u32 = 10;
pub const COL_LONG_BINARY: u32 = 11;
pub const COL_LONG_TEXT: u32 = 12;
pub const COL_SLV: u32 = 13;
pub const COL_ULONG: u32 = 14;
pub const COL_LONGLONG: u32 = 15;
pub const COL_GUID: u32 = 16;
pub const COL_USHORT: u32 = 17;

const PAGE_FLAG_ROOT: u32 = 0x0001;
const PAGE_FLAG_LEAF: u32 = 0x0002;
const PAGE_FLAG_PARENT: u32 = 0x0004;
const PAGE_FLAG_EMPTY: u32 = 0x0008;
const PAGE_FLAG_SPACE_TREE: u32 = 0x0400;
const PAGE_FLAG_INDEX: u32 = 0x0800;
const PAGE_FLAG_LONG_VALUE: u32 = 0x1000;

const TAG_FLAG_DEFUNCT: u16 = 0x02;
const TAG_FLAG_COMMON_KEY: u16 = 0x04;

#[derive(Debug, Clone)]
pub struct ColumnDef {
    pub id: u32,
    pub name: String,
    pub col_type: u32,
    pub size: u32,
    pub codepage: u32,
}

#[derive(Debug, Clone)]
pub struct TableDef {
    pub name: String,
    pub objid: u32,
    pub fdp_page: u32,
    pub columns: Vec<ColumnDef>,
    pub lv_fdp_page: u32,
}

impl TableDef {
    pub fn column(&self, name: &str) -> Option<&ColumnDef> {
        self.columns.iter().find(|c| c.name.eq_ignore_ascii_case(name))
    }
}

#[derive(Debug, Clone)]
pub enum CellValue {
    Null,
    Int(i64),
    UInt(u64),
    Float(f64),
    Text(String),
    Binary(Vec<u8>),
    Guid(String),
}

impl CellValue {
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            CellValue::Int(v) => Some(*v),
            CellValue::UInt(v) => Some(*v as i64),
            CellValue::Float(v) => Some(*v as i64),
            _ => None,
        }
    }
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            CellValue::UInt(v) => Some(*v),
            CellValue::Int(v) if *v >= 0 => Some(*v as u64),
            CellValue::Float(v) if *v >= 0.0 => Some(*v as u64),
            _ => None,
        }
    }
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            CellValue::Float(v) => Some(*v),
            CellValue::Int(v) => Some(*v as f64),
            CellValue::UInt(v) => Some(*v as f64),
            _ => None,
        }
    }
    pub fn as_text(&self) -> Option<String> {
        match self {
            CellValue::Text(s) => Some(s.clone()),
            CellValue::Guid(s) => Some(s.clone()),
            CellValue::Int(v) => Some(v.to_string()),
            CellValue::UInt(v) => Some(v.to_string()),
            _ => None,
        }
    }
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            CellValue::Binary(b) => Some(b),
            _ => None,
        }
    }
    pub fn is_null(&self) -> bool {
        matches!(self, CellValue::Null)
    }
}

pub type Record = BTreeMap<String, CellValue>;

struct PageTag {
    offset: usize,
    size: usize,
    flags: u16,
}

struct PageInfo {
    flags: u32,
    next_page: u32,
    tags: Vec<PageTag>,
    data_start: usize,
}

pub struct EseDb {
    data: Vec<u8>,
    page_size: usize,
    header_size: usize,
    pub tables: Vec<TableDef>,
    pub format_version: u32,
    pub format_revision: u32,
}

fn utf16le(b: &[u8]) -> String {
    let u: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&u).trim_end_matches('\0').to_string()
}

fn decode_text(b: &[u8], codepage: u32) -> String {
    if codepage == 1200 {
        utf16le(b)
    } else {
        let (s, _, _) = encoding_rs::WINDOWS_1252.decode(b);
        s.trim_end_matches('\0').to_string()
    }
}

fn guid_str(b: &[u8]) -> String {
    if b.len() < 16 {
        return hex::encode(b);
    }
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{}",
        read_u32(b, 0),
        read_u16(b, 4),
        read_u16(b, 6),
        b[8],
        b[9],
        hex::encode(&b[10..16])
    )
}

fn decompress_column(data: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }
    let kind = data[0] >> 3;
    match kind {
        1 => {
            let mut out = Vec::new();
            let mut bit_index = 0usize;
            let body = &data[1..];
            let total_bits = body.len() * 8;
            while bit_index + 7 <= total_bits {
                let mut ch = 0u8;
                for i in 0..7 {
                    let bi = bit_index + i;
                    let byte = body[bi / 8];
                    let bit = (byte >> (bi % 8)) & 1;
                    ch |= bit << i;
                }
                bit_index += 7;
                if ch == 0 {
                    break;
                }
                out.push(ch);
            }
            let mut wide = Vec::with_capacity(out.len() * 2);
            for c in out {
                wide.push(c);
                wide.push(0);
            }
            wide
        }
        2 => {
            if data.len() < 3 {
                return Vec::new();
            }
            let expected = read_u16(data, 1) as usize;
            xpress::decompress_huffman(&data[3..], expected).unwrap_or_default()
        }
        3 => {
            if data.len() < 3 {
                return Vec::new();
            }
            let expected = read_u16(data, 1) as usize;
            xpress::decompress_plain(&data[3..], expected).unwrap_or_default()
        }
        _ => data.to_vec(),
    }
}

impl EseDb {
    pub fn open(data: Vec<u8>) -> Result<EseDb> {
        if data.len() < 668 {
            bail!("ese file too small");
        }
        if read_u32(&data, 4) != 0x89AB_CDEF {
            bail!("ese signature not found");
        }
        let format_version = read_u32(&data, 8);
        let page_size = read_u32(&data, 236) as usize;
        if !matches!(page_size, 2048 | 4096 | 8192 | 16384 | 32768) {
            bail!("unsupported ese page size {page_size}");
        }
        let format_revision = read_u32(&data, 232);
        let mut db = EseDb {
            data,
            page_size,
            header_size: 40,
            tables: Vec::new(),
            format_version,
            format_revision,
        };
        db.header_size = db.detect_header_size();
        db.tables = db.read_catalog()?;
        Ok(db)
    }

    fn detect_header_size(&self) -> usize {
        let candidates: Vec<usize> = if self.page_size >= 16384 {
            vec![80, 56, 40]
        } else {
            vec![40, 56, 80]
        };
        for c in candidates {
            if self.page_sane(4, c) && self.page_sane(1, c) {
                return c;
            }
        }
        if self.page_size >= 16384 {
            80
        } else {
            40
        }
    }

    fn page_offset(&self, page: u32) -> usize {
        (page as usize + 1) * self.page_size
    }

    fn page_sane(&self, page: u32, header_size: usize) -> bool {
        let off = self.page_offset(page);
        if off + self.page_size > self.data.len() {
            return false;
        }
        let p = &self.data[off..off + self.page_size];
        let tag_count = read_u16(p, header_size - 6) as usize;
        let avail_offset = read_u16(p, header_size - 8) as usize;
        if tag_count == 0 || tag_count > self.page_size / 4 {
            return false;
        }
        if avail_offset > self.page_size {
            return false;
        }
        let tags_bytes = tag_count * 4;
        if header_size + avail_offset + tags_bytes > self.page_size {
            return false;
        }
        true
    }

    fn page(&self, page: u32) -> Option<PageInfo> {
        let off = self.page_offset(page);
        if page == 0 || off + self.page_size > self.data.len() {
            return None;
        }
        let p = &self.data[off..off + self.page_size];
        let hs = self.header_size;
        if hs + 8 > p.len() {
            return None;
        }
        let next_page = read_u32(p, hs - 24);
        let flags = read_u32(p, hs - 4);
        let tag_count = read_u16(p, hs - 6) as usize;
        if tag_count > self.page_size / 4 {
            return None;
        }
        let mut tags = Vec::with_capacity(tag_count);
        let large = self.page_size >= 16384;
        for i in 0..tag_count {
            let base = self.page_size - (i + 1) * 4;
            if base + 4 > p.len() {
                break;
            }
            let raw_size = read_u16(p, base);
            let raw_offset = read_u16(p, base + 2);
            let (mut size, mut offset, mut flags_t) = if large {
                ((raw_size & 0x7FFF) as usize, (raw_offset & 0x7FFF) as usize, 0u16)
            } else {
                (
                    (raw_size & 0x1FFF) as usize,
                    (raw_offset & 0x1FFF) as usize,
                    raw_offset >> 13,
                )
            };
            if large && size >= 2 {
                let doff = hs + offset;
                if doff + 2 <= p.len() {
                    let v = read_u16(p, doff);
                    flags_t = v >> 13;
                }
            }
            if size == 0 {
                size = 0;
            }
            if hs + offset + size > p.len() {
                offset = 0;
                size = 0;
            }
            tags.push(PageTag { offset, size, flags: flags_t });
        }
        Some(PageInfo { flags, next_page, tags, data_start: hs })
    }

    fn tag_data<'a>(&'a self, page: u32, pi: &PageInfo, idx: usize) -> Option<&'a [u8]> {
        let t = pi.tags.get(idx)?;
        if t.size == 0 {
            return None;
        }
        let off = self.page_offset(page) + pi.data_start + t.offset;
        if off + t.size > self.data.len() {
            return None;
        }
        Some(&self.data[off..off + t.size])
    }

    fn entry_payload<'a>(&self, raw: &'a [u8], tag_flags: u16, large: bool) -> Option<&'a [u8]> {
        let mut p = 0usize;
        if tag_flags & TAG_FLAG_COMMON_KEY != 0 {
            if p + 2 > raw.len() {
                return None;
            }
            p += 2;
        }
        if p + 2 > raw.len() {
            return None;
        }
        let mut local_key_size = read_u16(raw, p) as usize;
        if large && p == 0 {
            local_key_size &= 0x1FFF;
        }
        p += 2;
        if p + local_key_size > raw.len() {
            return None;
        }
        p += local_key_size;
        Some(&raw[p..])
    }

    fn entry_key<'a>(&self, raw: &'a [u8], tag_flags: u16, large: bool) -> Option<&'a [u8]> {
        let mut p = 0usize;
        if tag_flags & TAG_FLAG_COMMON_KEY != 0 {
            if p + 2 > raw.len() {
                return None;
            }
            p += 2;
        }
        if p + 2 > raw.len() {
            return None;
        }
        let mut local_key_size = read_u16(raw, p) as usize;
        if large && p == 0 {
            local_key_size &= 0x1FFF;
        }
        p += 2;
        if p + local_key_size > raw.len() {
            return None;
        }
        Some(&raw[p..p + local_key_size])
    }

    fn collect_leaf_pages(&self, root: u32, out: &mut Vec<u32>, depth: u32, seen: &mut Vec<u32>) {
        if depth > 32 || out.len() > 500_000 || seen.contains(&root) {
            return;
        }
        seen.push(root);
        let pi = match self.page(root) {
            Some(p) => p,
            None => return,
        };
        if pi.flags & PAGE_FLAG_EMPTY != 0 {
            return;
        }
        if pi.flags & (PAGE_FLAG_SPACE_TREE | PAGE_FLAG_INDEX) != 0 && pi.flags & PAGE_FLAG_LEAF == 0
        {
            return;
        }
        if pi.flags & PAGE_FLAG_LEAF != 0 {
            out.push(root);
            let mut next = pi.next_page;
            let mut guard = 0;
            while next != 0 && guard < 500_000 {
                if seen.contains(&next) {
                    break;
                }
                seen.push(next);
                match self.page(next) {
                    Some(np) => {
                        if np.flags & PAGE_FLAG_LEAF == 0 {
                            break;
                        }
                        out.push(next);
                        next = np.next_page;
                    }
                    None => break,
                }
                guard += 1;
            }
            return;
        }
        let large = self.page_size >= 16384;
        let start = if pi.flags & PAGE_FLAG_ROOT != 0 { 1 } else { 1 };
        for i in start..pi.tags.len() {
            if pi.tags[i].flags & TAG_FLAG_DEFUNCT != 0 {
                continue;
            }
            let raw = match self.tag_data(root, &pi, i) {
                Some(r) => r,
                None => continue,
            };
            let payload = match self.entry_payload(raw, pi.tags[i].flags, large) {
                Some(p) => p,
                None => continue,
            };
            if payload.is_empty() {
                continue;
            }
            let child = match payload.len() {
                1 => payload[0] as u32,
                2 => read_u16(payload, 0) as u32,
                3 => read_u16(payload, 0) as u32 | ((payload[2] as u32) << 16),
                _ => read_u32(payload, 0),
            };
            if child != 0 && child != root {
                self.collect_leaf_pages(child, out, depth + 1, seen);
            }
        }
    }

    fn decode_record(&self, data: &[u8], columns: &[ColumnDef], lv_fdp: u32) -> Record {
        let mut rec = Record::new();
        if data.len() < 4 {
            return rec;
        }
        let last_fixed = data[0] as u32;
        let last_variable = data[1] as u32;
        let var_offset_start = read_u16(data, 2) as usize;

        let mut fixed_pos = 4usize;
        let mut fixed_sizes: Vec<(u32, usize, usize)> = Vec::new();
        for c in columns.iter().filter(|c| c.id <= last_fixed && c.id < 128) {
            let sz = fixed_size_of(c);
            fixed_sizes.push((c.id, fixed_pos, sz));
            fixed_pos += sz;
        }
        let null_bitmap_size = (last_fixed as usize).div_ceil(8);
        let null_bitmap_start = fixed_pos;
        let null_at = |id: u32| -> bool {
            let idx = (id - 1) as usize;
            let byte = null_bitmap_start + idx / 8;
            if byte >= data.len() {
                return true;
            }
            data[byte] & (1 << (idx % 8)) == 0
        };
        for c in columns.iter().filter(|c| c.id <= last_fixed && c.id < 128) {
            if let Some((_, pos, sz)) = fixed_sizes.iter().find(|(i, _, _)| *i == c.id) {
                if pos + sz > data.len() || null_bitmap_size == 0 {
                    continue;
                }
                if null_at(c.id) {
                    rec.insert(c.name.clone(), CellValue::Null);
                    continue;
                }
                rec.insert(c.name.clone(), decode_fixed(&data[*pos..*pos + *sz], c));
            }
        }

        if last_variable >= 128 {
            let count = (last_variable - 127) as usize;
            let offsets_end = var_offset_start + count * 2;
            if offsets_end <= data.len() {
                let mut prev_end = 0usize;
                for i in 0..count {
                    let id = 128 + i as u32;
                    let raw = read_u16(data, var_offset_start + i * 2);
                    let is_null = raw & 0x8000 != 0;
                    let end = (raw & 0x7FFF) as usize;
                    let start = prev_end;
                    prev_end = end;
                    let col = match columns.iter().find(|c| c.id == id) {
                        Some(c) => c,
                        None => continue,
                    };
                    if is_null || end <= start {
                        rec.insert(col.name.clone(), CellValue::Null);
                        continue;
                    }
                    let a = offsets_end + start;
                    let b = offsets_end + end;
                    if b > data.len() || a > b {
                        continue;
                    }
                    rec.insert(col.name.clone(), decode_variable(&data[a..b], col));
                }
            }
        }

        let tagged_start = if last_variable >= 128 {
            let count = (last_variable - 127) as usize;
            let offsets_end = var_offset_start + count * 2;
            let mut total = 0usize;
            for i in 0..count {
                if var_offset_start + i * 2 + 2 > data.len() {
                    break;
                }
                let raw = read_u16(data, var_offset_start + i * 2) & 0x7FFF;
                total = total.max(raw as usize);
            }
            offsets_end + total
        } else {
            var_offset_start
        };

        if tagged_start + 4 <= data.len() {
            let first_id = read_u16(data, tagged_start);
            let first_off_raw = read_u16(data, tagged_start + 2);
            let array_size = (first_off_raw & 0x3FFF) as usize;
            if array_size >= 4 && tagged_start + array_size <= data.len() && first_id >= 256 {
                let entries = array_size / 4;
                let mut items: Vec<(u32, usize, bool)> = Vec::new();
                for i in 0..entries {
                    let o = tagged_start + i * 4;
                    if o + 4 > data.len() {
                        break;
                    }
                    let id = read_u16(data, o) as u32;
                    let raw_off = read_u16(data, o + 2);
                    let off = (raw_off & 0x3FFF) as usize;
                    let has_flags = raw_off & 0x4000 != 0;
                    items.push((id, off, has_flags));
                }
                for i in 0..items.len() {
                    let (id, off, has_flags) = items[i];
                    let end = if i + 1 < items.len() {
                        items[i + 1].1
                    } else {
                        data.len() - tagged_start
                    };
                    let a = tagged_start + off;
                    let b = tagged_start + end;
                    if a >= b || b > data.len() {
                        continue;
                    }
                    let mut body = &data[a..b];
                    let mut flags = 0u8;
                    if has_flags && !body.is_empty() {
                        flags = body[0];
                        body = &body[1..];
                    }
                    let col = match columns.iter().find(|c| c.id == id) {
                        Some(c) => c,
                        None => continue,
                    };
                    let mut bytes = body.to_vec();
                    if flags & 0x02 != 0 {
                        bytes = decompress_column(&bytes);
                    }
                    if flags & 0x04 != 0 && lv_fdp != 0 {
                        if bytes.len() >= 4 {
                            let lv_key = read_u32(&bytes, 0);
                            if let Some(v) = self.long_value(lv_fdp, lv_key) {
                                bytes = v;
                            }
                        }
                    }
                    rec.insert(col.name.clone(), decode_variable(&bytes, col));
                }
            }
        }
        rec
    }

    fn long_value(&self, lv_fdp: u32, key: u32) -> Option<Vec<u8>> {
        let mut leaves = Vec::new();
        let mut seen = Vec::new();
        self.collect_leaf_pages(lv_fdp, &mut leaves, 0, &mut seen);
        let large = self.page_size >= 16384;
        let mut chunks: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
        let key_be = key.to_be_bytes();
        for lp in leaves {
            let pi = match self.page(lp) {
                Some(p) => p,
                None => continue,
            };
            for i in 1..pi.tags.len() {
                if pi.tags[i].flags & TAG_FLAG_DEFUNCT != 0 {
                    continue;
                }
                let raw = match self.tag_data(lp, &pi, i) {
                    Some(r) => r,
                    None => continue,
                };
                let k = match self.entry_key(raw, pi.tags[i].flags, large) {
                    Some(k) => k,
                    None => continue,
                };
                if k.len() < 8 || k[..4] != key_be {
                    continue;
                }
                let seg = u32::from_be_bytes([k[4], k[5], k[6], k[7]]);
                if let Some(p) = self.entry_payload(raw, pi.tags[i].flags, large) {
                    chunks.insert(seg, p.to_vec());
                }
            }
        }
        if chunks.is_empty() {
            return None;
        }
        let mut out = Vec::new();
        for (_, v) in chunks {
            out.extend_from_slice(&v);
        }
        Some(out)
    }

    fn catalog_columns() -> Vec<ColumnDef> {
        let c = |id: u32, name: &str, t: u32, size: u32| ColumnDef {
            id,
            name: name.to_string(),
            col_type: t,
            size,
            codepage: 1252,
        };
        vec![
            c(1, "ObjidTable", COL_LONG, 4),
            c(2, "Type", COL_SHORT, 2),
            c(3, "Id", COL_LONG, 4),
            c(4, "ColtypOrPgnoFDP", COL_LONG, 4),
            c(5, "SpaceUsage", COL_LONG, 4),
            c(6, "Flags", COL_LONG, 4),
            c(7, "PagesOrLocale", COL_LONG, 4),
            c(8, "RootFlag", COL_BIT, 1),
            c(9, "RecordOffset", COL_SHORT, 2),
            c(10, "LCMapFlags", COL_LONG, 4),
            c(11, "KeyMost", COL_USHORT, 2),
            c(128, "Name", COL_TEXT, 0),
            c(129, "Stats", COL_BINARY, 0),
            c(130, "TemplateTable", COL_TEXT, 0),
            c(131, "DefaultValue", COL_BINARY, 0),
            c(132, "KeyFldIDs", COL_BINARY, 0),
            c(133, "VarSegMac", COL_BINARY, 0),
            c(134, "ConditionalColumns", COL_BINARY, 0),
            c(135, "TupleLimits", COL_BINARY, 0),
            c(136, "Version", COL_BINARY, 0),
            c(137, "SortID", COL_BINARY, 0),
            c(256, "CallbackData", COL_LONG_BINARY, 0),
            c(257, "CallbackDependencies", COL_LONG_BINARY, 0),
        ]
    }

    fn read_catalog(&self) -> Result<Vec<TableDef>> {
        let cols = Self::catalog_columns();
        let mut leaves = Vec::new();
        let mut seen = Vec::new();
        self.collect_leaf_pages(4, &mut leaves, 0, &mut seen);
        if leaves.is_empty() {
            bail!("ese catalog has no leaf pages");
        }
        let large = self.page_size >= 16384;
        let mut records: Vec<Record> = Vec::new();
        for lp in leaves {
            let pi = match self.page(lp) {
                Some(p) => p,
                None => continue,
            };
            for i in 1..pi.tags.len() {
                if pi.tags[i].flags & TAG_FLAG_DEFUNCT != 0 {
                    continue;
                }
                let raw = match self.tag_data(lp, &pi, i) {
                    Some(r) => r,
                    None => continue,
                };
                if let Some(p) = self.entry_payload(raw, pi.tags[i].flags, large) {
                    let r = self.decode_record(p, &cols, 0);
                    if !r.is_empty() {
                        records.push(r);
                    }
                }
            }
        }

        let geti = |r: &Record, k: &str| -> i64 { r.get(k).and_then(|v| v.as_i64()).unwrap_or(0) };
        let gets = |r: &Record, k: &str| -> String {
            r.get(k).and_then(|v| v.as_text()).unwrap_or_default()
        };

        let mut tables: Vec<TableDef> = Vec::new();
        for r in &records {
            if geti(r, "Type") == 1 {
                tables.push(TableDef {
                    name: gets(r, "Name"),
                    objid: geti(r, "ObjidTable") as u32,
                    fdp_page: geti(r, "ColtypOrPgnoFDP") as u32,
                    columns: Vec::new(),
                    lv_fdp_page: 0,
                });
            }
        }
        for r in &records {
            let t = geti(r, "Type");
            let objid = geti(r, "ObjidTable") as u32;
            if t == 2 {
                if let Some(tab) = tables.iter_mut().find(|x| x.objid == objid) {
                    tab.columns.push(ColumnDef {
                        id: geti(r, "Id") as u32,
                        name: gets(r, "Name"),
                        col_type: geti(r, "ColtypOrPgnoFDP") as u32,
                        size: geti(r, "SpaceUsage") as u32,
                        codepage: geti(r, "PagesOrLocale") as u32,
                    });
                }
            } else if t == 4 {
                if let Some(tab) = tables.iter_mut().find(|x| x.objid == objid) {
                    tab.lv_fdp_page = geti(r, "ColtypOrPgnoFDP") as u32;
                }
            }
        }
        for t in tables.iter_mut() {
            t.columns.sort_by_key(|c| c.id);
        }
        Ok(tables)
    }

    pub fn table(&self, name: &str) -> Option<&TableDef> {
        self.tables.iter().find(|t| t.name.eq_ignore_ascii_case(name))
    }

    pub fn table_names(&self) -> Vec<String> {
        self.tables.iter().map(|t| t.name.clone()).collect()
    }

    pub fn rows(&self, table: &TableDef, limit: usize) -> Vec<Record> {
        let mut leaves = Vec::new();
        let mut seen = Vec::new();
        self.collect_leaf_pages(table.fdp_page, &mut leaves, 0, &mut seen);
        let large = self.page_size >= 16384;
        let mut out = Vec::new();
        for lp in leaves {
            if out.len() >= limit {
                break;
            }
            let pi = match self.page(lp) {
                Some(p) => p,
                None => continue,
            };
            for i in 1..pi.tags.len() {
                if out.len() >= limit {
                    break;
                }
                if pi.tags[i].flags & TAG_FLAG_DEFUNCT != 0 {
                    continue;
                }
                let raw = match self.tag_data(lp, &pi, i) {
                    Some(r) => r,
                    None => continue,
                };
                if let Some(p) = self.entry_payload(raw, pi.tags[i].flags, large) {
                    let r = self.decode_record(p, &table.columns, table.lv_fdp_page);
                    if !r.is_empty() {
                        out.push(r);
                    }
                }
            }
        }
        out
    }
}

fn fixed_size_of(c: &ColumnDef) -> usize {
    match c.col_type {
        COL_BIT | COL_UBYTE => 1,
        COL_SHORT | COL_USHORT => 2,
        COL_LONG | COL_ULONG | COL_SINGLE => 4,
        COL_CURRENCY | COL_DOUBLE | COL_DATETIME | COL_LONGLONG => 8,
        COL_GUID => 16,
        _ => c.size as usize,
    }
}

fn decode_fixed(b: &[u8], c: &ColumnDef) -> CellValue {
    match c.col_type {
        COL_BIT => CellValue::Int(if b[0] != 0 { 1 } else { 0 }),
        COL_UBYTE => CellValue::UInt(b[0] as u64),
        COL_SHORT => CellValue::Int(i16::from_le_bytes([b[0], b[1]]) as i64),
        COL_USHORT => CellValue::UInt(read_u16(b, 0) as u64),
        COL_LONG => CellValue::Int(i32::from_le_bytes([b[0], b[1], b[2], b[3]]) as i64),
        COL_ULONG => CellValue::UInt(read_u32(b, 0) as u64),
        COL_SINGLE => CellValue::Float(f32::from_le_bytes([b[0], b[1], b[2], b[3]]) as f64),
        COL_DOUBLE | COL_DATETIME => {
            let mut a = [0u8; 8];
            a.copy_from_slice(&b[..8]);
            CellValue::Float(f64::from_le_bytes(a))
        }
        COL_CURRENCY | COL_LONGLONG => {
            let mut a = [0u8; 8];
            a.copy_from_slice(&b[..8]);
            CellValue::Int(i64::from_le_bytes(a))
        }
        COL_GUID => CellValue::Guid(guid_str(b)),
        COL_TEXT | COL_LONG_TEXT => CellValue::Text(decode_text(b, c.codepage)),
        _ => CellValue::Binary(b.to_vec()),
    }
}

fn decode_variable(b: &[u8], c: &ColumnDef) -> CellValue {
    if b.is_empty() {
        return CellValue::Null;
    }
    match c.col_type {
        COL_TEXT | COL_LONG_TEXT => CellValue::Text(decode_text(b, c.codepage)),
        COL_BINARY | COL_LONG_BINARY | COL_SLV => CellValue::Binary(b.to_vec()),
        COL_GUID => CellValue::Guid(guid_str(b)),
        _ => decode_fixed_safe(b, c),
    }
}

fn decode_fixed_safe(b: &[u8], c: &ColumnDef) -> CellValue {
    let need = fixed_size_of(c);
    if need == 0 || b.len() < need {
        return CellValue::Binary(b.to_vec());
    }
    decode_fixed(b, c)
}
