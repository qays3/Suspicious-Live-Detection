use sdcore::win::{hive, lnkjl, prefetch, recycle, shimcache, usn, xpress};

const BASE: usize = 4096;

struct HiveBuilder {
    data: Vec<u8>,
}

impl HiveBuilder {
    fn new() -> HiveBuilder {
        let mut data = vec![0u8; BASE];
        data[0..4].copy_from_slice(b"regf");
        data[4..8].copy_from_slice(&1u32.to_le_bytes());
        data[8..12].copy_from_slice(&1u32.to_le_bytes());
        data[20..24].copy_from_slice(&1u32.to_le_bytes());
        data[24..28].copy_from_slice(&3u32.to_le_bytes());
        data[28..32].copy_from_slice(&0u32.to_le_bytes());
        data[36..40].copy_from_slice(&0x20u32.to_le_bytes());
        let name: Vec<u16> = "TEST".encode_utf16().collect();
        for (i, c) in name.iter().enumerate() {
            data[48 + i * 2..50 + i * 2].copy_from_slice(&c.to_le_bytes());
        }
        let mut hb = vec![0u8; 32];
        hb[0..4].copy_from_slice(b"hbin");
        hb[4..8].copy_from_slice(&0u32.to_le_bytes());
        hb[8..12].copy_from_slice(&(1u32 << 20).to_le_bytes());
        data.extend_from_slice(&hb);
        HiveBuilder { data }
    }

    fn alloc(&mut self, payload: &[u8]) -> u32 {
        let mut total = payload.len() + 4;
        if total % 8 != 0 {
            total += 8 - (total % 8);
        }
        let abs = self.data.len();
        let rel = (abs - BASE) as u32;
        let size = -(total as i32);
        self.data.extend_from_slice(&size.to_le_bytes());
        self.data.extend_from_slice(payload);
        self.data.resize(abs + total, 0);
        rel
    }

    fn finish(mut self) -> Vec<u8> {
        let bins = self.data.len() - BASE;
        self.data[40..44].copy_from_slice(&(bins as u32).to_le_bytes());
        let hb_size = bins as u32;
        self.data[BASE + 8..BASE + 12].copy_from_slice(&hb_size.to_le_bytes());
        self.data
    }
}

fn make_nk(
    name: &str,
    parent: u32,
    subkeys: &[u32],
    subkeys_offset: u32,
    values_offset: u32,
    values_count: u32,
    last_written: u64,
) -> Vec<u8> {
    let name_bytes: Vec<u8> = name.bytes().collect();
    let mut c = vec![0u8; 76 + name_bytes.len()];
    c[0..2].copy_from_slice(b"nk");
    c[2..4].copy_from_slice(&0x20u16.to_le_bytes());
    c[4..12].copy_from_slice(&last_written.to_le_bytes());
    c[16..20].copy_from_slice(&parent.to_le_bytes());
    c[20..24].copy_from_slice(&(subkeys.len() as u32).to_le_bytes());
    c[28..32].copy_from_slice(&subkeys_offset.to_le_bytes());
    c[36..40].copy_from_slice(&values_count.to_le_bytes());
    c[40..44].copy_from_slice(&values_offset.to_le_bytes());
    c[44..48].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    c[48..52].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    c[72..74].copy_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    c[76..].copy_from_slice(&name_bytes);
    c
}

fn make_lh(entries: &[u32]) -> Vec<u8> {
    let mut c = vec![0u8; 4 + entries.len() * 8];
    c[0..2].copy_from_slice(b"lh");
    c[2..4].copy_from_slice(&(entries.len() as u16).to_le_bytes());
    for (i, e) in entries.iter().enumerate() {
        c[4 + i * 8..8 + i * 8].copy_from_slice(&e.to_le_bytes());
    }
    c
}

fn make_vk(name: &str, dtype: u32, data_offset: u32, data_size: u32, inline: bool) -> Vec<u8> {
    let nb: Vec<u8> = name.bytes().collect();
    let mut c = vec![0u8; 20 + nb.len()];
    c[0..2].copy_from_slice(b"vk");
    c[2..4].copy_from_slice(&(nb.len() as u16).to_le_bytes());
    let size = if inline { data_size | 0x8000_0000 } else { data_size };
    c[4..8].copy_from_slice(&size.to_le_bytes());
    c[8..12].copy_from_slice(&data_offset.to_le_bytes());
    c[12..16].copy_from_slice(&dtype.to_le_bytes());
    c[16..18].copy_from_slice(&1u16.to_le_bytes());
    c[20..].copy_from_slice(&nb);
    c
}

#[test]
fn hive_round_trip() {
    let mut b = HiveBuilder::new();
    let str_bytes: Vec<u8> = "hello world\0"
        .encode_utf16()
        .flat_map(|c| c.to_le_bytes())
        .collect();
    let str_data = b.alloc(&str_bytes);
    let big_payload: Vec<u8> = (0..40000u32).map(|i| (i % 251) as u8).collect();
    let mut segs = Vec::new();
    for chunk in big_payload.chunks(16344) {
        segs.push(b.alloc(chunk));
    }
    let mut seg_list = Vec::new();
    for s in &segs {
        seg_list.extend_from_slice(&s.to_le_bytes());
    }
    let seg_list_off = b.alloc(&seg_list);
    let mut db = vec![0u8; 8];
    db[0..2].copy_from_slice(b"db");
    db[2..4].copy_from_slice(&(segs.len() as u16).to_le_bytes());
    db[4..8].copy_from_slice(&seg_list_off.to_le_bytes());
    let db_off = b.alloc(&db);

    let v_str = b.alloc(&make_vk("Str", 1, str_data, str_bytes.len() as u32, false));
    let v_num = b.alloc(&make_vk("Num", 4, 42, 4, true));
    let v_big = b.alloc(&make_vk("Big", 3, db_off, big_payload.len() as u32, false));
    let mut vlist = Vec::new();
    for v in [v_str, v_num, v_big] {
        vlist.extend_from_slice(&v.to_le_bytes());
    }
    let vlist_off = b.alloc(&vlist);

    let leaf = b.alloc(&make_nk("Test", 0, &[], 0xFFFF_FFFF, vlist_off, 3, 133_000_000_000_000_000));
    let lh = b.alloc(&make_lh(&[leaf]));
    let software = b.alloc(&make_nk("Software", 0, &[leaf], lh, 0xFFFF_FFFF, 0, 0));
    let root_lh = b.alloc(&make_lh(&[software]));
    let root = b.alloc(&make_nk("TESTROOT", 0, &[software], root_lh, 0xFFFF_FFFF, 0, 0));

    let mut data = b.finish();
    data[36..40].copy_from_slice(&root.to_le_bytes());

    let h = hive::Hive::from_bytes(data).expect("hive parses");
    let r = h.root().expect("root key");
    assert_eq!(r.name, "TESTROOT");
    let sub = h.subkeys(&r);
    assert_eq!(sub.len(), 1);
    assert_eq!(sub[0].name, "Software");
    let test = h.open("Software\\Test").expect("relative path resolves");
    let test_with_root = h
        .open("TESTROOT\\Software\\Test")
        .expect("path including the root name resolves");
    assert_eq!(test_with_root.name, test.name);
    assert_eq!(test.name, "Test");
    assert!(test.last_written.is_some());
    let values = h.values(&test);
    assert_eq!(values.len(), 3);
    let s = h.get_value(&test, "Str").unwrap();
    assert_eq!(s.data.as_string().unwrap(), "hello world");
    let n = h.get_value(&test, "Num").unwrap();
    assert_eq!(n.data.as_u32().unwrap(), 42);
    let big = h.get_value(&test, "Big").unwrap();
    let bytes = big.data.as_bytes().unwrap();
    assert_eq!(bytes.len(), 40000);
    assert_eq!(bytes[0], 0);
    assert_eq!(bytes[39999], (39999u32 % 251) as u8);
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|c| c.to_le_bytes()).collect()
}

#[test]
fn prefetch_v30_parses() {
    let names = ["\\VOLUME1\\WINDOWS\\SYSTEM32\\NTDLL.DLL", "\\VOLUME1\\PROGRAM FILES\\OLLAMA\\OLLAMA.EXE"];
    let mut strings = Vec::new();
    for n in names {
        strings.extend_from_slice(&utf16(n));
        strings.extend_from_slice(&[0, 0]);
    }
    let fn_offset = 400usize;
    let mut data = vec![0u8; fn_offset + strings.len() + 16];
    data[0..4].copy_from_slice(&30u32.to_le_bytes());
    data[4..8].copy_from_slice(b"SCCA");
    let total_len = data.len() as u32;
    data[12..16].copy_from_slice(&total_len.to_le_bytes());
    let exe = utf16("OLLAMA.EXE\0");
    data[16..16 + exe.len()].copy_from_slice(&exe);
    data[76..80].copy_from_slice(&0xDEADBEEFu32.to_le_bytes());
    data[100..104].copy_from_slice(&(fn_offset as u32).to_le_bytes());
    data[104..108].copy_from_slice(&(strings.len() as u32).to_le_bytes());
    let base_ft: u64 = 133_800_000_000_000_000;
    for i in 0..8u64 {
        let v = base_ft + i * 600_000_000;
        let o = 128 + i as usize * 8;
        data[o..o + 8].copy_from_slice(&v.to_le_bytes());
    }
    data[200..204].copy_from_slice(&7u32.to_le_bytes());
    data[fn_offset..fn_offset + strings.len()].copy_from_slice(&strings);

    let pf = prefetch::parse(&data).expect("prefetch parses");
    assert_eq!(pf.version, 30);
    assert_eq!(pf.executable, "OLLAMA.EXE");
    assert_eq!(pf.run_count, 7);
    assert_eq!(pf.run_times.len(), 8);
    assert_eq!(pf.referenced_files.len(), 2);
    let image = prefetch::resolve_image_path(&pf);
    assert!(image.to_lowercase().ends_with("ollama.exe"));
    assert!(image.len() > "OLLAMA.EXE".len());
}

#[test]
fn xpress_literal_stream() {
    let mut input = Vec::new();
    input.extend_from_slice(&0u32.to_le_bytes());
    let payload: Vec<u8> = (0..32u8).collect();
    input.extend_from_slice(&payload);
    let out = xpress::decompress_plain(&input, 32).expect("decompress");
    assert_eq!(&out[..32], &payload[..]);
}

#[test]
fn xpress_back_reference() {
    let mut input = Vec::new();
    let mut flags: u32 = 0;
    flags |= 1 << (31 - 4);
    input.extend_from_slice(&flags.to_le_bytes());
    input.extend_from_slice(b"abcd");
    let offset: u16 = ((4 - 1) << 3) | 1;
    input.extend_from_slice(&offset.to_le_bytes());
    let out = xpress::decompress_plain(&input, 16).expect("decompress");
    assert_eq!(&out, b"abcdabcd");
}

#[test]
fn mam_rejects_garbage() {
    assert!(xpress::decompress_mam(b"NOTMAM__").is_err());
    let raw = b"plain data not compressed";
    assert_eq!(xpress::maybe_decompress(raw), raw.to_vec());
}

#[test]
fn usn_v2_records() {
    let mut data = Vec::new();
    for (i, (name, reason)) in [
        ("answers.txt", 0x0000_0100u32),
        ("answers.txt", 0x0000_0200u32),
        ("ollama.exe", 0x8000_0001u32),
    ]
    .iter()
    .enumerate()
    {
        let name_u = utf16(name);
        let len = 60 + name_u.len();
        let padded = len.div_ceil(8) * 8;
        let mut rec = vec![0u8; padded];
        rec[0..4].copy_from_slice(&(padded as u32).to_le_bytes());
        rec[4..6].copy_from_slice(&2u16.to_le_bytes());
        rec[6..8].copy_from_slice(&0u16.to_le_bytes());
        let ft: u64 = 133_800_000_000_000_000 + i as u64 * 10_000_000;
        rec[32..40].copy_from_slice(&ft.to_le_bytes());
        rec[40..44].copy_from_slice(&reason.to_le_bytes());
        rec[52..56].copy_from_slice(&0x20u32.to_le_bytes());
        rec[56..58].copy_from_slice(&(name_u.len() as u16).to_le_bytes());
        rec[58..60].copy_from_slice(&60u16.to_le_bytes());
        rec[60..60 + name_u.len()].copy_from_slice(&name_u);
        data.extend_from_slice(&rec);
    }
    let res = usn::parse_bytes(&data, "host", "$J", 1000).expect("usn parses");
    assert_eq!(res.record_count, 3);
    assert_eq!(res.events.len(), 3);
    assert_eq!(res.events[0].category, "file_create");
    assert_eq!(res.events[1].category, "file_deleted");
    assert_eq!(res.events[0].subject, "answers.txt");
    assert!(res.first_ts.is_some());
    assert!(usn::reason_names(0x0000_0300).contains("file_create"));
}

#[test]
fn usn_skips_sparse_region() {
    let mut data = vec![0u8; 4096];
    let name_u = utf16("late.txt");
    let len = 60 + name_u.len();
    let padded = len.div_ceil(8) * 8;
    let mut rec = vec![0u8; padded];
    rec[0..4].copy_from_slice(&(padded as u32).to_le_bytes());
    rec[4..6].copy_from_slice(&2u16.to_le_bytes());
    rec[32..40].copy_from_slice(&133_800_000_000_000_000u64.to_le_bytes());
    rec[40..44].copy_from_slice(&0x0000_0100u32.to_le_bytes());
    rec[56..58].copy_from_slice(&(name_u.len() as u16).to_le_bytes());
    rec[58..60].copy_from_slice(&60u16.to_le_bytes());
    rec[60..60 + name_u.len()].copy_from_slice(&name_u);
    data.extend_from_slice(&rec);
    let res = usn::parse_bytes(&data, "host", "$J", 1000).expect("usn parses");
    assert_eq!(res.record_count, 1);
    assert_eq!(res.events[0].subject, "late.txt");
}

#[test]
fn lnk_with_link_info() {
    let target = "C:\\Program Files\\Ollama\\ollama.exe";
    let base = target.as_bytes();
    let mut li = Vec::new();
    let header_size = 0x1Cu32;
    let vol_off = header_size;
    let vol_label = b"EXAMDISK\0";
    let vol_size = 16 + vol_label.len() as u32;
    let base_off = vol_off + vol_size;
    let suffix_off = base_off + base.len() as u32 + 1;
    let total = suffix_off + 1;
    li.extend_from_slice(&total.to_le_bytes());
    li.extend_from_slice(&header_size.to_le_bytes());
    li.extend_from_slice(&1u32.to_le_bytes());
    li.extend_from_slice(&vol_off.to_le_bytes());
    li.extend_from_slice(&base_off.to_le_bytes());
    li.extend_from_slice(&0u32.to_le_bytes());
    li.extend_from_slice(&suffix_off.to_le_bytes());
    li.extend_from_slice(&vol_size.to_le_bytes());
    li.extend_from_slice(&3u32.to_le_bytes());
    li.extend_from_slice(&0xAABBCCDDu32.to_le_bytes());
    li.extend_from_slice(&0x10u32.to_le_bytes());
    li.extend_from_slice(vol_label);
    li.extend_from_slice(base);
    li.push(0);
    li.push(0);

    let mut data = vec![0u8; 76];
    data[0..4].copy_from_slice(&0x4Cu32.to_le_bytes());
    data[4..20].copy_from_slice(&[
        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x46,
    ]);
    let flags: u32 = 0x02 | 0x20 | 0x80;
    data[20..24].copy_from_slice(&flags.to_le_bytes());
    data[28..36].copy_from_slice(&133_800_000_000_000_000u64.to_le_bytes());
    data[36..44].copy_from_slice(&133_800_000_010_000_000u64.to_le_bytes());
    data[44..52].copy_from_slice(&133_800_000_020_000_000u64.to_le_bytes());
    data[52..56].copy_from_slice(&4096u32.to_le_bytes());
    data.extend_from_slice(&li);
    let args = utf16("serve");
    data.extend_from_slice(&((args.len() / 2) as u16).to_le_bytes());
    data.extend_from_slice(&args);

    let l = lnkjl::parse(&data).expect("lnk parses");
    assert!(l.target.to_lowercase().contains("ollama.exe"));
    assert_eq!(l.arguments, "serve");
    assert_eq!(l.drive_type, 3);
    assert_eq!(l.drive_serial, 0xAABBCCDD);
    assert_eq!(l.volume_label, "EXAMDISK");
    assert!(l.created.is_some());
    assert_eq!(l.file_size, 4096);

    let mut blob = vec![0u8; 64];
    blob.extend_from_slice(&data);
    blob.extend_from_slice(&[0u8; 32]);
    blob.extend_from_slice(&data);
    let found = lnkjl::scan_embedded(&blob);
    assert!(found.len() >= 2);
}

#[test]
fn recycle_bin_record() {
    let name = "C:\\Users\\student\\Desktop\\answers.txt";
    let mut data = Vec::new();
    data.extend_from_slice(&2u64.to_le_bytes());
    data.extend_from_slice(&4096u64.to_le_bytes());
    data.extend_from_slice(&133_800_000_000_000_000u64.to_le_bytes());
    let nu = utf16(name);
    data.extend_from_slice(&(((nu.len() / 2) + 1) as u32).to_le_bytes());
    data.extend_from_slice(&nu);
    data.extend_from_slice(&[0, 0]);
    let ev = recycle::parse_i_file(&data, "host", "$I1", "S-1-5-21-1").expect("record parses");
    assert_eq!(ev.subject, name);
    assert_eq!(ev.category, "file_deleted");
    assert!(ev.ts.is_some());
    assert!(ev.detail.contains("original_size=4096"));
}

#[test]
fn shimcache_win10_entries() {
    let mut blob = vec![0u8; 0x30];
    blob[0..4].copy_from_slice(&0x30u32.to_le_bytes());
    let mut pos = 0x30;
    for name in ["C:\\Windows\\System32\\cmd.exe", "C:\\Tools\\ollama.exe"] {
        let nu = utf16(name);
        let entry_len = 2 + nu.len() + 8 + 4 + 4;
        let mut e = Vec::new();
        e.extend_from_slice(b"10ts");
        e.extend_from_slice(&0u32.to_le_bytes());
        e.extend_from_slice(&(entry_len as u32).to_le_bytes());
        e.extend_from_slice(&(nu.len() as u16).to_le_bytes());
        e.extend_from_slice(&nu);
        e.extend_from_slice(&133_800_000_000_000_000u64.to_le_bytes());
        e.extend_from_slice(&0u32.to_le_bytes());
        e.extend_from_slice(&0u32.to_le_bytes());
        blob.extend_from_slice(&e);
        pos += e.len();
    }
    let _ = pos;
    let (entries, fmt) = shimcache::parse_blob(&blob);
    assert_eq!(fmt, "win10");
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].path, "C:\\Windows\\System32\\cmd.exe");
    assert_eq!(entries[1].path, "C:\\Tools\\ollama.exe");
    assert!(entries[1].file_modified.is_some());
}

#[test]
fn short_prefetch_is_rejected_without_panic() {
    let mut data = vec![0u8; 99];
    data[0] = 30;
    data[4..8].copy_from_slice(b"SCCA");
    assert!(sdcore::win::prefetch::parse(&data).is_err());
    for n in 0..120usize {
        let buf = vec![0xAAu8; n];
        let _ = sdcore::disk::read_u16(&buf, 100);
        let _ = sdcore::disk::read_u32(&buf, 100);
        let _ = sdcore::disk::read_u64(&buf, 97);
        let _ = sdcore::disk::read_u32_be(&buf, n);
    }
    assert_eq!(sdcore::disk::read_u32(&[1u8, 2, 3], 0), 0x0003_0201);
    assert_eq!(sdcore::disk::read_u32(&[1u8, 2, 3, 4], 0), 0x0403_0201);
}


#[test]
fn only_the_selected_sources_are_read() {
    let dir = std::env::temp_dir().join(format!("sdsel{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut sources = sdcore::collect::Sources::none();
    sources.live = true;
    let mut store = sdcore::store::Store::open(&dir.join("case.db")).unwrap();
    let opts = sdcore::host::HostOptions {
        out_dir: dir.clone(),
        sources,
        skip_vms: true,
        copy_raw: false,
        ..Default::default()
    };
    sdcore::host::run(&mut store, &sdcore::ai::sigs::Signatures::embedded(), &opts).unwrap();
    let rows = store.coverage().unwrap();
    let names: Vec<String> = rows.iter().map(|r| r.artifact.to_lowercase()).collect();
    for banned in ["prefetch", "amcache", "event_logs", "srum"] {
        assert!(
            !names.iter().any(|n| n == banned),
            "{banned} was read even though it was not selected"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
