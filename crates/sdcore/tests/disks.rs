use sdcore::disk::part::{list_partitions, FsKind};
use sdcore::disk::raw::MemVolume;
use sdcore::disk::{sniff_format, ImageFormat};

fn ntfs_boot() -> Vec<u8> {
    let mut b = vec![0u8; 512];
    b[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
    b[3..11].copy_from_slice(b"NTFS    ");
    b[510] = 0x55;
    b[511] = 0xAA;
    b
}

fn ext_superblock() -> Vec<u8> {
    let mut b = vec![0u8; 2048];
    b[1024 + 56..1024 + 58].copy_from_slice(&0xEF53u16.to_le_bytes());
    b
}

fn mbr(entries: &[(u8, u32, u32)]) -> Vec<u8> {
    let mut b = vec![0u8; 512];
    for (i, (ptype, start, size)) in entries.iter().enumerate() {
        let o = 446 + i * 16;
        b[o] = 0x00;
        b[o + 4] = *ptype;
        b[o + 8..o + 12].copy_from_slice(&start.to_le_bytes());
        b[o + 12..o + 16].copy_from_slice(&size.to_le_bytes());
    }
    b[510] = 0x55;
    b[511] = 0xAA;
    b
}

#[test]
fn mbr_partitions_with_filesystems() {
    let sector = 512usize;
    let p1_start = 2048u32;
    let p1_size = 4096u32;
    let p2_start = 8192u32;
    let p2_size = 4096u32;
    let total = (p2_start + p2_size) as usize * sector;
    let mut disk = vec![0u8; total];
    disk[..512].copy_from_slice(&mbr(&[(0x07, p1_start, p1_size), (0x83, p2_start, p2_size)]));
    let nb = ntfs_boot();
    let o1 = p1_start as usize * sector;
    disk[o1..o1 + nb.len()].copy_from_slice(&nb);
    let sb = ext_superblock();
    let o2 = p2_start as usize * sector;
    disk[o2..o2 + sb.len()].copy_from_slice(&sb);

    let mut vol = MemVolume::new(disk);
    let parts = list_partitions(&mut vol).expect("partitions parse");
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0].fs, FsKind::Ntfs);
    assert_eq!(parts[0].start, o1 as u64);
    assert_eq!(parts[0].len, p1_size as u64 * 512);
    assert_eq!(parts[0].type_tag, "ntfs/exfat");
    assert_eq!(parts[1].fs, FsKind::Ext);
    assert_eq!(parts[1].start, o2 as u64);
    assert_eq!(parts[1].type_tag, "linux");
}

#[test]
fn gpt_partitions() {
    let sector = 512usize;
    let entries_lba = 2u64;
    let first = 2048u64;
    let last = 6143u64;
    let total = 8192usize * sector;
    let mut disk = vec![0u8; total];
    disk[..512].copy_from_slice(&mbr(&[(0xEE, 1, 8191)]));

    let mut hdr = vec![0u8; 512];
    hdr[0..8].copy_from_slice(b"EFI PART");
    hdr[72..80].copy_from_slice(&entries_lba.to_le_bytes());
    hdr[80..84].copy_from_slice(&1u32.to_le_bytes());
    hdr[84..88].copy_from_slice(&128u32.to_le_bytes());
    disk[512..1024].copy_from_slice(&hdr);

    let basic_data = [
        0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99,
        0xC7,
    ];
    let mut e = vec![0u8; 128];
    e[0..16].copy_from_slice(&basic_data);
    e[16..32].copy_from_slice(&[1u8; 16]);
    e[32..40].copy_from_slice(&first.to_le_bytes());
    e[40..48].copy_from_slice(&last.to_le_bytes());
    let eo = entries_lba as usize * sector;
    disk[eo..eo + 128].copy_from_slice(&e);

    let nb = ntfs_boot();
    let po = first as usize * sector;
    disk[po..po + nb.len()].copy_from_slice(&nb);

    let mut vol = MemVolume::new(disk);
    let parts = list_partitions(&mut vol).expect("gpt parses");
    assert_eq!(parts.len(), 1);
    assert_eq!(parts[0].scheme, "gpt");
    assert_eq!(parts[0].fs, FsKind::Ntfs);
    assert_eq!(parts[0].type_tag, "windows-basic-data");
    assert_eq!(parts[0].start, po as u64);
    assert_eq!(parts[0].len, (last - first + 1) * 512);
}

#[test]
fn whole_volume_without_table() {
    let mut disk = vec![0u8; 4096];
    let nb = ntfs_boot();
    disk[..512].copy_from_slice(&nb);
    let mut vol = MemVolume::new(disk);
    let parts = list_partitions(&mut vol).expect("whole volume");
    assert_eq!(parts.len(), 1);
    assert_eq!(parts[0].scheme, "none");
    assert_eq!(parts[0].fs, FsKind::Ntfs);
    assert_eq!(parts[0].start, 0);
}

#[test]
fn format_sniffing() {
    let dir = std::env::temp_dir().join("cdetect-sniff-test");
    std::fs::create_dir_all(&dir).unwrap();

    let cases: Vec<(&str, Vec<u8>, ImageFormat)> = vec![
        ("a.vhdx", b"vhdxfile".to_vec(), ImageFormat::Vhdx),
        ("b.qcow2", b"QFI\xfb\x00\x00\x00\x03".to_vec(), ImageFormat::Qcow2),
        ("c.vmdk", b"KDMV\x01\x00\x00\x00".to_vec(), ImageFormat::Vmdk),
        ("d.img", vec![0u8; 1024], ImageFormat::Raw),
    ];
    for (name, head, expect) in cases {
        let p = dir.join(name);
        let mut data = head.clone();
        data.resize(2048, 0);
        std::fs::write(&p, &data).unwrap();
        assert_eq!(sniff_format(&p).unwrap(), expect, "format of {name}");
    }

    let vhd = dir.join("e.vhd");
    let mut data = vec![0u8; 2048];
    data[1536..1544].copy_from_slice(b"conectix");
    std::fs::write(&vhd, &data).unwrap();
    assert_eq!(sniff_format(&vhd).unwrap(), ImageFormat::Vhd);

    let vdi = dir.join("f.vdi");
    let mut data = vec![0u8; 2048];
    data[0..3].copy_from_slice(b"<<<");
    data[64..68].copy_from_slice(&[0x7f, 0x10, 0xda, 0xbe]);
    std::fs::write(&vdi, &data).unwrap();
    assert_eq!(sniff_format(&vdi).unwrap(), ImageFormat::Vdi);

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn vmdk_descriptor_extents() {
    let text = r#"# Disk DescriptorFile
version=1
CID=fffffffe
parentCID=ffffffff
createType="twoGbMaxExtentSparse"

# Extent description
RW 4192256 SPARSE "disk-s001.vmdk"
RW 4192256 SPARSE "disk-s002.vmdk"
RW 2097152 FLAT "disk-flat.vmdk" 0

ddb.virtualHWVersion = "4"
"#;
    let ext = sdcore::disk::vmdk::parse_descriptor(text);
    assert_eq!(ext.len(), 3);
    assert_eq!(ext[0].kind, "SPARSE");
    assert_eq!(ext[0].sectors, 4192256);
    assert_eq!(ext[0].file, "disk-s001.vmdk");
    assert_eq!(ext[2].kind, "FLAT");
    assert_eq!(ext[2].offset, 0);
}
