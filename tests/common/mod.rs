use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

pub const CODE: u32 = 0x6000_0020;
pub const DATA: u32 = 0x4000_0040;

static NEXT: AtomicUsize = AtomicUsize::new(0);

pub struct Section {
    pub name: &'static str,
    pub virtual_address: u32,
    pub data: Vec<u8>,
    pub characteristics: u32,
}

/// Builds a minimal 32-bit PE file with the sections given.
pub fn pe32(sections: &[Section]) -> Vec<u8> {
    const FILE_ALIGN: usize = 0x200;
    const OPT_SIZE: usize = 0xE0;
    let headers = 0x40 + 4 + 20 + OPT_SIZE + 40 * sections.len();
    let raw_start = (headers + FILE_ALIGN - 1) / FILE_ALIGN * FILE_ALIGN;

    let mut buf = vec![0u8; raw_start];
    buf[0..2].copy_from_slice(b"MZ");
    buf[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    buf[0x40..0x44].copy_from_slice(b"PE\0\0");
    let coff = 0x44;
    buf[coff..coff + 2].copy_from_slice(&0x14cu16.to_le_bytes());
    buf[coff + 2..coff + 4].copy_from_slice(&(sections.len() as u16).to_le_bytes());
    buf[coff + 16..coff + 18].copy_from_slice(&(OPT_SIZE as u16).to_le_bytes());
    buf[coff + 18..coff + 20].copy_from_slice(&0x0102u16.to_le_bytes());
    let opt = coff + 20;
    buf[opt..opt + 2].copy_from_slice(&0x10bu16.to_le_bytes());
    buf[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    buf[opt + 28..opt + 32].copy_from_slice(&0x10000000u32.to_le_bytes());
    buf[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    buf[opt + 36..opt + 40].copy_from_slice(&(FILE_ALIGN as u32).to_le_bytes());

    let mut raw_offsets = Vec::new();
    let mut raw_cursor = raw_start;
    let mut image_end = 0x1000u32;
    for section in sections {
        raw_offsets.push(raw_cursor);
        raw_cursor = (raw_cursor + section.data.len() + FILE_ALIGN - 1) / FILE_ALIGN * FILE_ALIGN;
        image_end = image_end.max(section.virtual_address + section.data.len() as u32);
    }
    let size_of_image = (image_end + 0xFFF) & !0xFFF;
    buf[opt + 56..opt + 60].copy_from_slice(&size_of_image.to_le_bytes());
    buf[opt + 60..opt + 64].copy_from_slice(&(raw_start as u32).to_le_bytes());

    let table = opt + OPT_SIZE;
    for (index, section) in sections.iter().enumerate() {
        let entry = table + index * 40;
        let name = section.name.as_bytes();
        let len = name.len().min(8);
        buf[entry..entry + len].copy_from_slice(&name[..len]);
        let size = section.data.len() as u32;
        buf[entry + 8..entry + 12].copy_from_slice(&size.to_le_bytes());
        buf[entry + 12..entry + 16].copy_from_slice(&section.virtual_address.to_le_bytes());
        buf[entry + 16..entry + 20].copy_from_slice(&size.to_le_bytes());
        buf[entry + 20..entry + 24].copy_from_slice(&(raw_offsets[index] as u32).to_le_bytes());
        buf[entry + 36..entry + 40].copy_from_slice(&section.characteristics.to_le_bytes());
    }
    for (index, section) in sections.iter().enumerate() {
        let offset = raw_offsets[index];
        if buf.len() < offset + section.data.len() {
            buf.resize(offset + section.data.len(), 0);
        }
        buf[offset..offset + section.data.len()].copy_from_slice(&section.data);
    }
    buf
}

pub fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

pub fn temp_file(name: &str, bytes: &[u8]) -> String {
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "recomp-tools-{}-{id}-{name}",
        std::process::id()
    ));
    std::fs::write(&path, bytes).expect("write fixture");
    path.to_string_lossy().into_owned()
}

pub fn run(exe: &str, args: &[&str]) -> std::process::Output {
    Command::new(exe).args(args).output().expect("run tool")
}
