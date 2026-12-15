//! Lists the slots of an MSVC vtable in a 32-bit PE file.
//!
//! Usage: vtable <file.exe> <address>
//!
//! <address> is the virtual address of the vtable or of any of its slots:
//! any code pointers before it are walked back to the first slot. The
//! RTTI name, when present just before the table, is printed as well.

use std::env;
use std::fs;
use std::process::ExitCode;

use recomp_tools::pe::Pe;
use recomp_tools::parse_hex;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.len() != 2 {
        eprintln!("usage: vtable <file.exe> <address>");
        return ExitCode::from(2);
    }
    match run(&args[0], &args[1]) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("vtable: {error}");
            ExitCode::FAILURE
        }
    }
}

fn read_u32(image: &[u8], base: u32, addr: u32) -> Option<u32> {
    if addr < base {
        return None;
    }
    let offset = (addr - base) as usize;
    let end = offset.checked_add(4)?;
    let bytes = image.get(offset..end)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_name(image: &[u8], base: u32, addr: u32) -> Option<String> {
    if addr < base {
        return None;
    }
    let start = (addr - base) as usize;
    let bytes = image.get(start..(start + 256).min(image.len()))?;
    let len = bytes.iter().position(|b| *b == 0)?;
    let text = std::str::from_utf8(&bytes[..len]).ok()?;
    if text.is_empty() || !text.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        return None;
    }
    Some(text.to_string())
}

fn is_code_pointer(pe: &Pe, addr: u32) -> bool {
    if addr < pe.image_base {
        return false;
    }
    pe.section_of(addr - pe.image_base)
        .map(|section| section.is_code())
        .unwrap_or(false)
}

fn rtti_name(image: &[u8], pe: &Pe, addr: u32) -> Option<String> {
    let base = pe.image_base;
    let locator = read_u32(image, base, addr.checked_sub(4)?)?;
    let descriptor = read_u32(image, base, locator.checked_add(12)?)?;
    read_name(image, base, descriptor.checked_add(8)?)
}

fn run(path: &str, address: &str) -> Result<(), String> {
    let addr = parse_hex(address).ok_or_else(|| format!("bad address: {address}"))?;
    let data = fs::read(path).map_err(|error| format!("cannot read {path}: {error}"))?;
    let pe = Pe::parse(&data)?;
    let image = pe.image(&data);
    let base = pe.image_base;

    let mut table = addr;
    for _ in 0..256 {
        match table.checked_sub(4).and_then(|prev| read_u32(&image, base, prev)) {
            Some(value) if is_code_pointer(&pe, value) => table -= 4,
            _ => break,
        }
    }

    let mut slots = Vec::new();
    for index in 0..256u32 {
        let slot = match table.checked_add(index * 4) {
            Some(slot) => slot,
            None => break,
        };
        match read_u32(&image, base, slot) {
            Some(value) if is_code_pointer(&pe, value) => slots.push(value),
            _ => break,
        }
    }
    if slots.is_empty() {
        return Err(format!("no vtable slots at 0x{table:08X}"));
    }

    let name = rtti_name(&image, &pe, table).unwrap_or_else(|| "(no RTTI)".to_string());
    println!("vtable 0x{table:08X}  {name}");
    for (index, value) in slots.iter().enumerate() {
        println!("  slot {index:<3} +0x{:02X}  0x{value:08X}", index * 4);
    }
    Ok(())
}
