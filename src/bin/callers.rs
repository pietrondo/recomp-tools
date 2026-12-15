//! Finds direct calls and jumps that target an address in a PE file.
//!
//! Usage: callers <file.exe> <address>
//!
//! Scans the code sections for relative call (E8) and jump (E9)
//! instructions whose target is <address>, given as a virtual address.

use std::env;
use std::fs;
use std::process::ExitCode;

use recomp_tools::pe::Pe;
use recomp_tools::parse_hex;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.len() != 2 {
        eprintln!("usage: callers <file.exe> <address>");
        return ExitCode::from(2);
    }
    match run(&args[0], &args[1]) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("callers: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(path: &str, address: &str) -> Result<(), String> {
    let target = parse_hex(address).ok_or_else(|| format!("bad address: {address}"))?;
    let data = fs::read(path).map_err(|error| format!("cannot read {path}: {error}"))?;
    let pe = Pe::parse(&data)?;
    let image = pe.image(&data);
    for section in pe.sections.iter().filter(|section| section.is_code()) {
        let start = section.virtual_address as usize;
        let end = (start + section.raw_size as usize).min(image.len());
        let mut at = start;
        while at + 5 <= end {
            let opcode = image[at];
            if opcode == 0xE8 || opcode == 0xE9 {
                let rel = i32::from_le_bytes([
                    image[at + 1],
                    image[at + 2],
                    image[at + 3],
                    image[at + 4],
                ]);
                let site = pe.image_base.wrapping_add(at as u32);
                let called = site.wrapping_add(5).wrapping_add(rel as u32);
                if called == target {
                    let kind = if opcode == 0xE8 { "call" } else { "jmp" };
                    println!("{kind} 0x{site:08X}");
                }
            }
            at += 1;
        }
    }
    Ok(())
}
