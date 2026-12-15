//! Disassembles a range of x86-32 code from a PE file.
//!
//! Usage: disasm <file.exe> <address> <count>
//!
//! <address> is a virtual address, with or without 0x. Up to <count>
//! instructions are printed. Imports that an operand points to are named
//! at the end of the line.

use std::collections::HashMap;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::process::ExitCode;

use recomp_tools::pe::Pe;
use recomp_tools::x86;
use recomp_tools::parse_hex;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.len() != 3 {
        eprintln!("usage: disasm <file.exe> <address> <count>");
        return ExitCode::from(2);
    }
    match run(&args[0], &args[1], &args[2]) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("disasm: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(path: &str, address: &str, count: &str) -> Result<(), String> {
    let count: usize = count
        .parse()
        .map_err(|_| format!("bad count: {count}"))?;
    let start = parse_hex(address).ok_or_else(|| format!("bad address: {address}"))?;
    let data = fs::read(path).map_err(|error| format!("cannot read {path}: {error}"))?;
    let pe = Pe::parse(&data)?;
    let image = pe.image(&data);
    let base = pe.image_base;
    if start < base {
        return Err(format!("address 0x{start:08X} is below the image base"));
    }
    let mut rva = (start - base) as usize;
    if pe.section_of(start - base).is_none() || rva >= image.len() {
        return Err(format!("address 0x{start:08X} is not in a section"));
    }
    let imports: HashMap<u32, String> = pe
        .imports
        .iter()
        .map(|import| {
            (
                base.wrapping_add(import.iat_rva),
                format!("{}!{}", import.dll, import.name),
            )
        })
        .collect();
    for _ in 0..count {
        if rva >= image.len() {
            break;
        }
        let addr = base + rva as u32;
        match x86::decode(&image[rva..], addr) {
            Some(insn) => {
                let hex: Vec<String> = image[rva..rva + insn.len]
                    .iter()
                    .map(|b| format!("{b:02X}"))
                    .collect();
                let mut line = format!("{addr:08X}  {:<24} {}", hex.join(" "), insn.text);
                if let Some(name) = insn.refs.iter().find_map(|r| imports.get(r)) {
                    write!(line, "  ; {name}").ok();
                }
                println!("{line}");
                rva += insn.len;
            }
            None => {
                println!(
                    "{addr:08X}  {:<24} db 0x{:02X}",
                    format!("{:02X}", image[rva]),
                    image[rva]
                );
                rva += 1;
            }
        }
    }
    Ok(())
}
