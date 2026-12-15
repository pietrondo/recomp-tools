//! A small x86-32 integer decoder, standard library only.
//!
//! It covers the instructions a 32-bit compiler emits most often: moves,
//! arithmetic, jumps, calls, stack and string operations, and the common
//! two-byte integer forms. Anything outside the subset returns `None`, so
//! the caller can print the byte as `db` and keep going.

use std::fmt::Write as _;

#[derive(Clone, Debug)]
pub struct Insn {
    pub len: usize,
    /// Mnemonic and operands in Intel syntax, for example
    /// `mov eax, dword ptr [ebp - 0x4]`.
    pub text: String,
    /// Absolute addresses found in immediates and displacements.
    pub refs: Vec<u32>,
}

const ALU: [&str; 8] = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"];
const JCC: [&str; 16] = [
    "jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja", "js", "jns", "jp", "jnp", "jl", "jge",
    "jle", "jg",
];
const JCC_SUFFIX: [&str; 16] = [
    "o", "no", "b", "ae", "e", "ne", "be", "a", "s", "ns", "p", "np", "l", "ge", "le", "g",
];
const SHIFT: [&str; 8] = ["rol", "ror", "rcl", "rcr", "shl", "shr", "sal", "sar"];
const R8: [&str; 8] = ["al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"];
const R16: [&str; 8] = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"];
const R32: [&str; 8] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];
const SREG: [&str; 7] = ["es", "cs", "ss", "ds", "fs", "gs", "?"];

fn reg_name(code: u8, size: u8) -> &'static str {
    let code = (code & 7) as usize;
    match size {
        1 => R8[code],
        2 => R16[code],
        _ => R32[code],
    }
}

fn size_prefix(size: u8) -> &'static str {
    match size {
        1 => "byte ptr ",
        2 => "word ptr ",
        4 => "dword ptr ",
        _ => "",
    }
}

fn signed(value: i64) -> String {
    if value < 0 {
        format!("-0x{:X}", -value)
    } else {
        format!("0x{value:X}")
    }
}

struct ModRm {
    reg: u8,
    rm: String,
}

struct Decoder<'a> {
    bytes: &'a [u8],
    pos: usize,
    addr: u32,
    opsize16: bool,
    seg: Option<&'static str>,
    lock: bool,
    rep: Option<&'static str>,
    refs: Vec<u32>,
}

/// Decodes one instruction at the start of `bytes`, placed at `addr`.
pub fn decode(bytes: &[u8], addr: u32) -> Option<Insn> {
    let mut d = Decoder {
        bytes,
        pos: 0,
        addr,
        opsize16: false,
        seg: None,
        lock: false,
        rep: None,
        refs: Vec::new(),
    };
    loop {
        let b = *d.bytes.get(d.pos)?;
        match b {
            0x66 => {
                d.opsize16 = true;
                d.pos += 1;
            }
            0x67 => return None,
            0xF0 => {
                d.lock = true;
                d.pos += 1;
            }
            0xF2 => {
                d.rep = Some("repne");
                d.pos += 1;
            }
            0xF3 => {
                d.rep = Some("rep");
                d.pos += 1;
            }
            0x26 => {
                d.seg = Some("es");
                d.pos += 1;
            }
            0x2E => {
                d.seg = Some("cs");
                d.pos += 1;
            }
            0x36 => {
                d.seg = Some("ss");
                d.pos += 1;
            }
            0x3E => {
                d.seg = Some("ds");
                d.pos += 1;
            }
            0x64 => {
                d.seg = Some("fs");
                d.pos += 1;
            }
            0x65 => {
                d.seg = Some("gs");
                d.pos += 1;
            }
            _ => break,
        }
    }
    let op = d.byte()?;
    let osz = if d.opsize16 { 2 } else { 4 };
    let text = if op == 0x0F {
        d.two_byte()?
    } else {
        d.one_byte(op, osz)?
    };
    Some(d.finish(text))
}

impl<'a> Decoder<'a> {
    fn byte(&mut self) -> Option<u8> {
        let b = *self.bytes.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn u16(&mut self) -> Option<u16> {
        let b = self.bytes.get(self.pos..self.pos + 2)?;
        self.pos += 2;
        Some(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Option<u32> {
        let b = self.bytes.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// Reads an immediate of the operand size; a 32-bit value is also
    /// kept as a potential address for the importer annotation.
    fn imm(&mut self, size: u8) -> Option<u32> {
        let value = if size == 2 {
            self.u16()? as u32
        } else {
            self.u32()?
        };
        if size == 4 {
            self.refs.push(value);
        }
        Some(value)
    }

    fn target_after(&self, rel: i64) -> u32 {
        (self.addr as i64 + self.pos as i64 + rel) as u32
    }

    fn absolute_mem(&mut self, size: u8, addr: u32) -> String {
        self.refs.push(addr);
        let seg = match self.seg {
            Some(seg) => format!("{seg}:"),
            None => String::new(),
        };
        format!("{}{seg}[0x{addr:08X}]", size_prefix(size))
    }

    fn modrm(&mut self, size: Option<u8>) -> Option<ModRm> {
        let m = self.byte()?;
        let md = m >> 6;
        let reg = (m >> 3) & 7;
        let rm_code = m & 7;
        if md == 3 {
            return Some(ModRm {
                reg,
                rm: reg_name(rm_code, size.unwrap_or(4)).to_string(),
            });
        }
        let mut base = None;
        let mut index = None;
        let mut scale = 1u8;
        let mut disp: i64 = 0;
        if rm_code == 4 {
            let sib = self.byte()?;
            scale = 1 << ((sib >> 6) & 3);
            let idx = (sib >> 3) & 7;
            if idx != 4 {
                index = Some(idx);
            }
            let b = sib & 7;
            if md == 0 && b == 5 {
                disp = self.u32()? as i32 as i64;
            } else {
                base = Some(b);
            }
        } else if md == 0 && rm_code == 5 {
            disp = self.u32()? as i32 as i64;
        } else {
            base = Some(rm_code);
        }
        if md == 1 {
            disp = self.byte()? as i8 as i64;
        } else if md == 2 {
            disp = self.u32()? as i32 as i64;
        }
        let mut inside = String::new();
        if let Some(b) = base {
            inside.push_str(reg_name(b, 4));
        }
        if let Some(i) = index {
            if !inside.is_empty() {
                inside.push_str(" + ");
            }
            if scale > 1 {
                write!(inside, "{}*{}", reg_name(i, 4), scale).ok();
            } else {
                inside.push_str(reg_name(i, 4));
            }
        }
        if base.is_none() && index.is_none() {
            let addr = disp as u32;
            self.refs.push(addr);
            inside = format!("0x{addr:08X}");
        } else if disp > 0 {
            write!(inside, " + 0x{disp:X}").ok();
        } else if disp < 0 {
            write!(inside, " - 0x{:X}", -disp).ok();
        }
        let ptr = size.map(size_prefix).unwrap_or("");
        let seg = match self.seg {
            Some(seg) => format!("{seg}:"),
            None => String::new(),
        };
        Some(ModRm {
            reg,
            rm: format!("{ptr}{seg}[{inside}]"),
        })
    }

    fn finish(mut self, text: String) -> Insn {
        let mut out = String::new();
        if self.lock {
            out.push_str("lock ");
        }
        if let Some(rep) = self.rep {
            out.push_str(rep);
            out.push(' ');
        }
        out.push_str(&text);
        Insn {
            len: self.pos,
            text: out,
            refs: std::mem::take(&mut self.refs),
        }
    }

    fn one_byte(&mut self, op: u8, osz: u8) -> Option<String> {
        let text = match op {
            0x00..=0x3d if (op & 7) <= 5 => {
                let alu = ALU[((op >> 3) & 7) as usize];
                match op & 7 {
                    0 => {
                        let m = self.modrm(Some(1))?;
                        format!("{alu} {}, {}", m.rm, reg_name(m.reg, 1))
                    }
                    1 => {
                        let m = self.modrm(Some(osz))?;
                        format!("{alu} {}, {}", m.rm, reg_name(m.reg, osz))
                    }
                    2 => {
                        let m = self.modrm(Some(1))?;
                        format!("{alu} {}, {}", reg_name(m.reg, 1), m.rm)
                    }
                    3 => {
                        let m = self.modrm(Some(osz))?;
                        format!("{alu} {}, {}", reg_name(m.reg, osz), m.rm)
                    }
                    4 => {
                        let v = self.byte()?;
                        format!("{alu} al, 0x{v:X}")
                    }
                    5 => {
                        let v = self.imm(osz)?;
                        format!("{alu} {}, 0x{v:X}", reg_name(0, osz))
                    }
                    _ => return None,
                }
            }
            0x40..=0x47 => format!("inc {}", reg_name(op - 0x40, osz)),
            0x48..=0x4f => format!("dec {}", reg_name(op - 0x48, osz)),
            0x50..=0x57 => format!("push {}", reg_name(op - 0x50, osz)),
            0x58..=0x5f => format!("pop {}", reg_name(op - 0x58, osz)),
            0x60 => {
                if self.opsize16 {
                    "pusha".into()
                } else {
                    "pushad".into()
                }
            }
            0x61 => {
                if self.opsize16 {
                    "popa".into()
                } else {
                    "popad".into()
                }
            }
            0x68 => {
                let v = self.imm(osz)?;
                format!("push 0x{v:X}")
            }
            0x69 => {
                let m = self.modrm(Some(osz))?;
                let v = self.imm(osz)?;
                format!("imul {}, {}, 0x{v:X}", reg_name(m.reg, osz), m.rm)
            }
            0x6a => {
                let v = self.byte()? as i8 as i64;
                format!("push {}", signed(v))
            }
            0x6b => {
                let m = self.modrm(Some(osz))?;
                let v = self.byte()? as i8 as i64;
                format!("imul {}, {}, {}", reg_name(m.reg, osz), m.rm, signed(v))
            }
            0x6c => "insb".into(),
            0x6d => {
                if osz == 2 {
                    "insw".into()
                } else {
                    "insd".into()
                }
            }
            0x6e => "outsb".into(),
            0x6f => {
                if osz == 2 {
                    "outsw".into()
                } else {
                    "outsd".into()
                }
            }
            0x70..=0x7f => {
                let rel = self.byte()? as i8 as i64;
                format!(
                    "{} 0x{:08X}",
                    JCC[(op - 0x70) as usize],
                    self.target_after(rel)
                )
            }
            0x80 | 0x82 => {
                let m = self.modrm(Some(1))?;
                let v = self.byte()?;
                format!("{} {}, 0x{v:X}", ALU[m.reg as usize], m.rm)
            }
            0x81 => {
                let m = self.modrm(Some(osz))?;
                let v = self.imm(osz)?;
                format!("{} {}, 0x{v:X}", ALU[m.reg as usize], m.rm)
            }
            0x83 => {
                let m = self.modrm(Some(osz))?;
                let v = self.byte()? as i8 as i64;
                format!("{} {}, {}", ALU[m.reg as usize], m.rm, signed(v))
            }
            0x84 => {
                let m = self.modrm(Some(1))?;
                format!("test {}, {}", m.rm, reg_name(m.reg, 1))
            }
            0x85 => {
                let m = self.modrm(Some(osz))?;
                format!("test {}, {}", m.rm, reg_name(m.reg, osz))
            }
            0x86 => {
                let m = self.modrm(Some(1))?;
                format!("xchg {}, {}", m.rm, reg_name(m.reg, 1))
            }
            0x87 => {
                let m = self.modrm(Some(osz))?;
                format!("xchg {}, {}", m.rm, reg_name(m.reg, osz))
            }
            0x88 => {
                let m = self.modrm(Some(1))?;
                format!("mov {}, {}", m.rm, reg_name(m.reg, 1))
            }
            0x89 => {
                let m = self.modrm(Some(osz))?;
                format!("mov {}, {}", m.rm, reg_name(m.reg, osz))
            }
            0x8a => {
                let m = self.modrm(Some(1))?;
                format!("mov {}, {}", reg_name(m.reg, 1), m.rm)
            }
            0x8b => {
                let m = self.modrm(Some(osz))?;
                format!("mov {}, {}", reg_name(m.reg, osz), m.rm)
            }
            0x8c => {
                let m = self.modrm(Some(2))?;
                let sreg = SREG.get(m.reg as usize).copied().unwrap_or("?");
                format!("mov {}, {sreg}", m.rm)
            }
            0x8d => {
                let m = self.modrm(None)?;
                format!("lea {}, {}", reg_name(m.reg, osz), m.rm)
            }
            0x8e => {
                let m = self.modrm(Some(2))?;
                let sreg = SREG.get(m.reg as usize).copied().unwrap_or("?");
                format!("mov {sreg}, {}", m.rm)
            }
            0x8f => {
                let m = self.modrm(Some(osz))?;
                if m.reg != 0 {
                    return None;
                }
                format!("pop {}", m.rm)
            }
            0x90 => "nop".into(),
            0x91..=0x97 => format!(
                "xchg {}, {}",
                reg_name(0, osz),
                reg_name(op - 0x90, osz)
            ),
            0x98 => {
                if self.opsize16 {
                    "cbw".into()
                } else {
                    "cwde".into()
                }
            }
            0x99 => {
                if self.opsize16 {
                    "cwd".into()
                } else {
                    "cdq".into()
                }
            }
            0x9a => {
                let off = self.u32()?;
                let seg = self.u16()?;
                format!("call 0x{seg:04X}:0x{off:08X}")
            }
            0x9b => "wait".into(),
            0x9c => {
                if self.opsize16 {
                    "pushf".into()
                } else {
                    "pushfd".into()
                }
            }
            0x9d => {
                if self.opsize16 {
                    "popf".into()
                } else {
                    "popfd".into()
                }
            }
            0x9e => "sahf".into(),
            0x9f => "lahf".into(),
            0xa0 => {
                let a = self.u32()?;
                let mem = self.absolute_mem(1, a);
                format!("mov al, {mem}")
            }
            0xa1 => {
                let a = self.u32()?;
                let mem = self.absolute_mem(osz, a);
                format!("mov {}, {mem}", reg_name(0, osz))
            }
            0xa2 => {
                let a = self.u32()?;
                let mem = self.absolute_mem(1, a);
                format!("mov {mem}, al")
            }
            0xa3 => {
                let a = self.u32()?;
                let mem = self.absolute_mem(osz, a);
                format!("mov {mem}, {}", reg_name(0, osz))
            }
            0xa4 => "movsb".into(),
            0xa5 => {
                if osz == 2 {
                    "movsw".into()
                } else {
                    "movsd".into()
                }
            }
            0xa6 => "cmpsb".into(),
            0xa7 => {
                if osz == 2 {
                    "cmpsw".into()
                } else {
                    "cmpsd".into()
                }
            }
            0xa8 => {
                let v = self.byte()?;
                format!("test al, 0x{v:X}")
            }
            0xa9 => {
                let v = self.imm(osz)?;
                format!("test {}, 0x{v:X}", reg_name(0, osz))
            }
            0xaa => "stosb".into(),
            0xab => {
                if osz == 2 {
                    "stosw".into()
                } else {
                    "stosd".into()
                }
            }
            0xac => "lodsb".into(),
            0xad => {
                if osz == 2 {
                    "lodsw".into()
                } else {
                    "lodsd".into()
                }
            }
            0xae => "scasb".into(),
            0xaf => {
                if osz == 2 {
                    "scasw".into()
                } else {
                    "scasd".into()
                }
            }
            0xb0..=0xb7 => {
                let v = self.byte()?;
                format!("mov {}, 0x{v:X}", R8[(op - 0xb0) as usize])
            }
            0xb8..=0xbf => {
                let v = self.imm(osz)?;
                format!("mov {}, 0x{v:X}", reg_name(op - 0xb8, osz))
            }
            0xc0 => {
                let m = self.modrm(Some(1))?;
                let v = self.byte()?;
                format!("{} {}, 0x{v:X}", SHIFT[m.reg as usize], m.rm)
            }
            0xc1 => {
                let m = self.modrm(Some(osz))?;
                let v = self.byte()?;
                format!("{} {}, 0x{v:X}", SHIFT[m.reg as usize], m.rm)
            }
            0xc2 => {
                let v = self.u16()?;
                format!("ret 0x{v:X}")
            }
            0xc3 => "ret".into(),
            0xc6 => {
                let m = self.modrm(Some(1))?;
                let v = self.byte()?;
                format!("mov {}, 0x{v:X}", m.rm)
            }
            0xc7 => {
                let m = self.modrm(Some(osz))?;
                let v = self.imm(osz)?;
                format!("mov {}, 0x{v:X}", m.rm)
            }
            0xc8 => {
                let a = self.u16()?;
                let b = self.byte()?;
                format!("enter 0x{a:X}, 0x{b:X}")
            }
            0xc9 => "leave".into(),
            0xca => {
                let v = self.u16()?;
                format!("retf 0x{v:X}")
            }
            0xcb => "retf".into(),
            0xcc => "int3".into(),
            0xcd => {
                let v = self.byte()?;
                format!("int 0x{v:X}")
            }
            0xce => "into".into(),
            0xcf => {
                if self.opsize16 {
                    "iret".into()
                } else {
                    "iretd".into()
                }
            }
            0xd0 => {
                let m = self.modrm(Some(1))?;
                format!("{} {}, 1", SHIFT[m.reg as usize], m.rm)
            }
            0xd1 => {
                let m = self.modrm(Some(osz))?;
                format!("{} {}, 1", SHIFT[m.reg as usize], m.rm)
            }
            0xd2 => {
                let m = self.modrm(Some(1))?;
                format!("{} {}, cl", SHIFT[m.reg as usize], m.rm)
            }
            0xd3 => {
                let m = self.modrm(Some(osz))?;
                format!("{} {}, cl", SHIFT[m.reg as usize], m.rm)
            }
            0xd4 => {
                let v = self.byte()?;
                format!("aam 0x{v:X}")
            }
            0xd5 => {
                let v = self.byte()?;
                format!("aad 0x{v:X}")
            }
            0xd6 => "salc".into(),
            0xd7 => "xlat".into(),
            0xd8..=0xdf => {
                let _ = self.modrm(None)?;
                format!("x87 0x{op:02X}")
            }
            0xe0..=0xe3 => {
                let rel = self.byte()? as i8 as i64;
                let name = ["loopne", "loope", "loop", "jecxz"][(op - 0xe0) as usize];
                format!("{name} 0x{:08X}", self.target_after(rel))
            }
            0xe4 => {
                let v = self.byte()?;
                format!("in al, 0x{v:X}")
            }
            0xe5 => {
                let v = self.byte()?;
                format!("in {}, 0x{v:X}", reg_name(0, osz))
            }
            0xe6 => {
                let v = self.byte()?;
                format!("out 0x{v:X}, al")
            }
            0xe7 => {
                let v = self.byte()?;
                format!("out 0x{v:X}, {}", reg_name(0, osz))
            }
            0xe8 => {
                let rel = self.u32()? as i32 as i64;
                format!("call 0x{:08X}", self.target_after(rel))
            }
            0xe9 => {
                let rel = self.u32()? as i32 as i64;
                format!("jmp 0x{:08X}", self.target_after(rel))
            }
            0xea => {
                let off = self.u32()?;
                let seg = self.u16()?;
                format!("jmp 0x{seg:04X}:0x{off:08X}")
            }
            0xeb => {
                let rel = self.byte()? as i8 as i64;
                format!("jmp 0x{:08X}", self.target_after(rel))
            }
            0xec => "in al, dx".into(),
            0xed => format!("in {}, dx", reg_name(0, osz)),
            0xee => "out dx, al".into(),
            0xef => format!("out dx, {}", reg_name(0, osz)),
            0xf4 => "hlt".into(),
            0xf5 => "cmc".into(),
            0xf6 | 0xf7 => {
                let size = if op == 0xf6 { 1 } else { osz };
                let m = self.modrm(Some(size))?;
                match m.reg {
                    0 | 1 => {
                        let v = if size == 1 {
                            self.byte()? as u32
                        } else {
                            self.imm(size)?
                        };
                        format!("test {}, 0x{v:X}", m.rm)
                    }
                    2 => format!("not {}", m.rm),
                    3 => format!("neg {}", m.rm),
                    4 => format!("mul {}", m.rm),
                    5 => format!("imul {}", m.rm),
                    6 => format!("div {}", m.rm),
                    _ => format!("idiv {}", m.rm),
                }
            }
            0xf8 => "clc".into(),
            0xf9 => "stc".into(),
            0xfa => "cli".into(),
            0xfb => "sti".into(),
            0xfc => "cld".into(),
            0xfd => "std".into(),
            0xfe => {
                let m = self.modrm(Some(1))?;
                match m.reg {
                    0 => format!("inc {}", m.rm),
                    1 => format!("dec {}", m.rm),
                    _ => return None,
                }
            }
            0xff => {
                let m = self.modrm(Some(osz))?;
                match m.reg {
                    0 => format!("inc {}", m.rm),
                    1 => format!("dec {}", m.rm),
                    2 => format!("call {}", m.rm),
                    3 => format!("call far {}", m.rm),
                    4 => format!("jmp {}", m.rm),
                    5 => format!("jmp far {}", m.rm),
                    6 => format!("push {}", m.rm),
                    _ => return None,
                }
            }
            _ => return None,
        };
        Some(text)
    }

    fn two_byte(&mut self) -> Option<String> {
        let op = self.byte()?;
        let osz = if self.opsize16 { 2 } else { 4 };
        let text = match op {
            0x0b => "ud2".into(),
            0x1f => {
                let m = self.modrm(Some(osz))?;
                format!("nop {}", m.rm)
            }
            0x31 => "rdtsc".into(),
            0x40..=0x4f => {
                let m = self.modrm(Some(osz))?;
                format!(
                    "cmov{} {}, {}",
                    JCC_SUFFIX[(op - 0x40) as usize],
                    reg_name(m.reg, osz),
                    m.rm
                )
            }
            0x80..=0x8f => {
                let rel = self.u32()? as i32 as i64;
                format!(
                    "{} 0x{:08X}",
                    JCC[(op - 0x80) as usize],
                    self.target_after(rel)
                )
            }
            0x90..=0x9f => {
                let m = self.modrm(Some(1))?;
                format!("set{} {}", JCC_SUFFIX[(op - 0x90) as usize], m.rm)
            }
            0xa2 => "cpuid".into(),
            0xa3 | 0xab | 0xb3 | 0xbb => {
                let m = self.modrm(Some(osz))?;
                let name = match op {
                    0xa3 => "bt",
                    0xab => "bts",
                    0xb3 => "btr",
                    _ => "btc",
                };
                format!("{name} {}, {}", m.rm, reg_name(m.reg, osz))
            }
            0xa4 | 0xac => {
                let m = self.modrm(Some(osz))?;
                let v = self.byte()?;
                let name = if op == 0xa4 { "shld" } else { "shrd" };
                format!("{name} {}, {}, 0x{v:X}", m.rm, reg_name(m.reg, osz))
            }
            0xa5 | 0xad => {
                let m = self.modrm(Some(osz))?;
                let name = if op == 0xa5 { "shld" } else { "shrd" };
                format!("{name} {}, {}, cl", m.rm, reg_name(m.reg, osz))
            }
            0xaf => {
                let m = self.modrm(Some(osz))?;
                format!("imul {}, {}", reg_name(m.reg, osz), m.rm)
            }
            0xb0 => {
                let m = self.modrm(Some(1))?;
                format!("cmpxchg {}, {}", m.rm, reg_name(m.reg, 1))
            }
            0xb1 => {
                let m = self.modrm(Some(osz))?;
                format!("cmpxchg {}, {}", m.rm, reg_name(m.reg, osz))
            }
            0xb6 => {
                let m = self.modrm(Some(1))?;
                format!("movzx {}, {}", reg_name(m.reg, osz), m.rm)
            }
            0xb7 => {
                let m = self.modrm(Some(2))?;
                format!("movzx {}, {}", reg_name(m.reg, osz), m.rm)
            }
            0xba => {
                let m = self.modrm(Some(osz))?;
                let v = self.byte()?;
                let name = match m.reg {
                    4 => "bt",
                    5 => "bts",
                    6 => "btr",
                    7 => "btc",
                    _ => return None,
                };
                format!("{name} {}, 0x{v:X}", m.rm)
            }
            0xbc | 0xbd => {
                let m = self.modrm(Some(osz))?;
                let name = if op == 0xbc { "bsf" } else { "bsr" };
                format!("{name} {}, {}", reg_name(m.reg, osz), m.rm)
            }
            0xbe => {
                let m = self.modrm(Some(1))?;
                format!("movsx {}, {}", reg_name(m.reg, osz), m.rm)
            }
            0xbf => {
                let m = self.modrm(Some(2))?;
                format!("movsx {}, {}", reg_name(m.reg, osz), m.rm)
            }
            0xc0 => {
                let m = self.modrm(Some(1))?;
                format!("xadd {}, {}", m.rm, reg_name(m.reg, 1))
            }
            0xc1 => {
                let m = self.modrm(Some(osz))?;
                format!("xadd {}, {}", m.rm, reg_name(m.reg, osz))
            }
            0xc8..=0xcf => format!("bswap {}", reg_name(op - 0xc8, 4)),
            _ => return None,
        };
        Some(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_a_function_prologue_and_call() {
        let bytes = [
            0x55, // push ebp
            0x8b, 0xec, // mov ebp, esp
            0x83, 0xec, 0x08, // sub esp, 0x8
            0xe8, 0x0b, 0x00, 0x00, 0x00, // call
            0x75, 0x05, // jne
            0xc3, // ret
        ];
        let at = 0x10001000u32;
        let mut pos = 0usize;
        let mut texts = Vec::new();
        while pos < bytes.len() {
            let insn = decode(&bytes[pos..], at + pos as u32).unwrap();
            texts.push(insn.text);
            pos += insn.len;
        }
        assert_eq!(
            texts,
            vec![
                "push ebp",
                "mov ebp, esp",
                "sub esp, 0x8",
                "call 0x10001016",
                "jne 0x10001012",
                "ret",
            ]
        );
    }

    #[test]
    fn decodes_prefixes_and_absolute_addresses() {
        let insn = decode(&[0x64, 0xa1, 0x18, 0x00, 0x00, 0x00], 0x10001000).unwrap();
        assert_eq!(insn.len, 6);
        assert_eq!(insn.text, "mov eax, dword ptr fs:[0x00000018]");
        assert!(insn.refs.contains(&0x18));

        let insn = decode(&[0xa1, 0x00, 0xa0, 0x00, 0x10], 0x10001000).unwrap();
        assert_eq!(insn.text, "mov eax, dword ptr [0x1000A000]");
        assert_eq!(insn.refs, vec![0x1000a000]);

        let insn = decode(&[0x0f, 0xb6, 0x43, 0x04], 0x10001000).unwrap();
        assert_eq!(insn.text, "movzx eax, byte ptr [ebx + 0x4]");

        let insn = decode(&[0x0f, 0x84, 0x10, 0x00, 0x00, 0x00], 0x10001000).unwrap();
        assert_eq!(insn.text, "je 0x10001016");
    }

    #[test]
    fn unknown_bytes_return_none() {
        assert!(decode(&[0x67, 0x8b, 0x00], 0x10001000).is_none());
    }
}
