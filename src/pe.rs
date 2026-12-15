//! A small PE reader: sections, the image in memory and the imports.
//!
//! No external crate: it holds only what the diagnostic tools need.

#[derive(Clone, Debug)]
pub struct Section {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    pub characteristics: u32,
}

impl Section {
    /// True for sections that hold code.
    pub fn is_code(&self) -> bool {
        self.characteristics & 0x0000_0020 != 0
    }
}

#[derive(Clone, Debug)]
pub struct Import {
    pub dll: String,
    pub name: String,
    /// Where the loader puts the address of this function.
    pub iat_rva: u32,
}

#[derive(Clone, Debug)]
pub struct Pe {
    pub machine: u16,
    pub image_base: u32,
    pub entry_rva: u32,
    pub size_of_image: u32,
    pub sections: Vec<Section>,
    pub imports: Vec<Import>,
}

fn u16_at(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([data[offset], data[offset + 1]])
}

fn u32_at(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

impl Pe {
    pub fn parse(data: &[u8]) -> Result<Pe, String> {
        if data.len() < 0x40 || &data[0..2] != b"MZ" {
            return Err("not a PE file: no MZ header".into());
        }
        let pe_offset = u32_at(data, 0x3c) as usize;
        if pe_offset + 24 > data.len() || &data[pe_offset..pe_offset + 4] != b"PE\0\0" {
            return Err("not a PE file: no PE header".into());
        }
        let coff = pe_offset + 4;
        let machine = u16_at(data, coff);
        let section_count = u16_at(data, coff + 2) as usize;
        let optional_size = u16_at(data, coff + 16) as usize;
        let optional = coff + 20;
        let magic = u16_at(data, optional);
        let pe32_plus = match magic {
            0x10b => false,
            0x20b => true,
            other => return Err(format!("unknown optional header magic 0x{other:04X}")),
        };
        let entry_rva = u32_at(data, optional + 16);
        let image_base = if pe32_plus {
            u32::from_le_bytes([
                data[optional + 24],
                data[optional + 25],
                data[optional + 26],
                data[optional + 27],
            ])
        } else {
            u32_at(data, optional + 28)
        };
        let size_of_image = u32_at(data, optional + 56);
        let directory_offset = if pe32_plus { optional + 112 } else { optional + 96 };

        let mut sections = Vec::new();
        let section_table = optional + optional_size;
        for i in 0..section_count {
            let entry = section_table + i * 40;
            if entry + 40 > data.len() {
                return Err("section table runs past the end of the file".into());
            }
            let raw_name = &data[entry..entry + 8];
            let name_end = raw_name.iter().position(|b| *b == 0).unwrap_or(8);
            let name = String::from_utf8_lossy(&raw_name[..name_end]).into_owned();
            sections.push(Section {
                name,
                virtual_size: u32_at(data, entry + 8),
                virtual_address: u32_at(data, entry + 12),
                raw_size: u32_at(data, entry + 16),
                raw_offset: u32_at(data, entry + 20),
                characteristics: u32_at(data, entry + 36),
            });
        }

        let mut imports = Vec::new();
        if directory_offset + 8 <= data.len() {
            let import_rva = u32_at(data, directory_offset + 8);
            let import_size = u32_at(data, directory_offset + 12);
            if import_rva != 0 && import_size != 0 {
                parse_imports(data, &sections, import_rva, &mut imports);
            }
        }

        Ok(Pe {
            machine,
            image_base,
            entry_rva,
            size_of_image,
            sections,
            imports,
        })
    }

    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        for section in &self.sections {
            let size = section.virtual_size.max(section.raw_size);
            if rva >= section.virtual_address && rva < section.virtual_address + size {
                let offset = (section.raw_offset as usize) + (rva - section.virtual_address) as usize;
                if offset < usize::MAX {
                    return Some(offset);
                }
            }
        }
        None
    }

    pub fn bytes_at_rva<'a>(&self, data: &'a [u8], rva: u32, len: usize) -> Option<&'a [u8]> {
        let offset = self.rva_to_offset(rva)?;
        let end = offset.checked_add(len)?;
        if end > data.len() {
            return None;
        }
        Some(&data[offset..end])
    }

    /// The bytes of the module as the loader would put them in memory.
    pub fn image(&self, data: &[u8]) -> Vec<u8> {
        let mut image = vec![0u8; self.size_of_image as usize];
        for section in &self.sections {
            let start = section.virtual_address as usize;
            let end = start + section.raw_size as usize;
            let source = section.raw_offset as usize;
            if end > image.len() || source + section.raw_size as usize > data.len() {
                continue;
            }
            image[start..end].copy_from_slice(&data[source..source + section.raw_size as usize]);
        }
        image
    }

    pub fn section_of(&self, rva: u32) -> Option<&Section> {
        self.sections.iter().find(|section| {
            let size = section.virtual_size.max(section.raw_size);
            rva >= section.virtual_address && rva < section.virtual_address + size
        })
    }

    pub fn entry_address(&self) -> u32 {
        self.image_base + self.entry_rva
    }
}

fn read_cstr(data: &[u8], offset: usize) -> String {
    let end = data[offset..]
        .iter()
        .position(|b| *b == 0)
        .map(|p| offset + p)
        .unwrap_or(data.len());
    String::from_utf8_lossy(&data[offset..end]).into_owned()
}

fn parse_imports(
    data: &[u8],
    sections: &[Section],
    import_rva: u32,
    imports: &mut Vec<Import>,
) {
    let mut descriptor = import_rva;
    loop {
        let offset = rva_to_offset(sections, descriptor);
        let offset = match offset {
            Some(offset) if offset + 20 <= data.len() => offset,
            _ => break,
        };
        let original_first_thunk = u32_at(data, offset);
        let name_rva = u32_at(data, offset + 12);
        let first_thunk = u32_at(data, offset + 16);
        if original_first_thunk == 0 && first_thunk == 0 && name_rva == 0 {
            break;
        }
        let dll = match rva_to_offset(sections, name_rva) {
            Some(offset) => read_cstr(data, offset),
            None => String::new(),
        };
        let lookup = if original_first_thunk != 0 {
            original_first_thunk
        } else {
            first_thunk
        };
        let mut slot = 0u32;
        loop {
            let thunk_rva = lookup + slot * 4;
            let value = match rva_to_offset(sections, thunk_rva) {
                Some(offset) if offset + 4 <= data.len() => u32_at(data, offset),
                _ => break,
            };
            if value == 0 {
                break;
            }
            if value & 0x8000_0000 == 0 {
                if let Some(offset) = rva_to_offset(sections, value) {
                    if offset + 2 < data.len() {
                        let name = read_cstr(data, offset + 2);
                        imports.push(Import {
                            dll: dll.clone(),
                            name,
                            iat_rva: first_thunk + slot * 4,
                        });
                    }
                }
            }
            slot += 1;
        }
        descriptor += 20;
    }
}

fn rva_to_offset(sections: &[Section], rva: u32) -> Option<usize> {
    for section in sections {
        let size = section.virtual_size.max(section.raw_size);
        if rva >= section.virtual_address && rva < section.virtual_address + size {
            return Some((section.raw_offset as usize) + (rva - section.virtual_address) as usize);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_without_mz_is_refused() {
        let error = Pe::parse(b"not a pe file").unwrap_err();
        assert!(error.contains("MZ"));
    }
}
