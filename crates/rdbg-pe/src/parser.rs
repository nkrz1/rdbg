use rdbg_core::{Address, Arch, MemoryProtection, MemoryRegion, MemorySource, RdbgError, Result};

const DOS_MAGIC: u16 = 0x5A4D;
const PE_SIGNATURE: u32 = 0x0000_4550;
const OPT_MAGIC_PE32: u16 = 0x010B;
const OPT_MAGIC_PE32_PLUS: u16 = 0x020B;

const DIR_EXPORT: usize = 0;
const DIR_IMPORT: usize = 1;
const DIR_DEBUG: usize = 6;
const DIR_TLS: usize = 9;

#[derive(Debug, Clone)]
pub struct PeFileInfo {
    pub arch: Arch,
    pub is_64bit: bool,
    pub machine: u16,
    pub subsystem: u16,
    pub timestamp: u32,
    pub entry_point_rva: u32,
    pub image_base: u64,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub checksum: u32,
    pub characteristics: u16,
    pub dll_characteristics: u16,
    pub characteristics_flags: Vec<&'static str>,
    pub dll_characteristics_flags: Vec<&'static str>,
    pub pdb_path: Option<String>,
    pub has_rich_header: bool,
    pub tls_callbacks: Vec<u64>,
}

#[derive(Debug, Clone)]
pub struct PeSection {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_address: u32,
    pub raw_size: u32,
    pub characteristics: u32,
    pub entropy: f64,
    pub protection: MemoryProtection,
}

#[derive(Debug, Clone)]
pub struct PeImportFunction {
    pub name: Option<String>,
    pub ordinal: Option<u16>,
    pub iat_rva: u32,
}

#[derive(Debug, Clone)]
pub struct PeImportModule {
    pub dll_name: String,
    pub functions: Vec<PeImportFunction>,
}

#[derive(Debug, Clone)]
pub struct PeExport {
    pub name: Option<String>,
    pub ordinal: u16,
    pub rva: u32,
    pub forwarder: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PeImage {
    bytes: Vec<u8>,
    pub info: PeFileInfo,
    pub sections: Vec<PeSection>,
    pub imports: Vec<PeImportModule>,
    pub exports: Vec<PeExport>,
}

impl PeImage {
    pub fn parse(bytes: Vec<u8>) -> Result<Self> {
        if bytes.len() < 0x40 {
            return Err(RdbgError::InvalidFormat("file too small for DOS header".into()));
        }
        if read_u16(&bytes, 0)? != DOS_MAGIC {
            return Err(RdbgError::InvalidFormat("missing MZ signature".into()));
        }

        let pe_offset = read_u32(&bytes, 0x3C)? as usize;
        if pe_offset + 24 > bytes.len() {
            return Err(RdbgError::InvalidFormat("e_lfanew out of bounds".into()));
        }
        if read_u32(&bytes, pe_offset)? != PE_SIGNATURE {
            return Err(RdbgError::InvalidFormat("missing PE\\0\\0 signature".into()));
        }

        let has_rich_header = bytes[0x40..pe_offset]
            .windows(4)
            .any(|w| w == b"Rich");

        let coff_off = pe_offset + 4;
        let machine = read_u16(&bytes, coff_off)?;
        let num_sections = read_u16(&bytes, coff_off + 2)? as usize;
        let timestamp = read_u32(&bytes, coff_off + 4)?;
        let size_of_optional = read_u16(&bytes, coff_off + 16)? as usize;
        let characteristics = read_u16(&bytes, coff_off + 18)?;

        let opt_off = coff_off + 20;
        if opt_off + size_of_optional > bytes.len() || size_of_optional < 2 {
            return Err(RdbgError::InvalidFormat("optional header out of bounds".into()));
        }

        let opt_magic = read_u16(&bytes, opt_off)?;
        let is_64bit = match opt_magic {
            OPT_MAGIC_PE32 => false,
            OPT_MAGIC_PE32_PLUS => true,
            _ => {
                return Err(RdbgError::InvalidFormat(format!(
                    "unsupported optional header magic: 0x{opt_magic:04x}"
                )))
            }
        };

        let arch = if is_64bit { Arch::X64 } else { Arch::X86 };
        let entry_point_rva = read_u32(&bytes, opt_off + 16)?;
        let image_base = if is_64bit {
            read_u64(&bytes, opt_off + 24)?
        } else {
            read_u32(&bytes, opt_off + 28)? as u64
        };
        let size_of_image = read_u32(&bytes, opt_off + 56)?;
        let size_of_headers = read_u32(&bytes, opt_off + 60)?;
        let checksum = read_u32(&bytes, opt_off + 64)?;
        let subsystem = read_u16(&bytes, opt_off + 68)?;
        let dll_characteristics = read_u16(&bytes, opt_off + 70)?;

        let dd_off = if is_64bit { opt_off + 112 } else { opt_off + 96 };
        let num_rva_and_sizes = if is_64bit {
            read_u32(&bytes, opt_off + 108)? as usize
        } else {
            read_u32(&bytes, opt_off + 92)? as usize
        }
        .min(16);

        let mut data_dirs = [(0u32, 0u32); 16];
        for (i, slot) in data_dirs.iter_mut().take(num_rva_and_sizes).enumerate() {
            let off = dd_off + i * 8;
            if off + 8 <= opt_off + size_of_optional {
                *slot = (read_u32(&bytes, off)?, read_u32(&bytes, off + 4)?);
            }
        }

        let sec_table_off = opt_off + size_of_optional;
        let mut sections = Vec::with_capacity(num_sections);
        for i in 0..num_sections {
            let off = sec_table_off + i * 40;
            if off + 40 > bytes.len() {
                break;
            }
            let name_bytes = &bytes[off..off + 8];
            let name = String::from_utf8_lossy(
                name_bytes.split(|&b| b == 0).next().unwrap_or(&[]),
            )
            .to_string();
            let virtual_size = read_u32(&bytes, off + 8)?;
            let virtual_address = read_u32(&bytes, off + 12)?;
            let raw_size = read_u32(&bytes, off + 16)?;
            let raw_address = read_u32(&bytes, off + 20)?;
            let sec_chars = read_u32(&bytes, off + 36)?;

            let entropy = if raw_size > 0 && (raw_address as usize) < bytes.len() {
                let end = (raw_address as usize)
                    .saturating_add(raw_size as usize)
                    .min(bytes.len());
                shannon_entropy(&bytes[raw_address as usize..end])
            } else {
                0.0
            };

            let protection = MemoryProtection {
                read: (sec_chars & 0x4000_0000) != 0,
                write: (sec_chars & 0x8000_0000) != 0,
                execute: (sec_chars & 0x2000_0000) != 0,
                guard: false,
            };

            sections.push(PeSection {
                name,
                virtual_address,
                virtual_size,
                raw_address,
                raw_size,
                characteristics: sec_chars,
                entropy,
                protection,
            });
        }

        let pdb_path = parse_pdb_path(&bytes, &sections, size_of_headers, data_dirs[DIR_DEBUG]);
        let tls_callbacks = parse_tls_callbacks(
            &bytes,
            &sections,
            size_of_headers,
            data_dirs[DIR_TLS],
            is_64bit,
            image_base,
        );
        let imports = parse_imports(
            &bytes,
            &sections,
            size_of_headers,
            data_dirs[DIR_IMPORT],
            is_64bit,
        );
        let exports = parse_exports(&bytes, &sections, size_of_headers, data_dirs[DIR_EXPORT]);

        let info = PeFileInfo {
            arch,
            is_64bit,
            machine,
            subsystem,
            timestamp,
            entry_point_rva,
            image_base,
            size_of_image,
            size_of_headers,
            checksum,
            characteristics,
            dll_characteristics,
            characteristics_flags: decode_file_characteristics(characteristics),
            dll_characteristics_flags: decode_dll_characteristics(dll_characteristics),
            pdb_path,
            has_rich_header,
            tls_callbacks,
        };

        Ok(Self {
            bytes,
            info,
            sections,
            imports,
            exports,
        })
    }

    pub fn raw_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        rva_to_offset_in(&self.sections, self.info.size_of_headers, rva)
    }

    pub fn va_to_offset(&self, va: Address) -> Option<usize> {
        let rva = va.checked_sub(self.info.image_base)?;
        if rva > u32::MAX as u64 {
            return None;
        }
        self.rva_to_offset(rva as u32)
    }

    pub fn section_for_rva(&self, rva: u32) -> Option<&PeSection> {
        self.sections.iter().find(|s| {
            let span = s.virtual_size.max(s.raw_size);
            rva >= s.virtual_address && rva < s.virtual_address.saturating_add(span)
        })
    }
}

impl MemorySource for PeImage {
    fn read_bytes(&self, address: Address, buf: &mut [u8]) -> Result<usize> {
        let Some(offset) = self.va_to_offset(address) else {
            return Err(RdbgError::InvalidAddress(address));
        };
        if offset >= self.bytes.len() {
            return Ok(0);
        }
        let avail = self.bytes.len() - offset;
        let to_copy = avail.min(buf.len());
        buf[..to_copy].copy_from_slice(&self.bytes[offset..offset + to_copy]);
        Ok(to_copy)
    }

    fn regions(&self) -> Result<Vec<MemoryRegion>> {
        Ok(self
            .sections
            .iter()
            .map(|s| MemoryRegion {
                base: self.info.image_base + s.virtual_address as u64,
                size: s.virtual_size.max(s.raw_size) as u64,
                protection: s.protection,
                is_private: false,
                label: Some(s.name.clone()),
            })
            .collect())
    }
}

fn rva_to_offset_in(sections: &[PeSection], size_of_headers: u32, rva: u32) -> Option<usize> {
    if rva < size_of_headers {
        return Some(rva as usize);
    }
    for s in sections {
        let span = s.virtual_size.max(s.raw_size);
        if rva >= s.virtual_address && rva < s.virtual_address.saturating_add(span) {
            let delta = rva - s.virtual_address;
            if delta < s.raw_size {
                return Some((s.raw_address + delta) as usize);
            }
            return None;
        }
    }
    None
}

fn parse_imports(
    bytes: &[u8],
    sections: &[PeSection],
    size_of_headers: u32,
    dir: (u32, u32),
    is_64bit: bool,
) -> Vec<PeImportModule> {
    let (dir_rva, dir_size) = dir;
    if dir_rva == 0 || dir_size == 0 {
        return Vec::new();
    }
    let Some(mut desc_off) = rva_to_offset_in(sections, size_of_headers, dir_rva) else {
        return Vec::new();
    };

    let mut modules = Vec::new();
    while desc_off + 20 <= bytes.len() {
        let ilt_rva = read_u32(bytes, desc_off).unwrap_or(0);
        let name_rva = read_u32(bytes, desc_off + 12).unwrap_or(0);
        let iat_rva = read_u32(bytes, desc_off + 16).unwrap_or(0);
        if ilt_rva == 0 && name_rva == 0 && iat_rva == 0 {
            break;
        }

        let dll_name = rva_to_offset_in(sections, size_of_headers, name_rva)
            .and_then(|off| read_cstr(bytes, off))
            .unwrap_or_default();

        let lookup_rva = if ilt_rva != 0 { ilt_rva } else { iat_rva };
        let mut functions = Vec::new();
        if let Some(mut thunk_off) = rva_to_offset_in(sections, size_of_headers, lookup_rva) {
            let step = if is_64bit { 8 } else { 4 };
            let mut idx = 0u32;
            while thunk_off + step <= bytes.len() {
                let val = if is_64bit {
                    read_u64(bytes, thunk_off).unwrap_or(0)
                } else {
                    read_u32(bytes, thunk_off).unwrap_or(0) as u64
                };
                if val == 0 {
                    break;
                }
                let ordinal_flag = if is_64bit { 1u64 << 63 } else { 1u64 << 31 };
                let fn_iat_rva = iat_rva.saturating_add(idx * step as u32);
                if (val & ordinal_flag) != 0 {
                    functions.push(PeImportFunction {
                        name: None,
                        ordinal: Some((val & 0xFFFF) as u16),
                        iat_rva: fn_iat_rva,
                    });
                } else {
                    let hint_name_rva = (val & 0x7FFF_FFFF) as u32;
                    let name = rva_to_offset_in(sections, size_of_headers, hint_name_rva)
                        .and_then(|off| read_cstr(bytes, off + 2));
                    functions.push(PeImportFunction {
                        name,
                        ordinal: None,
                        iat_rva: fn_iat_rva,
                    });
                }
                thunk_off += step;
                idx += 1;
            }
        }

        modules.push(PeImportModule {
            dll_name,
            functions,
        });
        desc_off += 20;
    }
    modules
}

fn parse_exports(
    bytes: &[u8],
    sections: &[PeSection],
    size_of_headers: u32,
    dir: (u32, u32),
) -> Vec<PeExport> {
    let (dir_rva, dir_size) = dir;
    if dir_rva == 0 || dir_size == 0 {
        return Vec::new();
    }
    let Some(off) = rva_to_offset_in(sections, size_of_headers, dir_rva) else {
        return Vec::new();
    };
    if off + 40 > bytes.len() {
        return Vec::new();
    }

    let ordinal_base = read_u32(bytes, off + 16).unwrap_or(1) as u16;
    let num_funcs = read_u32(bytes, off + 20).unwrap_or(0) as usize;
    let num_names = read_u32(bytes, off + 24).unwrap_or(0) as usize;
    let addr_funcs_rva = read_u32(bytes, off + 28).unwrap_or(0);
    let addr_names_rva = read_u32(bytes, off + 32).unwrap_or(0);
    let addr_ords_rva = read_u32(bytes, off + 36).unwrap_or(0);

    let Some(funcs_off) = rva_to_offset_in(sections, size_of_headers, addr_funcs_rva) else {
        return Vec::new();
    };
    let names_off = rva_to_offset_in(sections, size_of_headers, addr_names_rva);
    let ords_off = rva_to_offset_in(sections, size_of_headers, addr_ords_rva);

    let mut name_map = vec![None; num_funcs];
    if let (Some(n_off), Some(o_off)) = (names_off, ords_off) {
        for i in 0..num_names {
            if n_off + i * 4 + 4 > bytes.len() || o_off + i * 2 + 2 > bytes.len() {
                break;
            }
            let name_rva = read_u32(bytes, n_off + i * 4).unwrap_or(0);
            let ord_idx = read_u16(bytes, o_off + i * 2).unwrap_or(0) as usize;
            if ord_idx < num_funcs {
                name_map[ord_idx] = rva_to_offset_in(sections, size_of_headers, name_rva)
                    .and_then(|o| read_cstr(bytes, o));
            }
        }
    }

    let mut exports = Vec::new();
    for (i, name) in name_map.into_iter().enumerate() {
        if funcs_off + i * 4 + 4 > bytes.len() {
            break;
        }
        let rva = read_u32(bytes, funcs_off + i * 4).unwrap_or(0);
        if rva == 0 {
            continue;
        }
        let forwarder = if rva >= dir_rva && rva < dir_rva.saturating_add(dir_size) {
            rva_to_offset_in(sections, size_of_headers, rva).and_then(|o| read_cstr(bytes, o))
        } else {
            None
        };
        exports.push(PeExport {
            name,
            ordinal: ordinal_base.saturating_add(i as u16),
            rva,
            forwarder,
        });
    }
    exports
}

fn parse_pdb_path(
    bytes: &[u8],
    sections: &[PeSection],
    size_of_headers: u32,
    dir: (u32, u32),
) -> Option<String> {
    let (dir_rva, dir_size) = dir;
    if dir_rva == 0 || dir_size < 28 {
        return None;
    }
    let off = rva_to_offset_in(sections, size_of_headers, dir_rva)?;
    let count = (dir_size as usize) / 28;
    for i in 0..count {
        let entry = off + i * 28;
        if entry + 28 > bytes.len() {
            break;
        }
        let dbg_type = read_u32(bytes, entry + 12).ok()?;
        if dbg_type == 2 {
            let raw_ptr = read_u32(bytes, entry + 24).ok()? as usize;
            if raw_ptr + 24 < bytes.len() && &bytes[raw_ptr..raw_ptr + 4] == b"RSDS" {
                return read_cstr(bytes, raw_ptr + 24);
            }
        }
    }
    None
}

fn parse_tls_callbacks(
    bytes: &[u8],
    sections: &[PeSection],
    size_of_headers: u32,
    dir: (u32, u32),
    is_64bit: bool,
    image_base: u64,
) -> Vec<u64> {
    let (dir_rva, _) = dir;
    if dir_rva == 0 {
        return Vec::new();
    }
    let Some(off) = rva_to_offset_in(sections, size_of_headers, dir_rva) else {
        return Vec::new();
    };
    let callbacks_va = if is_64bit {
        read_u64(bytes, off + 24).unwrap_or(0)
    } else {
        read_u32(bytes, off + 12).unwrap_or(0) as u64
    };
    let Some(rva) = callbacks_va.checked_sub(image_base) else {
        return Vec::new();
    };
    let Some(mut cb_off) = rva_to_offset_in(sections, size_of_headers, rva as u32) else {
        return Vec::new();
    };
    let step = if is_64bit { 8 } else { 4 };
    let mut out = Vec::new();
    while cb_off + step <= bytes.len() {
        let va = if is_64bit {
            read_u64(bytes, cb_off).unwrap_or(0)
        } else {
            read_u32(bytes, cb_off).unwrap_or(0) as u64
        };
        if va == 0 {
            break;
        }
        out.push(va);
        cb_off += step;
    }
    out
}

fn decode_file_characteristics(c: u16) -> Vec<&'static str> {
    const FLAGS: &[(u16, &str)] = &[
        (0x0001, "RELOCS_STRIPPED"),
        (0x0002, "EXECUTABLE_IMAGE"),
        (0x0020, "LARGE_ADDRESS_AWARE"),
        (0x0100, "32BIT_MACHINE"),
        (0x0200, "DEBUG_STRIPPED"),
        (0x1000, "SYSTEM"),
        (0x2000, "DLL"),
    ];
    FLAGS
        .iter()
        .filter(|(bit, _)| (c & bit) != 0)
        .map(|(_, name)| *name)
        .collect()
}

fn decode_dll_characteristics(c: u16) -> Vec<&'static str> {
    const FLAGS: &[(u16, &str)] = &[
        (0x0020, "HIGH_ENTROPY_VA"),
        (0x0040, "DYNAMIC_BASE (ASLR)"),
        (0x0080, "FORCE_INTEGRITY"),
        (0x0100, "NX_COMPAT (DEP)"),
        (0x0200, "NO_ISOLATION"),
        (0x0400, "NO_SEH"),
        (0x0800, "NO_BIND"),
        (0x2000, "WDM_DRIVER"),
        (0x4000, "GUARD_CF"),
        (0x8000, "TERMINAL_SERVER_AWARE"),
    ];
    FLAGS
        .iter()
        .filter(|(bit, _)| (c & bit) != 0)
        .map(|(_, name)| *name)
        .collect()
}

fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

fn read_u16(b: &[u8], off: usize) -> Result<u16> {
    let slice = b
        .get(off..off + 2)
        .ok_or_else(|| RdbgError::InvalidFormat("unexpected EOF reading u16".into()))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(b: &[u8], off: usize) -> Result<u32> {
    let slice = b
        .get(off..off + 4)
        .ok_or_else(|| RdbgError::InvalidFormat("unexpected EOF reading u32".into()))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64(b: &[u8], off: usize) -> Result<u64> {
    let slice = b
        .get(off..off + 8)
        .ok_or_else(|| RdbgError::InvalidFormat("unexpected EOF reading u64".into()))?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn read_cstr(b: &[u8], off: usize) -> Option<String> {
    let tail = b.get(off..)?;
    let end = tail.iter().position(|&c| c == 0)?;
    Some(String::from_utf8_lossy(&tail[..end]).to_string())
}
