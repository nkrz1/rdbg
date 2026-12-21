use rdbg_core::{Address, Arch, MemoryProtection, MemoryRegion, MemorySource, RdbgError, Result};

const DOS_MAGIC: u16 = 0x5A4D;
const PE_SIGNATURE: u32 = 0x0000_4550;
const OPT_MAGIC_PE32: u16 = 0x010B;
const OPT_MAGIC_PE32_PLUS: u16 = 0x020B;

const DIR_EXPORT: usize = 0;
const DIR_IMPORT: usize = 1;
const DIR_EXCEPTION: usize = 3;
const DIR_DEBUG: usize = 6;
const DIR_TLS: usize = 9;
const MAX_RUNTIME_FUNCTIONS: usize = 200_000;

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
    pub pdb_guid: Option<String>,
    pub pdb_age: Option<u32>,
    pub has_rich_header: bool,
    pub tls_callbacks: Vec<u64>,
    pub tls_callbacks_rva: u32,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeRuntimeFunction {
    pub begin_rva: u32,
    pub end_rva: u32,
    pub unwind_rva: u32,
}

#[derive(Debug, Clone)]
pub struct PeImage {
    bytes: Vec<u8>,
    pub info: PeFileInfo,
    pub sections: Vec<PeSection>,
    pub imports: Vec<PeImportModule>,
    pub exports: Vec<PeExport>,
    pub runtime_functions: Vec<PeRuntimeFunction>,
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

        let has_rich_header = pe_offset > 0x40
            && bytes[0x40..pe_offset]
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

        let pdb_debug = parse_pdb_debug(&bytes, &sections, size_of_headers, data_dirs[DIR_DEBUG]);
        let pdb_path = pdb_debug.as_ref().map(|pdb| pdb.path.clone());
        let pdb_guid = pdb_debug.as_ref().and_then(|pdb| pdb.guid.clone());
        let pdb_age = pdb_debug.as_ref().and_then(|pdb| pdb.age);
        let (tls_callbacks, tls_callbacks_rva) = parse_tls_callbacks(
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
        let runtime_functions = parse_runtime_functions(
            &bytes,
            &sections,
            size_of_headers,
            data_dirs[DIR_EXCEPTION],
            is_64bit,
        );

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
            pdb_guid,
            pdb_age,
            has_rich_header,
            tls_callbacks,
            tls_callbacks_rva,
        };

        Ok(Self {
            bytes,
            info,
            sections,
            imports,
            exports,
            runtime_functions,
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
                allocation_protection: s.protection,
                is_private: false,
                is_image: true,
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
    // Some handcrafted PEs (e.g. TLS callbacks pointing at an IAT slot) set the
    // import directory RVA but leave its size at 0. Walk descriptors until the
    // zero terminator in that case, with a bounded descriptor count and a global
    // function budget so malformed tables cannot hang the parser.
    let (dir_rva, dir_size) = dir;
    if dir_rva == 0 {
        return Vec::new();
    }
    let Some(mut desc_off) = rva_to_offset_in(sections, size_of_headers, dir_rva) else {
        return Vec::new();
    };
    let max_descriptors = if dir_size > 0 {
        ((dir_size as usize) / 20).clamp(1, 4096)
    } else {
        256
    };
    let mut total_functions = 0usize;

    let mut modules = Vec::new();
    while desc_off + 20 <= bytes.len() && modules.len() < max_descriptors {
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
            while thunk_off + step <= bytes.len() && total_functions < 100_000 {
                let val = if is_64bit {
                    read_u64(bytes, thunk_off).unwrap_or(0)
                } else {
                    read_u32(bytes, thunk_off).unwrap_or(0) as u64
                };
                if val == 0 {
                    break;
                }
                total_functions += 1;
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
    let addr_funcs_rva = read_u32(bytes, off + 28).unwrap_or(0);
    let addr_names_rva = read_u32(bytes, off + 32).unwrap_or(0);
    let addr_ords_rva = read_u32(bytes, off + 36).unwrap_or(0);

    let Some(funcs_off) = rva_to_offset_in(sections, size_of_headers, addr_funcs_rva) else {
        return Vec::new();
    };
    let names_off = rva_to_offset_in(sections, size_of_headers, addr_names_rva);
    let ords_off = rva_to_offset_in(sections, size_of_headers, addr_ords_rva);

    let max_funcs = bytes.len().saturating_sub(funcs_off) / 4;
    let num_funcs = (read_u32(bytes, off + 20).unwrap_or(0) as usize).min(max_funcs);
    let num_names = (read_u32(bytes, off + 24).unwrap_or(0) as usize)
        .min(num_funcs)
        .min(bytes.len() / 4);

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

struct PdbDebug {
    path: String,
    guid: Option<String>,
    age: Option<u32>,
}

fn parse_pdb_debug(
    bytes: &[u8],
    sections: &[PeSection],
    size_of_headers: u32,
    dir: (u32, u32),
) -> Option<PdbDebug> {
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
                let guid = format_rsds_guid(bytes, raw_ptr + 4);
                let age = read_u32(bytes, raw_ptr + 20).ok();
                return read_cstr(bytes, raw_ptr + 24).map(|path| PdbDebug { path, guid, age });
            }
        }
    }
    None
}

fn format_rsds_guid(bytes: &[u8], off: usize) -> Option<String> {
    let raw = bytes.get(off..off + 16)?;
    let data1 = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let data2 = u16::from_le_bytes([raw[4], raw[5]]);
    let data3 = u16::from_le_bytes([raw[6], raw[7]]);
    let mut out = format!("{data1:08X}{data2:04X}{data3:04X}");
    for byte in &raw[8..16] {
        out.push_str(&format!("{byte:02X}"));
    }
    Some(out)
}

fn parse_runtime_functions(
    bytes: &[u8],
    sections: &[PeSection],
    size_of_headers: u32,
    dir: (u32, u32),
    is_64bit: bool,
) -> Vec<PeRuntimeFunction> {
    let (dir_rva, dir_size) = dir;
    if !is_64bit || dir_rva == 0 || dir_size < 12 {
        return Vec::new();
    }
    let Some(base_off) = rva_to_offset_in(sections, size_of_headers, dir_rva) else {
        return Vec::new();
    };
    let count = (dir_size as usize / 12).min(MAX_RUNTIME_FUNCTIONS);
    let mut out = Vec::new();
    for i in 0..count {
        let off = base_off + i * 12;
        let (Some(begin), Some(end), Some(unwind)) = (
            read_u32(bytes, off).ok(),
            read_u32(bytes, off + 4).ok(),
            read_u32(bytes, off + 8).ok(),
        ) else {
            break;
        };
        if begin == 0 || end <= begin {
            break;
        }
        out.push(PeRuntimeFunction {
            begin_rva: begin,
            end_rva: end,
            unwind_rva: unwind,
        });
    }
    out
}

fn parse_tls_callbacks(
    bytes: &[u8],
    sections: &[PeSection],
    size_of_headers: u32,
    dir: (u32, u32),
    is_64bit: bool,
    image_base: u64,
) -> (Vec<u64>, u32) {
    let (dir_rva, _) = dir;
    if dir_rva == 0 {
        return (Vec::new(), 0);
    }
    let Some(off) = rva_to_offset_in(sections, size_of_headers, dir_rva) else {
        return (Vec::new(), 0);
    };
    let callbacks_va = if is_64bit {
        read_u64(bytes, off + 24).unwrap_or(0)
    } else {
        read_u32(bytes, off + 12).unwrap_or(0) as u64
    };
    let Some(rva) = callbacks_va.checked_sub(image_base) else {
        return (Vec::new(), 0);
    };
    let Some(mut cb_off) = rva_to_offset_in(sections, size_of_headers, rva as u32) else {
        return (Vec::new(), 0);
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
    (out, rva as u32)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u16(buf: &mut [u8], off: usize, value: u16) {
        buf[off..off + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(buf: &mut [u8], off: usize, value: u32) {
        buf[off..off + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u64(buf: &mut [u8], off: usize, value: u64) {
        buf[off..off + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn section(
        name: &str,
        virtual_address: u32,
        virtual_size: u32,
        raw_address: u32,
        raw_size: u32,
    ) -> PeSection {
        PeSection {
            name: name.into(),
            virtual_address,
            virtual_size,
            raw_address,
            raw_size,
            characteristics: 0,
            entropy: 0.0,
            protection: MemoryProtection {
                read: true,
                write: false,
                execute: false,
                guard: false,
            },
        }
    }

    fn build_pe64_with_tables() -> Vec<u8> {
        let mut buf = vec![0u8; 0xC00];
        buf[0..2].copy_from_slice(b"MZ");
        put_u32(&mut buf, 0x3C, 0x80);
        buf[0x80..0x84].copy_from_slice(b"PE\0\0");
        put_u16(&mut buf, 0x84, 0x8664);
        put_u16(&mut buf, 0x86, 2);
        put_u16(&mut buf, 0x94, 0xF0);
        put_u16(&mut buf, 0x96, 0x0022);
        let opt = 0x98;
        put_u16(&mut buf, opt, 0x020B);
        put_u32(&mut buf, opt + 16, 0x1000);
        put_u64(&mut buf, opt + 24, 0x14000_0000);
        put_u32(&mut buf, opt + 56, 0x3000);
        put_u32(&mut buf, opt + 60, 0x400);
        put_u32(&mut buf, opt + 64, 0x1234);
        put_u16(&mut buf, opt + 68, 3);
        put_u16(&mut buf, opt + 70, 0x0140);
        put_u32(&mut buf, opt + 108, 16);
        put_u32(&mut buf, opt + 112, 0x2000);
        put_u32(&mut buf, opt + 116, 0x200);
        put_u32(&mut buf, opt + 120, 0x2100);
        put_u32(&mut buf, opt + 124, 0x100);

        let sec = opt + 0xF0;
        buf[sec..sec + 5].copy_from_slice(b".text");
        put_u32(&mut buf, sec + 8, 0x100);
        put_u32(&mut buf, sec + 12, 0x1000);
        put_u32(&mut buf, sec + 16, 0x200);
        put_u32(&mut buf, sec + 20, 0x400);
        put_u32(&mut buf, sec + 36, 0x6000_0020);
        let sec2 = sec + 40;
        buf[sec2..sec2 + 6].copy_from_slice(b".rdata");
        put_u32(&mut buf, sec2 + 8, 0x400);
        put_u32(&mut buf, sec2 + 12, 0x2000);
        put_u32(&mut buf, sec2 + 16, 0x400);
        put_u32(&mut buf, sec2 + 20, 0x800);
        put_u32(&mut buf, sec2 + 36, 0x4000_0040);

        buf[0x400..0x404].copy_from_slice(&[0x90, 0xC3, 0xCC, 0xCC]);

        put_u32(&mut buf, 0x810, 1);
        put_u32(&mut buf, 0x814, 1);
        put_u32(&mut buf, 0x818, 1);
        put_u32(&mut buf, 0x81C, 0x2040);
        put_u32(&mut buf, 0x820, 0x2050);
        put_u32(&mut buf, 0x824, 0x2060);
        put_u32(&mut buf, 0x840, 0x1010);
        put_u32(&mut buf, 0x850, 0x2070);
        put_u16(&mut buf, 0x860, 0);
        buf[0x870..0x87B].copy_from_slice(b"TestExport\0");

        put_u32(&mut buf, 0x900, 0x21C0);
        put_u32(&mut buf, 0x90C, 0x2180);
        put_u32(&mut buf, 0x910, 0x2200);
        buf[0x980..0x98D].copy_from_slice(b"KERNEL32.dll\0");
        put_u64(&mut buf, 0x9C0, 0x2240);
        put_u64(&mut buf, 0xA00, 0x2240);
        buf[0xA42..0xA4E].copy_from_slice(b"ExitProcess\0");
        buf
    }

    fn build_pe32() -> Vec<u8> {
        let mut buf = vec![0u8; 0x400];
        buf[0..2].copy_from_slice(b"MZ");
        put_u32(&mut buf, 0x3C, 0x80);
        buf[0x80..0x84].copy_from_slice(b"PE\0\0");
        put_u16(&mut buf, 0x84, 0x014C);
        put_u16(&mut buf, 0x86, 1);
        put_u16(&mut buf, 0x94, 0xE0);
        let opt = 0x98;
        put_u16(&mut buf, opt, 0x010B);
        put_u32(&mut buf, opt + 16, 0x1000);
        put_u32(&mut buf, opt + 28, 0x0040_0000);
        put_u32(&mut buf, opt + 56, 0x2000);
        put_u32(&mut buf, opt + 60, 0x200);
        put_u32(&mut buf, opt + 92, 16);
        let sec = opt + 0xE0;
        buf[sec..sec + 5].copy_from_slice(b".text");
        put_u32(&mut buf, sec + 8, 0x200);
        put_u32(&mut buf, sec + 12, 0x1000);
        put_u32(&mut buf, sec + 16, 0x200);
        put_u32(&mut buf, sec + 20, 0x200);
        put_u32(&mut buf, sec + 36, 0x6000_0020);
        buf[0x200..0x203].copy_from_slice(&[0x55, 0x8B, 0xEC]);
        buf
    }

    #[test]
    fn read_integers_decodes_little_endian() {
        let bytes = [0x34, 0x12, 0x78, 0x56, 0x34, 0x12, 0xEF, 0xCD];
        assert_eq!(read_u16(&bytes, 0).unwrap(), 0x1234);
        assert_eq!(read_u32(&bytes, 0).unwrap(), 0x5678_1234);
        assert_eq!(read_u64(&bytes, 0).unwrap(), 0xCDEF_1234_5678_1234);
    }

    #[test]
    fn read_integers_report_unexpected_eof() {
        assert!(matches!(
            read_u16(&[0x01], 0),
            Err(RdbgError::InvalidFormat(_))
        ));
        assert!(matches!(
            read_u32(&[0x01, 0x02, 0x03], 0),
            Err(RdbgError::InvalidFormat(_))
        ));
        assert!(matches!(
            read_u64(&[0u8; 7], 0),
            Err(RdbgError::InvalidFormat(_))
        ));
    }

    #[test]
    fn read_cstr_returns_text_before_nul() {
        assert_eq!(read_cstr(b"hello\0world", 0).as_deref(), Some("hello"));
        assert_eq!(read_cstr(b"xxhello\0", 2).as_deref(), Some("hello"));
    }

    #[test]
    fn read_cstr_returns_none_without_terminator_or_offset() {
        assert_eq!(read_cstr(b"hello", 0), None);
        assert_eq!(read_cstr(b"hello\0", 10), None);
    }

    #[test]
    fn shannon_entropy_of_uniform_data_is_zero() {
        assert_eq!(shannon_entropy(&[7u8; 32]), 0.0);
        assert_eq!(shannon_entropy(&[]), 0.0);
    }

    #[test]
    fn shannon_entropy_of_two_equal_symbols_is_one_bit() {
        let data = [0u8, 1, 0, 1, 0, 1, 0, 1];
        assert!((shannon_entropy(&data) - 1.0).abs() < 1e-9);
    }

    #[test]
    fn file_characteristics_decode_known_bits() {
        let flags = decode_file_characteristics(0x0023);
        assert!(flags.contains(&"RELOCS_STRIPPED"));
        assert!(flags.contains(&"EXECUTABLE_IMAGE"));
        assert!(flags.contains(&"LARGE_ADDRESS_AWARE"));
        assert!(!flags.contains(&"DLL"));
        assert!(decode_file_characteristics(0).is_empty());
    }

    #[test]
    fn dll_characteristics_decode_known_bits() {
        let flags = decode_dll_characteristics(0x0160);
        assert!(flags.contains(&"HIGH_ENTROPY_VA"));
        assert!(flags.contains(&"DYNAMIC_BASE (ASLR)"));
        assert!(flags.contains(&"NX_COMPAT (DEP)"));
        assert!(!flags.contains(&"GUARD_CF"));
        assert!(decode_dll_characteristics(0).is_empty());
    }

    #[test]
    fn rva_to_offset_maps_headers_and_section_data() {
        let sections = vec![section(".text", 0x1000, 0x100, 0x400, 0x200)];
        assert_eq!(rva_to_offset_in(&sections, 0x400, 0x20), Some(0x20));
        assert_eq!(rva_to_offset_in(&sections, 0x400, 0x1000), Some(0x400));
        assert_eq!(rva_to_offset_in(&sections, 0x400, 0x1080), Some(0x480));
    }

    #[test]
    fn rva_to_offset_rejects_unmapped_and_zero_fill_region() {
        let sections = vec![section(".text", 0x1000, 0x100, 0x400, 0x80)];
        assert_eq!(rva_to_offset_in(&sections, 0x400, 0x1090), None);
        assert_eq!(rva_to_offset_in(&sections, 0x400, 0x2000), None);
    }

    #[test]
    fn parse_rejects_truncated_dos_header() {
        let err = PeImage::parse(vec![0u8; 16]).unwrap_err();
        assert!(err.to_string().contains("too small"));
    }

    #[test]
    fn parse_rejects_bad_dos_signature() {
        let mut bytes = vec![0u8; 0x80];
        bytes[0..2].copy_from_slice(b"ZZ");
        let err = PeImage::parse(bytes).unwrap_err();
        assert!(err.to_string().contains("MZ"));
    }

    #[test]
    fn parse_rejects_bad_pe_signature() {
        let mut bytes = vec![0u8; 0x100];
        bytes[0..2].copy_from_slice(b"MZ");
        put_u32(&mut bytes, 0x3C, 0x80);
        bytes[0x80..0x84].copy_from_slice(b"NE\0\0");
        let err = PeImage::parse(bytes).unwrap_err();
        assert!(err.to_string().contains("PE"));
    }

    #[test]
    fn parse_rejects_unknown_optional_header_magic() {
        let mut bytes = vec![0u8; 0x200];
        bytes[0..2].copy_from_slice(b"MZ");
        put_u32(&mut bytes, 0x3C, 0x80);
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        put_u16(&mut bytes, 0x94, 0xE0);
        put_u16(&mut bytes, 0x98, 0x9999);
        let err = PeImage::parse(bytes).unwrap_err();
        assert!(err.to_string().contains("optional header magic"));
    }

    #[test]
    fn parses_pe64_information_and_sections() {
        let pe = PeImage::parse(build_pe64_with_tables()).unwrap();
        assert_eq!(pe.info.arch, Arch::X64);
        assert!(pe.info.is_64bit);
        assert_eq!(pe.info.entry_point_rva, 0x1000);
        assert_eq!(pe.info.image_base, 0x1_4000_0000);
        assert_eq!(pe.info.size_of_image, 0x3000);
        assert_eq!(pe.info.checksum, 0x1234);
        assert_eq!(pe.info.subsystem, 3);
        assert_eq!(pe.sections.len(), 2);
        assert_eq!(pe.sections[0].name, ".text");
        assert!(pe.sections[0].protection.execute);
        assert!(!pe.sections[0].protection.write);
        assert_eq!(pe.sections[1].name, ".rdata");
        assert!(pe.sections[1].protection.read);
        assert!(pe.sections[0].entropy >= 0.0 && pe.sections[0].entropy <= 8.0);
    }

    #[test]
    fn pe64_maps_rvas_and_vas_to_offsets() {
        let pe = PeImage::parse(build_pe64_with_tables()).unwrap();
        assert_eq!(pe.rva_to_offset(0x20), Some(0x20));
        assert_eq!(pe.rva_to_offset(0x1000), Some(0x400));
        assert_eq!(pe.rva_to_offset(0x2100), Some(0x900));
        assert_eq!(pe.rva_to_offset(0x3000), None);
        assert_eq!(pe.va_to_offset(0x1_4000_1000), Some(0x400));
        assert_eq!(pe.va_to_offset(0x1_3FFF_0000), None);
        assert_eq!(pe.va_to_offset(0x1_4000_0000 + 0x1_0000_0000), None);
    }

    #[test]
    fn pe64_parses_import_and_export_tables() {
        let pe = PeImage::parse(build_pe64_with_tables()).unwrap();
        assert_eq!(pe.imports.len(), 1);
        assert_eq!(pe.imports[0].dll_name, "KERNEL32.dll");
        assert_eq!(pe.imports[0].functions.len(), 1);
        assert_eq!(pe.imports[0].functions[0].name.as_deref(), Some("ExitProcess"));
        assert_eq!(pe.imports[0].functions[0].ordinal, None);
        assert_eq!(pe.imports[0].functions[0].iat_rva, 0x2200);
        assert_eq!(pe.exports.len(), 1);
        assert_eq!(pe.exports[0].name.as_deref(), Some("TestExport"));
        assert_eq!(pe.exports[0].ordinal, 1);
        assert_eq!(pe.exports[0].rva, 0x1010);
        assert_eq!(pe.exports[0].forwarder, None);
    }

    #[test]
    fn pe64_memory_source_reads_bytes_and_reports_bad_address() {
        let pe = PeImage::parse(build_pe64_with_tables()).unwrap();
        let bytes = pe.read_exact(0x1_4000_1000, 2).unwrap();
        assert_eq!(bytes, vec![0x90, 0xC3]);
        let err = pe.read_bytes(0x100, &mut [0u8; 4]).unwrap_err();
        assert!(matches!(err, RdbgError::InvalidAddress(0x100)));
    }

    #[test]
    fn pe64_regions_reflect_sections() {
        let pe = PeImage::parse(build_pe64_with_tables()).unwrap();
        let regions = pe.regions().unwrap();
        assert_eq!(regions.len(), 2);
        assert_eq!(regions[0].base, 0x1_4000_1000);
        assert_eq!(regions[0].size, 0x200);
        assert_eq!(regions[0].label.as_deref(), Some(".text"));
        assert_eq!(regions[1].base, 0x1_4000_2000);
    }

    #[test]
    fn parses_pe32_image_base_and_arch() {
        let pe = PeImage::parse(build_pe32()).unwrap();
        assert_eq!(pe.info.arch, Arch::X86);
        assert!(!pe.info.is_64bit);
        assert_eq!(pe.info.image_base, 0x0040_0000);
        assert_eq!(pe.rva_to_offset(0x1000), Some(0x200));
        assert_eq!(pe.read_exact(0x0040_1000, 3).unwrap(), vec![0x55, 0x8B, 0xEC]);
    }

    #[test]
    fn parse_pdb_debug_reads_rsds_debug_entry() {
        let mut bytes = vec![0u8; 0x400];
        put_u32(&mut bytes, 0x100 + 12, 2);
        put_u32(&mut bytes, 0x100 + 24, 0x180);
        bytes[0x180..0x184].copy_from_slice(b"RSDS");
        bytes[0x184..0x194].copy_from_slice(&[
            0x78, 0x56, 0x34, 0x12, 0xBC, 0x9A, 0xF0, 0xDE, 1, 2, 3, 4, 5, 6, 7, 8,
        ]);
        put_u32(&mut bytes, 0x180 + 20, 3);
        bytes[0x198..0x1A3].copy_from_slice(b"sample.pdb\0");
        let sections = vec![section(".rdata", 0x2000, 0x400, 0x100, 0x200)];
        let pdb = parse_pdb_debug(&bytes, &sections, 0x100, (0x2000, 28)).expect("debug entry");
        assert_eq!(pdb.path, "sample.pdb");
        assert_eq!(pdb.guid.as_deref(), Some("123456789ABCDEF00102030405060708"));
        assert_eq!(pdb.age, Some(3));
        assert!(parse_pdb_debug(&bytes, &sections, 0x100, (0, 0)).is_none());
        assert!(parse_pdb_debug(&bytes, &sections, 0x100, (0x2000, 8)).is_none());
    }

    #[test]
    fn parse_runtime_functions_reads_pdata_entries() {
        let mut bytes = vec![0u8; 0x400];
        put_u32(&mut bytes, 0x200, 0x1000);
        put_u32(&mut bytes, 0x204, 0x1040);
        put_u32(&mut bytes, 0x208, 0x2050);
        put_u32(&mut bytes, 0x20C, 0x1040);
        put_u32(&mut bytes, 0x210, 0x1080);
        put_u32(&mut bytes, 0x214, 0x2060);
        put_u32(&mut bytes, 0x218, 0x1080);
        put_u32(&mut bytes, 0x21C, 0x10C0);
        put_u32(&mut bytes, 0x220, 0x2070);
        let sections = vec![section(".pdata", 0x2000, 0x100, 0x200, 0x100)];
        let entries = parse_runtime_functions(&bytes, &sections, 0x200, (0x2000, 0x100), true);
        assert_eq!(
            entries,
            vec![
                PeRuntimeFunction { begin_rva: 0x1000, end_rva: 0x1040, unwind_rva: 0x2050 },
                PeRuntimeFunction { begin_rva: 0x1040, end_rva: 0x1080, unwind_rva: 0x2060 },
                PeRuntimeFunction { begin_rva: 0x1080, end_rva: 0x10C0, unwind_rva: 0x2070 },
            ]
        );
    }

    #[test]
    fn parse_runtime_functions_handles_invalid_directories_without_panicking() {
        let bytes = vec![0u8; 0x40];
        let sections = vec![section(".pdata", 0x2000, 0x100, 0x200, 0x100)];
        assert!(parse_runtime_functions(&bytes, &sections, 0x200, (0, 0), true).is_empty());
        assert!(parse_runtime_functions(&bytes, &sections, 0x200, (0x2000, 8), true).is_empty());
        assert!(parse_runtime_functions(&bytes, &sections, 0x200, (0x2000, 0x100), false).is_empty());
        assert!(parse_runtime_functions(&bytes, &sections, 0x200, (0x9000, 0x100), true).is_empty());
        assert!(parse_runtime_functions(&bytes, &sections, 0x200, (0x2000, 0x100), true).is_empty());
        let mut bad_order = vec![0u8; 0x400];
        put_u32(&mut bad_order, 0x200, 0x1040);
        put_u32(&mut bad_order, 0x204, 0x1000);
        assert!(parse_runtime_functions(&bad_order, &sections, 0x200, (0x2000, 12), true).is_empty());
    }

    #[test]
    fn pe64_parses_exception_directory() {
        let mut bytes = build_pe64_with_tables();
        let opt = 0x98;
        put_u32(&mut bytes, opt + 112 + DIR_EXCEPTION * 8, 0x2300);
        put_u32(&mut bytes, opt + 116 + DIR_EXCEPTION * 8, 0x18);
        put_u32(&mut bytes, 0xB00, 0x1000);
        put_u32(&mut bytes, 0xB04, 0x1010);
        put_u32(&mut bytes, 0xB08, 0x2080);
        put_u32(&mut bytes, 0xB0C, 0x1010);
        put_u32(&mut bytes, 0xB10, 0x1030);
        put_u32(&mut bytes, 0xB14, 0x2090);
        let pe = PeImage::parse(bytes).unwrap();
        assert_eq!(pe.runtime_functions.len(), 2);
        assert_eq!(pe.runtime_functions[0].begin_rva, 0x1000);
        assert_eq!(pe.runtime_functions[1].end_rva, 0x1030);
        assert_eq!(pe.runtime_functions[1].unwind_rva, 0x2090);
    }

    #[test]
    fn parse_tls_callbacks_walks_pointer_array() {
        let mut bytes = vec![0u8; 0x400];
        put_u64(&mut bytes, 0x100 + 24, 0x1_4000_2030);
        put_u64(&mut bytes, 0x130, 0x1_4000_1000);
        put_u64(&mut bytes, 0x138, 0x1_4000_1100);
        let sections = vec![section(".rdata", 0x2000, 0x400, 0x100, 0x200)];
        let (callbacks, callbacks_rva) = parse_tls_callbacks(
            &bytes,
            &sections,
            0x100,
            (0x2000, 0),
            true,
            0x1_4000_0000,
        );
        assert_eq!(callbacks, vec![0x1_4000_1000, 0x1_4000_1100]);
        assert_eq!(callbacks_rva, 0x2030);
        let (empty, empty_rva) =
            parse_tls_callbacks(&bytes, &sections, 0x100, (0, 0), true, 0x1_4000_0000);
        assert!(empty.is_empty());
        assert_eq!(empty_rva, 0);
    }
}
