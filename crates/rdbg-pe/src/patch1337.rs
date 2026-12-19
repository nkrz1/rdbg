use crate::parser::PeImage;
use rdbg_core::{PatchRecord, RdbgError, Result};

pub fn parse_1337(content: &str) -> Result<Vec<PatchRecord>> {
    let mut current_module = String::new();
    let mut records = Vec::new();

    for (line_no, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(mod_name) = line.strip_prefix('>') {
            current_module = mod_name.trim().to_string();
            continue;
        }
        if current_module.is_empty() {
            return Err(RdbgError::InvalidFormat(format!(
                ".1337 line {}: patch entry before >module header",
                line_no + 1
            )));
        }

        let Some((rva_str, change_str)) = line.split_once(':') else {
            return Err(RdbgError::InvalidFormat(format!(
                ".1337 line {}: expected RVA:OLD->NEW",
                line_no + 1
            )));
        };
        let Some((old_str, new_str)) = change_str.split_once("->") else {
            return Err(RdbgError::InvalidFormat(format!(
                ".1337 line {}: expected OLD->NEW",
                line_no + 1
            )));
        };

        let rva = u64::from_str_radix(rva_str.trim().trim_start_matches("0x"), 16).map_err(|_| {
            RdbgError::InvalidFormat(format!(".1337 line {}: invalid RVA '{rva_str}'", line_no + 1))
        })?;
        let old_byte = u8::from_str_radix(old_str.trim(), 16).map_err(|_| {
            RdbgError::InvalidFormat(format!(
                ".1337 line {}: invalid old byte '{old_str}'",
                line_no + 1
            ))
        })?;
        let new_byte = u8::from_str_radix(new_str.trim(), 16).map_err(|_| {
            RdbgError::InvalidFormat(format!(
                ".1337 line {}: invalid new byte '{new_str}'",
                line_no + 1
            ))
        })?;

        records.push(PatchRecord {
            module: current_module.clone(),
            rva,
            original: vec![old_byte],
            patched: vec![new_byte],
            description: None,
        });
    }

    Ok(records)
}

pub fn export_1337(records: &[PatchRecord]) -> String {
    let mut out = String::new();
    let mut last_module: Option<&str> = None;

    for rec in records {
        if last_module != Some(rec.module.as_str()) {
            out.push('>');
            out.push_str(&rec.module);
            out.push('\n');
            last_module = Some(&rec.module);
        }
        let len = rec.original.len().min(rec.patched.len());
        for i in 0..len {
            out.push_str(&format!(
                "{:016X}:{:02X}->{:02X}\n",
                rec.rva + i as u64,
                rec.original[i],
                rec.patched[i]
            ));
        }
    }

    out
}

#[derive(Debug, Clone)]
pub struct StaticHexBuffer {
    original: Vec<u8>,
    current: Vec<u8>,
    module_name: String,
}

impl StaticHexBuffer {
    pub fn from_pe(pe: &PeImage, module_name: impl Into<String>) -> Self {
        let raw = pe.raw_bytes().to_vec();
        Self {
            original: raw.clone(),
            current: raw,
            module_name: module_name.into(),
        }
    }

    pub fn bytes(&self) -> &[u8] {
        &self.current
    }

    pub fn write_offset(&mut self, offset: usize, data: &[u8]) -> Result<()> {
        if offset + data.len() > self.current.len() {
            return Err(RdbgError::InvalidAddress(offset as u64));
        }
        self.current[offset..offset + data.len()].copy_from_slice(data);
        Ok(())
    }

    pub fn apply_1337(&mut self, pe: &PeImage, records: &[PatchRecord]) -> Result<usize> {
        let mut applied = 0usize;
        for rec in records {
            if !rec.module.eq_ignore_ascii_case(&self.module_name) {
                continue;
            }
            for (i, (&orig, &new)) in rec.original.iter().zip(rec.patched.iter()).enumerate() {
                let rva = (rec.rva + i as u64) as u32;
                let off = pe
                    .rva_to_offset(rva)
                    .ok_or(RdbgError::InvalidAddress(rva as u64))?;
                if self.current[off] != orig {
                    return Err(RdbgError::InvalidFormat(format!(
                        "patch mismatch at RVA 0x{rva:x}: expected 0x{orig:02x}, found 0x{:02x}",
                        self.current[off]
                    )));
                }
                self.current[off] = new;
                applied += 1;
            }
        }
        Ok(applied)
    }

    pub fn diff_records(&self, pe: &PeImage) -> Vec<PatchRecord> {
        let mut records = Vec::new();
        for (off, (&orig, &curr)) in self.original.iter().zip(self.current.iter()).enumerate() {
            if orig == curr {
                continue;
            }
            if let Some(sec) = pe.sections.iter().find(|s| {
                let start = s.raw_address as usize;
                let end = start.saturating_add(s.raw_size as usize);
                off >= start && off < end
            }) {
                let rva = sec.virtual_address as u64 + (off - sec.raw_address as usize) as u64;
                records.push(PatchRecord {
                    module: self.module_name.clone(),
                    rva,
                    original: vec![orig],
                    patched: vec![curr],
                    description: None,
                });
            }
        }
        records
    }
}
