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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::PeImage;
    use rdbg_core::PatchRecord;

    fn fixture() -> PeImage {
        PeImage::parse(crate::tests::build_minimal_pe64()).unwrap()
    }

    fn record(module: &str, rva: u64, original: &[u8], patched: &[u8]) -> PatchRecord {
        PatchRecord {
            module: module.into(),
            rva,
            original: original.to_vec(),
            patched: patched.to_vec(),
            description: None,
        }
    }

    #[test]
    fn parses_1337_records_for_multiple_modules() {
        let text = "> app.exe\n0x1000:90->CC\n0x1001:90->90\n> b.dll\n0x2000:00->FF\n";
        let records = parse_1337(text).unwrap();
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].module, "app.exe");
        assert_eq!(records[0].rva, 0x1000);
        assert_eq!(records[0].original, vec![0x90]);
        assert_eq!(records[0].patched, vec![0xCC]);
        assert_eq!(records[2].module, "b.dll");
        assert_eq!(records[2].rva, 0x2000);
    }

    #[test]
    fn parse_1337_accepts_rva_without_0x_prefix() {
        let records = parse_1337("> m\n1000:AA->BB\n").unwrap();
        assert_eq!(records[0].rva, 0x1000);
        assert_eq!(records[0].original, vec![0xAA]);
    }

    #[test]
    fn parse_1337_skips_blank_and_comment_lines() {
        let records = parse_1337("# comment\n; other\n\n> m\n  \n1000:01->02\n").unwrap();
        assert_eq!(records.len(), 1);
    }

    #[test]
    fn parse_1337_rejects_entry_before_module_header() {
        let err = parse_1337("1000:01->02\n").unwrap_err();
        assert!(err.to_string().contains("before >module header"));
    }

    #[test]
    fn parse_1337_rejects_missing_colon() {
        let err = parse_1337("> m\n1000 01->02\n").unwrap_err();
        assert!(err.to_string().contains("RVA:OLD->NEW"));
    }

    #[test]
    fn parse_1337_rejects_missing_arrow() {
        let err = parse_1337("> m\n1000:01 02\n").unwrap_err();
        assert!(err.to_string().contains("OLD->NEW"));
    }

    #[test]
    fn parse_1337_rejects_bad_values() {
        assert!(parse_1337("> m\nzz:01->02\n")
            .unwrap_err()
            .to_string()
            .contains("invalid RVA"));
        assert!(parse_1337("> m\n1000:GG->02\n")
            .unwrap_err()
            .to_string()
            .contains("invalid old byte"));
        assert!(parse_1337("> m\n1000:01->GG\n")
            .unwrap_err()
            .to_string()
            .contains("invalid new byte"));
    }

    #[test]
    fn export_1337_groups_records_by_module() {
        let records = vec![
            record("a.exe", 0x1000, &[0x90], &[0xCC]),
            record("a.exe", 0x1001, &[0x90], &[0x90]),
            record("b.dll", 0x2000, &[0x00], &[0xFF]),
        ];
        let text = export_1337(&records);
        assert_eq!(
            text,
            ">a.exe\n0000000000001000:90->CC\n0000000000001001:90->90\n>b.dll\n0000000000002000:00->FF\n"
        );
    }

    #[test]
    fn export_1337_expands_multi_byte_records() {
        let text = export_1337(&[record("m", 0x10, &[0x01, 0x02], &[0x03, 0x04])]);
        assert_eq!(text, ">m\n0000000000000010:01->03\n0000000000000011:02->04\n");
    }

    #[test]
    fn export_1337_of_empty_records_is_empty() {
        assert_eq!(export_1337(&[]), "");
    }

    #[test]
    fn parse_and_export_roundtrip() {
        let original = vec![
            record("a.exe", 0x1000, &[0x90], &[0xCC]),
            record("b.dll", 0x2000, &[0x00], &[0xFF]),
        ];
        let text = export_1337(&original);
        let parsed = parse_1337(&text).unwrap();
        assert_eq!(export_1337(&parsed), text);
    }

    #[test]
    fn static_hex_buffer_writes_in_bounds_and_rejects_out_of_bounds() {
        let pe = fixture();
        let mut hex = StaticHexBuffer::from_pe(&pe, "sample.exe");
        hex.write_offset(0x200, &[0xCC, 0xCC]).unwrap();
        assert_eq!(&hex.bytes()[0x200..0x202], &[0xCC, 0xCC]);
        let len = hex.bytes().len();
        let err = hex.write_offset(len, &[0x00]).unwrap_err();
        assert!(matches!(err, RdbgError::InvalidAddress(_)));
    }

    #[test]
    fn apply_1337_ignores_other_modules() {
        let pe = fixture();
        let mut hex = StaticHexBuffer::from_pe(&pe, "sample.exe");
        let applied = hex.apply_1337(&pe, &[record("other.exe", 0x1000, &[0x90], &[0xCC])]).unwrap();
        assert_eq!(applied, 0);
        assert_eq!(hex.bytes()[0x200], 0x90);
    }

    #[test]
    fn apply_1337_matches_module_case_insensitively() {
        let pe = fixture();
        let mut hex = StaticHexBuffer::from_pe(&pe, "Sample.EXE");
        let applied = hex
            .apply_1337(&pe, &[record("sample.exe", 0x1000, &[0x90], &[0xCC])])
            .unwrap();
        assert_eq!(applied, 1);
        assert_eq!(hex.bytes()[0x200], 0xCC);
    }

    #[test]
    fn apply_1337_reports_original_byte_mismatch() {
        let pe = fixture();
        let mut hex = StaticHexBuffer::from_pe(&pe, "sample.exe");
        let err = hex
            .apply_1337(&pe, &[record("sample.exe", 0x1000, &[0x00], &[0xCC])])
            .unwrap_err();
        assert!(err.to_string().contains("patch mismatch"));
        assert_eq!(hex.bytes()[0x200], 0x90);
    }

    #[test]
    fn apply_1337_rejects_unmapped_rva() {
        let pe = fixture();
        let mut hex = StaticHexBuffer::from_pe(&pe, "sample.exe");
        let err = hex
            .apply_1337(&pe, &[record("sample.exe", 0x9000, &[0x90], &[0xCC])])
            .unwrap_err();
        assert!(matches!(err, RdbgError::InvalidAddress(_)));
    }

    #[test]
    fn diff_records_ignores_unchanged_bytes_and_outside_sections() {
        let pe = fixture();
        let mut hex = StaticHexBuffer::from_pe(&pe, "sample.exe");
        assert!(hex.diff_records(&pe).is_empty());
        hex.write_offset(0x10, &[0xFF]).unwrap();
        assert!(hex.diff_records(&pe).is_empty());
        hex.write_offset(0x201, &[0xAA]).unwrap();
        let diff = hex.diff_records(&pe);
        assert_eq!(diff.len(), 1);
        assert_eq!(diff[0].rva, 0x1001);
        assert_eq!(diff[0].original, vec![0x90]);
        assert_eq!(diff[0].patched, vec![0xAA]);
    }
}
