pub mod iocs;
pub mod parser;
pub mod patch1337;
pub mod strings;

pub use iocs::{extract_iocs, IocFinding, IocKind};
pub use parser::{
    PeExport, PeFileInfo, PeImage, PeImportFunction, PeImportModule, PeRuntimeFunction, PeSection,
};
pub use patch1337::{export_1337, parse_1337, StaticHexBuffer};
pub use strings::{extract_raw_strings, extract_strings, ExtractedString, StringEncoding};

#[cfg(test)]
mod tests {
    use super::*;
    use rdbg_core::{Arch, MemorySource};

    pub(crate) fn build_minimal_pe64() -> Vec<u8> {
        let mut buf = vec![0u8; 0x400];
        buf[0..2].copy_from_slice(b"MZ");
        buf[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());

        buf[0x80..0x84].copy_from_slice(b"PE\0\0");
        buf[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        buf[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        buf[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes());
        buf[0x96..0x98].copy_from_slice(&0x0022u16.to_le_bytes());

        let opt = 0x98;
        buf[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
        buf[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[opt + 24..opt + 32].copy_from_slice(&0x14000_0000u64.to_le_bytes());
        buf[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes());
        buf[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
        buf[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes());
        buf[opt + 70..opt + 72].copy_from_slice(&0x0140u16.to_le_bytes());
        buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());

        let sec = opt + 0xF0;
        buf[sec..sec + 5].copy_from_slice(b".text");
        buf[sec + 8..sec + 12].copy_from_slice(&0x100u32.to_le_bytes());
        buf[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes());
        buf[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
        buf[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());

        buf[0x200..0x204].copy_from_slice(&[0x90, 0x90, 0xC3, 0x00]);
        let ioc_str = b"https://example.org/check\0";
        buf[0x210..0x210 + ioc_str.len()].copy_from_slice(ioc_str);
        buf
    }

    #[test]
    fn parses_pe64_reads_memory_extracts_iocs_and_patches_1337() {
        let pe = PeImage::parse(build_minimal_pe64()).expect("valid PE64");
        assert_eq!(pe.info.arch, Arch::X64);
        assert_eq!(pe.info.entry_point_rva, 0x1000);
        assert_eq!(pe.sections.len(), 1);
        assert_eq!(pe.sections[0].name, ".text");
        assert!(pe
            .info
            .dll_characteristics_flags
            .contains(&"NX_COMPAT (DEP)"));

        let bytes = pe.read_exact(0x14000_1000, 3).unwrap();
        assert_eq!(bytes, vec![0x90, 0x90, 0xC3]);

        let strings = extract_strings(&pe, 4);
        let iocs = extract_iocs(&strings);
        assert!(iocs
            .iter()
            .any(|i| i.kind == IocKind::Url && i.value == "https://example.org/check"));

        let mut hex = StaticHexBuffer::from_pe(&pe, "sample.exe");
        hex.write_offset(0x200, &[0xCC]).unwrap();
        let diff = hex.diff_records(&pe);
        assert_eq!(diff.len(), 1);
        assert_eq!(diff[0].rva, 0x1000);

        let exported = export_1337(&diff);
        let parsed = parse_1337(&exported).unwrap();
        let mut hex2 = StaticHexBuffer::from_pe(&pe, "sample.exe");
        let applied = hex2.apply_1337(&pe, &parsed).unwrap();
        assert_eq!(applied, 1);
        assert_eq!(hex2.bytes()[0x200], 0xCC);
    }
}
