use rdbg_core::{Address, Arch, MemoryRegion, MemorySource, RdbgError, Result};

use crate::disasm::{disassemble_slice, DecodedInstruction, InsnFlow};
use crate::xrefs::{collect_xrefs, xrefs_to, Xref};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchHit {
    pub address: Address,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RopGadget {
    pub address: Address,
    pub instructions: Vec<String>,
    pub bytes: Vec<u8>,
}

fn scan_regions<T>(
    source: &dyn MemorySource,
    exec_only: bool,
    mut on_region: impl FnMut(&MemoryRegion, &[u8]) -> Vec<T>,
) -> Result<Vec<T>> {
    let mut results = Vec::new();
    for region in source.regions()? {
        if exec_only && !region.protection.execute {
            continue;
        }
        let Ok(data) = source.read_exact(region.base, region.size as usize) else {
            continue;
        };
        results.extend(on_region(&region, &data));
    }
    Ok(results)
}

pub fn search_ascii(
    source: &dyn MemorySource,
    query: &str,
    case_sensitive: bool,
) -> Result<Vec<SearchHit>> {
    if query.is_empty() {
        return Ok(Vec::new());
    }
    let needle: Vec<u8> = if case_sensitive {
        query.as_bytes().to_vec()
    } else {
        query.to_ascii_lowercase().into_bytes()
    };

    scan_regions(source, false, |region, data| {
        let hay: Vec<u8> = if case_sensitive {
            data.to_vec()
        } else {
            data.iter().map(|b| b.to_ascii_lowercase()).collect()
        };
        hay.windows(needle.len())
            .enumerate()
            .filter(|(_, win)| *win == needle.as_slice())
            .map(|(idx, _)| SearchHit {
                address: region.base + idx as u64,
                detail: query.to_string(),
            })
            .collect()
    })
}

pub fn search_wide(
    source: &dyn MemorySource,
    query: &str,
    case_sensitive: bool,
) -> Result<Vec<SearchHit>> {
    if query.is_empty() {
        return Ok(Vec::new());
    }
    let normalized = if case_sensitive {
        query.to_string()
    } else {
        query.to_ascii_lowercase()
    };
    let needle: Vec<u8> = normalized
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();

    scan_regions(source, false, |region, data| {
        (0..=data.len().saturating_sub(needle.len()))
            .filter(|&idx| {
                let slice = &data[idx..idx + needle.len()];
                if case_sensitive {
                    slice == needle.as_slice()
                } else {
                    slice
                        .chunks_exact(2)
                        .zip(needle.chunks_exact(2))
                        .all(|(a, b)| a[0].to_ascii_lowercase() == b[0] && a[1] == b[1])
                }
            })
            .map(|idx| SearchHit {
                address: region.base + idx as u64,
                detail: query.to_string(),
            })
            .collect()
    })
}

pub fn search_hex(source: &dyn MemorySource, pattern: &str) -> Result<Vec<SearchHit>> {
    let parsed = parse_hex_pattern(pattern)?;
    if parsed.is_empty() {
        return Ok(Vec::new());
    }

    scan_regions(source, false, |region, data| {
        data.windows(parsed.len())
            .enumerate()
            .filter(|(_, win)| {
                win.iter()
                    .zip(parsed.iter())
                    .all(|(b, pat)| pat.map_or(true, |p| *b == p))
            })
            .map(|(idx, _)| SearchHit {
                address: region.base + idx as u64,
                detail: pattern.trim().to_string(),
            })
            .collect()
    })
}

pub fn search_assembly(
    source: &dyn MemorySource,
    arch: Arch,
    pattern: &str,
) -> Result<Vec<SearchHit>> {
    let needle = pattern.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return Ok(Vec::new());
    }

    scan_regions(source, true, |region, data| {
        disassemble_slice(arch, region.base, data, 0)
            .into_iter()
            .filter(|insn| insn.text.to_ascii_lowercase().contains(&needle))
            .map(|insn| SearchHit {
                address: insn.address,
                detail: insn.text,
            })
            .collect()
    })
}

pub fn search_rop_gadgets(
    source: &dyn MemorySource,
    arch: Arch,
    max_gadget_insns: usize,
) -> Result<Vec<RopGadget>> {
    let max_insns = max_gadget_insns.clamp(1, 10);
    let max_back_bytes = max_insns * 6;

    scan_regions(source, true, |region, data| {
        let mut gadgets = Vec::new();
        for (i, &byte) in data.iter().enumerate() {
            if byte != 0xC3 && byte != 0xC2 {
                continue;
            }
            let ret_end = if byte == 0xC2 { i + 3 } else { i + 1 };
            if ret_end > data.len() {
                continue;
            }
            let start_min = i.saturating_sub(max_back_bytes);
            for start in start_min..=i {
                let slice = &data[start..ret_end];
                let decoded = disassemble_slice(arch, region.base + start as u64, slice, 0);
                if decoded.is_empty() || decoded.len() > max_insns {
                    continue;
                }
                let consumed: usize = decoded.iter().map(|d| d.bytes.len()).sum();
                if consumed != slice.len() {
                    continue;
                }
                if decoded.last().map(|d| d.flow) != Some(InsnFlow::Return) {
                    continue;
                }
                if decoded[..decoded.len() - 1]
                    .iter()
                    .any(|d| d.flow != InsnFlow::Next)
                {
                    continue;
                }
                gadgets.push(RopGadget {
                    address: region.base + start as u64,
                    instructions: decoded.into_iter().map(|d| d.text).collect(),
                    bytes: slice.to_vec(),
                });
            }
        }
        gadgets
    })
}

pub fn search_value(
    source: &dyn MemorySource,
    value: u64,
    size_bytes: usize,
) -> Result<Vec<SearchHit>> {
    let target_bytes: Vec<u8> = match size_bytes {
        4 => (value as u32).to_le_bytes().to_vec(),
        8 => value.to_le_bytes().to_vec(),
        _ => {
            return Err(RdbgError::Unsupported(
                "search_value supports 4 or 8 byte values".into(),
            ))
        }
    };

    scan_regions(source, false, |region, data| {
        data.windows(target_bytes.len())
            .enumerate()
            .filter(|(_, win)| *win == target_bytes.as_slice())
            .map(|(idx, _)| SearchHit {
                address: region.base + idx as u64,
                detail: format!("0x{value:x}"),
            })
            .collect()
    })
}

fn search_code_refs(insns: &[DecodedInstruction], target: Address) -> Vec<Xref> {
    let xrefs = collect_xrefs(insns);
    xrefs_to(&xrefs, target)
}

pub fn search_code_refs_in_source(
    source: &dyn MemorySource,
    arch: Arch,
    target: Address,
) -> Result<Vec<Xref>> {
    let mut results = Vec::new();
    for region in source.regions()? {
        if !region.protection.execute {
            continue;
        }
        let len = region.size.min(4_000_000) as usize;
        let Ok(data) = source.read_exact(region.base, len) else {
            continue;
        };
        let insns = disassemble_slice(arch, region.base, &data, 0);
        results.extend(search_code_refs(&insns, target));
    }
    Ok(results)
}

pub fn search_magic(source: &dyn MemorySource) -> Result<Vec<SearchHit>> {
    const MAGIC_SIGNATURES: &[(&str, &[u8])] = &[
        ("AES S-Box", &[0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5]),
        ("SHA-256 IV (H0)", &[0x67, 0xe6, 0x09, 0x6a]),
        ("SHA-256 K0", &[0x98, 0x2f, 0x8a, 0x42]),
        ("MD5 IV", &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]),
        ("CRC32 IEEE Poly", &[0x20, 0x83, 0xb8, 0xed]),
        ("ChaCha20 Constant", b"expand 32-byte k"),
        ("Zlib Default Header", &[0x78, 0x9c]),
    ];

    scan_regions(source, false, |region, data| {
        let mut hits = Vec::new();
        for &(name, sig) in MAGIC_SIGNATURES {
            for (idx, win) in data.windows(sig.len()).enumerate() {
                if win == sig {
                    hits.push(SearchHit {
                        address: region.base + idx as u64,
                        detail: name.to_string(),
                    });
                }
            }
        }
        hits
    })
}

fn parse_hex_pattern(pattern: &str) -> Result<Vec<Option<u8>>> {
    pattern
        .split_whitespace()
        .map(|tok| {
            if tok == "??" || tok == "?" {
                Ok(None)
            } else {
                u8::from_str_radix(tok, 16)
                    .map(Some)
                    .map_err(|_| RdbgError::InvalidFormat(format!("invalid hex token '{tok}'")))
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xrefs::XrefKind;
    use rdbg_core::MemoryProtection;

    struct Region {
        base: Address,
        data: Vec<u8>,
        execute: bool,
    }

    struct RegionMem {
        regions: Vec<Region>,
    }

    impl RegionMem {
        fn new(regions: Vec<(Address, Vec<u8>, bool)>) -> Self {
            Self {
                regions: regions
                    .into_iter()
                    .map(|(base, data, execute)| Region { base, data, execute })
                    .collect(),
            }
        }
    }

    impl MemorySource for RegionMem {
        fn read_bytes(&self, address: Address, buf: &mut [u8]) -> Result<usize> {
            for region in &self.regions {
                let end = region.base + region.data.len() as u64;
                if address >= region.base && address < end {
                    let off = (address - region.base) as usize;
                    let n = (region.data.len() - off).min(buf.len());
                    buf[..n].copy_from_slice(&region.data[off..off + n]);
                    return Ok(n);
                }
            }
            Err(RdbgError::InvalidAddress(address))
        }

        fn regions(&self) -> Result<Vec<MemoryRegion>> {
            Ok(self
                .regions
                .iter()
                .map(|r| {
                    let protection = MemoryProtection {
                        read: true,
                        write: false,
                        execute: r.execute,
                        guard: false,
                    };
                    MemoryRegion {
                        base: r.base,
                        size: r.data.len() as u64,
                        protection,
                        allocation_protection: protection,
                        is_private: false,
                        is_image: true,
                        label: None,
                    }
                })
                .collect())
        }
    }

    fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
    }

    #[test]
    fn ascii_search_is_case_insensitive_by_default() {
        let src = RegionMem::new(vec![(0x1000, b"Hello hello HELLO".to_vec(), false)]);
        let hits = search_ascii(&src, "hello", false).unwrap();
        assert_eq!(hits.len(), 3);
        assert_eq!(hits[0].address, 0x1000);
        assert_eq!(hits[1].address, 0x1006);
        assert_eq!(hits[2].address, 0x100C);
    }

    #[test]
    fn ascii_search_respects_case_sensitivity() {
        let src = RegionMem::new(vec![(0x1000, b"Hello hello HELLO".to_vec(), false)]);
        let hits = search_ascii(&src, "Hello", true).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].address, 0x1000);
    }

    #[test]
    fn ascii_search_returns_empty_for_empty_query() {
        let src = RegionMem::new(vec![(0x1000, b"abc".to_vec(), false)]);
        assert!(search_ascii(&src, "", false).unwrap().is_empty());
        assert!(search_ascii(&src, "zzz", false).unwrap().is_empty());
    }

    #[test]
    fn wide_search_finds_utf16le_text() {
        let src = RegionMem::new(vec![(0x1000, wide("Hi there"), false)]);
        let hits = search_wide(&src, "Hi", true).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].address, 0x1000);
    }

    #[test]
    fn wide_search_is_case_insensitive_when_requested() {
        let mut data = wide("Hi");
        data.extend_from_slice(&[0, 0]);
        data.extend_from_slice(&wide("hI"));
        data.extend_from_slice(&wide("hi"));
        let src = RegionMem::new(vec![(0x1000, data, false)]);
        let hits = search_wide(&src, "hi", false).unwrap();
        assert_eq!(hits.len(), 3);
    }

    #[test]
    fn wide_search_returns_empty_for_empty_query() {
        let src = RegionMem::new(vec![(0x1000, wide("abc"), false)]);
        assert!(search_wide(&src, "", false).unwrap().is_empty());
        assert!(search_wide(&src, "zzz", true).unwrap().is_empty());
    }

    #[test]
    fn hex_search_matches_exact_bytes() {
        let src = RegionMem::new(vec![(0x2000, vec![0x90, 0x31, 0xC0, 0xC3], false)]);
        let hits = search_hex(&src, "31 C0 C3").unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].address, 0x2001);
    }

    #[test]
    fn hex_search_supports_wildcards() {
        let src = RegionMem::new(vec![(0x2000, vec![0x31, 0x00, 0xC3, 0x31, 0xAA, 0xC3], false)]);
        let hits = search_hex(&src, "31 ?? C3").unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].address, 0x2000);
        assert_eq!(hits[1].address, 0x2003);
        assert_eq!(search_hex(&src, "31 ? C3").unwrap().len(), 2);
    }

    #[test]
    fn hex_search_rejects_invalid_token() {
        let src = RegionMem::new(vec![(0x2000, vec![0x90], false)]);
        let err = search_hex(&src, "zz").unwrap_err();
        assert!(matches!(err, RdbgError::InvalidFormat(_)));
    }

    #[test]
    fn hex_search_empty_pattern_returns_no_hits() {
        let src = RegionMem::new(vec![(0x2000, vec![0x90], false)]);
        assert!(search_hex(&src, "   ").unwrap().is_empty());
    }

    #[test]
    fn assembly_search_matches_instruction_text() {
        let src = RegionMem::new(vec![(0x1000, vec![0x31, 0xC0, 0xC3], true)]);
        let hits = search_assembly(&src, Arch::X64, "XOR EAX").unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].address, 0x1000);
        let rets = search_assembly(&src, Arch::X64, "ret").unwrap();
        assert_eq!(rets.len(), 1);
        assert_eq!(rets[0].address, 0x1002);
    }

    #[test]
    fn assembly_search_skips_non_executable_regions() {
        let src = RegionMem::new(vec![(0x1000, vec![0xC3], false)]);
        assert!(search_assembly(&src, Arch::X64, "ret").unwrap().is_empty());
        assert!(search_assembly(&src, Arch::X64, "  ").unwrap().is_empty());
    }

    #[test]
    fn rop_search_finds_gadgets_ending_in_ret() {
        let src = RegionMem::new(vec![(0x1000, vec![0x59, 0xC3, 0x90, 0xC3], true)]);
        let gadgets = search_rop_gadgets(&src, Arch::X64, 3).unwrap();
        assert!(gadgets.iter().any(|g| {
            g.address == 0x1000 && g.instructions == vec!["pop rcx", "ret"] && g.bytes == vec![0x59, 0xC3]
        }));
        assert!(gadgets
            .iter()
            .any(|g| g.address == 0x1002 && g.instructions == vec!["nop", "ret"]));
        assert!(gadgets.iter().any(|g| g.address == 0x1003 && g.instructions == vec!["ret"]));
    }

    #[test]
    fn rop_search_clamps_gadget_length_and_ignores_non_exec() {
        let src = RegionMem::new(vec![(0x1000, vec![0x59, 0xC3], true)]);
        let single = search_rop_gadgets(&src, Arch::X64, 0).unwrap();
        assert_eq!(single.len(), 1);
        assert_eq!(single[0].address, 0x1001);
        assert_eq!(single[0].instructions, vec!["ret"]);
        let non_exec = RegionMem::new(vec![(0x1000, vec![0x59, 0xC3], false)]);
        assert!(search_rop_gadgets(&non_exec, Arch::X64, 3).unwrap().is_empty());
    }

    #[test]
    fn rop_search_supports_ret_imm16() {
        let src = RegionMem::new(vec![(0x1000, vec![0xC2, 0x04, 0x00], true)]);
        let gadgets = search_rop_gadgets(&src, Arch::X64, 3).unwrap();
        assert_eq!(gadgets.len(), 1);
        assert_eq!(gadgets[0].address, 0x1000);
        assert_eq!(gadgets[0].bytes.len(), 3);
        assert!(gadgets[0].instructions[0].starts_with("ret"));
    }

    #[test]
    fn value_search_finds_4_byte_little_endian() {
        let mut data = vec![0xAA, 0xBB];
        data.extend_from_slice(&0x1122_3344u32.to_le_bytes());
        let src = RegionMem::new(vec![(0x1000, data, false)]);
        let hits = search_value(&src, 0x1122_3344, 4).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].address, 0x1002);
        assert_eq!(hits[0].detail, "0x11223344");
    }

    #[test]
    fn value_search_finds_8_byte_value() {
        let mut data = vec![0u8; 3];
        data.extend_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        let src = RegionMem::new(vec![(0x1000, data, false)]);
        let hits = search_value(&src, 0x1122_3344_5566_7788, 8).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].address, 0x1003);
    }

    #[test]
    fn value_search_rejects_unsupported_size() {
        let src = RegionMem::new(vec![(0x1000, vec![0u8; 8], false)]);
        assert!(matches!(
            search_value(&src, 1, 2).unwrap_err(),
            RdbgError::Unsupported(_)
        ));
    }

    #[test]
    fn magic_search_detects_known_signatures() {
        let mut data = vec![0x00];
        data.extend_from_slice(&[0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF]);
        data.extend_from_slice(b"expand 32-byte k");
        data.push(0x78);
        data.push(0x9C);
        let src = RegionMem::new(vec![(0x3000, data, false)]);
        let hits = search_magic(&src).unwrap();
        assert!(hits
            .iter()
            .any(|h| h.detail == "MD5 IV" && h.address == 0x3001));
        assert!(hits
            .iter()
            .any(|h| h.detail == "ChaCha20 Constant" && h.address == 0x3009));
        assert!(hits
            .iter()
            .any(|h| h.detail == "Zlib Default Header" && h.address == 0x3019));
    }

    #[test]
    fn code_refs_search_finds_direct_call_target() {
        let src = RegionMem::new(vec![(0x1000, vec![0xE8, 0x05, 0, 0, 0, 0x90], true)]);
        let refs = search_code_refs_in_source(&src, Arch::X64, 0x100A).unwrap();
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].from, 0x1000);
        assert_eq!(refs[0].to, 0x100A);
        assert_eq!(refs[0].kind, XrefKind::Call);
    }

    #[test]
    fn code_refs_search_skips_non_exec_regions() {
        let src = RegionMem::new(vec![(0x1000, vec![0xE8, 0x05, 0, 0, 0], false)]);
        assert!(search_code_refs_in_source(&src, Arch::X64, 0x100A)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn searches_scan_multiple_regions_with_correct_addresses() {
        let src = RegionMem::new(vec![
            (0x1000, b"abc".to_vec(), false),
            (0x5000, b"abc".to_vec(), false),
        ]);
        let hits = search_ascii(&src, "abc", true).unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].address, 0x1000);
        assert_eq!(hits[1].address, 0x5000);
    }
}
