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

pub fn search_code_refs(insns: &[DecodedInstruction], target: Address) -> Vec<Xref> {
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
