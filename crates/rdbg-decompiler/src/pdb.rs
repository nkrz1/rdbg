use std::fs;

use rdbg_core::{Address, RdbgError, Result};

const MSF_MAGIC: &[u8] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";

const S_UDT: u16 = 0x1108;
const S_LDATA32: u16 = 0x110c;
const S_GDATA32: u16 = 0x110d;
const S_PUB32: u16 = 0x110e;
const S_LPROC32: u16 = 0x110f;
const S_GPROC32: u16 = 0x1110;
const S_LPROC32_ID: u16 = 0x1146;
const S_GPROC32_ID: u16 = 0x1147;

const LF_CLASS: u16 = 0x1504;
const LF_STRUCTURE: u16 = 0x1505;
const LF_UNION: u16 = 0x1506;
const LF_ENUM: u16 = 0x1507;

const TPI_STREAM: usize = 2;
const DBI_STREAM: usize = 3;

#[derive(Debug, Clone)]
pub struct PdbSymbol {
    pub address: Address,
    pub name: String,
    pub kind: String,
}

#[derive(Debug, Clone, Default)]
pub struct PdbInfo {
    pub symbols: Vec<PdbSymbol>,
    pub types: Vec<String>,
}

fn u16_at(data: &[u8], off: usize) -> Option<u16> {
    let bytes = data.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn u32_at(data: &[u8], off: usize) -> Option<u32> {
    let bytes = data.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn cstr_at(data: &[u8], off: usize) -> Option<String> {
    let tail = data.get(off..)?;
    let end = tail.iter().position(|b| *b == 0)?;
    Some(String::from_utf8_lossy(&tail[..end]).to_string())
}

struct Msf {
    block_size: usize,
    directory: Vec<u8>,
}

impl Msf {
    fn parse(bytes: &[u8]) -> Result<Self> {
        if !bytes.starts_with(MSF_MAGIC) {
            return Err(RdbgError::InvalidFormat("not a PDB 7.00 file".into()));
        }
        let block_size = u32_at(bytes, 32)
            .filter(|size| *size >= 512 && *size <= 65536)
            .ok_or_else(|| RdbgError::InvalidFormat("invalid PDB block size".into()))?
            as usize;
        let dir_size = u32_at(bytes, 44)
            .ok_or_else(|| RdbgError::InvalidFormat("invalid PDB directory size".into()))?
            as usize;
        let block_map = u32_at(bytes, 52)
            .ok_or_else(|| RdbgError::InvalidFormat("invalid PDB block map address".into()))?
            as usize;
        if dir_size > bytes.len() {
            return Err(RdbgError::InvalidFormat("PDB directory size out of range".into()));
        }
        let map_blocks = dir_size.div_ceil(block_size);
        let mut directory = Vec::with_capacity(dir_size);
        for i in 0..map_blocks {
            let block = u32_at(bytes, block_map * block_size + i * 4)
                .ok_or_else(|| RdbgError::InvalidFormat("PDB directory map truncated".into()))?
                as usize;
            let start = block
                .checked_mul(block_size)
                .ok_or_else(|| RdbgError::InvalidFormat("PDB directory block overflow".into()))?;
            let chunk = bytes
                .get(start..start + block_size)
                .ok_or_else(|| RdbgError::InvalidFormat("PDB directory block out of range".into()))?;
            directory.extend_from_slice(chunk);
        }
        directory.truncate(dir_size);
        Ok(Self {
            block_size,
            directory,
        })
    }

    fn stream_count(&self) -> usize {
        u32_at(&self.directory, 0).unwrap_or(0) as usize
    }

    fn stream_size(&self, index: usize) -> Option<usize> {
        if index >= self.stream_count() {
            return None;
        }
        u32_at(&self.directory, 4 + index * 4).map(|size| size as usize)
    }

    fn stream_blocks_start(&self, index: usize) -> Option<usize> {
        let count = self.stream_count();
        if index >= count {
            return None;
        }
        let mut off = 4 + count * 4;
        for i in 0..index {
            let size = u32_at(&self.directory, 4 + i * 4)? as usize;
            off += size.div_ceil(self.block_size) * 4;
        }
        Some(off)
    }

    fn stream(&self, bytes: &[u8], index: usize) -> Result<Vec<u8>> {
        let size = self
            .stream_size(index)
            .ok_or_else(|| RdbgError::InvalidFormat(format!("PDB stream {index} missing")))?;
        let blocks_start = self
            .stream_blocks_start(index)
            .ok_or_else(|| RdbgError::InvalidFormat(format!("PDB stream {index} missing")))?;
        if size > bytes.len() {
            return Err(RdbgError::InvalidFormat("PDB stream size out of range".into()));
        }
        let mut out = Vec::with_capacity(size);
        let count = size.div_ceil(self.block_size);
        for i in 0..count {
            let block = u32_at(&self.directory, blocks_start + i * 4)
                .ok_or_else(|| RdbgError::InvalidFormat("PDB stream block table truncated".into()))?
                as usize;
            let start = block * self.block_size;
            let take = (size - out.len()).min(self.block_size);
            let chunk = bytes
                .get(start..start + take)
                .ok_or_else(|| RdbgError::InvalidFormat("PDB stream block out of range".into()))?;
            out.extend_from_slice(chunk);
        }
        Ok(out)
    }
}

struct DbiInfo {
    sym_record_stream: usize,
    optional_dbg: Vec<u8>,
}

fn parse_dbi(data: &[u8]) -> Option<DbiInfo> {
    let signature = u32_at(data, 0)?;
    if signature != 0xffff_ffff {
        return None;
    }
    let sym_record_stream = u16_at(data, 20)? as usize;
    let mod_info_size = u32_at(data, 24)? as usize;
    let sec_contrib_size = u32_at(data, 28)? as usize;
    let sec_map_size = u32_at(data, 32)? as usize;
    let source_info_size = u32_at(data, 36)? as usize;
    let type_server_size = u32_at(data, 40)? as usize;
    let optional_size = u32_at(data, 48)? as usize;
    let ec_size = u32_at(data, 52)? as usize;
    let optional_off = 64usize
        .checked_add(mod_info_size)?
        .checked_add(sec_contrib_size)?
        .checked_add(sec_map_size)?
        .checked_add(source_info_size)?
        .checked_add(type_server_size)?
        .checked_add(ec_size)?;
    let end = optional_off.checked_add(optional_size)?.min(data.len());
    let optional_dbg = data.get(optional_off..end)?.to_vec();
    Some(DbiInfo {
        sym_record_stream,
        optional_dbg,
    })
}

fn section_rvas_from_dbg(optional_dbg: &[u8]) -> Vec<u32> {
    let mut pos = 0usize;
    while pos + 4 <= optional_dbg.len() {
        let kind = u16_at(optional_dbg, pos).unwrap_or(0);
        let size = u16_at(optional_dbg, pos + 2).unwrap_or(0) as usize;
        let start = pos + 4;
        let end = start + size;
        if end > optional_dbg.len() {
            break;
        }
        if kind == 5 {
            let mut rvas = Vec::new();
            let mut off = start;
            while off + 40 <= end {
                rvas.push(u32_at(optional_dbg, off + 12).unwrap_or(0));
                off += 40;
            }
            if !rvas.is_empty() {
                return rvas;
            }
        }
        pos = end;
    }
    Vec::new()
}

fn address_for(image_base: Address, section_rvas: &[u32], seg: u16, off: u32) -> Option<Address> {
    if seg == 0 {
        return None;
    }
    let rva = section_rvas.get(usize::from(seg - 1))?;
    Some(image_base.wrapping_add(u64::from(*rva)).wrapping_add(u64::from(off)))
}

fn parse_proc_name(payload: &[u8]) -> Option<String> {
    cstr_at(payload, 35)
}

fn parse_data_name(payload: &[u8]) -> Option<String> {
    cstr_at(payload, 10)
}

fn parse_symbol_records(data: &[u8], image_base: Address, section_rvas: &[u32], info: &mut PdbInfo) {
    let mut pos = 0usize;
    while pos + 4 <= data.len() {
        let Some(reclen) = u16_at(data, pos) else {
            break;
        };
        let len = usize::from(reclen);
        if len < 2 {
            break;
        }
        let Some(kind) = u16_at(data, pos + 2) else {
            break;
        };
        let payload_start = pos + 4;
        let payload_end = pos + 2 + len;
        if payload_end > data.len() || payload_start > payload_end {
            break;
        }
        let payload = &data[payload_start..payload_end];
        match kind {
            S_GPROC32 | S_LPROC32 | S_GPROC32_ID | S_LPROC32_ID => {
                if let Some(name) = parse_proc_name(payload) {
                    if let (Some(off), Some(seg)) = (u32_at(payload, 28), u16_at(payload, 32)) {
                        if let Some(address) = address_for(image_base, section_rvas, seg, off) {
                            info.symbols.push(PdbSymbol {
                                address,
                                name,
                                kind: "Function".into(),
                            });
                        }
                    }
                }
            }
            S_PUB32 => {
                if let Some(name) = cstr_at(payload, 10) {
                    if let (Some(flags), Some(off), Some(seg)) = (
                        u32_at(payload, 0),
                        u32_at(payload, 4),
                        u16_at(payload, 8),
                    ) {
                        if let Some(address) = address_for(image_base, section_rvas, seg, off) {
                            let kind = if flags & 0x2 != 0 || flags & 0x1 != 0 {
                                "Function"
                            } else {
                                "Public"
                            };
                            info.symbols.push(PdbSymbol {
                                address,
                                name,
                                kind: kind.into(),
                            });
                        }
                    }
                }
            }
            S_GDATA32 | S_LDATA32 => {
                if let Some(name) = parse_data_name(payload) {
                    if let (Some(off), Some(seg)) = (u32_at(payload, 4), u16_at(payload, 8)) {
                        if let Some(address) = address_for(image_base, section_rvas, seg, off) {
                            info.symbols.push(PdbSymbol {
                                address,
                                name,
                                kind: "Data".into(),
                            });
                        }
                    }
                }
            }
            S_UDT => {
                if let Some(name) = cstr_at(payload, 4) {
                    if !name.is_empty() {
                        info.types.push(name);
                    }
                }
            }
            _ => {}
        }
        pos = payload_end;
    }
}

fn parse_tpi_types(data: &[u8], types: &mut Vec<String>) {
    let Some(header_size) = u32_at(data, 4).map(|v| v as usize) else {
        return;
    };
    let Some(record_bytes) = u32_at(data, 16).map(|v| v as usize) else {
        return;
    };
    let end = header_size.saturating_add(record_bytes).min(data.len());
    let mut pos = header_size;
    while pos + 4 <= end {
        let Some(reclen) = u16_at(data, pos) else {
            break;
        };
        let len = usize::from(reclen);
        if len < 2 {
            break;
        }
        let Some(leaf) = u16_at(data, pos + 2) else {
            break;
        };
        let payload_start = pos + 4;
        let payload_end = pos + 2 + len;
        if payload_end > end || payload_start > payload_end {
            break;
        }
        let payload = &data[payload_start..payload_end];
        let name_off = match leaf {
            LF_CLASS | LF_STRUCTURE => Some(18),
            LF_UNION => Some(10),
            LF_ENUM => Some(12),
            _ => None,
        };
        if let Some(off) = name_off {
            if let Some(name) = cstr_at(payload, off) {
                if !name.is_empty() && name.len() < 256 {
                    types.push(name);
                }
            }
        }
        pos = payload_end;
    }
}

pub fn load_pdb_info(pdb_path: &str, image_base: Address, section_rvas: &[u32]) -> Result<PdbInfo> {
    let bytes = fs::read(pdb_path)?;
    let msf = Msf::parse(&bytes)?;
    let dbi_data = msf.stream(&bytes, DBI_STREAM)?;
    let dbi = parse_dbi(&dbi_data)
        .ok_or_else(|| RdbgError::InvalidFormat("invalid PDB DBI stream".into()))?;
    let section_rvas = if section_rvas.is_empty() {
        section_rvas_from_dbg(&dbi.optional_dbg)
    } else {
        section_rvas.to_vec()
    };
    let mut info = PdbInfo::default();
    if let Ok(sym_data) = msf.stream(&bytes, dbi.sym_record_stream) {
        parse_symbol_records(&sym_data, image_base, &section_rvas, &mut info);
    }
    if let Ok(tpi_data) = msf.stream(&bytes, TPI_STREAM) {
        parse_tpi_types(&tpi_data, &mut info.types);
    }
    info.symbols.sort_by(|a, b| {
        a.address
            .cmp(&b.address)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.kind.cmp(&b.kind))
    });
    info.symbols
        .dedup_by(|a, b| a.address == b.address && a.name == b.name && a.kind == b.kind);
    info.types.sort();
    info.types.dedup();
    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn w16(buf: &mut [u8], off: usize, v: u16) {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }

    fn w32(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn build_msf(streams: &[Vec<u8>]) -> Vec<u8> {
        let block_size = 512usize;
        let data_blocks: usize = streams.iter().map(|s| s.len().div_ceil(block_size)).sum();
        let dir_size = 4 + streams.len() * 4 + data_blocks * 4;
        let dir_block = 1usize;
        let map_block = 2usize;
        let total_blocks = 3 + data_blocks;
        let mut bytes = vec![0u8; total_blocks * block_size];
        bytes[..MSF_MAGIC.len()].copy_from_slice(MSF_MAGIC);
        w32(&mut bytes, 32, block_size as u32);
        w32(&mut bytes, 44, dir_size as u32);
        w32(&mut bytes, 52, map_block as u32);
        w32(&mut bytes, map_block * block_size, dir_block as u32);
        let mut dir = vec![0u8; dir_size];
        w32(&mut dir, 0, streams.len() as u32);
        for (i, stream) in streams.iter().enumerate() {
            w32(&mut dir, 4 + i * 4, stream.len() as u32);
        }
        let mut table = 4 + streams.len() * 4;
        let mut next_block = 3usize;
        for stream in streams {
            let chunks = stream.len().div_ceil(block_size);
            for c in 0..chunks {
                w32(&mut dir, table, next_block as u32);
                table += 4;
                let start = next_block * block_size;
                let src = c * block_size;
                let n = (stream.len() - src).min(block_size);
                bytes[start..start + n].copy_from_slice(&stream[src..src + n]);
                next_block += 1;
            }
        }
        let dstart = dir_block * block_size;
        bytes[dstart..dstart + dir_size].copy_from_slice(&dir);
        bytes
    }

    fn build_dbi(sym_stream: u16, optional: &[u8]) -> Vec<u8> {
        let mut dbi = vec![0u8; 64 + optional.len()];
        w32(&mut dbi, 0, 0xffff_ffff);
        w16(&mut dbi, 20, sym_stream);
        w32(&mut dbi, 48, optional.len() as u32);
        dbi[64..64 + optional.len()].copy_from_slice(optional);
        dbi
    }

    fn build_tpi(records: &[Vec<u8>]) -> Vec<u8> {
        let mut payload = Vec::new();
        for record in records {
            payload.extend_from_slice(record);
        }
        let mut data = vec![0u8; 56];
        w32(&mut data, 4, 56);
        w32(&mut data, 16, payload.len() as u32);
        data.extend_from_slice(&payload);
        data
    }

    fn type_record(leaf: u16, payload: &[u8]) -> Vec<u8> {
        let mut rec = vec![0u8; 4 + payload.len()];
        w16(&mut rec, 0, (payload.len() + 2) as u16);
        w16(&mut rec, 2, leaf);
        rec[4..].copy_from_slice(payload);
        rec
    }

    fn type_payload(name_off: usize, name: &str) -> Vec<u8> {
        let mut payload = vec![0u8; name_off + name.len() + 1];
        payload[name_off..name_off + name.len()].copy_from_slice(name.as_bytes());
        payload
    }

    fn sym_record(kind: u16, payload: &[u8]) -> Vec<u8> {
        let mut rec = vec![0u8; 4 + payload.len()];
        w16(&mut rec, 0, (payload.len() + 2) as u16);
        w16(&mut rec, 2, kind);
        rec[4..].copy_from_slice(payload);
        rec
    }

    fn proc_payload(off: u32, seg: u16, name: &str) -> Vec<u8> {
        let mut payload = vec![0u8; 35 + name.len() + 1];
        w32(&mut payload, 28, off);
        w16(&mut payload, 32, seg);
        payload[35..35 + name.len()].copy_from_slice(name.as_bytes());
        payload
    }

    fn pub_payload(flags: u32, off: u32, seg: u16, name: &str) -> Vec<u8> {
        let mut payload = vec![0u8; 10 + name.len() + 1];
        w32(&mut payload, 0, flags);
        w32(&mut payload, 4, off);
        w16(&mut payload, 8, seg);
        payload[10..10 + name.len()].copy_from_slice(name.as_bytes());
        payload
    }

    fn data_payload(off: u32, seg: u16, name: &str) -> Vec<u8> {
        let mut payload = vec![0u8; 10 + name.len() + 1];
        w32(&mut payload, 4, off);
        w16(&mut payload, 8, seg);
        payload[10..10 + name.len()].copy_from_slice(name.as_bytes());
        payload
    }

    fn udt_payload(name: &str) -> Vec<u8> {
        let mut payload = vec![0u8; 4 + name.len() + 1];
        payload[4..4 + name.len()].copy_from_slice(name.as_bytes());
        payload
    }

    #[test]
    fn u16_at_reads_little_endian_and_checks_bounds() {
        assert_eq!(u16_at(&[0x34, 0x12], 0), Some(0x1234));
        assert_eq!(u16_at(&[0x34, 0x12], 1), None);
        assert_eq!(u16_at(&[0x34], 0), None);
        assert_eq!(u16_at(&[], 0), None);
    }

    #[test]
    fn u32_at_reads_little_endian_and_checks_bounds() {
        assert_eq!(u32_at(&[0x78, 0x56, 0x34, 0x12], 0), Some(0x1234_5678));
        assert_eq!(u32_at(&[0x78, 0x56, 0x34, 0x12], 1), None);
        assert_eq!(u32_at(&[1, 2, 3], 0), None);
    }

    #[test]
    fn cstr_at_reads_until_nul() {
        assert_eq!(cstr_at(b"abc\0rest", 0).as_deref(), Some("abc"));
        assert_eq!(cstr_at(b"abc", 0), None);
        assert_eq!(cstr_at(b"abc\0", 4), None);
        assert_eq!(cstr_at(b"\0tail", 0).as_deref(), Some(""));
    }

    #[test]
    fn cstr_at_replaces_invalid_utf8() {
        let data = [b'a', 0xff, b'b', 0];
        assert_eq!(cstr_at(&data, 0).as_deref(), Some("a\u{fffd}b"));
    }

    #[test]
    fn msf_rejects_bad_magic_and_truncated_header() {
        assert!(Msf::parse(&[]).is_err());
        assert!(Msf::parse(b"Microsoft C/C++ MSF 7.00\r\n\x1aDS").is_err());
        let mut bytes = vec![0u8; 64];
        bytes[..MSF_MAGIC.len()].copy_from_slice(MSF_MAGIC);
        assert!(Msf::parse(&bytes).is_err());
    }

    #[test]
    fn msf_rejects_invalid_block_size() {
        let mut bytes = vec![0u8; 512];
        bytes[..MSF_MAGIC.len()].copy_from_slice(MSF_MAGIC);
        w32(&mut bytes, 32, 256);
        assert!(Msf::parse(&bytes).is_err());
        w32(&mut bytes, 32, 0);
        assert!(Msf::parse(&bytes).is_err());
    }

    #[test]
    fn msf_rejects_directory_map_out_of_range() {
        let mut bytes = vec![0u8; 512];
        bytes[..MSF_MAGIC.len()].copy_from_slice(MSF_MAGIC);
        w32(&mut bytes, 32, 512);
        w32(&mut bytes, 44, 512);
        w32(&mut bytes, 52, 9);
        assert!(Msf::parse(&bytes).is_err());
    }

    #[test]
    fn msf_parses_directory_and_stream_sizes() {
        let streams = vec![vec![1, 2, 3], Vec::new(), vec![9; 600]];
        let bytes = build_msf(&streams);
        let msf = Msf::parse(&bytes).unwrap();
        assert_eq!(msf.block_size, 512);
        assert_eq!(msf.stream_count(), 3);
        assert_eq!(msf.stream_size(0), Some(3));
        assert_eq!(msf.stream_size(1), Some(0));
        assert_eq!(msf.stream_size(2), Some(600));
        assert_eq!(msf.stream_size(3), None);
        assert!(msf.stream_blocks_start(3).is_none());
        assert_eq!(msf.directory.len(), 4 + 3 * 4 + 3 * 4);
    }

    #[test]
    fn msf_reads_streams_and_chains_blocks() {
        let big: Vec<u8> = (0..600u32).map(|i| (i % 251) as u8).collect();
        let streams = vec![vec![1, 2, 3], Vec::new(), big.clone()];
        let bytes = build_msf(&streams);
        let msf = Msf::parse(&bytes).unwrap();
        assert_eq!(msf.stream(&bytes, 0).unwrap(), vec![1, 2, 3]);
        assert_eq!(msf.stream(&bytes, 1).unwrap(), Vec::<u8>::new());
        assert_eq!(msf.stream(&bytes, 2).unwrap(), big);
        assert!(msf.stream(&bytes, 3).is_err());
    }

    #[test]
    fn msf_rejects_stream_block_out_of_range() {
        let streams = vec![vec![1, 2, 3]];
        let mut bytes = build_msf(&streams);
        let dir_off = 512 + 4 + streams.len() * 4;
        w32(&mut bytes, dir_off, 99);
        let msf = Msf::parse(&bytes).unwrap();
        assert!(msf.stream(&bytes, 0).is_err());
    }

    #[test]
    fn parse_dbi_rejects_invalid_signature_and_truncation() {
        assert!(parse_dbi(&[]).is_none());
        let mut dbi = build_dbi(4, &[]);
        w32(&mut dbi, 0, 0);
        assert!(parse_dbi(&dbi).is_none());
        let mut truncated = build_dbi(4, &[]);
        truncated.truncate(20);
        assert!(parse_dbi(&truncated).is_none());
    }

    #[test]
    fn parse_dbi_extracts_symbol_stream_and_optional_debug() {
        let dbi = build_dbi(7, &[0xaa, 0xbb]);
        let info = parse_dbi(&dbi).unwrap();
        assert_eq!(info.sym_record_stream, 7);
        assert_eq!(info.optional_dbg, vec![0xaa, 0xbb]);
    }

    #[test]
    fn parse_dbi_skips_other_stream_tables() {
        let optional = [1u8, 2, 3, 4];
        let mut dbi = vec![0u8; 64 + 20 + optional.len()];
        w32(&mut dbi, 0, 0xffff_ffff);
        w16(&mut dbi, 20, 4);
        w32(&mut dbi, 24, 4);
        w32(&mut dbi, 28, 4);
        w32(&mut dbi, 32, 4);
        w32(&mut dbi, 36, 4);
        w32(&mut dbi, 40, 4);
        w32(&mut dbi, 48, optional.len() as u32);
        dbi[84..84 + optional.len()].copy_from_slice(&optional);
        let info = parse_dbi(&dbi).unwrap();
        assert_eq!(info.sym_record_stream, 4);
        assert_eq!(info.optional_dbg, optional);
    }

    #[test]
    fn parse_dbi_clamps_optional_debug_to_data_len() {
        let mut dbi = build_dbi(4, &[]);
        w32(&mut dbi, 48, 1000);
        let info = parse_dbi(&dbi).unwrap();
        assert!(info.optional_dbg.is_empty());
    }

    #[test]
    fn section_rvas_from_dbg_reads_debug_header_entries() {
        let mut opt = vec![0u8; 4 + 80];
        w16(&mut opt, 0, 5);
        w16(&mut opt, 2, 80);
        w32(&mut opt, 4 + 12, 0x1000);
        w32(&mut opt, 4 + 40 + 12, 0x2000);
        assert_eq!(section_rvas_from_dbg(&opt), vec![0x1000, 0x2000]);
    }

    #[test]
    fn section_rvas_from_dbg_skips_other_kinds_and_truncated_data() {
        let mut opt = vec![0u8; 4 + 8];
        w16(&mut opt, 0, 3);
        w16(&mut opt, 2, 8);
        assert!(section_rvas_from_dbg(&opt).is_empty());

        let mut truncated = vec![0u8; 4 + 20];
        w16(&mut truncated, 0, 5);
        w16(&mut truncated, 2, 40);
        assert!(section_rvas_from_dbg(&truncated).is_empty());
    }

    #[test]
    fn section_rvas_from_dbg_continues_to_next_entry() {
        let mut opt = vec![0u8; 4 + 8 + 4 + 40];
        w16(&mut opt, 0, 3);
        w16(&mut opt, 2, 8);
        w16(&mut opt, 12, 5);
        w16(&mut opt, 14, 40);
        w32(&mut opt, 16 + 12, 0x3000);
        assert_eq!(section_rvas_from_dbg(&opt), vec![0x3000]);
    }

    #[test]
    fn address_for_resolves_segment_and_rejects_invalid() {
        let rvas = [0x1000u32, 0x2000];
        assert_eq!(address_for(0x1_4000_0000, &rvas, 1, 0x10), Some(0x1_4000_1010));
        assert_eq!(address_for(0x1_4000_0000, &rvas, 2, 0x20), Some(0x1_4000_2020));
        assert_eq!(address_for(0x1_4000_0000, &rvas, 0, 0x10), None);
        assert_eq!(address_for(0x1_4000_0000, &rvas, 3, 0x10), None);
        assert_eq!(address_for(0x1_4000_0000, &[], 1, 0x10), None);
    }

    #[test]
    fn parse_proc_and_data_names_use_expected_offsets() {
        assert_eq!(parse_proc_name(&proc_payload(0, 1, "f")).as_deref(), Some("f"));
        assert_eq!(parse_proc_name(&[0u8; 10]), None);
        assert_eq!(parse_data_name(&data_payload(0, 1, "g")).as_deref(), Some("g"));
        assert_eq!(parse_data_name(&[0u8; 4]), None);
    }

    #[test]
    fn parse_symbol_records_classifies_functions_publics_and_data() {
        let records = [
            sym_record(S_GPROC32, &proc_payload(0x10, 1, "func_a")),
            sym_record(S_LPROC32_ID, &proc_payload(0x11, 1, "func_b")),
            sym_record(S_PUB32, &pub_payload(0x2, 0x20, 1, "pub_func")),
            sym_record(S_PUB32, &pub_payload(0x1, 0x21, 1, "pub_code")),
            sym_record(S_PUB32, &pub_payload(0, 0x30, 1, "pub_sym")),
            sym_record(S_GDATA32, &data_payload(0x40, 1, "g_var")),
            sym_record(S_LDATA32, &data_payload(0x41, 1, "l_var")),
        ]
        .concat();
        let mut info = PdbInfo::default();
        parse_symbol_records(&records, 0x1_4000_0000, &[0x1000], &mut info);
        assert_eq!(info.symbols.len(), 7);
        let find = |name: &str| info.symbols.iter().find(|s| s.name == name).unwrap();
        assert_eq!(find("func_a").kind, "Function");
        assert_eq!(find("func_b").kind, "Function");
        assert_eq!(find("pub_func").kind, "Function");
        assert_eq!(find("pub_code").kind, "Function");
        assert_eq!(find("pub_sym").kind, "Public");
        assert_eq!(find("g_var").kind, "Data");
        assert_eq!(find("l_var").kind, "Data");
        assert_eq!(find("g_var").address, 0x1_4000_1040);
    }

    #[test]
    fn parse_symbol_records_collects_udt_types_and_ignores_unknown() {
        let records = [
            sym_record(S_UDT, &udt_payload("MyType")),
            sym_record(S_UDT, &udt_payload("")),
            sym_record(0x9999, &[0u8; 8]),
        ]
        .concat();
        let mut info = PdbInfo::default();
        parse_symbol_records(&records, 0x1_4000_0000, &[0x1000], &mut info);
        assert_eq!(info.types, vec!["MyType".to_string()]);
        assert!(info.symbols.is_empty());
    }

    #[test]
    fn parse_symbol_records_skips_invalid_segments_and_truncated_tail() {
        let mut records = [
            sym_record(S_PUB32, &pub_payload(0x2, 0x20, 0, "bad_seg")),
            sym_record(S_GPROC32, &proc_payload(0x10, 9, "bad_rva")),
            sym_record(S_UDT, &udt_payload("KeptType")),
        ]
        .concat();
        records.extend_from_slice(&[0x08, 0x00, 0x01]);
        let mut info = PdbInfo::default();
        parse_symbol_records(&records, 0x1_4000_0000, &[0x1000], &mut info);
        assert!(info.symbols.is_empty());
        assert_eq!(info.types, vec!["KeptType".to_string()]);
    }

    #[test]
    fn parse_tpi_types_extracts_named_aggregates() {
        let records = [
            type_record(LF_STRUCTURE, &type_payload(18, "SFoo")),
            type_record(LF_CLASS, &type_payload(18, "CFoo")),
            type_record(LF_UNION, &type_payload(10, "UFoo")),
            type_record(LF_ENUM, &type_payload(12, "EFoo")),
            type_record(0x1503, &type_payload(4, "Ignored")),
            type_record(LF_STRUCTURE, &type_payload(18, "")),
        ];
        let tpi = build_tpi(&records);
        let mut types = Vec::new();
        parse_tpi_types(&tpi, &mut types);
        assert_eq!(types, vec!["SFoo", "CFoo", "UFoo", "EFoo"]);
    }

    #[test]
    fn parse_tpi_types_ignores_overlong_names_and_broken_headers() {
        let long_name = "A".repeat(256);
        let tpi = build_tpi(&[type_record(LF_STRUCTURE, &type_payload(18, &long_name))]);
        let mut types = Vec::new();
        parse_tpi_types(&tpi, &mut types);
        assert!(types.is_empty());

        let mut bad = vec![0u8; 20];
        w32(&mut bad, 4, 56);
        parse_tpi_types(&bad, &mut types);
        assert!(types.is_empty());

        let mut short = build_tpi(&[type_record(LF_STRUCTURE, &type_payload(18, "SFoo"))]);
        short[16..20].copy_from_slice(&1000u32.to_le_bytes());
        parse_tpi_types(&short, &mut types);
        assert_eq!(types, vec!["SFoo"]);
    }

    #[test]
    fn load_pdb_info_reads_full_synthetic_file() {
        let syms = [
            sym_record(S_GPROC32, &proc_payload(0x10, 1, "func_a")),
            sym_record(S_PUB32, &pub_payload(0x2, 0x20, 1, "pub_func")),
            sym_record(S_PUB32, &pub_payload(0, 0x30, 1, "pub_sym")),
            sym_record(S_GDATA32, &data_payload(0x40, 1, "g_var")),
            sym_record(S_UDT, &udt_payload("S_Type")),
            sym_record(S_GPROC32, &proc_payload(0x10, 1, "func_a")),
        ]
        .concat();
        let tpi = build_tpi(&[
            type_record(LF_STRUCTURE, &type_payload(18, "S_Type")),
            type_record(LF_ENUM, &type_payload(12, "E_Type")),
            type_record(LF_STRUCTURE, &type_payload(18, "S_Type")),
        ]);
        let streams = vec![Vec::new(), Vec::new(), tpi, build_dbi(4, &[]), syms];
        let bytes = build_msf(&streams);
        let path = std::env::temp_dir().join(format!(
            "rdbg_pdb_test_{}_{}.pdb",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        fs::write(&path, &bytes).unwrap();
        let info = load_pdb_info(path.to_str().unwrap(), 0x1_4000_0000, &[0x1000]).unwrap();
        let _ = fs::remove_file(&path);
        assert_eq!(info.symbols.len(), 4);
        assert_eq!(info.symbols[0].name, "func_a");
        assert_eq!(info.symbols[0].address, 0x1_4000_1010);
        assert_eq!(info.symbols[0].kind, "Function");
        assert_eq!(info.symbols[1].name, "pub_func");
        assert_eq!(info.symbols[2].kind, "Public");
        assert_eq!(info.symbols[3].kind, "Data");
        assert_eq!(info.types, vec!["E_Type".to_string(), "S_Type".to_string()]);
    }

    #[test]
    fn load_pdb_info_uses_debug_header_section_map_when_missing() {
        let mut opt = vec![0u8; 4 + 40];
        w16(&mut opt, 0, 5);
        w16(&mut opt, 2, 40);
        w32(&mut opt, 4 + 12, 0x2000);
        let syms = sym_record(S_PUB32, &pub_payload(0x2, 0x24, 1, "from_dbg"));
        let streams = vec![
            Vec::new(),
            Vec::new(),
            build_tpi(&[]),
            build_dbi(4, &opt),
            syms,
        ];
        let bytes = build_msf(&streams);
        let path = std::env::temp_dir().join(format!(
            "rdbg_pdb_dbgmap_{}_{}.pdb",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        fs::write(&path, &bytes).unwrap();
        let info = load_pdb_info(path.to_str().unwrap(), 0x1_4000_0000, &[]).unwrap();
        let _ = fs::remove_file(&path);
        assert_eq!(info.symbols.len(), 1);
        assert_eq!(info.symbols[0].address, 0x1_4000_2024);
    }

    #[test]
    fn load_pdb_info_fails_on_missing_file() {
        let path = std::env::temp_dir().join("rdbg_pdb_definitely_missing_file_123456.pdb");
        assert!(load_pdb_info(path.to_str().unwrap(), 0, &[]).is_err());
    }

    #[test]
    fn pdb_symbol_and_info_defaults_are_empty() {
        let info = PdbInfo::default();
        assert!(info.symbols.is_empty());
        assert!(info.types.is_empty());
        let sym = PdbSymbol {
            address: 0x1000,
            name: "x".into(),
            kind: "Public".into(),
        };
        assert_eq!(sym.address, 0x1000);
    }
}
