use std::collections::HashMap;

use rdbg_core::{Address, MemoryProtection, MemoryRegion, MemorySource, ModuleInfo, ThreadInfo};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryParty {
    Image,
    Mapped,
    Private,
}

impl MemoryParty {
    pub fn code(self) -> &'static str {
        match self {
            MemoryParty::Image => "IMG",
            MemoryParty::Mapped => "MAP",
            MemoryParty::Private => "PRV",
        }
    }

    pub fn type_name(self) -> &'static str {
        match self {
            MemoryParty::Image => "MEM_IMAGE",
            MemoryParty::Mapped => "MEM_MAPPED",
            MemoryParty::Private => "MEM_PRIVATE",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemorySection {
    pub name: String,
    pub start: Address,
    pub end: Address,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryMapRow {
    pub base: Address,
    pub size: u64,
    pub party: MemoryParty,
    pub info: String,
    pub protection: MemoryProtection,
    pub allocation_protection: MemoryProtection,
    pub flags: Vec<&'static str>,
}

impl MemoryMapRow {
    pub fn suspicious(&self) -> bool {
        self.flags
            .iter()
            .any(|flag| matches!(*flag, "RWX" | "PRIV+EXEC" | "MANUAL_PE" | "GUARD"))
    }

    pub fn end(&self) -> Address {
        self.base.saturating_add(self.size)
    }

    pub fn line(&self) -> String {
        format_memory_map_row(self)
    }

    pub fn matches_filter(&self, query: &str) -> bool {
        let q = query.to_ascii_lowercase();
        q.is_empty() || self.line().to_ascii_lowercase().contains(&q)
    }
}

pub fn protection_code(protection: MemoryProtection) -> String {
    format!(
        "{}{}{}{}",
        if protection.read { 'R' } else { '-' },
        if protection.write { 'W' } else { '-' },
        if protection.execute { 'X' } else { '-' },
        if protection.guard { 'G' } else { '-' }
    )
}

pub fn format_memory_map_header() -> String {
    format!(
        "{:<18} {:<10} {:<5} {:<44} {:<5} {:<12} {:<5} {}",
        "Address", "Size", "Party", "Info", "Prot", "Type", "Init", "Flags"
    )
}

pub fn format_memory_map_row(row: &MemoryMapRow) -> String {
    format!(
        "0x{:016x} 0x{:<8x} {:<5} {:<44} {:<5} {:<12} {:<5} {}",
        row.base,
        row.size,
        row.party.code(),
        row.info,
        protection_code(row.protection),
        row.party.type_name(),
        protection_code(row.allocation_protection),
        row.flags.join(",")
    )
}

pub fn format_memory_map(rows: &[MemoryMapRow]) -> Vec<String> {
    rows.iter().map(format_memory_map_row).collect()
}

pub fn format_memory_map_summary(rows: &[MemoryMapRow]) -> String {
    let mut img = 0usize;
    let mut map = 0usize;
    let mut prv = 0usize;
    let mut suspicious = 0usize;
    let mut rwx = 0usize;
    let mut priv_exec = 0usize;
    let mut manual_pe = 0usize;
    let mut guard = 0usize;
    for row in rows {
        match row.party {
            MemoryParty::Image => img += 1,
            MemoryParty::Mapped => map += 1,
            MemoryParty::Private => prv += 1,
        }
        if row.suspicious() {
            suspicious += 1;
        }
        if row.flags.contains(&"RWX") {
            rwx += 1;
        }
        if row.flags.contains(&"PRIV+EXEC") {
            priv_exec += 1;
        }
        if row.flags.contains(&"MANUAL_PE") {
            manual_pe += 1;
        }
        if row.flags.contains(&"GUARD") {
            guard += 1;
        }
    }
    format!(
        "regions={} IMG={img} MAP={map} PRV={prv} suspicious={suspicious} RWX={rwx} PRIV+EXEC={priv_exec} MANUAL_PE={manual_pe} GUARD={guard}",
        rows.len()
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_memory_map(
    regions: &[MemoryRegion],
    modules: &[ModuleInfo],
    sections: &HashMap<String, Vec<MemorySection>>,
    threads: &[ThreadInfo],
    peb: Option<Address>,
    heap: Option<Address>,
    active_tid: u32,
    active_rsp: Option<Address>,
    memory: &dyn MemorySource,
) -> Vec<MemoryMapRow> {
    let stack_ranges = collect_thread_stack_ranges(threads, memory);
    regions
        .iter()
        .map(|region| {
            let (party, info, mut flags) = classify_region(
                region,
                modules,
                sections,
                threads,
                &stack_ranges,
                peb,
                heap,
                active_tid,
                active_rsp,
                memory,
            );
            if region.protection.guard {
                flags.push("GUARD");
            }
            let rwx =
                region.protection.read && region.protection.write && region.protection.execute;
            if rwx {
                flags.push("RWX");
            }
            if region.is_private && region.protection.execute {
                flags.push("PRIV+EXEC");
            }
            MemoryMapRow {
                base: region.base,
                size: region.size,
                party,
                info,
                protection: region.protection,
                allocation_protection: region.allocation_protection,
                flags,
            }
        })
        .collect()
}

fn collect_thread_stack_ranges(
    threads: &[ThreadInfo],
    memory: &dyn MemorySource,
) -> Vec<(Address, Address, u32)> {
    let mut ranges = Vec::new();
    for thread in threads {
        if thread.teb_address == 0 {
            continue;
        }
        let Ok(raw) = memory.read_exact(thread.teb_address + 8, 16) else {
            continue;
        };
        let stack_base = u64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]);
        let stack_limit = u64::from_le_bytes([
            raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
        ]);
        if stack_base > stack_limit {
            ranges.push((stack_limit, stack_base, thread.tid));
        }
    }
    ranges
}

#[allow(clippy::too_many_arguments)]
fn classify_region(
    region: &MemoryRegion,
    modules: &[ModuleInfo],
    sections: &HashMap<String, Vec<MemorySection>>,
    threads: &[ThreadInfo],
    stack_ranges: &[(Address, Address, u32)],
    peb: Option<Address>,
    heap: Option<Address>,
    active_tid: u32,
    active_rsp: Option<Address>,
    memory: &dyn MemorySource,
) -> (MemoryParty, String, Vec<&'static str>) {
    let end = region.base.saturating_add(region.size);
    let contains = |addr: Address| addr >= region.base && addr < end;
    if let Some(module) = modules
        .iter()
        .find(|m| region.base >= m.base && region.base < m.base.saturating_add(m.size))
    {
        let info = sections_for_path(sections, &module.path)
            .and_then(|list| {
                list.iter()
                    .find(|section| region.base >= section.start && region.base < section.end)
            })
            .map(|section| {
                let section_name = if section.name.is_empty() {
                    "(unnamed)"
                } else {
                    section.name.as_str()
                };
                format!("{}!{}", module.name, section_name)
            })
            .unwrap_or_else(|| {
                if region.base == module.base {
                    format!("{} (headers)", module.name)
                } else {
                    module.name.clone()
                }
            });
        return (MemoryParty::Image, info, Vec::new());
    }
    if region.is_image {
        let name = region
            .label
            .as_deref()
            .and_then(|path| path.rsplit('\\').next())
            .filter(|name| !name.is_empty())
            .unwrap_or("Image");
        let info = region
            .label
            .as_deref()
            .and_then(|path| {
                sections_for_path(sections, path).and_then(|list| {
                    list.iter()
                        .find(|section| region.base >= section.start && region.base < section.end)
                })
            })
            .map(|section| {
                let section_name = if section.name.is_empty() {
                    "(unnamed)"
                } else {
                    section.name.as_str()
                };
                format!("{name}!{section_name}")
            })
            .unwrap_or_else(|| format!("{name} (headers)"));
        return (MemoryParty::Image, info, Vec::new());
    }
    if !region.is_private {
        let info = region
            .label
            .clone()
            .filter(|label| !label.is_empty())
            .unwrap_or_else(|| String::from("Mapped"));
        return (MemoryParty::Mapped, info, Vec::new());
    }
    let manual_pe = looks_like_pe(memory, region.base, region.size);
    let mut flags = Vec::new();
    if manual_pe {
        flags.push("MANUAL_PE");
    }
    let info = if manual_pe {
        String::from("Manual PE")
    } else if peb.map(contains).unwrap_or(false) {
        String::from("PEB")
    } else if heap.map(contains).unwrap_or(false) {
        String::from("Heap")
    } else if let Some(thread) = threads.iter().find(|t| t.teb_address != 0 && contains(t.teb_address)) {
        format!("TEB ({})", thread.tid)
    } else if let Some((_, _, tid)) = stack_ranges
        .iter()
        .find(|(lo, hi, _)| region.base < *hi && end > *lo)
    {
        format!("Stack ({tid})")
    } else if active_rsp.map(contains).unwrap_or(false) {
        format!("Stack ({active_tid})")
    } else {
        String::from("Private")
    };
    (MemoryParty::Private, info, flags)
}

fn sections_for_path<'a>(
    sections: &'a HashMap<String, Vec<MemorySection>>,
    path: &str,
) -> Option<&'a [MemorySection]> {
    sections.get(path).map(Vec::as_slice).or_else(|| {
        sections
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(path))
            .map(|(_, value)| value.as_slice())
    })
}

fn looks_like_pe(memory: &dyn MemorySource, base: Address, size: u64) -> bool {
    if size < 0x40 {
        return false;
    }
    let Ok(header) = memory.read_exact(base, 0x40) else {
        return false;
    };
    if header.len() < 0x40 || &header[0..2] != b"MZ" {
        return false;
    }
    let pe_offset = u32::from_le_bytes([header[0x3C], header[0x3D], header[0x3E], header[0x3F]]) as u64;
    if pe_offset < 0x40 || pe_offset.saturating_add(4) > size {
        return false;
    }
    let Ok(sig) = memory.read_exact(base + pe_offset, 4) else {
        return false;
    };
    sig.len() == 4 && sig.as_slice() == b"PE\0\0"
}

#[cfg(test)]
mod tests {
    use super::*;
    use rdbg_core::{RdbgError, Result};

    struct BytesSource {
        base: Address,
        bytes: Vec<u8>,
    }

    impl MemorySource for BytesSource {
        fn read_bytes(&self, address: Address, buf: &mut [u8]) -> Result<usize> {
            if address < self.base {
                return Err(RdbgError::InvalidAddress(address));
            }
            let offset = (address - self.base) as usize;
            if offset >= self.bytes.len() {
                return Ok(0);
            }
            let count = (self.bytes.len() - offset).min(buf.len());
            buf[..count].copy_from_slice(&self.bytes[offset..offset + count]);
            Ok(count)
        }

        fn regions(&self) -> Result<Vec<MemoryRegion>> {
            Ok(Vec::new())
        }
    }

    fn prot(read: bool, write: bool, execute: bool, guard: bool) -> MemoryProtection {
        MemoryProtection {
            read,
            write,
            execute,
            guard,
        }
    }

    fn region(
        base: Address,
        size: u64,
        protection: MemoryProtection,
        is_private: bool,
        is_image: bool,
        label: Option<&str>,
    ) -> MemoryRegion {
        MemoryRegion {
            base,
            size,
            protection,
            allocation_protection: protection,
            is_private,
            is_image,
            label: label.map(String::from),
        }
    }

    #[test]
    fn classifies_image_mapped_and_private_regions() {
        let mut sections = HashMap::new();
        sections.insert(
            "C:\\app.exe".to_string(),
            vec![MemorySection {
                name: ".text".into(),
                start: 0x401000,
                end: 0x402000,
            }],
        );
        let modules = vec![ModuleInfo {
            name: "app.exe".into(),
            path: "C:\\APP.EXE".into(),
            base: 0x400000,
            size: 0x3000,
            entry_point: 0x401000,
        }];
        let regions = vec![
            region(0x401000, 0x1000, prot(true, false, true, false), false, true, Some("C:\\app.exe")),
            region(0x500000, 0x1000, prot(true, false, false, false), false, false, Some("C:\\data.bin")),
            region(0x600000, 0x1000, prot(true, true, false, false), true, false, None),
        ];
        let memory = BytesSource { base: 0, bytes: Vec::new() };
        let rows = build_memory_map(
            &regions,
            &modules,
            &sections,
            &[],
            None,
            None,
            7,
            Some(0x600100),
            &memory,
        );
        assert_eq!(rows[0].party, MemoryParty::Image);
        assert_eq!(rows[0].info, "app.exe!.text");
        assert_eq!(rows[1].party, MemoryParty::Mapped);
        assert_eq!(rows[1].info, "C:\\data.bin");
        assert_eq!(rows[2].party, MemoryParty::Private);
        assert_eq!(rows[2].info, "Stack (7)");
        assert!(!rows[2].suspicious());
    }

    #[test]
    fn flags_rwx_private_exec_guard_and_manual_pe() {
        let mut bytes = vec![0u8; 0x80];
        bytes[0] = b'M';
        bytes[1] = b'Z';
        bytes[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        bytes[0x40..0x44].copy_from_slice(b"PE\0\0");
        let memory = BytesSource { base: 0x10000, bytes };
        let regions = vec![
            region(0x10000, 0x80, prot(true, true, true, false), true, false, None),
            region(0x20000, 0x1000, prot(true, true, false, true), true, false, None),
        ];
        let rows = build_memory_map(
            &regions,
            &[],
            &HashMap::new(),
            &[],
            None,
            None,
            1,
            None,
            &memory,
        );
        assert_eq!(rows[0].info, "Manual PE");
        assert!(rows[0].flags.contains(&"MANUAL_PE"));
        assert!(rows[0].flags.contains(&"RWX"));
        assert!(rows[0].flags.contains(&"PRIV+EXEC"));
        assert!(rows[0].suspicious());
        assert!(rows[1].flags.contains(&"GUARD"));
        let summary = format_memory_map_summary(&rows);
        assert!(summary.contains("regions=2"));
        assert!(summary.contains("MANUAL_PE=1"));
        assert!(summary.contains("GUARD=1"));
    }

    #[test]
    fn formats_protection_codes() {
        assert_eq!(protection_code(prot(true, false, true, false)), "R-X-");
        assert_eq!(protection_code(prot(true, true, false, true)), "RW-G");
        assert_eq!(protection_code(prot(false, false, false, false)), "----");
    }
}
