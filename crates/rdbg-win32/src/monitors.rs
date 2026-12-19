use rdbg_core::{Address, MemoryRegion, MemorySource, ModuleInfo, Result, ThreadInfo};
use rdbg_pe::{extract_iocs, extract_raw_strings, IocFinding};
use windows_sys::Win32::Foundation::HANDLE;

use crate::ffi;

#[derive(Debug, Clone)]
pub struct InjectionFinding {
    pub kind: String,
    pub address: Address,
    pub size: u64,
    pub tid: Option<u32>,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct MemoryThreatCandidate {
    pub address: Address,
    pub size: u64,
    pub rwx: bool,
    pub is_private: bool,
    pub preview_bytes: Vec<u8>,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct AppliedThreatPatch {
    pub address: Address,
    pub original: Vec<u8>,
    pub patched: Vec<u8>,
}

pub fn scan_live_injection(
    regions: &[MemoryRegion],
    threads: &[ThreadInfo],
    modules: &[ModuleInfo],
) -> Vec<InjectionFinding> {
    let mut findings = Vec::new();

    for r in regions {
        if r.is_private && r.protection.execute {
            findings.push(InjectionFinding {
                kind: "PrivateExecutableMemory".into(),
                address: r.base,
                size: r.size,
                tid: None,
                detail: format!(
                    "MEM_PRIVATE executable region (R={} W={} X={})",
                    r.protection.read, r.protection.write, r.protection.execute
                ),
            });
        }
    }

    for t in threads {
        let ip = t.instruction_pointer;
        if ip == 0 {
            continue;
        }
        let in_module = modules
            .iter()
            .any(|m| ip >= m.base && ip < m.base.saturating_add(m.size));
        if !in_module {
            findings.push(InjectionFinding {
                kind: "UnbackedThreadIP".into(),
                address: ip,
                size: 0,
                tid: Some(t.tid),
                detail: format!("Thread {} IP 0x{ip:x} is outside known modules", t.tid),
            });
        }
    }

    findings
}

pub fn scan_memory_threats(
    source: &dyn MemorySource,
    regions: &[MemoryRegion],
) -> Vec<MemoryThreatCandidate> {
    let mut candidates = Vec::new();
    for r in regions {
        let rwx = r.protection.read && r.protection.write && r.protection.execute;
        let priv_exec = r.is_private && r.protection.execute;
        if !rwx && !priv_exec {
            continue;
        }
        let preview = source.read_exact(r.base, 16).unwrap_or_default();
        let reason = if rwx {
            "RWX memory region".to_string()
        } else {
            "Private executable region".to_string()
        };
        candidates.push(MemoryThreatCandidate {
            address: r.base,
            size: r.size,
            rwx,
            is_private: r.is_private,
            preview_bytes: preview,
            reason,
        });
    }
    candidates
}

pub fn apply_reversible_threat_patch(
    process: HANDLE,
    address: Address,
    patch: &[u8],
) -> Result<AppliedThreatPatch> {
    let mut original = vec![0u8; patch.len()];
    ffi::read_memory(process, address, &mut original)?;
    ffi::write_memory_forced(process, address, patch)?;
    Ok(AppliedThreatPatch {
        address,
        original,
        patched: patch.to_vec(),
    })
}

pub fn revert_threat_patch(process: HANDLE, patch: &AppliedThreatPatch) -> Result<()> {
    ffi::write_memory_forced(process, patch.address, &patch.original)?;
    Ok(())
}

pub fn scan_live_iocs(
    source: &dyn MemorySource,
    regions: &[MemoryRegion],
    max_region_bytes: usize,
) -> Vec<IocFinding> {
    let mut all_strings = Vec::new();
    for r in regions {
        if !r.protection.read || r.protection.guard {
            continue;
        }
        let len = (r.size as usize).min(max_region_bytes);
        if let Ok(buf) = source.read_exact(r.base, len) {
            all_strings.extend(extract_raw_strings(&buf, 5));
        }
    }
    extract_iocs(&all_strings)
}
