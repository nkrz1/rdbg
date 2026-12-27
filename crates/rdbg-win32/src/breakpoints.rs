use std::collections::BTreeMap;

use rdbg_core::{Address, Breakpoint, BreakpointKind, RdbgError, Result};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Memory::PAGE_GUARD;

use crate::ffi;

#[derive(Debug, Default)]
pub struct BreakpointManager {
    next_id: u32,
    breakpoints: BTreeMap<u32, Breakpoint>,
    temp_software: BTreeMap<Address, u8>,
    memory_protections: BTreeMap<u32, u32>,
}

impl BreakpointManager {
    pub fn list(&self) -> Vec<&Breakpoint> {
        self.breakpoints.values().collect()
    }

    pub fn find_by_id(&self, id: u32) -> Option<&Breakpoint> {
        self.breakpoints.get(&id)
    }

    pub fn set_skip_count(&mut self, id: u32, skip_count: u32) -> Result<()> {
        let Some(bp) = self.breakpoints.get_mut(&id) else {
            return Err(RdbgError::InvalidAddress(id as u64));
        };
        bp.skip_count = skip_count;
        Ok(())
    }

    pub fn set_condition(&mut self, id: u32, condition: Option<String>) -> Result<()> {
        let Some(bp) = self.breakpoints.get_mut(&id) else {
            return Err(RdbgError::InvalidAddress(id as u64));
        };
        bp.condition = condition.and_then(|c| {
            let trimmed = c.trim().to_string();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        });
        Ok(())
    }

    pub fn ids_for_address(&self, address: Address) -> Vec<u32> {
        self.breakpoints
            .values()
            .filter(|bp| bp.address == address)
            .map(|bp| bp.id)
            .collect()
    }

    pub fn ids_from_token(&self, token: &str) -> Result<Vec<u32>> {
        if let Ok(id) = token.trim().parse::<u32>() {
            if self.breakpoints.contains_key(&id) {
                return Ok(vec![id]);
            }
        }
        let raw = token.trim();
        let hex = raw
            .strip_prefix("0x")
            .or_else(|| raw.strip_prefix("0X"))
            .unwrap_or(raw);
        if let Ok(address) = u64::from_str_radix(hex, 16) {
            let ids = self.ids_for_address(address);
            if ids.is_empty() {
                return Err(RdbgError::InvalidAddress(address));
            }
            return Ok(ids);
        }
        Err(RdbgError::Unsupported(format!(
            "breakpoint not found: {token}"
        )))
    }

    pub fn add_software(&mut self, process: HANDLE, address: Address) -> Result<u32> {
        if self
            .breakpoints
            .values()
            .any(|bp| bp.enabled && bp.address == address && bp.kind == BreakpointKind::Software)
        {
            return Err(RdbgError::Unsupported(format!(
                "software breakpoint already exists at 0x{address:x}"
            )));
        }
        let mut orig = [0u8; 1];
        ffi::read_memory(process, address, &mut orig)?;
        ffi::write_memory_forced(process, address, &[0xCC])?;

        self.next_id += 1;
        let id = self.next_id;
        self.breakpoints.insert(
            id,
            Breakpoint {
                id,
                address,
                kind: BreakpointKind::Software,
                enabled: true,
                hit_count: 0,
                skip_count: 0,
                condition: None,
                original_byte: Some(orig[0]),
            },
        );
        Ok(id)
    }

    pub fn add_hardware(
        &mut self,
        tid: u32,
        address: Address,
        slot: u8,
        size: u8,
    ) -> Result<u32> {
        if slot > 3 {
            return Err(RdbgError::Unsupported("hardware slot must be 0..=3".into()));
        }
        if self.breakpoints.values().any(|bp| {
            bp.enabled && matches!(bp.kind, BreakpointKind::Hardware { slot: s, .. } if s == slot)
        }) {
            return Err(RdbgError::Unsupported(format!(
                "hardware slot {slot} already in use"
            )));
        }
        let mut ctx = ffi::get_thread_context(tid)?;
        Self::configure_hw_slot(&mut ctx, slot, address, size);
        ffi::set_thread_context(tid, &ctx)?;

        self.next_id += 1;
        let id = self.next_id;
        self.breakpoints.insert(
            id,
            Breakpoint {
                id,
                address,
                kind: BreakpointKind::Hardware { slot, size },
                enabled: true,
                hit_count: 0,
                skip_count: 0,
                condition: None,
                original_byte: None,
            },
        );
        Ok(id)
    }

    pub fn add_memory(&mut self, process: HANDLE, address: Address, size: u64) -> Result<u32> {
        let current = ffi::query_page_protect(process, address).unwrap_or(0x40);
        let guard_prot = (current & !PAGE_GUARD) | PAGE_GUARD;
        let old = ffi::protect_memory(process, address, size as usize, guard_prot)?;
        self.next_id += 1;
        let id = self.next_id;
        self.memory_protections.insert(id, old);
        self.breakpoints.insert(
            id,
            Breakpoint {
                id,
                address,
                kind: BreakpointKind::Memory { size },
                enabled: true,
                hit_count: 0,
                skip_count: 0,
                condition: None,
                original_byte: None,
            },
        );
        Ok(id)
    }

    pub fn remove(&mut self, process: HANDLE, tid: u32, id: u32) -> Result<()> {
        let Some(bp) = self.breakpoints.remove(&id) else {
            return Err(RdbgError::InvalidAddress(id as u64));
        };
        match bp.kind {
            BreakpointKind::Software => {
                if let Some(orig) = bp.original_byte {
                    ffi::write_memory_forced(process, bp.address, &[orig])?;
                }
            }
            BreakpointKind::Hardware { slot, .. } => {
                let mut ctx = ffi::get_thread_context(tid)?;
                ctx.Dr7 &= !(1u64 << (slot * 2));
                ffi::set_thread_context(tid, &ctx)?;
            }
            BreakpointKind::Memory { size } => {
                if let Some(old) = self.memory_protections.remove(&id) {
                    ffi::protect_memory(process, bp.address, size as usize, old)?;
                }
            }
        }
        Ok(())
    }

    pub fn set_enabled(&mut self, process: HANDLE, tid: u32, id: u32, enabled: bool) -> Result<()> {
        let Some((kind, address, original_byte)) = self
            .breakpoints
            .get(&id)
            .map(|bp| (bp.kind.clone(), bp.address, bp.original_byte))
        else {
            return Err(RdbgError::InvalidAddress(id as u64));
        };
        if self.breakpoints.get(&id).map(|bp| bp.enabled) == Some(enabled) {
            return Ok(());
        }
        match kind {
            BreakpointKind::Software => {
                if enabled {
                    ffi::write_memory_forced(process, address, &[0xCC])?;
                } else if let Some(orig) = original_byte {
                    ffi::write_memory_forced(process, address, &[orig])?;
                }
            }
            BreakpointKind::Hardware { slot, .. } => {
                if enabled
                    && self.breakpoints.values().any(|bp| {
                        bp.id != id
                            && bp.enabled
                            && matches!(bp.kind, BreakpointKind::Hardware { slot: s, .. } if s == slot)
                    })
                {
                    return Err(RdbgError::Unsupported(format!(
                        "hardware slot {slot} already in use"
                    )));
                }
                let mut ctx = ffi::get_thread_context(tid)?;
                if enabled {
                    ctx.Dr7 |= 1u64 << (slot * 2);
                } else {
                    ctx.Dr7 &= !(1u64 << (slot * 2));
                }
                ffi::set_thread_context(tid, &ctx)?;
            }
            BreakpointKind::Memory { size } => {
                if let Some(old) = self.memory_protections.get(&id).copied() {
                    let prot = if enabled {
                        (old & !PAGE_GUARD) | PAGE_GUARD
                    } else {
                        old
                    };
                    ffi::protect_memory(process, address, size as usize, prot)?;
                }
            }
        }
        if let Some(bp) = self.breakpoints.get_mut(&id) {
            bp.enabled = enabled;
        }
        Ok(())
    }

    pub fn set_temp_software(&mut self, process: HANDLE, address: Address) -> Result<()> {
        if self.temp_software.contains_key(&address) {
            return Ok(());
        }
        let mut orig = [0u8; 1];
        ffi::read_memory(process, address, &mut orig)?;
        ffi::write_memory_forced(process, address, &[0xCC])?;
        self.temp_software.insert(address, orig[0]);
        Ok(())
    }

    pub fn take_temp_software(&mut self, process: HANDLE, address: Address) -> Result<bool> {
        let Some(orig) = self.temp_software.remove(&address) else {
            return Ok(false);
        };
        ffi::write_memory_forced(process, address, &[orig])?;
        Ok(true)
    }

    pub fn find_by_address_mut(&mut self, address: Address) -> Option<&mut Breakpoint> {
        self.breakpoints
            .values_mut()
            .find(|bp| bp.enabled && bp.address == address)
    }

    pub fn has_enabled_hardware(&self) -> bool {
        self.breakpoints
            .values()
            .any(|bp| bp.enabled && matches!(bp.kind, BreakpointKind::Hardware { .. }))
    }

    pub fn apply_hardware_to_thread(&self, tid: u32) -> Result<()> {
        if !self.has_enabled_hardware() {
            return Ok(());
        }
        let mut ctx = ffi::get_thread_context(tid)?;
        for bp in self.breakpoints.values() {
            if !bp.enabled {
                continue;
            }
            if let BreakpointKind::Hardware { slot, size } = bp.kind {
                Self::configure_hw_slot(&mut ctx, slot, bp.address, size);
            }
        }
        ffi::set_thread_context(tid, &ctx)
    }

    fn configure_hw_slot(ctx: &mut windows_sys::Win32::System::Diagnostics::Debug::CONTEXT, slot: u8, address: Address, size: u8) {
        match slot {
            0 => ctx.Dr0 = address,
            1 => ctx.Dr1 = address,
            2 => ctx.Dr2 = address,
            _ => ctx.Dr3 = address,
        }
        let len_bits: u64 = match size {
            1 => 0b00,
            2 => 0b01,
            8 => 0b10,
            4 => 0b11,
            _ => 0b00,
        };
        ctx.Dr7 |= 1u64 << (slot * 2);
        let shift = 16 + (slot as u64) * 4;
        ctx.Dr7 &= !(0b1111u64 << shift);
        ctx.Dr7 |= len_bits << (shift + 2);
    }

    pub fn find_memory_bp_for_page(&self, access_addr: Address) -> Option<(u32, Address, u64, u32, bool)> {
        for bp in self.breakpoints.values() {
            if !bp.enabled {
                continue;
            }
            if let BreakpointKind::Memory { size } = bp.kind {
                let len = size.max(1);
                let page_start = bp.address & !0xFFF;
                let page_end = ((bp.address.saturating_add(len - 1)) & !0xFFF).saturating_add(0x1000);
                if access_addr >= page_start && access_addr < page_end {
                    let old_prot = self.memory_protections.get(&bp.id).copied().unwrap_or(0x40);
                    let exact = access_addr >= bp.address && access_addr < bp.address.saturating_add(len);
                    return Some((bp.id, bp.address, len, old_prot, exact));
                }
            }
        }
        None
    }

    pub fn record_hit(&mut self, id: u32) -> Option<(u64, u32, Option<String>)> {
        let bp = self.breakpoints.get_mut(&id)?;
        bp.hit_count += 1;
        Some((bp.hit_count, bp.skip_count, bp.condition.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr::null_mut;

    fn insert(manager: &mut BreakpointManager, id: u32, address: Address, kind: BreakpointKind, enabled: bool) {
        manager.next_id = manager.next_id.max(id);
        manager.breakpoints.insert(
            id,
            Breakpoint {
                id,
                address,
                kind,
                enabled,
                hit_count: 0,
                skip_count: 0,
                condition: None,
                original_byte: Some(0x90),
            },
        );
    }

    #[test]
    fn new_manager_is_empty() {
        let mut manager = BreakpointManager::default();
        assert!(manager.list().is_empty());
        assert!(manager.find_by_id(1).is_none());
        assert!(manager.ids_for_address(0x1000).is_empty());
        assert!(manager.find_by_address_mut(0x1000).is_none());
    }

    #[test]
    fn list_and_find_by_id_return_inserted_breakpoints() {
        let mut manager = BreakpointManager::default();
        insert(&mut manager, 1, 0x1000, BreakpointKind::Software, true);
        insert(&mut manager, 2, 0x2000, BreakpointKind::Memory { size: 8 }, true);
        assert_eq!(manager.list().len(), 2);
        assert_eq!(manager.find_by_id(1).map(|bp| bp.address), Some(0x1000));
        assert_eq!(manager.find_by_id(2).map(|bp| bp.address), Some(0x2000));
        assert!(manager.find_by_id(3).is_none());
    }

    #[test]
    fn ids_for_address_returns_all_matching_ids() {
        let mut manager = BreakpointManager::default();
        insert(&mut manager, 1, 0x1000, BreakpointKind::Software, true);
        insert(&mut manager, 2, 0x1000, BreakpointKind::Hardware { slot: 0, size: 1 }, true);
        insert(&mut manager, 3, 0x2000, BreakpointKind::Software, true);
        assert_eq!(manager.ids_for_address(0x1000), vec![1, 2]);
        assert_eq!(manager.ids_for_address(0x2000), vec![3]);
    }

    #[test]
    fn set_condition_trims_and_clears_condition() {
        let mut manager = BreakpointManager::default();
        insert(&mut manager, 1, 0x1000, BreakpointKind::Software, true);
        manager.set_condition(1, Some("  rcx == 0  ".into())).unwrap();
        assert_eq!(manager.find_by_id(1).unwrap().condition.as_deref(), Some("rcx == 0"));
        manager.set_condition(1, Some("   ".into())).unwrap();
        assert!(manager.find_by_id(1).unwrap().condition.is_none());
        manager.set_condition(1, Some("rax".into())).unwrap();
        manager.set_condition(1, None).unwrap();
        assert!(manager.find_by_id(1).unwrap().condition.is_none());
    }

    #[test]
    fn set_condition_on_missing_breakpoint_fails() {
        let mut manager = BreakpointManager::default();
        assert!(matches!(
            manager.set_condition(9, Some("rax".into())),
            Err(RdbgError::InvalidAddress(9))
        ));
    }

    #[test]
    fn ids_from_token_resolves_numeric_id() {
        let mut manager = BreakpointManager::default();
        insert(&mut manager, 4, 0x1000, BreakpointKind::Software, true);
        assert_eq!(manager.ids_from_token(" 4 ").unwrap(), vec![4]);
    }

    #[test]
    fn ids_from_token_resolves_hex_address_with_prefix() {
        let mut manager = BreakpointManager::default();
        insert(&mut manager, 1, 0x14000, BreakpointKind::Software, true);
        assert_eq!(manager.ids_from_token("0x14000").unwrap(), vec![1]);
        assert_eq!(manager.ids_from_token("0X14000").unwrap(), vec![1]);
    }

    #[test]
    fn ids_from_token_resolves_bare_hex_address() {
        let mut manager = BreakpointManager::default();
        insert(&mut manager, 2, 0xABC, BreakpointKind::Software, true);
        assert_eq!(manager.ids_from_token("abc").unwrap(), vec![2]);
    }

    #[test]
    fn ids_from_token_reports_missing_address_and_invalid_token() {
        let mut manager = BreakpointManager::default();
        insert(&mut manager, 1, 0x1000, BreakpointKind::Software, true);
        assert!(matches!(
            manager.ids_from_token("0x2000"),
            Err(RdbgError::InvalidAddress(0x2000))
        ));
        assert!(matches!(
            manager.ids_from_token("zzz"),
            Err(RdbgError::Unsupported(_))
        ));
    }

    #[test]
    fn find_by_address_mut_skips_disabled_breakpoints() {
        let mut manager = BreakpointManager::default();
        insert(&mut manager, 1, 0x1000, BreakpointKind::Software, false);
        assert!(manager.find_by_address_mut(0x1000).is_none());
        insert(&mut manager, 2, 0x1000, BreakpointKind::Software, true);
        let found = manager.find_by_address_mut(0x1000).unwrap();
        assert_eq!(found.id, 2);
        found.hit_count = 5;
        assert_eq!(manager.find_by_id(2).unwrap().hit_count, 5);
    }

    #[test]
    fn add_software_rejects_duplicate_enabled_breakpoint() {
        let mut manager = BreakpointManager::default();
        insert(&mut manager, 1, 0x1000, BreakpointKind::Software, true);
        assert!(matches!(
            manager.add_software(null_mut(), 0x1000),
            Err(RdbgError::Unsupported(_))
        ));
    }

    #[test]
    fn add_software_allows_disabled_duplicate_to_probe_os_path() {
        let mut manager = BreakpointManager::default();
        insert(&mut manager, 1, 0x1000, BreakpointKind::Software, false);
        let result = manager.add_software(null_mut(), 0x1000);
        assert!(result.is_err());
    }

    #[test]
    fn add_hardware_rejects_slot_above_three() {
        let mut manager = BreakpointManager::default();
        assert!(matches!(
            manager.add_hardware(0, 0x1000, 4, 1),
            Err(RdbgError::Unsupported(_))
        ));
        assert!(manager.list().is_empty());
    }

    #[test]
    fn add_hardware_rejects_slot_already_in_use() {
        let mut manager = BreakpointManager::default();
        insert(&mut manager, 1, 0x1000, BreakpointKind::Hardware { slot: 2, size: 1 }, true);
        assert!(matches!(
            manager.add_hardware(0, 0x2000, 2, 1),
            Err(RdbgError::Unsupported(_))
        ));
    }

    #[test]
    fn remove_missing_breakpoint_fails_without_os_call() {
        let mut manager = BreakpointManager::default();
        assert!(matches!(
            manager.remove(null_mut(), 0, 7),
            Err(RdbgError::InvalidAddress(7))
        ));
    }

    #[test]
    fn set_enabled_missing_breakpoint_fails_without_os_call() {
        let mut manager = BreakpointManager::default();
        assert!(matches!(
            manager.set_enabled(null_mut(), 0, 7, true),
            Err(RdbgError::InvalidAddress(7))
        ));
    }

    #[test]
    fn set_enabled_with_same_state_is_noop() {
        let mut manager = BreakpointManager::default();
        insert(&mut manager, 1, 0x1000, BreakpointKind::Software, true);
        manager.set_enabled(null_mut(), 0, 1, true).unwrap();
        assert!(manager.find_by_id(1).unwrap().enabled);
        insert(&mut manager, 2, 0x2000, BreakpointKind::Memory { size: 4 }, false);
        manager.set_enabled(null_mut(), 0, 2, false).unwrap();
        assert!(!manager.find_by_id(2).unwrap().enabled);
    }

    #[test]
    fn take_temp_software_returns_false_for_unknown_address() {
        let mut manager = BreakpointManager::default();
        assert!(!manager.take_temp_software(null_mut(), 0x1000).unwrap());
    }
}
