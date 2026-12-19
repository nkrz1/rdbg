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
                condition: None,
                original_byte: None,
            },
        );
        Ok(id)
    }

    pub fn add_memory(&mut self, process: HANDLE, address: Address, size: u64) -> Result<u32> {
        let old = ffi::protect_memory(process, address, size as usize, PAGE_GUARD | 0x04)?;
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
                    let prot = if enabled { PAGE_GUARD | 0x04 } else { old };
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
}
