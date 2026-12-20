use super::*;

pub(crate) fn active_source(state: &GuiState) -> Option<(Box<dyn MemorySource>, rdbg_core::Arch, Address)> {
    let mcp = mcp_arc(state);
    let guard = lock_mcp(&mcp);
    if let Some(sess) = &guard.session {
        let rip = sess.registers().map(|r| r.rip).unwrap_or(state.cursor_addr);
        return Some((Box::new(sess.memory()), rdbg_core::Arch::X64, rip));
    }
    if let Some(pe) = &guard.pe {
        let entry = pe.info.image_base + pe.info.entry_point_rva as u64;
        return Some((Box::new(pe.clone()), pe.info.arch, entry));
    }
    None
}

pub(crate) fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let raw = bytes.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([raw[0], raw[1]]))
}

pub(crate) fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let raw = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

pub(crate) fn mapped_exec_section(
    source: &dyn MemorySource,
    module_base: Address,
    module_size: u64,
    anchor: Address,
) -> Option<(Address, u64)> {
    if anchor < module_base || anchor >= module_base.saturating_add(module_size) {
        return None;
    }
    let mut header = source.read_exact(module_base, 0x1000).ok()?;
    if header.get(0..2) != Some(b"MZ".as_slice()) {
        return None;
    }
    let pe_off = read_u32_le(&header, 0x3c)? as usize;
    if header.get(pe_off..pe_off.checked_add(4)?) != Some(b"PE\0\0".as_slice()) {
        return None;
    }
    let num_sections = read_u16_le(&header, pe_off.checked_add(6)?)? as usize;
    let opt_size = read_u16_le(&header, pe_off.checked_add(20)?)? as usize;
    let opt_off = pe_off.checked_add(24)?;
    let size_of_image = read_u32_le(&header, opt_off.checked_add(56)?)? as u64;
    let section_off = opt_off.checked_add(opt_size)?;
    let need = section_off.checked_add(num_sections.checked_mul(40)?)?;
    if need > header.len() && need <= 0x20000 {
        header = source.read_exact(module_base, need).ok()?;
    }
    let span_limit = size_of_image.min(module_size).max(1);
    let anchor_rva = anchor - module_base;
    for idx in 0..num_sections {
        let off = section_off.checked_add(idx.checked_mul(40)?)?;
        let section = header.get(off..off.checked_add(40)?)?;
        let vsize = read_u32_le(section, 8)? as u64;
        let va = read_u32_le(section, 12)? as u64;
        let raw_size = read_u32_le(section, 16)? as u64;
        let characteristics = read_u32_le(section, 36)?;
        let executable = characteristics & 0x2000_0000 != 0;
        let span = vsize.max(raw_size);
        if executable && anchor_rva >= va && anchor_rva < va.saturating_add(span) {
            let available = span_limit.saturating_sub(va).max(1);
            let len = span.min(available).min(4_000_000).max(1);
            return Some((module_base + va, len));
        }
    }
    None
}

pub(crate) fn resolve_decompile_name(state: &GuiState, addr: Address) -> Option<String> {
    let (export_name, static_addr) = {
        let mcp = mcp_arc(state);
        let guard = lock_mcp(&mcp);
        match guard.pe.as_ref() {
            Some(pe) => {
                let modules = guard
                    .session
                    .as_ref()
                    .map(|s| s.modules.as_slice())
                    .unwrap_or(&[]);
                (
                    rdbg_mcp::resolve_function_name(pe, modules, guard.pe_path.as_deref(), addr),
                    rdbg_mcp::pe_static_address(pe, modules, guard.pe_path.as_deref(), addr),
                )
            }
            None => (None, None),
        }
    };
    if export_name.is_some() {
        return export_name;
    }
    let target = static_addr.unwrap_or(addr);
    state
        .pdb_symbols
        .iter()
        .find(|s| s.address == target && (s.kind == "Function" || s.kind == "Public"))
        .map(|s| s.name.clone())
}

pub(crate) fn known_function_symbols(state: &GuiState) -> Vec<(Address, String)> {
    let (translation, exports) = {
        let mcp = mcp_arc(state);
        let guard = lock_mcp(&mcp);
        let modules = guard
            .session
            .as_ref()
            .map(|s| s.modules.as_slice())
            .unwrap_or(&[]);
        let pe = guard.pe.as_ref();
        let translation = pe.and_then(|pe| {
            rdbg_mcp::address_translation(pe, modules, guard.pe_path.as_deref())
        });
        let exports: Vec<(Address, String)> = pe
            .map(|pe| {
                pe.exports
                    .iter()
                    .filter_map(|e| {
                        let name = e.name.as_ref()?;
                        if name.is_empty() || name.starts_with("sub_") {
                            return None;
                        }
                        Some((pe.info.image_base + e.rva as u64, name.clone()))
                    })
                    .collect()
            })
            .unwrap_or_default();
        (translation, exports)
    };
    let mut known: BTreeMap<Address, String> = BTreeMap::new();
    for (addr, name) in exports {
        let addr = rdbg_mcp::apply_address_translation(translation, addr);
        known.entry(addr).or_insert(name);
    }
    for entry in &state.functions {
        if entry.name.is_empty()
            || entry.name.starts_with("sub_")
            || entry.kind == "entry"
        {
            continue;
        }
        let addr = rdbg_mcp::apply_address_translation(translation, entry.address);
        known
            .entry(addr)
            .or_insert_with(|| entry.name.clone());
    }
    for symbol in &state.pdb_symbols {
        if symbol.name.is_empty()
            || symbol.name.starts_with("sub_")
            || !matches!(symbol.kind.as_str(), "Function" | "Public")
        {
            continue;
        }
        let addr = rdbg_mcp::apply_address_translation(translation, symbol.address);
        known
            .entry(addr)
            .or_insert_with(|| symbol.name.clone());
    }
    known.into_iter().collect()
}

pub(crate) fn decompile_to_text(
    state: &GuiState,
    src: &dyn rdbg_core::MemorySource,
    arch: rdbg_core::Arch,
    addr: Address,
) -> rdbg_core::Result<String> {
    let fn_name = resolve_decompile_name(state, addr);
    let symbols = known_function_symbols(state);
    rdbg_decompiler::decompile_pseudocode_with_symbols(
        src,
        arch,
        addr,
        fn_name.as_deref(),
        &symbols,
    )
}

pub(crate) fn current_address_translation(state: &GuiState) -> Option<(Address, Address, u64)> {
    let mcp = mcp_arc(state);
    let guard = lock_mcp(&mcp);
    let pe = guard.pe.as_ref()?;
    let modules = guard.session.as_ref()?.modules.as_slice();
    rdbg_mcp::address_translation(pe, modules, guard.pe_path.as_deref())
}

pub(crate) fn translate_address(state: &GuiState, addr: Address) -> Address {
    rdbg_mcp::apply_address_translation(current_address_translation(state), addr)
}

pub(crate) fn current_live_rip(state: &GuiState) -> Option<Address> {
    let mcp = mcp_arc(state);
    let guard = lock_mcp(&mcp);
    guard
        .session
        .as_ref()
        .and_then(|sess| sess.registers().ok())
        .map(|regs| regs.rip)
        .filter(|rip| *rip != 0)
}
