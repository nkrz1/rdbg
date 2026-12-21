use super::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RowMenuAction {
    Navigate(Address),
    Assemble(Address),
    Comment(Address),
    Label(Address),
    Bookmark(Address),
    Xrefs(Address),
    Hex(Address),
    Decompile(Address),
    ToggleBreakpoint(Address),
    ConditionalBreakpoint(Address),
    ToggleBreakpointEnabled(Address),
    HardwareBreakpoint(Address),
    MemoryBreakpoint(Address),
    RemoveBreakpointsAt(Address),
    SetRip(Address),
    RunToCursor(Address),
    AddWatch(Address),
    HexEdit(Address, String),
    GotoDisasm(Address),
}

pub(crate) fn format_copy_bytes(hex: &str) -> String {
    let compact: String = hex.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    let bytes: Vec<String> = compact
        .as_bytes()
        .chunks(2)
        .filter(|chunk| chunk.len() == 2)
        .map(|chunk| String::from_utf8_lossy(chunk).to_ascii_uppercase())
        .collect();
    bytes.join(" ")
}

pub(crate) fn format_byte_slice(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

pub(crate) fn format_copy_line(line: &DisasmLine) -> String {
    format!(
        "0x{:016x}  {}  {}",
        line.address,
        format_copy_bytes(&line.hex),
        line.text
    )
}

pub(crate) fn bookmark_color(name: &str) -> egui::Color32 {
    match rdbg_core::normalize_bookmark_color(name).unwrap_or("yellow") {
        "red" => theme::red(),
        "orange" => theme::orange(),
        "green" => theme::green(),
        "cyan" => theme::cyan(),
        "blue" => theme::blue(),
        "purple" => theme::purple(),
        _ => theme::yellow(),
    }
}

pub(crate) fn bookmark_marks(state: &GuiState) -> std::collections::HashMap<Address, (egui::Color32, String)> {
    let mcp = mcp_arc(state);
    let guard = lock_mcp(&mcp);
    guard
        .bookmarks
        .entries
        .iter()
        .map(|(addr, bm)| (*addr, (bookmark_color(&bm.color), bm.text.clone())))
        .collect()
}

pub(crate) fn breakpoint_addresses(state: &GuiState) -> std::collections::HashSet<Address> {
    let mcp = mcp_arc(state);
    let guard = lock_mcp(&mcp);
    guard
        .session
        .as_ref()
        .map(|sess| {
            sess.breakpoints
                .list()
                .into_iter()
                .map(|bp| bp.address)
                .collect()
        })
        .unwrap_or_default()
}

pub(crate) fn toggle_breakpoint_at(state: &mut GuiState, addr: Address) {
    let message = {
        let mcp = mcp_arc(state);
        let mut guard = lock_mcp(&mcp);
        let Some(sess) = guard.session.as_mut() else {
            push_log(state, String::from("breakpoint: no active debug session"));
            return;
        };
        let ids = sess.breakpoints.ids_for_address(addr);
        if ids.is_empty() {
            match add_software_breakpoint(sess, addr) {
                Ok(id) => format!("Breakpoint #{id} set at 0x{addr:x}"),
                Err(e) => format!("breakpoint at 0x{addr:x} failed: {e}"),
            }
        } else {
            let mut removed = 0usize;
            for id in &ids {
                if sess.remove_breakpoint(*id).is_ok() {
                    removed += 1;
                }
            }
            format!("Removed {removed} breakpoint(s) at 0x{addr:x}")
        }
    };
    push_log(state, message);
}

pub(crate) fn apply_row_action(state: &mut GuiState, action: RowMenuAction) {
    match action {
        RowMenuAction::Navigate(addr) => navigate_to(state, addr),
        RowMenuAction::Assemble(addr) => {
            navigate_to(state, addr);
            open_assemble_dialog(state);
        }
        RowMenuAction::Comment(addr) => {
            let current = state
                .asm_comments
                .get(&addr)
                .cloned()
                .unwrap_or_default();
            state.comment_edit = Some((addr, current));
        }
        RowMenuAction::Label(addr) => {
            let current = state
                .asm_labels
                .get(&addr)
                .cloned()
                .unwrap_or_default();
            state.label_edit = Some((addr, current));
        }
        RowMenuAction::Bookmark(addr) => {
            let existing = {
                let mcp = mcp_arc(state);
                let mut guard = lock_mcp(&mcp);
                guard.sync_bookmarks();
                guard.bookmarks.entries.get(&addr).cloned()
            };
            let (text, color) = existing
                .map(|bm| (bm.text, bm.color))
                .unwrap_or_else(|| (String::new(), String::from("yellow")));
            state.bookmark_edit = Some((addr, text, color));
        }
        RowMenuAction::Xrefs(addr) => {
            navigate_to(state, addr);
            open_xrefs_at_cursor(state);
        }
        RowMenuAction::Hex(addr) => {
            navigate_to(state, addr);
            state.hex_addr_input = format!("0x{addr:x}");
            state.center_tab = CenterTab::Hex;
            state.main_open = true;
        }
        RowMenuAction::Decompile(addr) => {
            navigate_to(state, addr);
            decompile_shortcut(state);
        }
        RowMenuAction::ToggleBreakpoint(addr) => toggle_breakpoint_at(state, addr),
        RowMenuAction::ConditionalBreakpoint(addr) => {
            let outcome = {
                let mcp = mcp_arc(state);
                let mut guard = lock_mcp(&mcp);
                match guard.session.as_mut() {
                    Some(sess) => {
                        let mut ids = sess.breakpoints.ids_for_address(addr);
                        let mut error = None;
                        if ids.is_empty() {
                            match add_software_breakpoint(sess, addr) {
                                Ok(id) => ids.push(id),
                                Err(e) => error = Some(format!("breakpoint at 0x{addr:x} failed: {e}")),
                            }
                        }
                        match (ids.first().copied(), error) {
                            (Some(id), _) => {
                                let (cond, skip) = sess
                                    .breakpoints
                                    .find_by_id(id)
                                    .map(|bp| {
                                        (bp.condition.clone().unwrap_or_default(), bp.skip_count)
                                    })
                                    .unwrap_or_default();
                                Ok((id, cond, skip))
                            }
                            (None, Some(err)) => Err(err),
                            (None, None) => Err(String::from("breakpoint: no active debug session")),
                        }
                    }
                    None => Err(String::from("breakpoint: no active debug session")),
                }
            };
            match outcome {
                Ok((id, cond, skip)) => state.bp_condition_edit = Some((id, cond, skip)),
                Err(e) => push_log(state, e),
            }
        }
        RowMenuAction::ToggleBreakpointEnabled(addr) => {
            let messages = {
                let mcp = mcp_arc(state);
                let mut guard = lock_mcp(&mcp);
                match guard.session.as_mut() {
                    Some(sess) => {
                        let ids = sess.breakpoints.ids_for_address(addr);
                        if ids.is_empty() {
                            vec![format!("no breakpoint at 0x{addr:x}")]
                        } else {
                            let any_enabled = sess
                                .breakpoints
                                .list()
                                .iter()
                                .any(|bp| bp.address == addr && bp.enabled);
                            set_breakpoints_enabled(sess, &ids, !any_enabled)
                        }
                    }
                    None => vec![String::from("breakpoint: no active debug session")],
                }
            };
            for line in messages {
                push_log(state, line);
            }
        }
        RowMenuAction::HardwareBreakpoint(addr) => {
            let message = {
                let mcp = mcp_arc(state);
                let mut guard = lock_mcp(&mcp);
                match guard.session.as_mut() {
                    Some(sess) => match add_hardware_breakpoint(sess, addr, 0, 1) {
                        Ok(id) => format!("Breakpoint #{id} (hardware slot 0 size 1) set at 0x{addr:x}"),
                        Err(e) => format!("bph at 0x{addr:x} failed: {e}"),
                    },
                    None => String::from("breakpoint: no active debug session"),
                }
            };
            push_log(state, message);
        }
        RowMenuAction::MemoryBreakpoint(addr) => {
            let message = {
                let mcp = mcp_arc(state);
                let mut guard = lock_mcp(&mcp);
                match guard.session.as_mut() {
                    Some(sess) => match add_memory_breakpoint(sess, addr, 0x1000) {
                        Ok(id) => format!("Breakpoint #{id} (memory size 0x1000) set at 0x{addr:x}"),
                        Err(e) => format!("bpm at 0x{addr:x} failed: {e}"),
                    },
                    None => String::from("breakpoint: no active debug session"),
                }
            };
            push_log(state, message);
        }
        RowMenuAction::RemoveBreakpointsAt(addr) => {
            let messages = {
                let mcp = mcp_arc(state);
                let mut guard = lock_mcp(&mcp);
                match guard.session.as_mut() {
                    Some(sess) => {
                        let ids = sess.breakpoints.ids_for_address(addr);
                        if ids.is_empty() {
                            vec![format!("no breakpoint at 0x{addr:x}")]
                        } else {
                            remove_breakpoints(sess, &ids)
                        }
                    }
                    None => vec![String::from("breakpoint: no active debug session")],
                }
            };
            for line in messages {
                push_log(state, line);
            }
        }
        RowMenuAction::SetRip(addr) => {
            navigate_to(state, addr);
            let message = {
                let mcp = mcp_arc(state);
                let mut guard = lock_mcp(&mcp);
                match guard.session.as_mut() {
                    Some(sess) => match sess.set_rip(addr) {
                        Ok(()) => format!("RIP set to 0x{addr:x}"),
                        Err(e) => format!("setrip failed: {e}"),
                    },
                    None => String::from("setrip: no active debug session"),
                }
            };
            push_log(state, message);
        }
        RowMenuAction::RunToCursor(addr) => {
            navigate_to(state, addr);
            crate::app::run_control_action(state, "run to cursor", move |sess| {
                sess.run_to_cursor(addr)
            });
        }
        RowMenuAction::HexEdit(addr, hex) => state.hex_edit = Some((addr, hex)),
        RowMenuAction::GotoDisasm(addr) => {
            navigate_to(state, addr);
            state.center_tab = CenterTab::Disassembly;
            state.main_open = true;
        }
        RowMenuAction::AddWatch(addr) => {
            let expression = format!("[0x{addr:x}]");
            let message = {
                let mcp = mcp_arc(state);
                let mut guard = lock_mcp(&mcp);
                match guard.session.as_mut() {
                    Some(sess) => {
                        sess.watches.push(expression.clone());
                        format!("watch added: {expression}")
                    }
                    None => String::from("watch: no active debug session"),
                }
            };
            push_log(state, message);
        }
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct RowCopyContext {
    pub image_base: Option<u64>,
    pub sections: Vec<(u32, u32, u32, u32)>,
}

impl RowCopyContext {
    pub(crate) fn from_state(state: &GuiState) -> Self {
        let mcp = mcp_arc(state);
        let guard = lock_mcp(&mcp);
        match guard.pe.as_ref() {
            Some(pe) => Self {
                image_base: Some(pe.info.image_base),
                sections: pe
                    .sections
                    .iter()
                    .map(|s| {
                        (
                            s.virtual_address,
                            s.virtual_size.max(s.raw_size),
                            s.raw_address,
                            s.raw_size,
                        )
                    })
                    .collect(),
            },
            None => Self::default(),
        }
    }

    pub(crate) fn rva(&self, addr: Address) -> Option<u64> {
        let base = self.image_base?;
        addr.checked_sub(base)
    }

    pub(crate) fn file_offset(&self, addr: Address) -> Option<u64> {
        let rva = self.rva(addr)?;
        if rva > u32::MAX as u64 {
            return None;
        }
        let rva32 = rva as u32;
        for &(va, vsize, raw, raw_size) in &self.sections {
            if rva32 >= va && rva32 < va.saturating_add(vsize) {
                let delta = rva32 - va;
                if delta < raw_size {
                    return Some(raw as u64 + delta as u64);
                }
            }
        }
        None
    }
}

pub(crate) fn breakpoint_menu_items(
    ui: &mut egui::Ui,
    address: Address,
) -> Option<RowMenuAction> {
    let mut action = None;
    if ui.button("Toggle breakpoint (F2)").clicked() {
        action = Some(RowMenuAction::ToggleBreakpoint(address));
        ui.close_menu();
    }
    if ui.button("Conditional breakpoint...").clicked() {
        action = Some(RowMenuAction::ConditionalBreakpoint(address));
        ui.close_menu();
    }
    if ui.button("Disable / Enable breakpoint").clicked() {
        action = Some(RowMenuAction::ToggleBreakpointEnabled(address));
        ui.close_menu();
    }
    ui.separator();
    if ui.button("Hardware breakpoint (DR0)").clicked() {
        action = Some(RowMenuAction::HardwareBreakpoint(address));
        ui.close_menu();
    }
    if ui.button("Memory breakpoint (0x1000)").clicked() {
        action = Some(RowMenuAction::MemoryBreakpoint(address));
        ui.close_menu();
    }
    if ui.button("Remove all breakpoints here").clicked() {
        action = Some(RowMenuAction::RemoveBreakpointsAt(address));
        ui.close_menu();
    }
    action
}

pub(crate) fn disasm_row_context_menu(
    ui: &mut egui::Ui,
    line: &DisasmLine,
    shown_text: &str,
    copy: &RowCopyContext,
) -> Option<RowMenuAction> {
    let mut action = None;
    ui.menu_button("Copy", |ui| {
        if let Some(rva) = copy.rva(line.address) {
            if ui.button(format!("RVA (0x{rva:x})")).clicked() {
                ui.ctx().copy_text(format!("0x{rva:x}"));
                ui.close_menu();
            }
        }
        if let Some(offset) = copy.file_offset(line.address) {
            if ui.button(format!("File offset (0x{offset:x})")).clicked() {
                ui.ctx().copy_text(format!("0x{offset:x}"));
                ui.close_menu();
            }
        }
        if ui.button("VA").clicked() {
            ui.ctx().copy_text(format!("0x{:x}", line.address));
            ui.close_menu();
        }
        if ui.button("Address").clicked() {
            ui.ctx().copy_text(format!("0x{:x}", line.address));
            ui.close_menu();
        }
        if ui.button("Bytes").clicked() {
            ui.ctx().copy_text(format_copy_bytes(&line.hex));
            ui.close_menu();
        }
        if ui.button("Instruction").clicked() {
            ui.ctx().copy_text(shown_text.to_string());
            ui.close_menu();
        }
        if ui.button("Line").clicked() {
            ui.ctx().copy_text(format_copy_line(line));
            ui.close_menu();
        }
    });
    ui.separator();
    if ui.button("Assemble (Space)").clicked() {
        action = Some(RowMenuAction::Assemble(line.address));
        ui.close_menu();
    }
    if action.is_none() {
        action = address_actions_menu(ui, line.address);
    }
    if let Some(target) = line.target {
        if ui
            .button(format!("Go to target 0x{target:x}"))
            .clicked()
        {
            action = Some(RowMenuAction::Navigate(target));
            ui.close_menu();
        }
    }
    action
}

pub(crate) fn address_actions_menu(
    ui: &mut egui::Ui,
    address: Address,
) -> Option<RowMenuAction> {
    let mut action = None;
    if ui.button("Add / edit comment (;)").clicked() {
        action = Some(RowMenuAction::Comment(address));
        ui.close_menu();
    }
    if ui.button("Set / edit label (:)").clicked() {
        action = Some(RowMenuAction::Label(address));
        ui.close_menu();
    }
    if ui.button("Add / edit bookmark (Ctrl+D)").clicked() {
        action = Some(RowMenuAction::Bookmark(address));
        ui.close_menu();
    }
    ui.menu_button("Breakpoints", |ui| {
        if let Some(chosen) = breakpoint_menu_items(ui, address) {
            action = Some(chosen);
        }
    });
    if ui.button("Set RIP here").clicked() {
        action = Some(RowMenuAction::SetRip(address));
        ui.close_menu();
    }
    if ui.button("Run to here (F4)").clicked() {
        action = Some(RowMenuAction::RunToCursor(address));
        ui.close_menu();
    }
    if ui.button("Xrefs to this address (X)").clicked() {
        action = Some(RowMenuAction::Xrefs(address));
        ui.close_menu();
    }
    if ui.button("Decompile (F5)").clicked() {
        action = Some(RowMenuAction::Decompile(address));
        ui.close_menu();
    }
    if ui.button("Follow in Hex (H)").clicked() {
        action = Some(RowMenuAction::Hex(address));
        ui.close_menu();
    }
    if ui.button("Go to Disassembly").clicked() {
        action = Some(RowMenuAction::GotoDisasm(address));
        ui.close_menu();
    }
    action
}

pub(crate) fn hex_row_context_menu(
    ui: &mut egui::Ui,
    row_addr: Address,
    hex_compact: &str,
    ascii: &str,
) -> Option<RowMenuAction> {
    let mut action = None;
    let hex_bytes = format_copy_bytes(hex_compact);
    if ui.button("Copy address").clicked() {
        ui.ctx().copy_text(format!("0x{row_addr:x}"));
        ui.close_menu();
    }
    if ui.button("Copy hex bytes").clicked() {
        ui.ctx().copy_text(hex_bytes.clone());
        ui.close_menu();
    }
    if ui.button("Copy ASCII").clicked() {
        ui.ctx().copy_text(ascii.to_string());
        ui.close_menu();
    }
    ui.separator();
    if ui.button("Set RIP here").clicked() {
        action = Some(RowMenuAction::SetRip(row_addr));
        ui.close_menu();
    }
    if ui.button("Run to here (F4)").clicked() {
        action = Some(RowMenuAction::RunToCursor(row_addr));
        ui.close_menu();
    }
    if ui.button("Add to Watch").clicked() {
        action = Some(RowMenuAction::AddWatch(row_addr));
        ui.close_menu();
    }
    if ui.button("Add / edit bookmark").clicked() {
        action = Some(RowMenuAction::Bookmark(row_addr));
        ui.close_menu();
    }
    if ui.button("Edit bytes...").clicked() {
        action = Some(RowMenuAction::HexEdit(row_addr, hex_bytes));
        ui.close_menu();
    }
    ui.menu_button("Breakpoints", |ui| {
        if let Some(chosen) = breakpoint_menu_items(ui, row_addr) {
            action = Some(chosen);
        }
    });
    ui.separator();
    if ui.button("Go to Disassembly").clicked() {
        action = Some(RowMenuAction::GotoDisasm(row_addr));
        ui.close_menu();
    }
    action
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_line() -> DisasmLine {
        DisasmLine {
            address: 0x140001000,
            hex: String::from("4889e5"),
            text: String::from("mov rbp, rsp"),
            target: None,
            is_call: false,
            flow: InsnFlow::Next,
        }
    }

    #[test]
    fn copy_bytes_spaces_and_uppercases_hex() {
        assert_eq!(format_copy_bytes("4889e5"), "48 89 E5");
        assert_eq!(format_copy_bytes("48 89 e5"), "48 89 E5");
        assert_eq!(format_copy_bytes("4"), "");
    }

    #[test]
    fn format_byte_slice_spaces_lowercase_bytes() {
        assert_eq!(format_byte_slice(&[0x48, 0x89, 0xe5]), "48 89 e5");
        assert_eq!(format_byte_slice(&[]), "");
    }

    #[test]
    fn copy_line_contains_address_bytes_and_instruction() {
        let line = sample_line();
        assert_eq!(
            format_copy_line(&line),
            "0x0000000140001000  48 89 E5  mov rbp, rsp"
        );
    }

    #[test]
    fn row_copy_context_maps_rva_and_file_offset() {
        let ctx = RowCopyContext {
            image_base: Some(0x1_4000_0000),
            sections: vec![(0x1000, 0x200, 0x400, 0x200)],
        };
        assert_eq!(ctx.rva(0x1_4000_1010), Some(0x1010));
        assert_eq!(ctx.file_offset(0x1_4000_1010), Some(0x410));
        assert_eq!(ctx.file_offset(0x1_4000_3000), None);
        assert_eq!(RowCopyContext::default().rva(0x1000), None);
    }
}
