use super::*;

pub(crate) fn open_assemble_dialog(state: &mut GuiState) {
    let addr = state.cursor_addr;
    if addr == 0 {
        return;
    }
    let line = state.disasm_lines.iter().find(|line| line.address == addr);
    let input = line.map(|line| line.text.clone()).unwrap_or_default();
    let original_len = line.map(|line| line.hex.len() / 2).unwrap_or(0);
    state.assemble_dialog = Some(AssembleDialog {
        address: addr,
        input,
        keep_size: false,
        fill_nops: false,
        original_len,
    });
}

pub(crate) fn open_comment_editor_at_cursor(state: &mut GuiState) {
    let addr = state.cursor_addr;
    if addr == 0 {
        return;
    }
    let current = state
        .asm_comments
        .get(&addr)
        .cloned()
        .unwrap_or_default();
    state.comment_edit = Some((addr, current));
}

pub(crate) fn render_comment_dialog(ctx: &egui::Context, state: &mut GuiState) {
    let Some((addr, mut text)) = state.comment_edit.clone() else {
        return;
    };
    let mut open = true;
    let mut save = false;
    let mut cancel = false;
    let mut remove = false;
    egui::Window::new(format!("Comment at 0x{addr:x}"))
        .collapsible(false)
        .resizable(false)
        .open(&mut open)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label("Comment:");
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut text)
                        .desired_width(380.0)
                        .hint_text("note for this instruction..."),
                );
                if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    save = true;
                }
            });
            ui.horizontal(|ui| {
                if ui.button("Save").clicked() {
                    save = true;
                }
                if ui.button("Remove").clicked() {
                    remove = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
            ui.label(
                egui::RichText::new("Shortcut: ; on the selected instruction")
                    .weak()
                    .small(),
            );
        });
    if save {
        if text.trim().is_empty() {
            state.asm_comments.remove(&addr);
        } else {
            state
                .asm_comments
                .insert(addr, text.trim().to_string());
        }
        state.comment_edit = None;
    } else if remove {
        state.asm_comments.remove(&addr);
        state.comment_edit = None;
    } else if cancel || !open {
        state.comment_edit = None;
    } else {
        state.comment_edit = Some((addr, text));
    }
}

fn current_arch(state: &GuiState) -> rdbg_core::Arch {
    active_source(state)
        .map(|(_, arch, _)| arch)
        .unwrap_or(rdbg_core::Arch::X64)
}

pub(crate) fn render_assemble_dialog(ctx: &egui::Context, state: &mut GuiState) {
    let Some(mut dialog) = state.assemble_dialog.clone() else {
        return;
    };
    let mut open = true;
    let mut confirm = false;
    let mut cancel = false;
    let arch = current_arch(state);
    let mut encoded: Option<rdbg_core::Result<Vec<u8>>> = None;
    egui::Window::new(format!("Assemble at 0x{:016x}", dialog.address))
        .collapsible(false)
        .resizable(false)
        .open(&mut open)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            let resp = ui.add(
                egui::TextEdit::singleline(&mut dialog.input)
                    .desired_width(420.0)
                    .hint_text("mov r8d, 0x11620"),
            );
            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                confirm = true;
            }
            ui.horizontal(|ui| {
                ui.checkbox(&mut dialog.keep_size, "Keep size");
                ui.checkbox(&mut dialog.fill_nops, "Fill with NOPs")
                    .on_hover_text("Pads leftover bytes with 0x90 when the replacement is shorter");
                if ui
                    .button("NOP out")
                    .on_hover_text("Replace the whole instruction with NOPs")
                    .clicked()
                {
                    dialog.input = String::from("nop");
                    dialog.keep_size = true;
                    dialog.fill_nops = true;
                }
            });
            let result = assemble_instruction_keep_size(
                arch,
                dialog.address,
                &dialog.input,
                dialog.original_len,
                dialog.keep_size,
                dialog.fill_nops,
            );
            let raw_len = assemble_instruction_keep_size(
                arch,
                dialog.address,
                &dialog.input,
                0,
                false,
                false,
            )
            .ok()
            .map(|raw| raw.len());
            match &result {
                Ok(bytes) => {
                    ui.colored_label(
                        egui::Color32::from_rgb(130, 225, 150),
                        "Instruction encoded successfully!",
                    );
                    let hex: String = bytes.iter().map(|b| format!("{b:02X}")).collect();
                    ui.label(format!("Bytes ({}): {hex}", bytes.len()));
                    if let Some(raw_len) = raw_len {
                        if dialog.original_len > 0 && raw_len < dialog.original_len {
                            if dialog.keep_size || dialog.fill_nops {
                                ui.label(format!(
                                    "Padded with {} NOP(s) to {} bytes",
                                    dialog.original_len - raw_len,
                                    dialog.original_len
                                ));
                            } else {
                                ui.label(format!(
                                    "{} bytes encoded, original is {} bytes",
                                    raw_len, dialog.original_len
                                ));
                            }
                        } else if dialog.original_len > 0 && raw_len == dialog.original_len {
                            ui.label(format!(
                                "Same size ({} bytes): no NOP padding needed",
                                raw_len
                            ));
                        } else if dialog.original_len > 0 && raw_len > dialog.original_len {
                            ui.label(format!(
                                "Longer than original ({} > {} bytes)",
                                raw_len, dialog.original_len
                            ));
                        }
                    }
                    if dialog.keep_size && dialog.original_len > 0 {
                        ui.label(format!("Size kept: {} bytes", dialog.original_len));
                    }
                }
                Err(e) => {
                    ui.colored_label(
                        egui::Color32::from_rgb(235, 120, 120),
                        format!("Encode error: {e}"),
                    );
                }
            }
            ui.horizontal(|ui| {
                if ui.button("OK").clicked() {
                    confirm = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
            encoded = Some(result);
        });
    if confirm {
        let Some(encoded) = encoded else {
            state.assemble_dialog = Some(dialog);
            return;
        };
        match &encoded {
            Ok(bytes) => {
                let target = translate_address(state, dialog.address);
                let result = {
                    let mcp = mcp_arc(state);
                    let mut guard = lock_mcp(&mcp);
                    guard
                        .session
                        .as_mut()
                        .map(|sess| sess.write_memory_patch(target, bytes))
                };
                match result {
                    Some(Ok(n)) => {
                        push_log(state, format!("assembled {n} bytes at 0x{target:x}"));
                        invalidate_disasm_cache(state);
                        state.cursor_addr = target;
                        state.cursor_input = format!("0x{target:x}");
                        state.scroll_to_cursor = true;
                        state.assemble_dialog = None;
                        return;
                    }
                    Some(Err(e)) => push_log(state, format!("assemble failed: {e}")),
                    None => push_log(
                        state,
                        "assemble: runtime only (no active debug session)".into(),
                    ),
                }
            }
            Err(e) => push_log(state, format!("assemble failed: {e}")),
        }
        state.assemble_dialog = Some(dialog);
    } else if cancel || !open {
        state.assemble_dialog = None;
    } else {
        state.assemble_dialog = Some(dialog);
    }
}
