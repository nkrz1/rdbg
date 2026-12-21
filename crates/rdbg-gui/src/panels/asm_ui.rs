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

pub(crate) fn load_annotations(state: &mut GuiState) {
    let loaded = rdbg_core::TargetAnnotations::load(&state.target_path);
    state.asm_comments = loaded.comments.into_iter().collect();
    state.asm_labels = loaded.labels.into_iter().collect();
}

pub(crate) fn persist_annotations(state: &mut GuiState) {
    let saved = rdbg_core::TargetAnnotations {
        comments: state.asm_comments.clone().into_iter().collect(),
        labels: state.asm_labels.clone().into_iter().collect(),
    };
    if let Err(e) = saved.save(&state.target_path) {
        push_log(state, format!("[annotations] save error: {e}"));
    }
}

pub(crate) fn run_annotation_command(state: &mut GuiState, head: &str, rest: &str) {
    let kind = if matches!(head, "label" | "labels") {
        rdbg_core::AnnotationKind::Label
    } else {
        rdbg_core::AnnotationKind::Comment
    };
    let noun = kind.noun();
    let rest = rest.trim();
    if rest.is_empty() {
        let list = rdbg_core::TargetAnnotations {
            comments: state.asm_comments.clone().into_iter().collect(),
            labels: state.asm_labels.clone().into_iter().collect(),
        }
        .list_lines();
        if list.is_empty() {
            push_log(state, format!("(no annotations)"));
            return;
        }
        for line in list {
            push_log(state, line);
        }
        return;
    }
    let (addr_token, text) = match rest.split_once(char::is_whitespace) {
        Some((a, t)) => (a, t.trim()),
        None => (rest, ""),
    };
    let addr = if addr_token.eq_ignore_ascii_case("cursor") {
        state.cursor_addr
    } else {
        match parse_hex(addr_token) {
            Some(addr) => addr,
            None => {
                push_log(state, format!("usage: {noun} [<addr> [<text>]]"));
                return;
            }
        }
    };
    if addr == 0 {
        push_log(state, format!("usage: {noun} <addr> <text>"));
        return;
    }
    let target_map = if matches!(kind, rdbg_core::AnnotationKind::Label) {
        &mut state.asm_labels
    } else {
        &mut state.asm_comments
    };
    if text.is_empty() {
        target_map.remove(&addr);
        push_log(state, format!("removed {noun} at 0x{addr:x}"));
    } else {
        target_map.insert(addr, text.to_string());
        push_log(state, format!("set {noun} at 0x{addr:x}: {text}"));
    }
    persist_annotations(state);
}

pub(crate) fn open_label_editor_at_cursor(state: &mut GuiState) {
    let addr = state.cursor_addr;
    if addr == 0 {
        return;
    }
    let current = state
        .asm_labels
        .get(&addr)
        .cloned()
        .unwrap_or_default();
    state.label_edit = Some((addr, current));
}

pub(crate) fn open_bookmark_editor_at_cursor(state: &mut GuiState) {
    let addr = state.cursor_addr;
    if addr == 0 {
        return;
    }
    apply_row_action(state, RowMenuAction::Bookmark(addr));
}

pub(crate) fn run_bookmark_command(state: &mut GuiState, _head: &str, rest: &str) {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let first = tokens.first().copied().unwrap_or("list");
    let (action, addr, text, color) = match first.to_ascii_lowercase().as_str() {
        "list" => ("list", None, String::new(), None),
        "clear" => ("clear", None, String::new(), None),
        "remove" | "delete" => {
            let addr = tokens
                .get(1)
                .and_then(|token| {
                    if token.eq_ignore_ascii_case("cursor") {
                        Some(state.cursor_addr)
                    } else {
                        parse_hex(token)
                    }
                });
            match addr {
                Some(addr) if addr != 0 => ("remove", Some(addr), String::new(), None),
                _ => {
                    push_log(state, "usage: bookmark remove <addr>".into());
                    return;
                }
            }
        }
        _ => {
            let addr = if first.eq_ignore_ascii_case("cursor") {
                state.cursor_addr
            } else {
                parse_hex(first).unwrap_or(0)
            };
            if addr == 0 {
                push_log(state, "usage: bookmark [list | <addr> [color] [text] | remove <addr> | clear]".into());
                return;
            }
            let next = tokens.get(1).copied();
            let (color, text_start) = match next {
                Some(token) if rdbg_core::normalize_bookmark_color(token).is_some() => {
                    (Some(token), 2usize)
                }
                Some(_) => (None, 1usize),
                None => (None, 1usize),
            };
            let text = tokens
                .get(text_start..)
                .map(|parts| parts.join(" "))
                .unwrap_or_default();
            ("set", Some(addr), text, color)
        }
    };
    let outcome = {
        let mcp = mcp_arc(state);
        let mut guard = lock_mcp(&mcp);
        guard.sync_bookmarks();
        let result = rdbg_core::bookmark_action(
            &mut guard.bookmarks,
            Some(action),
            addr,
            &text,
            color,
        );
        let lines = match result {
            Ok(lines) => lines,
            Err(e) => vec![format!("bookmark: {e}")],
        };
        if action != "list" {
            if let Err(e) = guard.save_bookmarks() {
                push_log(state, format!("bookmark: {e}"));
            }
        }
        lines
    };
    for line in outcome {
        push_log(state, line);
    }
}

pub(crate) fn render_bookmark_dialog(ctx: &egui::Context, state: &mut GuiState) {
    let Some((addr, mut text, mut color)) = state.bookmark_edit.clone() else {
        return;
    };
    let mut open = true;
    let mut save = false;
    let mut cancel = false;
    let mut remove = false;
    egui::Window::new(format!("Bookmark at 0x{addr:x}"))
        .collapsible(false)
        .resizable(false)
        .open(&mut open)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label("Text:");
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut text)
                        .desired_width(320.0)
                        .hint_text("note for this address..."),
                );
                if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    save = true;
                }
            });
            ui.horizontal(|ui| {
                ui.label("Color:");
                let current = rdbg_core::normalize_bookmark_color(&color).unwrap_or("yellow");
                egui::ComboBox::from_id_salt("bookmark_color_combo")
                    .selected_text(current)
                    .show_ui(ui, |ui| {
                        for name in rdbg_core::BOOKMARK_COLORS {
                            ui.selectable_value(&mut color, (*name).to_string(), *name);
                        }
                    });
                ui.label(
                    egui::RichText::new("★")
                        .monospace()
                        .color(bookmark_color(&color)),
                );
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
                egui::RichText::new("Shortcut: Ctrl+D on the selected instruction")
                    .weak()
                    .small(),
            );
        });
    if save {
        let outcome = {
            let mcp = mcp_arc(state);
            let mut guard = lock_mcp(&mcp);
            guard.sync_bookmarks();
            let result = rdbg_core::bookmark_action(
                &mut guard.bookmarks,
                Some("set"),
                Some(addr),
                &text,
                Some(&color),
            );
            match result {
                Ok(lines) => {
                    if let Err(e) = guard.save_bookmarks() {
                        push_log(state, format!("bookmark: {e}"));
                    }
                    lines
                }
                Err(e) => vec![format!("bookmark: {e}")],
            }
        };
        for line in outcome {
            push_log(state, line);
        }
        state.bookmark_edit = None;
    } else if remove {
        let outcome = {
            let mcp = mcp_arc(state);
            let mut guard = lock_mcp(&mcp);
            guard.sync_bookmarks();
            let result = rdbg_core::bookmark_action(
                &mut guard.bookmarks,
                Some("remove"),
                Some(addr),
                "",
                None,
            );
            match result {
                Ok(lines) => {
                    if let Err(e) = guard.save_bookmarks() {
                        push_log(state, format!("bookmark: {e}"));
                    }
                    lines
                }
                Err(e) => vec![format!("bookmark: {e}")],
            }
        };
        for line in outcome {
            push_log(state, line);
        }
        state.bookmark_edit = None;
    } else if cancel || !open {
        state.bookmark_edit = None;
    } else {
        state.bookmark_edit = Some((addr, text, color));
    }
}

pub(crate) fn render_label_dialog(ctx: &egui::Context, state: &mut GuiState) {
    let Some((addr, mut text)) = state.label_edit.clone() else {
        return;
    };
    let mut open = true;
    let mut save = false;
    let mut cancel = false;
    let mut remove = false;
    egui::Window::new(format!("Label at 0x{addr:x}"))
        .collapsible(false)
        .resizable(false)
        .open(&mut open)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label("Label:");
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut text)
                        .desired_width(380.0)
                        .hint_text("name for this address..."),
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
                egui::RichText::new("Shortcut: : on the selected instruction")
                    .weak()
                    .small(),
            );
        });
    if save {
        if text.trim().is_empty() {
            state.asm_labels.remove(&addr);
        } else {
            state.asm_labels.insert(addr, text.trim().to_string());
        }
        state.label_edit = None;
        persist_annotations(state);
    } else if remove {
        state.asm_labels.remove(&addr);
        state.label_edit = None;
        persist_annotations(state);
    } else if cancel || !open {
        state.label_edit = None;
    } else {
        state.label_edit = Some((addr, text));
    }
}

pub(crate) fn open_goto_dialog(state: &mut GuiState) {
    state.goto_open = true;
    state.goto_focus = true;
    state.goto_input = if state.cursor_addr != 0 {
        format!("0x{:x}", state.cursor_addr)
    } else {
        String::new()
    };
}

pub(crate) fn render_hex_edit_dialog(ctx: &egui::Context, state: &mut GuiState) {
    let Some((addr, mut text)) = state.hex_edit.clone() else {
        return;
    };
    let mut open = true;
    let mut save = false;
    let mut cancel = false;
    egui::Window::new(format!("Edit bytes at 0x{addr:x}"))
        .collapsible(false)
        .resizable(false)
        .open(&mut open)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            let resp = ui.add(
                egui::TextEdit::singleline(&mut text)
                    .desired_width(380.0)
                    .font(egui::TextStyle::Monospace)
                    .hint_text("hex bytes, e.g. 90 90"),
            );
            ui.label(
                egui::RichText::new("Writes a live patch at this address. Ctrl+Z reverts it.")
                    .weak()
                    .small(),
            );
            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                save = true;
            }
            if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                cancel = true;
            }
            ui.horizontal(|ui| {
                if ui.button("Apply").clicked() {
                    save = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
        });
    if save {
        let Some(bytes) = decode_hex_bytes(&text) else {
            push_log(state, format!("edit 0x{addr:x} failed: invalid hex bytes"));
            state.hex_edit = Some((addr, text));
            return;
        };
        let result = {
            let mcp = mcp_arc(state);
            let mut guard = lock_mcp(&mcp);
            match guard.session.as_mut() {
                Some(sess) => sess.write_memory_patch(addr, &bytes),
                None => {
                    push_log(state, String::from("edit bytes: runtime only (no active debug session)"));
                    return;
                }
            }
        };
        match result {
            Ok(n) => {
                push_log(state, format!("edited {n} bytes at 0x{addr:x}"));
                notify_state(
                    state,
                    format!("Patch applied: {n} bytes at 0x{addr:x}"),
                    "success",
                );
                invalidate_disasm_cache(state);
                state.hex_edit = None;
            }
            Err(e) => {
                push_log(state, format!("edit 0x{addr:x} failed: {e}"));
                notify_state(state, format!("Patch failed at 0x{addr:x}"), "error");
            }
        }
    } else if cancel || !open {
        state.hex_edit = None;
    } else {
        state.hex_edit = Some((addr, text));
    }
}

pub(crate) fn render_bp_condition_dialog(ctx: &egui::Context, state: &mut GuiState) {
    let Some((id, mut text, skip)) = state.bp_condition_edit.clone() else {
        return;
    };
    let mut skip_text = skip.to_string();
    let mut open = true;
    let mut save = false;
    let mut cancel = false;
    egui::Window::new(format!("Breakpoint #{id} condition"))
        .collapsible(false)
        .resizable(false)
        .open(&mut open)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label("Condition:");
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut text)
                        .desired_width(360.0)
                        .font(egui::TextStyle::Monospace)
                        .hint_text("rax == 1 && hit >= 2 (empty removes the condition)"),
                );
                if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    save = true;
                }
            });
            ui.horizontal(|ui| {
                ui.label("Ignore first hits:");
                ui.add(
                    egui::TextEdit::singleline(&mut skip_text)
                        .desired_width(80.0)
                        .font(egui::TextStyle::Monospace)
                        .hint_text("0"),
                );
                ui.label(
                    egui::RichText::new("breakpoint stops only after N ignored hits")
                        .weak()
                        .small(),
                );
            });
            ui.horizontal(|ui| {
                if ui.button("Save").clicked() {
                    save = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
        });
    if save {
        let skip_value = if skip_text.trim().is_empty() {
            Some(0u32)
        } else {
            skip_text.trim().parse::<u32>().ok()
        };
        let Some(skip_value) = skip_value else {
            push_log(state, format!("breakpoint #{id}: invalid ignore count '{skip_text}'"));
            state.bp_condition_edit = Some((id, text, skip));
            return;
        };
        let condition = if text.trim().is_empty() {
            None
        } else {
            Some(text.trim().to_string())
        };
        let result = {
            let mcp = mcp_arc(state);
            let mut guard = lock_mcp(&mcp);
            match guard.session.as_mut() {
                Some(sess) => sess
                    .set_breakpoint_condition(id, condition.clone())
                    .and_then(|()| sess.set_breakpoint_skip(id, skip_value)),
                None => Err(rdbg_core::RdbgError::InvalidAddress(id as u64)),
            }
        };
        match result {
            Ok(()) => {
                let mut message = match &condition {
                    Some(cond) => format!("breakpoint #{id} condition: {cond}"),
                    None => format!("breakpoint #{id} condition cleared"),
                };
                if skip_value > 0 {
                    message.push_str(&format!(", ignores first {skip_value} hits"));
                }
                push_log(state, message.clone());
                notify_state(state, message, "success");
            }
            Err(e) => {
                push_log(state, format!("breakpoint #{id} condition failed: {e}"));
                notify_state(state, format!("breakpoint #{id} update failed"), "error");
            }
        }
        state.bp_condition_edit = None;
    } else if cancel || !open {
        state.bp_condition_edit = None;
    } else {
        state.bp_condition_edit = Some((id, text, skip));
    }
}

pub(crate) fn render_goto_dialog(ctx: &egui::Context, state: &mut GuiState) {
    if !state.goto_open {
        return;
    }
    let mut open = true;
    let mut go = false;
    let mut cancel = false;
    let mut text = state.goto_input.clone();
    egui::Window::new("Go to address")
        .collapsible(false)
        .resizable(false)
        .open(&mut open)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            let resp = ui.add(
                egui::TextEdit::singleline(&mut text)
                    .desired_width(360.0)
                    .font(egui::TextStyle::Monospace)
                    .hint_text("0x140001000 or expression (rip, [rsp+8])"),
            );
            if state.goto_focus {
                resp.request_focus();
                state.goto_focus = false;
            }
            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                go = true;
            }
            if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                cancel = true;
            }
            ui.horizontal(|ui| {
                if ui.button("Go").clicked() {
                    go = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
            ui.label(
                egui::RichText::new("Shortcut: Ctrl+G")
                    .weak()
                    .small(),
            );
        });
    state.goto_input = text;
    if go {
        let expr = state.goto_input.trim().to_string();
        let evaluated = {
            let mcp = mcp_arc(state);
            let guard = lock_mcp(&mcp);
            match &guard.session {
                Some(sess) => sess.eval(&expr).ok(),
                None => parse_hex(&expr),
            }
        };
        match evaluated {
            Some(value) => {
                let addr = translate_address(state, value);
                navigate_to(state, addr);
                state.center_tab = CenterTab::Disassembly;
                state.main_open = true;
                state.goto_open = false;
                state.goto_focus = false;
                push_log(state, format!("goto 0x{addr:x}"));
            }
            None => push_log(state, format!("goto failed: invalid address '{expr}'")),
        }
    } else if cancel || !open {
        state.goto_open = false;
        state.goto_focus = false;
    }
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
        persist_annotations(state);
    } else if remove {
        state.asm_comments.remove(&addr);
        state.comment_edit = None;
        persist_annotations(state);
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
            let raw = assemble_instruction_keep_size(
                arch,
                dialog.address,
                &dialog.input,
                0,
                false,
                false,
            )
            .ok();
            let raw_len = raw.as_ref().map(|bytes| bytes.len());
            match &result {
                Ok(bytes) => {
                    ui.colored_label(
                        egui::Color32::from_rgb(130, 225, 150),
                        "Instruction encoded successfully!",
                    );
                    let hex: String = bytes.iter().map(|b| format!("{b:02X}")).collect();
                    ui.label(format!("Bytes ({}): {hex}", bytes.len()));
                    if let Some(raw_bytes) = &raw {
                        let preview =
                            describe_encoded_instruction(arch, dialog.address, raw_bytes);
                        if !preview.is_empty() {
                            ui.label(format!("Decoded: {preview}"));
                        }
                    }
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
                        notify_state(
                            state,
                            format!("Patch applied: {n} bytes at 0x{target:x}"),
                            "success",
                        );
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
