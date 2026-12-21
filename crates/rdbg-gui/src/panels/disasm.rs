use super::*;

pub(crate) fn build_disasm_lines(state: &mut GuiState) {
    let live_rip = current_live_rip(state);
    let Some((src, arch, default_addr)) = active_source(state) else {
        state.disasm_lines.clear();
        state.disasm_key.clear();
        return;
    };
    let anchor = if state.cursor_addr != 0 {
        state.cursor_addr
    } else {
        live_rip.unwrap_or(default_addr)
    };
    let (session_modules, pe_info): (
        Option<Vec<rdbg_core::ModuleInfo>>,
        Option<(u64, String, Vec<(u64, u64, u64, bool)>)>,
    ) = {
        let mcp = mcp_arc(state);
        let guard = lock_mcp(&mcp);
        let modules = guard.session.as_ref().map(|sess| sess.modules.clone());
        let pe = guard.pe.as_ref().map(|pe| {
            let name = guard
                .pe_path
                .as_deref()
                .and_then(|p| p.rsplit(['\\', '/']).next())
                .unwrap_or("")
                .to_ascii_lowercase();
            let sections = pe
                .sections
                .iter()
                .map(|s| {
                    (
                        s.virtual_address as u64,
                        s.virtual_size.max(s.raw_size) as u64,
                        s.raw_size as u64,
                        s.protection.execute,
                    )
                })
                .collect();
            (pe.info.image_base, name, sections)
        });
        (modules, pe)
    };
    let mut range: Option<(Address, u64)> = None;
    if let Some(modules) = &session_modules {
        if let Some(module) = modules
            .iter()
            .find(|m| anchor >= m.base && anchor < m.base.saturating_add(m.size))
        {
            range = mapped_exec_section(src.as_ref(), module.base, module.size, anchor);
        }
    } else if let Some((base, _, sections)) = &pe_info {
        if let Some((va, _, raw, true)) = sections
            .iter()
            .find(|(va, vs, _raw, exec)| {
                *exec && anchor >= base + *va && anchor < base + *va + *vs
            })
            .copied()
        {
            if raw > 0 {
                range = Some((base + va, raw.min(4_000_000)));
            }
        }
    }
    let (start, len) = range.unwrap_or((anchor, 0x1000));
    let section_key = format!("{}|{start:x}|{len:x}|{arch:?}", source_key(state));
    let fallback_key = format!("{section_key}|fb:{anchor:x}");
    let anchor_present = state.disasm_lines.iter().any(|line| line.address == anchor);
    if state.disasm_key == fallback_key || (anchor_present && state.disasm_key == section_key) {
        return;
    }
    if state.disasm_key != section_key {
        let started = std::time::Instant::now();
        let insns = disassemble_from(src.as_ref(), arch, start, len as usize, 600_000)
            .unwrap_or_default();
        state.disasm_lines = map_disasm_lines(insns);
        let elapsed = started.elapsed().as_secs_f64() * 1000.0;
        push_log(
            state,
            format!(
                "{} instructions disassembled in {:.3} ms",
                state.disasm_lines.len(),
                elapsed
            ),
        );
        state.disasm_key = section_key;
        if state.disasm_lines.iter().any(|line| line.address == anchor) {
            state.scroll_to_cursor = true;
            return;
        }
    }
    let started = std::time::Instant::now();
    let insns = disassemble_around(
        src.as_ref(),
        arch,
        start,
        len,
        anchor,
        0x4000,
        0x400000,
        1_200,
        200_000,
    )
    .unwrap_or_default();
    state.disasm_lines = map_disasm_lines(insns);
    let elapsed = started.elapsed().as_secs_f64() * 1000.0;
    push_log(
        state,
        format!(
            "{} instructions disassembled around 0x{:x} in {:.3} ms",
            state.disasm_lines.len(),
            anchor,
            elapsed
        ),
    );
    state.disasm_key = fallback_key;
    state.scroll_to_cursor = true;
}

pub(crate) fn map_disasm_lines(insns: Vec<DecodedInstruction>) -> Vec<DisasmLine> {
    insns
        .into_iter()
        .map(|insn| {
            let hex: String = insn.bytes.iter().map(|b| format!("{b:02x}")).collect();
            let is_call = matches!(insn.flow, InsnFlow::Call | InsnFlow::IndirectCall);
            DisasmLine {
                address: insn.address,
                hex,
                text: insn.text,
                target: insn.branch_target,
                is_call,
                flow: insn.flow,
            }
        })
        .collect()
}

pub(crate) fn sync_live_rip(state: &mut GuiState) -> Option<Address> {
    let live_rip = current_live_rip(state);
    if let Some(rip) = live_rip {
        if rip != state.last_live_rip {
            state.last_live_rip = rip;
            if state.cursor_addr != rip {
                state.cursor_addr = rip;
                state.cursor_input = format!("0x{rip:x}");
                state.scroll_to_cursor = true;
            }
        }
    } else if state.last_live_rip != 0 {
        reset_view_after_live_session(state);
    }
    live_rip
}

pub(crate) fn render_disasm_toolbar(ui: &mut egui::Ui, state: &mut GuiState, live_rip: Option<Address>) {
    ui.horizontal(|ui| {
        if ui
            .add_enabled(!state.nav_back.is_empty(), egui::Button::new("Back"))
            .clicked()
        {
            if let Some(prev) = state.nav_back.pop() {
                let cur = state.cursor_addr;
                if cur != 0 {
                    state.nav_forward.push(cur);
                }
                state.cursor_addr = prev;
                state.cursor_input = format!("0x{prev:x}");
                state.scroll_to_cursor = true;
            }
        }
        if ui
            .add_enabled(!state.nav_forward.is_empty(), egui::Button::new("Forward"))
            .clicked()
        {
            if let Some(next) = state.nav_forward.pop() {
                let cur = state.cursor_addr;
                if cur != 0 {
                    state.nav_back.push(cur);
                }
                state.cursor_addr = next;
                state.cursor_input = format!("0x{next:x}");
                state.scroll_to_cursor = true;
            }
        }
        let go = ui.add(
            egui::TextEdit::singleline(&mut state.cursor_input)
                .hint_text("0x140001000")
                .desired_width(170.0),
        );
        let enter = go.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        if ui.button("Go").clicked() || enter {
            if let Some(a) = parse_hex(&state.cursor_input) {
                navigate_to(state, a);
            }
        }
        if ui.button("BP @ Cursor").clicked() && state.cursor_addr != 0 {
            let mcp = mcp_arc(state);
            let mut guard = lock_mcp(&mcp);
            if let Some(sess) = guard.session.as_mut() {
                let _ = add_software_breakpoint(sess, state.cursor_addr);
            }
        }
        if let Some(rip) = live_rip {
            ui.label(
                egui::RichText::new(format!("RIP 0x{rip:x}"))
                    .monospace()
                    .strong()
                    .color(egui::Color32::from_rgb(130, 225, 150)),
            );
        } else {
            ui.label(
                egui::RichText::new(format!("{} instructions", state.disasm_lines.len()))
                    .weak()
                    .small(),
            );
        }
    });
}

pub(crate) fn render_disasm_tab(ui: &mut egui::Ui, state: &mut GuiState) {
    let live_rip = sync_live_rip(state);
    render_disasm_toolbar(ui, state, live_rip);
    build_disasm_lines(state);
    let row_h = 20.0;
    let total = state.disasm_lines.len();
    let cursor_addr = state.cursor_addr;
    let scroll_target = if state.scroll_to_cursor {
        state
            .disasm_lines
            .iter()
            .position(|line| line.address == cursor_addr)
            .map(|idx| idx as f32 * row_h)
    } else {
        None
    };
    if state.scroll_to_cursor {
        state.scroll_to_cursor = false;
    }
    let mut nav: Option<Address> = None;
    let mut row_action: Option<RowMenuAction> = None;
    let comments = state.asm_comments.clone();
    let labels = state.asm_labels.clone();
    let copy_ctx = RowCopyContext::from_state(state);
    let bp_addrs = breakpoint_addresses(state);
    let bookmarks = bookmark_marks(state);
    egui::ScrollArea::both()
        .id_salt("disasm_main")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let origin = ui.cursor().min;
            if let Some(y) = scroll_target {
                let rect = egui::Rect::from_min_size(
                    egui::pos2(origin.x, origin.y + y),
                    egui::vec2(1.0, row_h),
                );
                ui.scroll_to_rect(rect, Some(egui::Align::Center));
            }
            let view_h = ui.clip_rect().height().max(row_h);
            let view_top = (ui.clip_rect().top() - origin.y).max(0.0);
            let first = ((view_top / row_h).floor() as usize)
                .saturating_sub(3)
                .min(total);
            let visible = ((view_h / row_h).ceil() as usize).saturating_add(8);
            let last = first.saturating_add(visible).min(total);
            if first > 0 {
                ui.add_space(first as f32 * row_h);
            }
            let lines = &state.disasm_lines;
            let settings_ref = &state.settings;
            for line in &lines[first..last] {
                let is_rip = live_rip == Some(line.address);
                let is_cursor = cursor_addr == line.address;
                let fill = if is_cursor {
                    Some(egui::Color32::from_rgb(32, 72, 122))
                } else if is_rip {
                    Some(egui::Color32::from_rgb(30, 46, 38))
                } else {
                    None
                };
                ui.allocate_ui_with_layout(
                    egui::vec2(ui.available_width().max(900.0), row_h),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        let mut frame = egui::Frame::none();
                        if let Some(color) = fill {
                            frame = frame.fill(color);
                        }
                        let text = settings::format_disasm_text(&line.text, settings_ref);
                        frame.show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.set_min_height(row_h - 2.0);
                            let row_resp = ui.interact(
                                ui.max_rect(),
                                ui.id().with(("disasm_row_ctx", line.address)),
                                egui::Sense::click(),
                            );
                            if row_resp.clicked() {
                                nav = Some(line.address);
                            }
                            row_resp.context_menu(|ui| {
                                if let Some(action) =
                                    disasm_row_context_menu(ui, line, &text, &copy_ctx)
                                {
                                    row_action = Some(action);
                                }
                            });
                            ui.horizontal(|ui| {
                                let (sel_rect, _) = ui.allocate_exact_size(
                                    egui::vec2(3.0, row_h - 4.0),
                                    egui::Sense::hover(),
                                );
                                if is_cursor {
                                    ui.painter().rect_filled(sel_rect, 0.0, theme::blue());
                                } else if let Some((color, _)) = bookmarks.get(&line.address) {
                                    ui.painter().rect_filled(sel_rect, 0.0, *color);
                                }
                                ui.allocate_ui_with_layout(
                                    egui::vec2(62.0, 18.0),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        if bp_addrs.contains(&line.address) {
                                            ui.label(
                                                egui::RichText::new("●")
                                                    .monospace()
                                                    .color(theme::red()),
                                            );
                                        }
                                        if is_rip {
                                            ui.label(
                                                egui::RichText::new("RIP →")
                                                    .monospace()
                                                    .strong()
                                                    .color(egui::Color32::from_rgb(130, 225, 150)),
                                            );
                                        }
                                    },
                                );
                                let addr_color = if is_rip {
                                    egui::Color32::from_rgb(130, 225, 150)
                                } else {
                                    theme::orange()
                                };
                                if settings_ref.disassembler.show_address {
                                    let addr_resp = ui.add(
                                        egui::Label::new(
                                            egui::RichText::new(format!("0x{:016x}", line.address))
                                                .monospace()
                                                .color(addr_color),
                                        )
                                        .sense(egui::Sense::click()),
                                    );
                                    if addr_resp.clicked() {
                                        nav = Some(line.address);
                                    }
                                    addr_resp.context_menu(|ui| {
                                        if let Some(action) =
                                            disasm_row_context_menu(ui, line, &text, &copy_ctx)
                                        {
                                            row_action = Some(action);
                                        }
                                    });
                                }
                                if let Some(user_label) = labels.get(&line.address) {
                                    ui.label(
                                        egui::RichText::new(format!("{user_label}:"))
                                            .monospace()
                                            .strong()
                                            .color(theme::green()),
                                    );
                                }
                                if settings_ref.disassembler.show_bytes {
                                    ui.label(
                                        egui::RichText::new(format!("{:<24}", line.hex))
                                            .monospace()
                                            .color(theme::muted()),
                                    );
                                }
                                let asm_resp = ui.add(
                                    egui::Label::new(highlight_asm(&text, line.flow, 12.0))
                                        .sense(egui::Sense::click()),
                                );
                                if asm_resp.double_clicked() {
                                    row_action = Some(RowMenuAction::Assemble(line.address));
                                } else if asm_resp.clicked() {
                                    nav = Some(line.address);
                                }
                                asm_resp.context_menu(|ui| {
                                    if let Some(action) =
                                        disasm_row_context_menu(ui, line, &text, &copy_ctx)
                                    {
                                        row_action = Some(action);
                                    }
                                });
                                if let Some(user_comment) = comments.get(&line.address) {
                                    ui.label(
                                        egui::RichText::new(format!("; {user_comment}"))
                                            .monospace()
                                            .color(theme::yellow()),
                                    );
                                }
                                if let Some((color, bookmark_text)) = bookmarks.get(&line.address) {
                                    if !bookmark_text.is_empty() {
                                        ui.label(
                                            egui::RichText::new(format!("★ {bookmark_text}"))
                                                .monospace()
                                                .color(*color),
                                        );
                                    }
                                }
                                if let Some(dst) = line.target {
                                    let (label, btn_color) = if line.is_call {
                                        (format!("call 0x{dst:x}"), theme::blue())
                                    } else {
                                        (format!("-> 0x{dst:x}"), theme::green())
                                    };
                                    let target_resp = ui.add(
                                        egui::Button::new(
                                            egui::RichText::new(label).monospace().color(btn_color),
                                        )
                                        .small(),
                                    );
                                    if target_resp.clicked() {
                                        nav = Some(dst);
                                    }
                                    target_resp.context_menu(|ui| {
                                        if let Some(action) =
                                            disasm_row_context_menu(ui, line, &text, &copy_ctx)
                                        {
                                            row_action = Some(action);
                                        }
                                    });
                                }
                            });
                        });
                    },
                );
            }
            if last < total {
                ui.add_space((total - last) as f32 * row_h);
            }
        });
    if let Some(dst) = nav {
        navigate_to(state, dst);
    }
    if let Some(action) = row_action {
        apply_row_action(state, action);
    }
}

pub(crate) fn disasm_flow_color(flow: InsnFlow) -> egui::Color32 {
    match flow {
        InsnFlow::Call | InsnFlow::IndirectCall => egui::Color32::from_rgb(140, 190, 255),
        InsnFlow::ConditionalBranch | InsnFlow::UnconditionalBranch => theme::cyan(),
        InsnFlow::Return => theme::red(),
        InsnFlow::Syscall | InsnFlow::Interrupt => theme::purple(),
        _ => theme::text(),
    }
}

pub(crate) fn asm_text_flow(text: &str) -> InsnFlow {
    let mnemonic = text
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if mnemonic == "call" || mnemonic.starts_with("call") {
        InsnFlow::Call
    } else if mnemonic.starts_with('j') || mnemonic == "loop" || mnemonic == "loope" || mnemonic == "loopne" {
        InsnFlow::UnconditionalBranch
    } else if mnemonic.starts_with("ret") {
        InsnFlow::Return
    } else if mnemonic.starts_with("sys") || mnemonic.starts_with("int") {
        InsnFlow::Syscall
    } else {
        InsnFlow::Next
    }
}

pub(crate) fn invalidate_disasm_cache(state: &mut GuiState) {
    state.disasm_key.clear();
    state.disasm_lines.clear();
    state.refs_cache_key.clear();
    state.refs_cache.clear();
    state.cfg_cache_key.clear();
    state.cfg_cache = None;
    state.callgraph_cache_key.clear();
    state.callgraph_cache = None;
}

pub(crate) fn navigate_to(state: &mut GuiState, addr: Address) {
    let addr = translate_address(state, addr);
    if state.cursor_addr != 0 && state.cursor_addr != addr {
        state.nav_back.push(state.cursor_addr);
        if state.nav_back.len() > 200 {
            state.nav_back.remove(0);
        }
    }
    state.nav_forward.clear();
    state.cursor_addr = addr;
    state.cursor_input = format!("0x{addr:x}");
    state.scroll_to_cursor = true;
}
