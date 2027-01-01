use super::*;

pub fn render_registers_panel(ui: &mut egui::Ui, state: &mut GuiState) {
    let started = std::time::Instant::now();
    let selected_frame = state.selected_frame;
    let (mut regs, frames, stack, has_session, is_32bit) = {
        let mcp = mcp_arc(state);
        let guard = lock_mcp(&mcp);
        let is_32bit = guard.pe.as_ref().map(|p| !p.info.is_64bit).unwrap_or(false);
        match &guard.session {
            Some(sess) => {
                let frames = sess.callstack(12).unwrap_or_default();
                let regs = match selected_frame.and_then(|i| frames.get(i)) {
                    Some(frame) if frame.index > 0 => {
                        sess.frame_registers(frame).unwrap_or_default()
                    }
                    _ => sess.registers().unwrap_or_default(),
                };
                (
                    regs,
                    frames,
                    sess.read_stack(12).unwrap_or_default(),
                    true,
                    is_32bit,
                )
            }
            None => (
                rdbg_core::RegisterState::default(),
                Vec::new(),
                Vec::new(),
                false,
                is_32bit,
            ),
        }
    };
    if has_session {
        let source = source_key(state);
        log_once(
            state,
            "registers",
            format!("{source}|{:x}|{}|{}", regs.rip, frames.len(), stack.len()),
            format!(
                "got registers, {} callstack frames, {} stack rows in {:.3} ms",
                frames.len(),
                stack.len(),
                started.elapsed().as_secs_f64() * 1000.0
            ),
        );
    }

    let heading_resp = ui.heading(if is_32bit {
        "Registers (32-bit)"
    } else {
        "Registers (64-bit)"
    });
    state
        .action_targets
        .insert("panel.registers", heading_resp.rect);
    ui.horizontal_wrapped(|ui| {
        const FLAGS: &[(&str, u64)] = &[
            ("CF", 0),
            ("PF", 2),
            ("AF", 4),
            ("ZF", 6),
            ("SF", 7),
            ("TF", 8),
            ("IF", 9),
            ("DF", 10),
            ("OF", 11),
        ];
        for &(name, bit) in FLAGS {
            let active = (regs.rflags & (1 << bit)) != 0;
            let color = if active { theme::orange() } else { theme::muted() };
            let text = egui::RichText::new(name).monospace().strong().color(color);
            let resp = if active {
                ui.selectable_label(true, text)
            } else {
                ui.selectable_label(false, text)
            };
            if resp.clicked() && has_session {
                regs.rflags ^= 1 << bit;
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                if let Some(sess) = &guard.session {
                    let _ = sess.set_registers(&regs);
                }
            }
        }
    });
    if let Some(frame) = state.selected_frame.and_then(|i| frames.get(i)).cloned() {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                egui::RichText::new(format!(
                    "Viewing frame #{} at 0x{:x} ({})",
                    frame.index, frame.address, frame.symbol
                ))
                .monospace()
                .strong()
                .color(theme::orange()),
            );
            if ui.small_button("Current frame").clicked() {
                state.selected_frame = None;
            }
        });
    }
    ui.separator();

    egui::ScrollArea::both()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let rows_64: [(&str, &str, u64); 19] = [
                ("R0", "rax", regs.rax),
                ("A0", "rcx", regs.rcx),
                ("A1", "rdx", regs.rdx),
                ("SP", "rsp", regs.rsp),
                ("BP", "rbp", regs.rbp),
                ("A2", "r8", regs.r8),
                ("A3", "r9", regs.r9),
                ("PC", "rip", regs.rip),
                ("", "rflags", regs.rflags),
                ("", "mxcsr", regs.mxcsr as u64),
                ("", "rbx", regs.rbx),
                ("", "rsi", regs.rsi),
                ("", "rdi", regs.rdi),
                ("", "r10", regs.r10),
                ("", "r11", regs.r11),
                ("", "r12", regs.r12),
                ("", "r13", regs.r13),
                ("", "r14", regs.r14),
                ("", "r15", regs.r15),
            ];
            let rows_32: [(&str, &str, u64); 11] = [
                ("R0", "eax", regs.rax & 0xFFFF_FFFF),
                ("A0", "ecx", regs.rcx & 0xFFFF_FFFF),
                ("A1", "edx", regs.rdx & 0xFFFF_FFFF),
                ("SP", "esp", regs.rsp & 0xFFFF_FFFF),
                ("BP", "ebp", regs.rbp & 0xFFFF_FFFF),
                ("PC", "eip", regs.rip & 0xFFFF_FFFF),
                ("", "eflags", regs.rflags & 0xFFFF_FFFF),
                ("", "mxcsr", regs.mxcsr as u64),
                ("", "ebx", regs.rbx & 0xFFFF_FFFF),
                ("", "esi", regs.rsi & 0xFFFF_FFFF),
                ("", "edi", regs.rdi & 0xFFFF_FFFF),
            ];
            let rows: &[(&str, &str, u64)] = if is_32bit { &rows_32 } else { &rows_64 };
            egui::Grid::new("regs_grid")
                .striped(true)
                .spacing([10.0, 3.0])
                .show(ui, |ui| {
                for &(tag, name, val) in rows {
                    ui.label(egui::RichText::new(tag).monospace().color(theme::muted()));
                    ui.label(
                        egui::RichText::new(name)
                            .monospace()
                            .strong()
                            .color(egui::Color32::from_rgb(236, 132, 132)),
                    );
                    let is_editing = state
                        .editing_reg
                        .as_ref()
                        .map(|(n, _)| n == name)
                        .unwrap_or(false);
                    if is_editing {
                        let mut cancel = false;
                        let mut commit: Option<u64> = None;
                        if let Some((_, ref mut buf)) = state.editing_reg {
                            let resp = ui.add(
                                egui::TextEdit::singleline(buf)
                                    .desired_width(130.0)
                                    .font(egui::TextStyle::Monospace),
                            );
                            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                                if let Some(parsed) = parse_hex(buf) {
                                    commit = Some(parsed);
                                } else {
                                    cancel = true;
                                }
                            } else if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                                cancel = true;
                            }
                        }
                        if let Some(new_val) = commit {
                            apply_reg_edit(&mut regs, name, new_val);
                            if has_session {
                                let mcp = mcp_arc(state);
                                let guard = lock_mcp(&mcp);
                                if let Some(sess) = &guard.session {
                                    let _ = sess.set_registers(&regs);
                                }
                            }
                            state.editing_reg = None;
                        } else if cancel {
                            state.editing_reg = None;
                        }
                    } else {
                        let formatted = if is_32bit || name == "mxcsr" {
                            format!("0x{val:08x}")
                        } else {
                            format!("0x{val:016x}")
                        };
                        let resp = ui.link(
                            egui::RichText::new(formatted)
                                .monospace()
                                .color(theme::cyan()),
                        );
                        if resp.double_clicked() && has_session {
                            state.editing_reg = Some((name.to_string(), format!("0x{val:x}")));
                        } else if resp.clicked() {
                            state.cursor_addr = val;
                            state.hex_addr_input = format!("0x{val:x}");
                        }
                        if has_session {
                            resp.context_menu(|ui| {
                                if ui.button("Edit value").clicked() {
                                    state.editing_reg = Some((name.to_string(), format!("0x{val:x}")));
                                    ui.close_menu();
                                }
                            });
                        }
                    }
                    ui.end_row();
                }
            });

            ui.separator();
            ui.heading("Callstack");
            if has_session {
                ui.label(
                    egui::RichText::new("Click a frame to view its registers and code")
                        .weak()
                        .small(),
                );
                for f in frames {
                    let is_selected = state.selected_frame == Some(f.index) && f.index > 0;
                    let color = if is_selected {
                        theme::orange()
                    } else {
                        theme::text()
                    };
                    if ui
                        .link(
                            egui::RichText::new(format!(
                                "#{}  0x{:x}  sp 0x{:x}  {}",
                                f.index, f.address, f.sp, f.symbol
                            ))
                            .monospace()
                            .color(color),
                        )
                        .clicked()
                    {
                        state.selected_frame = if f.index == 0 { None } else { Some(f.index) };
                        state.cursor_addr = f.address;
                        state.cursor_input = format!("0x{:x}", f.address);
                        state.scroll_to_cursor = true;
                    }
                }
            }

            ui.separator();
            ui.heading("Stack");
            if has_session {
                for (sp, val) in stack {
                    if ui
                        .link(egui::RichText::new(format!("0x{sp:x}: 0x{val:x}")).monospace())
                        .clicked()
                    {
                        state.cursor_addr = val;
                        state.hex_addr_input = format!("0x{val:x}");
                    }
                }
            }
        });
}

pub(crate) fn apply_reg_edit(regs: &mut rdbg_core::RegisterState, name: &str, val: u64) {
    match name {
        "rax" | "eax" => regs.rax = val,
        "rbx" | "ebx" => regs.rbx = val,
        "rcx" | "ecx" => regs.rcx = val,
        "rdx" | "edx" => regs.rdx = val,
        "rsi" | "esi" => regs.rsi = val,
        "rdi" | "edi" => regs.rdi = val,
        "rbp" | "ebp" => regs.rbp = val,
        "rsp" | "esp" => regs.rsp = val,
        "r8" => regs.r8 = val,
        "r9" => regs.r9 = val,
        "r10" => regs.r10 = val,
        "r11" => regs.r11 = val,
        "r12" => regs.r12 = val,
        "r13" => regs.r13 = val,
        "r14" => regs.r14 = val,
        "r15" => regs.r15 = val,
        "rip" | "eip" => regs.rip = val,
        "rflags" | "eflags" => regs.rflags = val,
        "mxcsr" => regs.mxcsr = val as u32,
        _ => {}
    }
}

fn render_center_tab_body(ui: &mut egui::Ui, state: &mut GuiState, tab: CenterTab) {
    match tab {
        CenterTab::Disassembly => render_disasm_tab(ui, state),
        CenterTab::Cpu => render_cpu_tab(ui, state),
        CenterTab::Emulate => render_emulate_tab(ui, state),
        CenterTab::Functions => render_functions_tab(ui, state),
        CenterTab::Decompiler => render_decompiler_tab(ui, state),
        CenterTab::Cfg => render_cfg_tab(ui, state),
        CenterTab::CallGraph => render_callgraph_tab(ui, state),
        CenterTab::References => render_refs_tab(ui, state),
        CenterTab::Seh => render_seh_tab(ui, state),
        CenterTab::Symbols => render_symbols_tab(ui, state),
        CenterTab::Script => render_script_tab(ui, state),
        CenterTab::Plugins => render_plugins_tab(ui, state),
        CenterTab::Searchers => render_searchers_tab(ui, state),
        CenterTab::Hex => render_hex_tab(ui, state),
        CenterTab::Imports => render_imports_tab(ui, state),
        CenterTab::Exports => render_exports_tab(ui, state),
        CenterTab::Sections => render_sections_tab(ui, state),
        CenterTab::FileInfo => render_file_info_tab(ui, state),
        CenterTab::Iocs => render_iocs_tab(ui, state),
        CenterTab::BinDiff => render_bindiff_tab(ui, state),
        CenterTab::Security => render_security_tab(ui, state),
    }
}

pub fn render_center_panel(ui: &mut egui::Ui, state: &mut GuiState) {
    let mode = state.mode;
    let tabs: Vec<(CenterTab, &'static str)> = [
        (CenterTab::Disassembly, "Disassembly"),
        (CenterTab::Cpu, "CPU"),
        (CenterTab::Emulate, "Emulate"),
        (CenterTab::Functions, "Functions"),
        (CenterTab::Decompiler, "Decompiler"),
        (CenterTab::Cfg, "Control Flow"),
        (CenterTab::CallGraph, "Call Graph"),
        (CenterTab::References, "References"),
        (CenterTab::Seh, "SEH"),
        (CenterTab::Symbols, "Symbols"),
        (CenterTab::Script, "Script"),
        (CenterTab::Plugins, "Plugins"),
        (CenterTab::Searchers, "Searchers"),
        (CenterTab::Hex, "Hex"),
        (CenterTab::Imports, "Imports"),
        (CenterTab::Exports, "Exports"),
        (CenterTab::Sections, "Sections"),
        (CenterTab::FileInfo, "File Info & Flags"),
        (CenterTab::Iocs, "IOCs"),
        (CenterTab::BinDiff, "Binary Diff"),
        (CenterTab::Security, "Security & Monitors"),
    ]
    .into_iter()
    .filter(|(tab, _)| tab.visible_in(mode))
    .collect();
    ui.horizontal_wrapped(|ui| {
        for &(tab, label) in &tabs {
            let resp = ui.selectable_value(&mut state.center_tab, tab, label);
            let clicked = resp.clicked();
            if clicked && state.tab_drag.map(|d| !d.active).unwrap_or(true) {
                state.main_open = true;
            }
            if state.tab_drag.is_none() && resp.is_pointer_button_down_on() {
                let pointer_pos = ui
                    .input(|i| i.pointer.interact_pos())
                    .unwrap_or(resp.rect.center());
                let time = ui.input(|i| i.time);
                state.tab_drag = Some(TabDrag {
                    tab,
                    original_main: state.center_tab,
                    start_pos: pointer_pos,
                    start_time: time,
                    active: false,
                });
            }
            state.action_targets.insert(center_tab_key(tab), resp.rect);
            resp.context_menu(|ui| {
                if ui.button("☆ Add tab to Favorites").clicked() {
                    add_favorite(
                        state,
                        Favorite {
                            label: format!("Tab: {label}"),
                            action: FavoriteAction::CenterTab(tab),
                        },
                    );
                    ui.close_menu();
                }
            });
        }
    });
    if !state.center_tab.visible_in(state.mode) {
        state.center_tab = CenterTab::Disassembly;
    }
    if let Some(dock) = state.dock_tab {
        if !dock.visible_in(state.mode) {
            state.dock_tab = None;
        }
    }
    ui.separator();
    let full_rect = ui.available_rect_before_wrap();
    let mut drag_overlay: Option<(CenterTab, egui::Pos2)> = None;
    if let Some(drag) = state.tab_drag {
        let pointer_down = ui.input(|i| i.pointer.primary_down());
        let pointer_pos = ui
            .input(|i| i.pointer.interact_pos())
            .unwrap_or(drag.start_pos);
        let time = ui.input(|i| i.time);
        let moved = pointer_pos.distance(drag.start_pos);
        let active = drag.active || moved > 10.0 || (time - drag.start_time > 0.25 && moved > 4.0);
        if let Some(current) = state.tab_drag.as_mut() {
            current.active = active;
        }
        if active {
            drag_overlay = Some((drag.tab, pointer_pos));
        }
        if !pointer_down {
            state.tab_drag = None;
            if active {
                apply_tab_drop(state, drag.tab, drag.original_main, pointer_pos, full_rect);
            }
        }
    }

    let main_tab = state.center_tab;
    let dock_tab = state.dock_tab;
    if let Some(dock_tab) = dock_tab {
        render_docked_center(ui, state, main_tab, dock_tab);
    } else {
        render_main_window(ui, state, main_tab);
    }
    if let Some((tab, pointer_pos)) = drag_overlay {
        draw_dock_drop_overlay(ui, full_rect, tab, pointer_pos);
    }
}

pub(crate) fn drop_side_for_pointer(pos: egui::Pos2, rect: egui::Rect) -> Option<DockSide> {
    const EDGE: f32 = 90.0;
    let candidates = [
        (DockSide::Left, (pos.x - rect.min.x).abs()),
        (DockSide::Right, (rect.max.x - pos.x).abs()),
        (DockSide::Top, (pos.y - rect.min.y).abs()),
        (DockSide::Bottom, (rect.max.y - pos.y).abs()),
    ];
    let (side, dist) = candidates
        .into_iter()
        .min_by(|a, b| a.1.total_cmp(&b.1))?;
    if dist <= EDGE {
        Some(side)
    } else {
        None
    }
}

fn fallback_main_tab(mode: GuiMode, exclude: CenterTab) -> CenterTab {
    [
        CenterTab::Disassembly,
        CenterTab::Cpu,
        CenterTab::Functions,
        CenterTab::Decompiler,
        CenterTab::Cfg,
        CenterTab::Hex,
        CenterTab::Searchers,
    ]
    .into_iter()
    .find(|tab| *tab != exclude && tab.visible_in(mode))
    .unwrap_or(CenterTab::Disassembly)
}

pub(crate) fn apply_tab_drop(
    state: &mut GuiState,
    tab: CenterTab,
    original_main: CenterTab,
    pointer_pos: egui::Pos2,
    drop_rect: egui::Rect,
) {
    state.center_tab = original_main;
    if let Some(side) = drop_side_for_pointer(pointer_pos, drop_rect) {
        if tab == original_main {
            if let Some(other) = state.dock_tab.filter(|d| *d != tab) {
                state.center_tab = other;
            } else {
                state.center_tab = fallback_main_tab(state.mode, tab);
            }
        }
        state.dock_tab = Some(tab);
        state.dock_side = side;
        return;
    }
    if state.dock_tab == Some(tab) {
        state.dock_tab = if original_main != tab {
            Some(original_main)
        } else {
            None
        };
    }
    state.center_tab = tab;
    state.main_open = true;
}

fn draw_dock_drop_overlay(
    ui: &mut egui::Ui,
    full_rect: egui::Rect,
    tab: CenterTab,
    pointer_pos: egui::Pos2,
) {
    let active_side = drop_side_for_pointer(pointer_pos, full_rect);
    let painter = ui.painter_at(full_rect);
    let band = (full_rect.height().min(full_rect.width()) * 0.22).clamp(48.0, 120.0);
    let rects = [
        (DockSide::Left, egui::Rect::from_min_size(full_rect.min, egui::vec2(band, full_rect.height()))),
        (
            DockSide::Right,
            egui::Rect::from_min_max(
                egui::pos2(full_rect.max.x - band, full_rect.min.y),
                full_rect.max,
            ),
        ),
        (DockSide::Top, egui::Rect::from_min_size(full_rect.min, egui::vec2(full_rect.width(), band))),
        (
            DockSide::Bottom,
            egui::Rect::from_min_max(
                egui::pos2(full_rect.min.x, full_rect.max.y - band),
                full_rect.max,
            ),
        ),
    ];
    for (side, rect) in rects {
        if Some(side) == active_side {
            painter.rect_filled(rect, 0.0, egui::Color32::from_rgba_unmultiplied(60, 140, 220, 90));
            painter.rect_stroke(
                rect,
                0.0,
                egui::Stroke::new(1.5_f32, theme::orange()),
            );
        } else {
            painter.rect_filled(rect, 0.0, egui::Color32::from_rgba_unmultiplied(60, 140, 220, 25));
        }
    }
    let label = format!("Drag to dock: {}", favorites::center_tab_label(tab));
    painter.text(
        pointer_pos + egui::vec2(14.0, 14.0),
        egui::Align2::LEFT_TOP,
        label,
        egui::FontId::proportional(13.0),
        theme::orange(),
    );
}

fn render_docked_center(
    ui: &mut egui::Ui,
    state: &mut GuiState,
    main_tab: CenterTab,
    dock_tab: CenterTab,
) {
    let full_rect = ui.available_rect_before_wrap();
    let splitter = 6.0;
    let min_main = 120.0;
    let side = state.dock_side;
    let vertical = matches!(side, DockSide::Bottom | DockSide::Top);
    let total = if vertical {
        full_rect.height()
    } else {
        full_rect.width()
    };
    let min_dock = if vertical { 140.0 } else { 220.0 };
    let max_dock = (total - min_main - splitter).max(min_dock);
    let dock_size = if vertical {
        state.dock_height.clamp(min_dock, max_dock)
    } else {
        state.dock_width.clamp(min_dock, max_dock)
    };
    let (main_rect, splitter_rect, dock_rect) = match side {
        DockSide::Bottom => {
            let main_rect = egui::Rect::from_min_max(
                full_rect.min,
                egui::pos2(full_rect.max.x, full_rect.max.y - dock_size - splitter),
            );
            let splitter_rect = egui::Rect::from_min_max(
                egui::pos2(full_rect.min.x, main_rect.max.y),
                egui::pos2(full_rect.max.x, main_rect.max.y + splitter),
            );
            let dock_rect = egui::Rect::from_min_max(
                egui::pos2(full_rect.min.x, splitter_rect.max.y),
                full_rect.max,
            );
            (main_rect, splitter_rect, dock_rect)
        }
        DockSide::Top => {
            let dock_rect = egui::Rect::from_min_max(
                full_rect.min,
                egui::pos2(full_rect.max.x, full_rect.min.y + dock_size),
            );
            let splitter_rect = egui::Rect::from_min_max(
                egui::pos2(full_rect.min.x, dock_rect.max.y),
                egui::pos2(full_rect.max.x, dock_rect.max.y + splitter),
            );
            let main_rect = egui::Rect::from_min_max(
                egui::pos2(full_rect.min.x, splitter_rect.max.y),
                full_rect.max,
            );
            (main_rect, splitter_rect, dock_rect)
        }
        DockSide::Right => {
            let main_rect = egui::Rect::from_min_max(
                full_rect.min,
                egui::pos2(full_rect.max.x - dock_size - splitter, full_rect.max.y),
            );
            let splitter_rect = egui::Rect::from_min_max(
                egui::pos2(main_rect.max.x, full_rect.min.y),
                egui::pos2(main_rect.max.x + splitter, full_rect.max.y),
            );
            let dock_rect = egui::Rect::from_min_max(
                egui::pos2(splitter_rect.max.x, full_rect.min.y),
                full_rect.max,
            );
            (main_rect, splitter_rect, dock_rect)
        }
        DockSide::Left => {
            let dock_rect = egui::Rect::from_min_max(
                full_rect.min,
                egui::pos2(full_rect.min.x + dock_size, full_rect.max.y),
            );
            let splitter_rect = egui::Rect::from_min_max(
                egui::pos2(dock_rect.max.x, full_rect.min.y),
                egui::pos2(dock_rect.max.x + splitter, full_rect.max.y),
            );
            let main_rect = egui::Rect::from_min_max(
                egui::pos2(splitter_rect.max.x, full_rect.min.y),
                full_rect.max,
            );
            (main_rect, splitter_rect, dock_rect)
        }
    };
    let mut main_ui = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(main_rect)
            .layout(egui::Layout::top_down(egui::Align::Min)),
    );
    main_ui.set_clip_rect(main_rect);
    render_main_window(&mut main_ui, state, main_tab);
    let splitter_resp = ui.interact(
        splitter_rect,
        egui::Id::new("center_dock_splitter"),
        egui::Sense::drag(),
    );
    if splitter_resp.dragged() {
        let delta = splitter_resp.drag_delta();
        match side {
            DockSide::Bottom => {
                state.dock_height = (state.dock_height - delta.y).clamp(min_dock, max_dock);
            }
            DockSide::Top => {
                state.dock_height = (state.dock_height + delta.y).clamp(min_dock, max_dock);
            }
            DockSide::Right => {
                state.dock_width = (state.dock_width - delta.x).clamp(min_dock, max_dock);
            }
            DockSide::Left => {
                state.dock_width = (state.dock_width + delta.x).clamp(min_dock, max_dock);
            }
        }
    }
    if splitter_resp.hovered() {
        ui.ctx().set_cursor_icon(if vertical {
            egui::CursorIcon::ResizeVertical
        } else {
            egui::CursorIcon::ResizeHorizontal
        });
    }
    ui.painter().rect_filled(splitter_rect, 0.0, theme::border());
    let mut dock_ui = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(dock_rect)
            .layout(egui::Layout::top_down(egui::Align::Min)),
    );
    dock_ui.set_clip_rect(dock_rect);
    render_dock_window(&mut dock_ui, state, dock_tab);
    dock_ui.painter().rect_stroke(
        dock_rect.shrink(0.5),
        0.0,
        egui::Stroke::new(1.0_f32, theme::border()),
    );
}

struct WindowBarResult {
    close_clicked: bool,
    drag_start: Option<egui::Pos2>,
}

fn render_window_title_bar(ui: &mut egui::Ui, title: &str, close_id: &'static str) -> WindowBarResult {
    const BAR_H: f32 = 22.0;
    let bar_rect = egui::Rect::from_min_size(
        ui.cursor().min,
        egui::vec2(ui.available_width(), BAR_H),
    );
    let close_rect = egui::Rect::from_min_size(
        egui::pos2(bar_rect.max.x - BAR_H, bar_rect.min.y),
        egui::vec2(BAR_H, BAR_H),
    );
    let drag_resp = ui.allocate_rect(bar_rect, egui::Sense::click_and_drag());
    let close_resp = ui.interact(close_rect, egui::Id::new(close_id), egui::Sense::click());
    let painter = ui.painter().clone();
    painter.rect_filled(bar_rect, 0.0, theme::header());
    painter.line_segment(
        [bar_rect.left_bottom(), bar_rect.right_bottom()],
        egui::Stroke::new(1.0_f32, theme::border()),
    );
    if close_resp.hovered() {
        painter.rect_filled(close_rect, 0.0, theme::border());
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    painter.text(
        egui::pos2(bar_rect.min.x + 6.0, bar_rect.center().y),
        egui::Align2::LEFT_CENTER,
        title,
        egui::FontId::proportional(13.0),
        theme::text(),
    );
    painter.text(
        close_rect.center(),
        egui::Align2::CENTER_CENTER,
        "✖",
        egui::FontId::proportional(12.0),
        if close_resp.hovered() {
            theme::orange()
        } else {
            theme::muted()
        },
    );
    let pointer_pos = ui
        .input(|i| i.pointer.interact_pos())
        .unwrap_or(bar_rect.center());
    let drag_start = if drag_resp.is_pointer_button_down_on() && !close_rect.contains(pointer_pos) {
        Some(pointer_pos)
    } else {
        None
    };
    ui.add_space(2.0);
    WindowBarResult {
        close_clicked: close_resp.clicked(),
        drag_start,
    }
}

fn render_dock_window(ui: &mut egui::Ui, state: &mut GuiState, dock_tab: CenterTab) {
    let bar = render_window_title_bar(
        ui,
        favorites::center_tab_label(dock_tab),
        "dock_title_close",
    );
    if bar.close_clicked {
        state.dock_tab = None;
    }
    if let Some(pointer_pos) = bar.drag_start {
        if state.tab_drag.is_none() {
            let time = ui.input(|i| i.time);
            state.tab_drag = Some(TabDrag {
                tab: dock_tab,
                original_main: state.center_tab,
                start_pos: pointer_pos,
                start_time: time,
                active: false,
            });
        }
    }
    render_center_tab_body(ui, state, dock_tab);
}

fn render_main_window(ui: &mut egui::Ui, state: &mut GuiState, main_tab: CenterTab) {
    if !state.main_open {
        render_empty_center_view(ui);
        return;
    }
    let rect = ui.available_rect_before_wrap();
    let bar = render_window_title_bar(
        ui,
        favorites::center_tab_label(main_tab),
        "center_main_close",
    );
    if bar.close_clicked {
        state.main_open = false;
    }
    if let Some(pointer_pos) = bar.drag_start {
        if state.tab_drag.is_none() {
            let time = ui.input(|i| i.time);
            state.tab_drag = Some(TabDrag {
                tab: main_tab,
                original_main: main_tab,
                start_pos: pointer_pos,
                start_time: time,
                active: false,
            });
        }
    }
    if state.main_open {
        render_center_tab_body(ui, state, main_tab);
        ui.painter().rect_stroke(
            rect.shrink(0.5),
            0.0,
            egui::Stroke::new(1.0_f32, theme::border()),
        );
    } else {
        render_empty_center_view(ui);
    }
}

fn render_empty_center_view(ui: &mut egui::Ui) {
    ui.vertical_centered(|ui| {
        ui.add_space(40.0);
        ui.label(
            egui::RichText::new("No view open. Click a tab or drag a tab into the center.")
                .color(theme::muted()),
        );
    });
}

fn diagnostic_event_color(kind: rdbg_win32::events::DiagnosticKind) -> egui::Color32 {
    use rdbg_win32::events::DiagnosticKind;
    match kind {
        DiagnosticKind::ProcessCreated => theme::blue(),
        DiagnosticKind::ProcessExited => theme::red(),
        DiagnosticKind::ModuleLoaded => theme::cyan(),
        DiagnosticKind::ModuleUnloaded => theme::yellow(),
        DiagnosticKind::ThreadCreated => theme::green(),
        DiagnosticKind::ThreadExited => theme::yellow(),
        DiagnosticKind::SystemBreakpoint | DiagnosticKind::Breakpoint => theme::red(),
        DiagnosticKind::Paused => theme::yellow(),
        DiagnosticKind::Resumed => theme::green(),
        DiagnosticKind::Exception => theme::red(),
        DiagnosticKind::DebugString => theme::purple(),
        DiagnosticKind::Step => theme::muted(),
        DiagnosticKind::Patch => theme::cyan(),
        DiagnosticKind::BreakpointAdded | DiagnosticKind::BreakpointChanged => theme::orange(),
        DiagnosticKind::BreakpointRemoved => theme::yellow(),
        DiagnosticKind::ThreadSelected => theme::green(),
        DiagnosticKind::UserAction => theme::blue(),
    }
}

struct DiagnosticStats {
    modules: usize,
    threads: usize,
    breakpoint_hits: usize,
    exceptions: usize,
    patches: usize,
    span_seconds: f64,
}

fn collect_diagnostic_stats(events: &[rdbg_win32::events::DiagnosticEvent]) -> DiagnosticStats {
    use rdbg_win32::events::DiagnosticKind;
    let mut stats = DiagnosticStats {
        modules: 0,
        threads: 0,
        breakpoint_hits: 0,
        exceptions: 0,
        patches: 0,
        span_seconds: 0.0,
    };
    for ev in events {
        match ev.kind {
            DiagnosticKind::ModuleLoaded => stats.modules += 1,
            DiagnosticKind::ModuleUnloaded => stats.modules = stats.modules.saturating_sub(1),
            DiagnosticKind::ThreadCreated => stats.threads += 1,
            DiagnosticKind::ThreadExited => stats.threads = stats.threads.saturating_sub(1),
            DiagnosticKind::Breakpoint => stats.breakpoint_hits += 1,
            DiagnosticKind::Exception => stats.exceptions += 1,
            DiagnosticKind::Patch => stats.patches += 1,
            _ => {}
        }
    }
    if let (Some(first), Some(last)) = (events.first(), events.last()) {
        stats.span_seconds = last.timestamp_ms.saturating_sub(first.timestamp_ms) as f64 / 1000.0;
    }
    stats
}

fn format_diagnostic_stats(stats: &DiagnosticStats) -> String {
    format!(
        "modules: {}  threads: {}  breakpoint hits: {}  exceptions: {}  patches: {}  span: {:.2}s",
        stats.modules,
        stats.threads,
        stats.breakpoint_hits,
        stats.exceptions,
        stats.patches,
        stats.span_seconds
    )
}

enum TimelineRow<'a> {
    Event(&'a rdbg_win32::events::DiagnosticEvent),
    Activity(&'a AiActivity),
}

impl TimelineRow<'_> {
    fn timestamp_ms(&self) -> u64 {
        match self {
            Self::Event(ev) => ev.timestamp_ms,
            Self::Activity(act) => act.started_ms,
        }
    }
}

fn activity_matches_filter(entry: &AiActivity, query: &str) -> bool {
    if query.is_empty() {
        return true;
    }
    entry.tool.to_ascii_lowercase().contains(query)
        || entry.args_text.to_ascii_lowercase().contains(query)
        || entry.summary.to_ascii_lowercase().contains(query)
}

fn render_diagnostics_toolbar(ui: &mut egui::Ui, state: &mut GuiState, event_count: usize) {
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new("Filter:").small());
        ui.add(
            egui::TextEdit::singleline(&mut state.diag_filter)
                .desired_width(240.0)
                .hint_text("kind, module, address, detail, tool..."),
        );
        ui.checkbox(&mut state.diag_show_mcp, "MCP calls");
        if ui.button("Clear events").clicked() {
            let mcp = mcp_arc(state);
            let mut guard = lock_mcp(&mcp);
            if let Some(sess) = guard.session.as_mut() {
                sess.events.clear();
            }
        }
        ui.label(
            egui::RichText::new(format!("{event_count} events"))
                .weak()
                .small(),
        );
    });
}

fn render_diagnostics_event_row(
    ui: &mut egui::Ui,
    ev: &rdbg_win32::events::DiagnosticEvent,
    nav_addr: &mut Option<Address>,
    goto_hex: &mut Option<Address>,
    goto_modules: &mut bool,
) {
    use rdbg_win32::events::format_event_time;
    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new(format!("#{:<5}", ev.sequence))
                .monospace()
                .color(theme::muted()),
        );
        ui.label(
            egui::RichText::new(format_event_time(ev.timestamp_ms))
                .monospace()
                .color(theme::muted()),
        );
        ui.label(
            egui::RichText::new(format!("{:<18}", ev.kind.key()))
                .monospace()
                .color(diagnostic_event_color(ev.kind)),
        );
        ui.label(
            egui::RichText::new(format!("pid={} tid={}", ev.pid, ev.tid))
                .monospace()
                .color(theme::muted()),
        );
        if let Some(addr) = ev.address {
            if ui
                .link(egui::RichText::new(format!("0x{addr:016x}")).monospace())
                .clicked()
            {
                *nav_addr = Some(addr);
            }
            if ui.small_button("Hex").clicked() {
                *goto_hex = Some(addr);
            }
        }
        if let Some(module) = &ev.module {
            if ui
                .link(egui::RichText::new(module).monospace().color(theme::orange()))
                .on_hover_text("Open Modules tab")
                .clicked()
            {
                *goto_modules = true;
            }
        }
        if !ev.detail.is_empty() {
            ui.label(
                egui::RichText::new(&ev.detail)
                    .monospace()
                    .color(theme::text()),
            );
        }
    });
}

fn render_diagnostics_activity_row(ui: &mut egui::Ui, entry: &AiActivity) {
    use rdbg_win32::events::format_event_time;
    let (status_text, status_color) = match entry.status {
        rdbg_mcp::ActivityStatus::Running => ("RUNNING", theme::yellow()),
        rdbg_mcp::ActivityStatus::Done => ("DONE", theme::green()),
        rdbg_mcp::ActivityStatus::Error => ("ERROR", theme::red()),
    };
    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new(format!("MCP#{:<4}", entry.sequence))
                .monospace()
                .color(theme::muted()),
        );
        ui.label(
            egui::RichText::new(format_event_time(entry.started_ms))
                .monospace()
                .color(theme::muted()),
        );
        ui.label(
            egui::RichText::new(format!("{:<18}", "mcp-call"))
                .monospace()
                .color(theme::orange()),
        );
        ui.label(
            egui::RichText::new(format!("{status_text:<7}"))
                .monospace()
                .color(status_color),
        );
        let summary = if entry.summary.is_empty() {
            entry.args_text.as_str()
        } else {
            entry.summary.as_str()
        };
        ui.label(
            egui::RichText::new(format!("{} ({}) -> {}", entry.tool, entry.args_text, summary))
                .monospace()
                .color(theme::text()),
        );
    });
}

fn render_diagnostics_tab(ui: &mut egui::Ui, state: &mut GuiState) {
    use rdbg_win32::events::{filter_events, DiagnosticEvent};
    let events: Vec<DiagnosticEvent> = {
        let mcp = mcp_arc(state);
        let guard = lock_mcp(&mcp);
        guard
            .session
            .as_ref()
            .map(|sess| sess.events.events().to_vec())
            .unwrap_or_default()
    };
    let stats = format_diagnostic_stats(&collect_diagnostic_stats(&events));
    render_diagnostics_toolbar(ui, state, events.len());
    ui.label(egui::RichText::new(stats).monospace().weak().small());
    let filter = state.diag_filter.trim().to_ascii_lowercase();
    let show_mcp = state.diag_show_mcp;
    let filtered = filter_events(&events, None, &state.diag_filter);
    let activities = if show_mcp {
        state.activity.entries()
    } else {
        Vec::new()
    };
    egui::ScrollArea::both()
        .id_salt("diagnostics_scroll")
        .auto_shrink([false, false])
        .stick_to_bottom(true)
        .show(ui, |ui| {
            let mut timeline: Vec<TimelineRow> = filtered
                .iter()
                .map(|ev| TimelineRow::Event(ev))
                .collect();
            timeline.extend(
                activities
                    .iter()
                    .filter(|entry| activity_matches_filter(entry, &filter))
                    .map(TimelineRow::Activity),
            );
            timeline.sort_by_key(|row| row.timestamp_ms());
            if timeline.is_empty() {
                let empty = if events.is_empty() && activities.is_empty() {
                    "(no diagnostic events yet)"
                } else {
                    "(no event matches the filter)"
                };
                ui.label(egui::RichText::new(empty).weak());
            }
            let mut nav_addr: Option<Address> = None;
            let mut goto_hex: Option<Address> = None;
            let mut goto_modules = false;
            let start = timeline.len().saturating_sub(2000);
            for row in &timeline[start..] {
                match row {
                    TimelineRow::Event(ev) => render_diagnostics_event_row(
                        ui,
                        ev,
                        &mut nav_addr,
                        &mut goto_hex,
                        &mut goto_modules,
                    ),
                    TimelineRow::Activity(entry) => render_diagnostics_activity_row(ui, entry),
                }
            }
            if let Some(addr) = nav_addr {
                navigate_to(state, addr);
                state.center_tab = CenterTab::Disassembly;
                state.main_open = true;
            }
            if let Some(addr) = goto_hex {
                state.cursor_addr = addr;
                state.hex_addr_input = format!("0x{addr:x}");
                state.scroll_to_cursor = true;
                state.center_tab = CenterTab::Hex;
                state.main_open = true;
            }
            if goto_modules {
                state.bottom_tab = BottomTab::Modules;
            }
        });
}

pub fn render_bottom_panel(ui: &mut egui::Ui, state: &mut GuiState) {
    let mode = state.mode;
    ui.horizontal_wrapped(|ui| {
        let tabs = [
            (BottomTab::Breakpoints, "Breakpoints"),
            (BottomTab::Patches, "Patches"),
            (BottomTab::Watch, "Watch"),
            (BottomTab::Bookmarks, "Bookmarks"),
            (BottomTab::ApiCalls, "API Calls"),
            (BottomTab::Unpack, "Unpack"),
            (BottomTab::Coverage, "Coverage"),
            (BottomTab::Trace, "Trace"),
            (BottomTab::Maps, "Maps"),
            (BottomTab::Modules, "Modules"),
            (BottomTab::Symbols, "Symbols"),
            (BottomTab::Threads, "Threads"),
            (BottomTab::History, "History"),
            (BottomTab::Diagnostics, "Diagnostics"),
            (BottomTab::Mcp, "MCP"),
            (BottomTab::Console, "Console"),
        ]
        .into_iter()
        .filter(|(tab, _)| tab.visible_in(mode));
        for (tab, label) in tabs {
            let resp = ui.selectable_value(&mut state.bottom_tab, tab, label);
            state.action_targets.insert(bottom_tab_key(tab), resp.rect);
            resp.context_menu(|ui| {
                if ui.button("☆ Add tab to Favorites").clicked() {
                    add_favorite(
                        state,
                        Favorite {
                            label: format!("Panel: {label}"),
                            action: FavoriteAction::BottomTab(tab),
                        },
                    );
                    ui.close_menu();
                }
            });
        }
    });
    if !state.bottom_tab.visible_in(state.mode) {
        state.bottom_tab = BottomTab::Console;
    }
    ui.separator();

    match state.bottom_tab {
        BottomTab::Breakpoints => {
            let started = std::time::Instant::now();
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut state.bp_addr_input)
                        .hint_text("address (e.g. 0x1400019c0)"),
                );
                let add_bp_resp = ui.button("Add SW Breakpoint");
                state.action_targets.insert("btn.add_bp", add_bp_resp.rect);
                if add_bp_resp.clicked() {
                    if let Some(addr) = parse_hex(&state.bp_addr_input) {
                        let started = std::time::Instant::now();
                        let result = {
                            let mcp = mcp_arc(state);
                            let mut guard = lock_mcp(&mcp);
                            guard
                                .session
                                .as_mut()
                                .map(|sess| add_software_breakpoint(sess, addr))
                        };
                        let elapsed = started.elapsed().as_secs_f64() * 1000.0;
                        let outcome = match result {
                            Some(Ok(id)) => format!("breakpoint #{id:?} at 0x{addr:x}"),
                            Some(Err(e)) => format!("0x{addr:x} failed: {e}"),
                            None => format!("0x{addr:x} (no active session)"),
                        };
                        push_log(
                            state,
                            format!("add breakpoint {outcome} in {elapsed:.3} ms"),
                        );
                        state.bp_addr_input.clear();
                    }
                }
            });
            let breakpoints = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                guard
                    .session
                    .as_ref()
                    .map(|sess| {
                        sess.breakpoints
                            .list()
                            .into_iter()
                            .cloned()
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default()
            };
            let source = source_key(state);
            log_once(
                state,
                "breakpoints",
                format!("{source}|{}", breakpoints.len()),
                format!(
                    "got {} breakpoints in {:.3} ms",
                    breakpoints.len(),
                    started.elapsed().as_secs_f64() * 1000.0
                ),
            );
            enum BpRowAction {
                Toggle { id: u32, enabled: bool },
                Remove { id: u32 },
            }
            let mut bp_action: Option<BpRowAction> = None;
            egui::ScrollArea::both()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for bp in breakpoints {
                        let cond = bp
                            .condition
                            .as_deref()
                            .map(|c| format!("  if {c}"))
                            .unwrap_or_default();
                        let skip = if bp.skip_count > 0 {
                            format!("  skip={}", bp.skip_count)
                        } else {
                            String::new()
                        };
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new(format!(
                                    "#{}  0x{:x}  {:?}  enabled={}  hits={}{}{}",
                                    bp.id, bp.address, bp.kind, bp.enabled, bp.hit_count, skip, cond
                                ))
                                .monospace(),
                            );
                            if ui
                                .small_button(if bp.enabled { "Disable" } else { "Enable" })
                                .clicked()
                            {
                                bp_action = Some(BpRowAction::Toggle {
                                    id: bp.id,
                                    enabled: !bp.enabled,
                                });
                            }
                            if ui.small_button("Condition").clicked() {
                                state.bp_condition_edit = Some((
                                    bp.id,
                                    bp.condition.clone().unwrap_or_default(),
                                    bp.skip_count,
                                ));
                            }
                            if ui.small_button("Remove").clicked() {
                                bp_action = Some(BpRowAction::Remove { id: bp.id });
                            }
                        });
                    }
                });
            if let Some(action) = bp_action {
                let message = {
                    let mcp = mcp_arc(state);
                    let mut guard = lock_mcp(&mcp);
                    match guard.session.as_mut() {
                        Some(sess) => match action {
                            BpRowAction::Toggle { id, enabled } => {
                                sess.set_breakpoint_enabled(id, enabled).map(|()| {
                                    format!(
                                        "breakpoint #{id} {}",
                                        if enabled { "enabled" } else { "disabled" }
                                    )
                                })
                            }
                            BpRowAction::Remove { id } => sess
                                .remove_breakpoint(id)
                                .map(|()| format!("breakpoint #{id} removed")),
                        }
                        .unwrap_or_else(|e| format!("breakpoint action failed: {e}")),
                        None => String::from("(no active debug session)"),
                    }
                };
                push_log(state, message);
            }
        }
        BottomTab::Patches => {
            let started = std::time::Instant::now();
            let (patches, redo) = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                guard
                    .session
                    .as_ref()
                    .map(|sess| (sess.live_patches.clone(), sess.redo_patches.clone()))
                    .unwrap_or_default()
            };
            let source = source_key(state);
            log_once(
                state,
                "patches",
                format!("{source}|{}", patches.len()),
                format!(
                    "got {} live patches in {:.3} ms",
                    patches.len(),
                    started.elapsed().as_secs_f64() * 1000.0
                ),
            );
            let mut revert: Option<Option<usize>> = None;
            let mut redo_action: Option<Option<usize>> = None;
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(format!("{} live patches", patches.len()))
                        .strong()
                        .monospace(),
                );
                if ui
                    .add_enabled(!patches.is_empty(), egui::Button::new("Revert all"))
                    .clicked()
                {
                    revert = Some(None);
                }
                if ui
                    .add_enabled(!redo.is_empty(), egui::Button::new("Redo all"))
                    .clicked()
                {
                    redo_action = Some(None);
                }
                if !redo.is_empty() {
                    ui.label(
                        egui::RichText::new(format!("{} reverted (redo available)", redo.len()))
                            .weak()
                            .small(),
                    );
                }
            });
            egui::ScrollArea::both()
                .id_salt("patches_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if patches.is_empty() && redo.is_empty() {
                        ui.label(egui::RichText::new("(no live patches)").weak());
                    }
                    for (index, (addr, original, patched, module, rva)) in
                        patches.iter().enumerate()
                    {
                        let old_hex = format_byte_slice(original);
                        let new_hex = format_byte_slice(patched);
                        ui.horizontal(|ui| {
                            if ui.link(format!("0x{addr:x}")).clicked() {
                                navigate_to(state, *addr);
                                state.center_tab = CenterTab::Disassembly;
                                state.main_open = true;
                            }
                            ui.label(
                                egui::RichText::new(format!(
                                    "#{index} {module}+0x{rva:x} len={} {old_hex} -> {new_hex}",
                                    patched.len()
                                ))
                                .monospace(),
                            );
                            if ui.small_button("Revert").clicked() {
                                revert = Some(Some(index));
                            }
                        });
                    }
                    for (index, (addr, original, patched, module, rva)) in
                        redo.iter().enumerate()
                    {
                        let old_hex = format_byte_slice(original);
                        let new_hex = format_byte_slice(patched);
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new(format!(
                                    "reverted #{index} {module}+0x{rva:x} 0x{addr:x} len={} {old_hex} -> {new_hex}",
                                    patched.len()
                                ))
                                .monospace()
                                .weak(),
                            );
                            if ui.small_button("Redo").clicked() {
                                redo_action = Some(Some(index));
                            }
                        });
                    }
                });
            if let Some(index) = revert {
                let message = {
                    let mcp = mcp_arc(state);
                    let mut guard = lock_mcp(&mcp);
                    match guard.session.as_mut() {
                        Some(sess) => match revert_live_patches(sess, index) {
                            Ok(line) => line,
                            Err(e) => format!("patch revert failed: {e}"),
                        },
                        None => String::from("(no active debug session)"),
                    }
                };
                push_log(state, message);
                invalidate_disasm_cache(state);
            }
            if let Some(index) = redo_action {
                let message = {
                    let mcp = mcp_arc(state);
                    let mut guard = lock_mcp(&mcp);
                    match guard.session.as_mut() {
                        Some(sess) => match index {
                            Some(i) => match sess.redo_patch(i) {
                                Ok((addr, len)) => {
                                    format!("redid patch at 0x{addr:x} ({len} bytes)")
                                }
                                Err(e) => format!("patch redo failed: {e}"),
                            },
                            None => match sess.redo_all_patches() {
                                Ok(len) => format!("redid all patches ({len} bytes)"),
                                Err(e) => format!("patch redo failed: {e}"),
                            },
                        },
                        None => String::from("(no active debug session)"),
                    }
                };
                push_log(state, message);
                invalidate_disasm_cache(state);
            }
        }
        BottomTab::Watch => {
            let started = std::time::Instant::now();
            let watches: Vec<(String, std::result::Result<u64, String>)> = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                guard
                    .session
                    .as_ref()
                    .map(|sess| {
                        sess.evaluate_watches()
                            .into_iter()
                            .map(|w| (w.expression, w.value))
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let source = source_key(state);
            log_once(
                state,
                "watch",
                format!("{source}|{}", watches.len()),
                format!(
                    "evaluated {} watch expressions in {:.3} ms",
                    watches.len(),
                    started.elapsed().as_secs_f64() * 1000.0
                ),
            );
            let mut remove_watch: Option<usize> = None;
            let mut clear_watches = false;
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut state.watch_input)
                        .hint_text("expression (rax, [rsp+8], dword [0x401000])"),
                );
                if ui.button("Add").clicked() && !state.watch_input.trim().is_empty() {
                    let text = state.watch_input.trim().to_string();
                    let mcp = mcp_arc(state);
                    let mut guard = lock_mcp(&mcp);
                    if let Some(sess) = guard.session.as_mut() {
                        sess.watches.push(text.clone());
                    }
                    drop(guard);
                    state.watch_input.clear();
                    push_log(state, format!("watch added: {text}"));
                }
                if ui.button("Clear").clicked() {
                    clear_watches = true;
                }
            });
            egui::ScrollArea::both()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for (index, (expression, value)) in watches.into_iter().enumerate() {
                        let val = match value {
                            Ok(v) => format!("0x{v:x}"),
                            Err(e) => e,
                        };
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new(format!("{expression} = {val}")).monospace(),
                            );
                            if ui.small_button("Remove").clicked() {
                                remove_watch = Some(index);
                            }
                        });
                    }
                });
            if let Some(index) = remove_watch {
                let mcp = mcp_arc(state);
                let mut guard = lock_mcp(&mcp);
                if let Some(sess) = guard.session.as_mut() {
                    if index < sess.watches.len() {
                        let removed = sess.watches.remove(index);
                        push_log(state, format!("watch removed: {removed}"));
                    }
                }
            }
            if clear_watches {
                let mcp = mcp_arc(state);
                let mut guard = lock_mcp(&mcp);
                if let Some(sess) = guard.session.as_mut() {
                    sess.watches.clear();
                }
                push_log(state, "watches cleared".into());
            }
        }
        BottomTab::Bookmarks => {
            let entries: Vec<(Address, String, String)> = {
                let mcp = mcp_arc(state);
                let mut guard = lock_mcp(&mcp);
                guard.sync_bookmarks();
                guard
                    .bookmarks
                    .entries
                    .iter()
                    .map(|(addr, bm)| (*addr, bm.color.clone(), bm.text.clone()))
                    .collect()
            };
            let mut remove_addr: Option<Address> = None;
            let mut clear_all = false;
            let mut nav_addr: Option<Address> = None;
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(format!("{} bookmark(s)", entries.len()))
                        .strong()
                        .monospace(),
                );
                if ui.button("Clear all").clicked() {
                    clear_all = true;
                }
                ui.label(
                    egui::RichText::new("Right-click an address > Add / edit bookmark, or Ctrl+D")
                        .weak()
                        .small(),
                );
            });
            egui::ScrollArea::both()
                .id_salt("bookmarks_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if entries.is_empty() {
                        ui.label(egui::RichText::new("(no bookmarks)").weak());
                    }
                    for (addr, color, text) in &entries {
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new("★")
                                    .monospace()
                                    .color(bookmark_color(color)),
                            );
                            if ui.link(format!("0x{addr:x}")).clicked() {
                                nav_addr = Some(*addr);
                            }
                            ui.label(egui::RichText::new(text).monospace());
                            if ui.small_button("Remove").clicked() {
                                remove_addr = Some(*addr);
                            }
                        });
                    }
                });
            if let Some(addr) = nav_addr {
                navigate_to(state, addr);
                state.center_tab = CenterTab::Disassembly;
                state.main_open = true;
            }
            if remove_addr.is_some() || clear_all {
                let messages = {
                    let mcp = mcp_arc(state);
                    let mut guard = lock_mcp(&mcp);
                    guard.sync_bookmarks();
                    let action = if clear_all { "clear" } else { "remove" };
                    match rdbg_core::bookmark_action(
                        &mut guard.bookmarks,
                        Some(action),
                        remove_addr,
                        "",
                        None,
                    ) {
                        Ok(lines) => {
                            if let Err(e) = guard.save_bookmarks() {
                                vec![format!("bookmark: {e}")]
                            } else {
                                lines
                            }
                        }
                        Err(e) => vec![format!("bookmark: {e}")],
                    }
                };
                for line in messages {
                    push_log(state, line);
                }
            }
        }
        BottomTab::ApiCalls => {
            let (enabled, calls) = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                guard
                    .session
                    .as_ref()
                    .map(|sess| (sess.api_trace_enabled, sess.api_calls.clone()))
                    .unwrap_or_default()
            };
            let mut api_action: Option<String> = None;
            let mut messages: Vec<String> = Vec::new();
            ui.horizontal(|ui| {
                if ui
                    .button(if enabled {
                        "Stop API trace"
                    } else {
                        "Start API trace"
                    })
                    .clicked()
                {
                    api_action = Some(if enabled { "off" } else { "on" }.into());
                }
                if ui.button("Clear").clicked() {
                    api_action = Some("clear".into());
                }
                ui.label("Filter:");
                ui.add(
                    egui::TextEdit::singleline(&mut state.api_filter)
                        .desired_width(180.0)
                        .hint_text("api= tid= arg= status="),
                );
                let filtered = filter_api_call_indices(&calls, &state.api_filter);
                ui.label(format!("{} / {} call(s)", filtered.len(), calls.len()));
                if ui.button("Export JSON").clicked() {
                    api_action = Some("export json api_calls.json".into());
                }
                if ui.button("Export CSV").clicked() {
                    api_action = Some("export csv api_calls.csv".into());
                }
            });
            if let Some(action) = api_action {
                let mcp = mcp_arc(state);
                let mut guard = lock_mcp(&mcp);
                match guard.session.as_mut() {
                    Some(sess) => match api_trace_action(sess, Some(action.as_str())) {
                        Ok(lines) => messages.extend(lines),
                        Err(e) => messages.push(e),
                    },
                    None => messages.push(String::from("api trace: no active debug session")),
                }
            }
            for line in messages {
                push_log(state, line);
            }
            let indices = filter_api_call_indices(&calls, &state.api_filter);
            let selected_id = state.api_selected;
            let mut clicked_id: Option<u64> = None;
            egui::ScrollArea::both()
                .id_salt("api_calls_table")
                .max_height(240.0)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    egui::Grid::new("api_calls_grid")
                        .striped(true)
                        .spacing([12.0, 2.0])
                        .show(ui, |ui| {
                            for header in [
                                "#", "ID", "TID", "Module", "API", "Args", "Address", "Caller",
                                "Return", "Status", "Time",
                            ] {
                                ui.label(egui::RichText::new(header).strong().small());
                            }
                            ui.end_row();
                            if calls.is_empty() {
                                ui.label(egui::RichText::new("(no api calls)").monospace());
                                ui.end_row();
                            }
                            for &index in &indices {
                                let call = &calls[index];
                                let selected = selected_id == Some(call.id);
                                if ui
                                    .selectable_label(selected, format!("#{}", index + 1))
                                    .clicked()
                                {
                                    clicked_id = Some(call.id);
                                }
                                let status_color = if call.status.contains("PENDING") {
                                    egui::Color32::from_rgb(230, 200, 100)
                                } else if call.status.contains("ERROR")
                                    || call.status.contains("STATUS_ACCESS")
                                    || call.status.contains("STATUS_INVALID")
                                    || call.status.contains("FAILED")
                                {
                                    egui::Color32::from_rgb(240, 110, 110)
                                } else if call.completed {
                                    egui::Color32::from_rgb(150, 210, 150)
                                } else {
                                    egui::Color32::GRAY
                                };
                                ui.label(egui::RichText::new(call.id.to_string()).monospace());
                                ui.label(egui::RichText::new(call.tid.to_string()).monospace());
                                ui.label(egui::RichText::new(&call.module).monospace());
                                ui.label(
                                    egui::RichText::new(&call.name)
                                        .monospace()
                                        .strong()
                                        .color(egui::Color32::from_rgb(130, 190, 240)),
                                );
                                ui.label(
                                    egui::RichText::new(
                                        rdbg_win32::format_api_call_args_compact(call),
                                    )
                                    .monospace(),
                                );
                                ui.label(format!("0x{:x}", call.address));
                                ui.label(format!("0x{:x}", call.caller));
                                ui.label(
                                    call.return_value
                                        .map(|v| format!("0x{v:x}"))
                                        .unwrap_or_else(|| String::from("...")),
                                );
                                ui.label(
                                    egui::RichText::new(&call.status).color(status_color),
                                );
                                ui.label(call.formatted_duration());
                                ui.end_row();
                            }
                        });
                });
            if let Some(id) = clicked_id {
                state.api_selected = Some(id);
            }
            let selected_call = state
                .api_selected
                .and_then(|id| calls.iter().find(|c| c.id == id))
                .or_else(|| indices.first().map(|&index| &calls[index]));
            if let Some(call) = selected_call {
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(format!(
                            "id={} {}!{} tid={} status={} ret={} time={}",
                            call.id,
                            call.module,
                            call.name,
                            call.tid,
                            call.status,
                            call.return_value
                                .map(|v| format!("0x{v:x}"))
                                .unwrap_or_else(|| String::from("...")),
                            call.formatted_duration()
                        ))
                        .monospace()
                        .strong(),
                    );
                    if let Some(effect) = call.side_effect {
                        ui.label(
                            egui::RichText::new(format!("non-reversible: {effect}"))
                                .small()
                                .color(egui::Color32::from_rgb(240, 160, 90)),
                        );
                    }
                });
                egui::ScrollArea::vertical()
                    .id_salt("api_call_detail")
                    .max_height(190.0)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        egui::Grid::new("api_args_grid")
                            .striped(true)
                            .spacing([12.0, 2.0])
                            .show(ui, |ui| {
                                for header in ["#", "Name", "Pre-Call Value", "Decoded"] {
                                    ui.label(egui::RichText::new(header).strong().small());
                                }
                                ui.end_row();
                                for (arg_index, arg) in call.decoded_args.iter().enumerate() {
                                    ui.label(format!("arg{}", arg_index + 1));
                                    ui.label(egui::RichText::new(&arg.name).monospace().strong());
                                    ui.label(format!("0x{:x}", arg.value));
                                    ui.label(egui::RichText::new(&arg.decoded).monospace());
                                    ui.end_row();
                                }
                            });
                        ui.add_space(4.0);
                        ui.label(egui::RichText::new("Call stack:").strong().small());
                        for frame in &call.callstack {
                            ui.label(
                                egui::RichText::new(format!(
                                    "#{} 0x{:x} {} [{}]",
                                    frame.index, frame.address, frame.symbol, frame.via
                                ))
                                .monospace(),
                            );
                        }
                        if call.callstack.is_empty() {
                            ui.label(egui::RichText::new("(unavailable)").monospace());
                        }
                    });
            }
        }
        BottomTab::Unpack => {
            let (events, images, oeps) = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                guard
                    .session
                    .as_ref()
                    .map(|sess| {
                        (
                            sess.unpack.events().to_vec(),
                            sess.unpack.images().len(),
                            sess.unpack.oep_candidates().to_vec(),
                        )
                    })
                    .unwrap_or_default()
            };
            let mut api_action: Option<String> = None;
            let mut messages: Vec<String> = Vec::new();
            ui.horizontal_wrapped(|ui| {
                if ui.button("Scan").clicked() {
                    api_action = Some(String::from("scan"));
                }
                if ui.button("Clear").clicked() {
                    api_action = Some(String::from("clear"));
                }
                ui.label(format!(
                    "{} event(s), {} image(s), {} OEP",
                    events.len(),
                    images,
                    oeps.len()
                ));
                ui.label("Path:");
                render_path_input(
                    ui,
                    &mut state.unpack_path,
                    &mut state.path_edit,
                    "unpack",
                    "dump path",
                    "Click to choose the dump output path",
                    "Dump output path",
                    "Binary",
                    "*.bin;*.exe",
                    180.0,
                    true,
                );
                ui.label("Base:");
                ui.add(
                    egui::TextEdit::singleline(&mut state.unpack_base)
                        .desired_width(110.0)
                        .hint_text("0x... (auto)"),
                );
                if ui.button("Dump").clicked() {
                    if !state.unpack_path.trim().is_empty() {
                        let base = state.unpack_base.trim().to_string();
                        api_action = Some(if base.is_empty() {
                            String::from("dump")
                        } else {
                            format!("dump {base} {}", state.unpack_path.trim())
                        });
                    }
                }
                if ui.button("Rebuild PE").clicked() {
                    if !state.unpack_path.trim().is_empty() {
                        let base = state.unpack_base.trim().to_string();
                        api_action = Some(if base.is_empty() {
                            String::from("rebuild")
                        } else {
                            format!("rebuild {base} {}", state.unpack_path.trim())
                        });
                    }
                }
            });
            if let Some(action) = api_action {
                let action = if matches!(action.as_str(), "dump" | "rebuild") {
                    let mcp = mcp_arc(state);
                    let base = {
                        let guard = lock_mcp(&mcp);
                        guard.session.as_ref().and_then(|sess| {
                            sess.unpack
                                .images()
                                .first()
                                .map(|img| img.base)
                                .or_else(|| sess.modules.first().map(|m| m.base))
                        })
                    };
                    match base {
                        Some(base) => format!("{action} 0x{base:x} {}", state.unpack_path.trim()),
                        None => String::from("scan"),
                    }
                } else {
                    action
                };
                let mcp = mcp_arc(state);
                let mut guard = lock_mcp(&mcp);
                match guard.session.as_mut() {
                    Some(sess) => match unpack_action(sess, Some(action.as_str())) {
                        Ok(lines) => messages.extend(lines),
                        Err(e) => messages.push(e),
                    },
                    None => messages.push(String::from("unpack: no active debug session")),
                }
            }
            for line in messages {
                push_log(state, line);
            }
            egui::ScrollArea::both()
                .id_salt("unpack_events_table")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    egui::Grid::new("unpack_events_grid")
                        .striped(true)
                        .spacing([12.0, 2.0])
                        .show(ui, |ui| {
                            for header in ["#", "Kind", "Address", "Risk", "Conf", "Module", "Detail", "Evidence"] {
                                ui.label(egui::RichText::new(header).strong().small());
                            }
                            ui.end_row();
                            if events.is_empty() {
                                ui.label(egui::RichText::new("(no unpacking events; click Scan)").monospace());
                                ui.end_row();
                            }
                            for ev in &events {
                                let color = if ev.kind.risk() == "high" {
                                    theme::red()
                                } else if ev.kind.risk() == "medium" {
                                    theme::orange()
                                } else {
                                    theme::blue()
                                };
                                ui.label(egui::RichText::new(ev.id.to_string()).monospace());
                                ui.label(egui::RichText::new(ev.kind.label()).monospace().strong().color(color));
                                ui.label(egui::RichText::new(format!("0x{:x}", ev.address)).monospace());
                                ui.label(egui::RichText::new(ev.kind.risk()).monospace());
                                ui.label(egui::RichText::new(format!("{} ({})", ev.confidence, ev.confidence_label())).monospace());
                                ui.label(egui::RichText::new(ev.module.as_deref().unwrap_or("-")).monospace());
                                ui.label(egui::RichText::new(&ev.detail).monospace());
                                ui.label(egui::RichText::new(ev.evidence.join("; ")).monospace().small());
                                ui.end_row();
                            }
                        });
                });
        }
        BottomTab::Coverage => {
            let started = std::time::Instant::now();
            let snapshot = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                guard.session.as_ref().map(|sess| {
                    (
                        sess.coverage.recording,
                        sess.coverage
                            .hits()
                            .iter()
                            .take(200)
                            .map(|(a, c)| (*a, *c))
                            .collect::<Vec<_>>(),
                    )
                })
            };
            if let Some((recording, hits)) = snapshot {
                let source = source_key(state);
                log_once(
                    state,
                    "coverage",
                    format!("{source}|{recording}|{}", hits.len()),
                    format!(
                        "got {} coverage addresses in {:.3} ms",
                        hits.len(),
                        started.elapsed().as_secs_f64() * 1000.0
                    ),
                );
                ui.horizontal(|ui| {
                    let label = if recording {
                        "Stop recording"
                    } else {
                        "Start recording"
                    };
                    if ui.button(label).clicked() {
                        let mcp = mcp_arc(state);
                        let mut guard = lock_mcp(&mcp);
                        if let Some(sess) = guard.session.as_mut() {
                            sess.coverage.recording = !sess.coverage.recording;
                        }
                    }
                    ui.label(format!("{} addresses observed", hits.len()));
                });
                egui::ScrollArea::both()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for (addr, count) in hits {
                            ui.label(
                                egui::RichText::new(format!("0x{addr:x}: {count} hits")).monospace(),
                            );
                        }
                    });
            }
        }
        BottomTab::Trace => {
            let started = std::time::Instant::now();
            let snapshot = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                guard.session.as_ref().map(|sess| {
                    (
                        sess.trace.enabled,
                        sess.trace
                            .entries()
                            .iter()
                            .rev()
                            .take(200)
                            .map(|e| (e.index, e.address, e.instruction.clone()))
                            .collect::<Vec<_>>(),
                    )
                })
            };
            if let Some((enabled, entries)) = snapshot {
                let source = source_key(state);
                log_once(
                    state,
                    "trace",
                    format!("{source}|{enabled}|{}", entries.len()),
                    format!(
                        "got {} trace entries (trace {}) in {:.3} ms",
                        entries.len(),
                        if enabled { "on" } else { "off" },
                        started.elapsed().as_secs_f64() * 1000.0
                    ),
                );
                ui.horizontal(|ui| {
                    if ui.button("Enable trace").clicked() {
                        let mcp = mcp_arc(state);
                        let mut guard = lock_mcp(&mcp);
                        if let Some(sess) = guard.session.as_mut() {
                            sess.trace.enabled = true;
                        }
                    }
                    if ui.button("Disable").clicked() {
                        let mcp = mcp_arc(state);
                        let mut guard = lock_mcp(&mcp);
                        if let Some(sess) = guard.session.as_mut() {
                            sess.trace.enabled = false;
                        }
                    }
                    let state_label = if enabled { "on" } else { "off" };
                    ui.label(format!("{} traced ({state_label})", entries.len()));
                });
                egui::ScrollArea::both()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for (index, address, instruction) in entries {
                            ui.label(
                                egui::RichText::new(format!(
                                    "[{index}] 0x{address:x}  {instruction}"
                                ))
                                .monospace(),
                            );
                        }
                    });
            }
        }
        BottomTab::Maps => {
            let started = std::time::Instant::now();
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("Memory map").strong());
                ui.add(
                    egui::TextEdit::singleline(&mut state.filter_text)
                        .hint_text("Filter address / module / section / flag...")
                        .desired_width(240.0),
                );
                ui.checkbox(&mut state.maps_suspicious_only, "Suspicious only");
            });
            let rows = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                guard.session.as_ref().map(|sess| sess.memory_map())
            };
            let mut goto_addr: Option<Address> = None;
            if let Some(rows) = rows {
                let source = source_key(state);
                log_once(
                    state,
                    "maps",
                    format!("{source}|{}", rows.len()),
                    format!(
                        "got {} memory regions in {:.3} ms",
                        rows.len(),
                        started.elapsed().as_secs_f64() * 1000.0
                    ),
                );
                let summary = format_memory_map_summary(&rows);
                ui.label(egui::RichText::new(summary).monospace().weak().small());
                ui.separator();
                let q = state.filter_text.to_ascii_lowercase();
                let suspicious_only = state.maps_suspicious_only;
                let cursor = state.cursor_addr;
                let headers = ["Address", "Size", "Party", "Info", "Prot", "Type", "Init", "Flags"];
                egui::ScrollArea::both()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        egui::Grid::new("maps_grid")
                            .striped(true)
                            .spacing([14.0, 2.0])
                            .show(ui, |ui| {
                                for header in headers {
                                    ui.label(egui::RichText::new(header).strong().small());
                                }
                                ui.end_row();
                                for r in &rows {
                                    if suspicious_only && !r.suspicious() {
                                        continue;
                                    }
                                    if !q.is_empty() && !r.matches_filter(&q) {
                                        continue;
                                    }
                                    let selected = cursor >= r.base && cursor < r.end();
                                    let flags = if r.flags.is_empty() {
                                        String::from("-")
                                    } else {
                                        r.flags.join(",")
                                    };
                                    let cells = [
                                        format!("0x{:016x}", r.base),
                                        format!("0x{:x}", r.size),
                                        String::from(r.party.code()),
                                        r.info.clone(),
                                        rdbg_win32::protection_code(r.protection),
                                        String::from(r.party.type_name()),
                                        rdbg_win32::protection_code(r.allocation_protection),
                                        flags,
                                    ];
                                    for (index, text) in cells.into_iter().enumerate() {
                                        let mut rich = egui::RichText::new(text).monospace();
                                        if r.suspicious() {
                                            rich = rich.color(if r.flags.contains(&"GUARD") && !r.flags.contains(&"RWX") && !r.flags.contains(&"MANUAL_PE") {
                                                theme::orange()
                                            } else {
                                                theme::red()
                                            });
                                        } else if r.party == rdbg_win32::MemoryParty::Image {
                                            rich = rich.color(theme::blue());
                                        }
                                        let response = ui.selectable_label(selected, if selected { rich.strong() } else { rich });
                                        if index == 0 && response.clicked() {
                                            goto_addr = Some(r.base);
                                        }
                                        if index == 0 {
                                            response.on_hover_text(format!(
                                                "{}  size=0x{:x}\nclick: select, double-click: open Hex",
                                                r.info, r.size
                                            )).double_clicked()
                        .then(|| goto_addr = Some(r.base));
                                        }
                                    }
                                    ui.end_row();
                                }
                            });
                    });
            }
            if let Some(addr) = goto_addr {
                state.cursor_addr = addr;
                state.cursor_input = format!("0x{addr:x}");
                state.hex_addr_input = format!("0x{addr:x}");
                state.scroll_to_cursor = true;
            }
        }
        BottomTab::Modules => {
            let started = std::time::Instant::now();
            let mut load_request: Option<String> = None;
            let mut unload_request: Option<String> = None;
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut state.filter_text)
                        .hint_text("Filter...")
                        .desired_width(220.0),
                );
                ui.separator();
                render_path_input(
                    ui,
                    &mut state.module_load_input,
                    &mut state.path_edit,
                    "module",
                    "Browse for DLL...",
                    "Click to browse for a DLL or PE to load",
                    "Select module to load",
                    "Module",
                    "*.dll;*.exe",
                    360.0,
                    false,
                );
                if ui.button("Load module").clicked()
                    && !state.module_load_input.trim().is_empty()
                {
                    load_request = Some(state.module_load_input.trim().to_string());
                }
            });
            let modules = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                guard.session.as_ref().map(|sess| sess.modules.clone())
            };
            if let Some(modules) = modules {
                let source = source_key(state);
                log_once(
                    state,
                    "modules",
                    format!("{source}|{}", modules.len()),
                    format!(
                        "got {} modules in {:.3} ms",
                        modules.len(),
                        started.elapsed().as_secs_f64() * 1000.0
                    ),
                );
                let q = state.filter_text.to_ascii_lowercase();
                egui::ScrollArea::both()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for m in &modules {
                            if q.is_empty()
                                || m.name.to_ascii_lowercase().contains(&q)
                                || m.path.to_ascii_lowercase().contains(&q)
                            {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        egui::RichText::new(format!(
                                            "0x{:x}  0x{:x}  {:<24}  {}",
                                            m.base,
                                            m.base + m.size,
                                            m.name,
                                            m.path
                                        ))
                                        .monospace(),
                                    );
                                    if ui.small_button("Unload").clicked() {
                                        unload_request = Some(m.name.clone());
                                    }
                                });
                            }
                        }
                    });
            }
            if let Some(path) = load_request {
                let action_started = std::time::Instant::now();
                let result = {
                    let mcp = mcp_arc(state);
                    let mut guard = lock_mcp(&mcp);
                    guard
                        .session
                        .as_mut()
                        .map(|sess| sess.load_memory_module(&path))
                };
                let elapsed = action_started.elapsed().as_secs_f64() * 1000.0;
                match result {
                    Some(Ok(module)) => {
                        push_log(
                            state,
                            format!(
                                "loaded module {} at 0x{:x} in {elapsed:.3} ms",
                                module.name, module.base
                            ),
                        );
                        state.module_load_input.clear();
                        invalidate_disasm_cache(state);
                        state.module_symbols_key.clear();
                    }
                    Some(Err(e)) => push_log(state, format!("load module failed: {e}")),
                    None => push_log(state, "(no active debug session)".into()),
                }
            }
            if let Some(name) = unload_request {
                let action_started = std::time::Instant::now();
                let result = {
                    let mcp = mcp_arc(state);
                    let mut guard = lock_mcp(&mcp);
                    guard
                        .session
                        .as_mut()
                        .map(|sess| sess.unload_memory_module(&name))
                };
                let elapsed = action_started.elapsed().as_secs_f64() * 1000.0;
                match result {
                    Some(Ok(module)) => {
                        push_log(
                            state,
                            format!("unloaded module {module} in {elapsed:.3} ms"),
                        );
                        invalidate_disasm_cache(state);
                        state.module_symbols_key.clear();
                    }
                    Some(Err(e)) => push_log(state, format!("unload module failed: {e}")),
                    None => push_log(state, "(no active debug session)".into()),
                }
            }
        }
        BottomTab::Symbols => {
            let started = std::time::Instant::now();
            let modules = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                guard.session.as_ref().map(|sess| sess.modules.clone())
            };
            if let Some(modules) = modules {
                let key = format!(
                    "{}|{}",
                    source_key(state),
                    modules
                        .iter()
                        .map(|m| format!("{}@0x{:x}", m.name, m.base))
                        .collect::<Vec<_>>()
                        .join(",")
                );
                if state.module_symbols_key != key {
                    let mut rows = collect_module_exports(&modules);
                    let translation = current_address_translation(state);
                    let main_name = modules
                        .first()
                        .map(|m| m.name.clone())
                        .unwrap_or_else(|| String::from("<main>"));
                    for symbol in &state.pdb_symbols {
                        rows.push(ModuleSymbolEntry {
                            address: rdbg_mcp::apply_address_translation(translation, symbol.address),
                            module: main_name.clone(),
                            name: symbol.name.clone(),
                            kind: "pdb",
                        });
                    }
                    rows.sort_by(|a, b| a.module.cmp(&b.module).then(a.address.cmp(&b.address)));
                    let count = rows.len();
                    state.module_symbols = rows;
                    state.module_symbols_key = key;
                    push_log(
                        state,
                        format!(
                            "{count} symbols collected from {} modules in {:.3} ms",
                            modules.len(),
                            started.elapsed().as_secs_f64() * 1000.0
                        ),
                    );
                }
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut state.symbols_bottom_filter)
                            .hint_text("filter module / symbol / address...")
                            .desired_width(300.0),
                    );
                    ui.label(
                        egui::RichText::new(format!(
                            "{} symbols in {} modules",
                            state.module_symbols.len(),
                            modules.len()
                        ))
                        .weak()
                        .small()
                        .monospace(),
                    );
                });
                let needle = state.symbols_bottom_filter.trim().to_ascii_lowercase();
                let filtered: Vec<usize> = state
                    .module_symbols
                    .iter()
                    .enumerate()
                    .filter(|(_, e)| {
                        needle.is_empty()
                            || e.module.to_ascii_lowercase().contains(&needle)
                            || e.name.to_ascii_lowercase().contains(&needle)
                            || format!("{:x}", e.address).contains(&needle)
                    })
                    .map(|(idx, _)| idx)
                    .collect();
                let mut clicked: Option<Address> = None;
                let rows = &state.module_symbols;
                egui::ScrollArea::both()
                    .id_salt("bottom_symbols_scroll")
                    .auto_shrink([false, false])
                    .show_rows(ui, 18.0, filtered.len(), |ui, range| {
                        for index in range {
                            let entry = &rows[filtered[index]];
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new(format!("0x{:016x}", entry.address))
                                        .monospace()
                                        .color(theme::cyan()),
                                );
                                if ui
                                    .link(egui::RichText::new(&entry.module).monospace().color(theme::yellow()))
                                    .clicked()
                                {
                                    clicked = Some(entry.address);
                                }
                                ui.label(
                                    egui::RichText::new(&entry.name)
                                        .monospace()
                                        .strong(),
                                );
                                ui.label(
                                    egui::RichText::new(entry.kind)
                                        .monospace()
                                        .small()
                                        .color(if entry.kind == "pdb" {
                                            theme::green()
                                        } else {
                                            theme::orange()
                                        }),
                                );
                            });
                        }
                    });
                if let Some(addr) = clicked {
                    navigate_to(state, addr);
                    state.center_tab = CenterTab::Disassembly;
                    state.main_open = true;
                }
            }
        }
        BottomTab::Threads => {
            let started = std::time::Instant::now();
            let snapshot = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                guard.session.as_ref().map(|sess| {
                    (
                        sess.threads.clone(),
                        sess.active_tid,
                        sess.modules.clone(),
                    )
                })
            };
            let mut pending_action: Option<(&'static str, u32)> = None;
            if let Some((threads, active_tid, modules)) = snapshot {
                let source = source_key(state);
                log_once(
                    state,
                    "threads",
                    format!("{source}|{}", threads.len()),
                    format!(
                        "got {} threads in {:.3} ms",
                        threads.len(),
                        started.elapsed().as_secs_f64() * 1000.0
                    ),
                );
                egui::ScrollArea::both()
                    .id_salt("threads_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        egui::Grid::new("threads_grid")
                            .striped(true)
                            .num_columns(8)
                            .spacing([16.0, 4.0])
                            .show(ui, |ui| {
                                for h in [
                                    "TID",
                                    "CURRENT",
                                    "START",
                                    "IP",
                                    "TEB",
                                    "SUSPENDED",
                                    "MODULE",
                                    "ACTIONS",
                                ] {
                                    ui.label(egui::RichText::new(h).weak().small());
                                }
                                ui.end_row();
                                let mut clicked: Option<Address> = None;
                                for t in &threads {
                                    let current = t.tid == active_tid;
                                    if current {
                                        ui.label(
                                            egui::RichText::new(format!("{}", t.tid))
                                                .monospace()
                                                .strong()
                                                .color(theme::orange()),
                                        );
                                    } else if ui
                                        .link(
                                            egui::RichText::new(format!("{}", t.tid))
                                                .monospace()
                                                .strong()
                                                .color(theme::cyan()),
                                        )
                                        .on_hover_text("Select this thread as current")
                                        .clicked()
                                    {
                                        pending_action = Some(("select", t.tid));
                                    }
                                    ui.label(
                                        egui::RichText::new(if current { "*" } else { "" })
                                            .monospace()
                                            .color(theme::green()),
                                    );
                                    ui.label(
                                        egui::RichText::new(format!("0x{:x}", t.start_address))
                                            .monospace()
                                            .color(theme::muted()),
                                    );
                                    if ui
                                        .link(
                                            egui::RichText::new(format!(
                                                "0x{:x}",
                                                t.instruction_pointer
                                            ))
                                            .monospace()
                                            .color(theme::cyan()),
                                        )
                                        .clicked()
                                    {
                                        clicked = Some(t.instruction_pointer);
                                    }
                                    ui.label(
                                        egui::RichText::new(format!("0x{:x}", t.teb_address))
                                            .monospace()
                                            .color(theme::muted()),
                                    );
                                    ui.label(
                                        egui::RichText::new(if t.suspended { "yes" } else { "no" })
                                            .monospace()
                                            .color(if t.suspended {
                                                theme::yellow()
                                            } else {
                                                theme::green()
                                            }),
                                    );
                                    ui.label(
                                        egui::RichText::new(module_label(
                                            &modules,
                                            t.instruction_pointer,
                                        ))
                                        .monospace()
                                        .color(theme::yellow()),
                                    );
                                    ui.horizontal(|ui| {
                                        if ui.small_button("Suspend").clicked() {
                                            pending_action = Some(("suspend", t.tid));
                                        }
                                        if ui.small_button("Resume").clicked() {
                                            pending_action = Some(("resume", t.tid));
                                        }
                                        if ui.small_button("Kill").clicked() {
                                            pending_action = Some(("kill", t.tid));
                                        }
                                    });
                                    ui.end_row();
                                }
                                if let Some(addr) = clicked {
                                    navigate_to(state, addr);
                                    state.center_tab = CenterTab::Disassembly;
                                }
                            });
                    });
            }
            if let Some((action, tid)) = pending_action {
                let action_started = std::time::Instant::now();
                let result: Option<std::result::Result<String, String>> = {
                    let mcp = mcp_arc(state);
                    let mut guard = lock_mcp(&mcp);
                    guard.session.as_mut().map(|sess| {
                        let result = match action {
                            "select" => sess
                                .select_thread(tid)
                                .map(|_| format!("thread {tid} selected")),
                            "suspend" => sess.suspend_thread(tid).map(|prev| {
                                format!("thread {tid} suspended (count {})", prev.saturating_add(1))
                            }),
                            "resume" => sess.resume_thread(tid).map(|prev| {
                                format!("thread {tid} resumed (count {})", prev.saturating_sub(1))
                            }),
                            "kill" => sess
                                .terminate_thread(tid)
                                .map(|_| format!("thread {tid} terminated")),
                            _ => Ok(String::from("unknown thread action")),
                        };
                        result.map_err(|e| e.to_string())
                    })
                };
                let elapsed = action_started.elapsed().as_secs_f64() * 1000.0;
                match result {
                    Some(Ok(message)) => push_log(state, format!("{message} in {elapsed:.3} ms")),
                    Some(Err(e)) => push_log(state, format!("thread {tid} {action} failed: {e}")),
                    None => push_log(state, "(no active debug session)".into()),
                }
            }
        }
        BottomTab::Diagnostics => render_diagnostics_tab(ui, state),
        BottomTab::History => {
            ui.horizontal(|ui| {
                if ui.button("Clear history").clicked() {
                    state.stop_history.clear();
                }
                ui.label(
                    egui::RichText::new(format!("{} stops (latest first)", state.stop_history.len()))
                        .weak()
                        .small(),
                );
            });
            egui::ScrollArea::both()
                .id_salt("history_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if state.stop_history.is_empty() {
                        ui.label(egui::RichText::new("(no stops recorded yet)").weak());
                    }
                    let mut nav = None;
                    for entry in state.stop_history.iter().rev() {
                        ui.horizontal(|ui| {
                            if ui.link(format!("0x{:x}", entry.address)).clicked() {
                                nav = Some(entry.address);
                            }
                            ui.label(
                                egui::RichText::new(format!(
                                    "tid={}  {}",
                                    entry.tid, entry.reason
                                ))
                                .monospace(),
                            );
                        });
                    }
                    if let Some(addr) = nav {
                        state.cursor_addr = addr;
                        state.center_tab = CenterTab::Disassembly;
                        state.main_open = true;
                        state.scroll_to_cursor = true;
                    }
                });
        }
        BottomTab::Mcp => {
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("Filter:").small());
                ui.add(
                    egui::TextEdit::singleline(&mut state.mcp_filter)
                        .desired_width(220.0)
                        .hint_text("tool or text..."),
                );
                let entries = state.activity.entries();
                ui.label(
                    egui::RichText::new(format!("{} calls", entries.len()))
                        .weak()
                        .small(),
                );
            });
            let entries = state.activity.entries();
            let filter = state.mcp_filter.trim().to_lowercase();
            egui::ScrollArea::both()
                .id_salt("mcp_journal_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    let mut shown = 0usize;
                    for entry in entries.iter().rev() {
                        let status = match entry.status {
                            rdbg_mcp::ActivityStatus::Running => "running",
                            rdbg_mcp::ActivityStatus::Done => "ok",
                            rdbg_mcp::ActivityStatus::Error => "error",
                        };
                        let line = format!(
                            "#{} {} {} args=[{}] {}",
                            entry.sequence, status, entry.tool, entry.args_text, entry.summary
                        );
                        if !filter.is_empty() && !line.to_lowercase().contains(&filter) {
                            continue;
                        }
                        shown += 1;
                        let duration = entry
                            .finished_at
                            .map(|end| {
                                end.saturating_duration_since(entry.started_at)
                                    .as_secs_f64()
                                    * 1000.0
                            })
                            .unwrap_or(0.0);
                        let color = match entry.status {
                            rdbg_mcp::ActivityStatus::Running => theme::yellow(),
                            rdbg_mcp::ActivityStatus::Done => theme::green(),
                            rdbg_mcp::ActivityStatus::Error => theme::red(),
                        };
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new(format!("#{}", entry.sequence))
                                    .monospace()
                                    .color(theme::muted()),
                            );
                            ui.label(
                                egui::RichText::new(format!("{status:>7} {:.1}ms", duration))
                                    .monospace()
                                    .color(color),
                            );
                            ui.label(
                                egui::RichText::new(format!(
                                    "{} ({}) -> {}",
                                    entry.tool, entry.args_text, entry.summary
                                ))
                                .monospace(),
                            );
                        });
                    }
                    if shown == 0 {
                        ui.label(egui::RichText::new("(no MCP calls recorded)").weak());
                    }
                });
        }
        BottomTab::Console => {
            ui.horizontal(|ui| {
                if ui.button("Clear Console").clicked() {
                    state.console_log.clear();
                }
                ui.label(
                    egui::RichText::new(format!("{} lines", state.console_log.len()))
                        .weak()
                        .small(),
                );
            });
            egui::ScrollArea::both()
                .id_salt("console_log_scroll")
                .stick_to_bottom(true)
                .auto_shrink([false, false])
                .max_height(120.0)
                .show(ui, |ui| {
                    for line in &state.console_log {
                        let mut rich = egui::RichText::new(line).monospace();
                        if line.starts_with(ERROR_LOG_PREFIX) {
                            rich = rich.color(theme::red()).strong();
                        }
                        ui.label(rich);
                    }
                });
            ui.horizontal(|ui| {
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut state.console_input)
                        .desired_width(f32::INFINITY)
                        .hint_text("debug command (regs, si, so, c, stack, bt, e dbg.trace=true)..."),
                );
                if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    let cmd = state.console_input.trim().to_string();
                    if !cmd.is_empty() {
                        execute_console_cmd(state, &cmd);
                    }
                    state.console_input.clear();
                }
            });
        }
    }
}


