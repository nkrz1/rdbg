use super::*;

pub(crate) fn hex_view_region(source: &dyn MemorySource, addr: Address) -> (Address, u64) {
    if let Ok(regions) = source.regions() {
        if let Some(region) = regions
            .iter()
            .find(|r| addr >= r.base && addr < r.base.saturating_add(r.size))
        {
            return (region.base, region.size.max(16));
        }
    }
    (addr & !0xF, 0x1000)
}

pub(crate) fn render_bindiff_tab(ui: &mut egui::Ui, state: &mut GuiState) {
    ui.horizontal(|ui| {
        ui.label("Other PE:");
        ui.add(
            egui::TextEdit::singleline(&mut state.bindiff_path)
                .hint_text("path of the PE to compare with the current target"),
        );
        if ui.button("Compare").clicked() {
            let other = state.bindiff_path.trim().to_string();
            let current = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                guard
                    .pe_path
                    .clone()
                    .unwrap_or_else(|| state.target_path.clone())
            };
            state.bindiff_lines = if other.is_empty() {
                vec![String::from("enter the path of the PE to compare")]
            } else if current.is_empty() {
                vec![String::from("open a PE first")]
            } else {
                match rdbg_mcp::diff_pe_files(&current, &other) {
                    Ok(diff) => rdbg_mcp::format_bin_diff(&diff, 500),
                    Err(e) => vec![format!("binary diff failed: {e}")],
                }
            };
            for line in state.bindiff_lines.clone() {
                push_log(state, line);
            }
        }
    });
    ui.separator();
    egui::ScrollArea::both()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            if state.bindiff_lines.is_empty() {
                ui.label(
                    egui::RichText::new("Choose another PE file and click Compare.").weak(),
                );
            }
            for line in &state.bindiff_lines {
                ui.label(egui::RichText::new(line).monospace());
            }
        });
}

fn hex_layout_job(
    bytes: &[u8],
    count: usize,
    row_addr: Address,
    diffs: &[MemoryByteDiff],
    font_id: egui::FontId,
) -> egui::text::LayoutJob {
    let mut job = egui::text::LayoutJob::default();
    for index in 0..16 {
        let text = if index < count {
            format!("{:02x} ", bytes[index])
        } else {
            String::from("   ")
        };
        let changed = index < count
            && diffs
                .iter()
                .any(|diff| diff.address == row_addr.saturating_add(index as u64));
        let color = if changed {
            theme::red()
        } else {
            theme::text()
        };
        job.append(
            &text,
            0.0,
            egui::TextFormat {
                font_id: font_id.clone(),
                color,
                ..Default::default()
            },
        );
    }
    job
}

pub(crate) fn render_hex_tab(ui: &mut egui::Ui, state: &mut GuiState) {
    let bookmarks = bookmark_marks(state);
    ui.horizontal(|ui| {
        let input = ui.add(
            egui::TextEdit::singleline(&mut state.hex_addr_input)
                .hint_text("address or expression (rsp, 0x401000)"),
        );
        let enter = input.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        if ui.button("Go").clicked() || enter {
            let evaluated = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                match &guard.session {
                    Some(sess) => sess.eval(&state.hex_addr_input).ok(),
                    None => parse_hex(&state.hex_addr_input),
                }
            };
            if let Some(a) = evaluated {
                let addr = translate_address(state, a);
                state.cursor_addr = addr;
                state.cursor_input = format!("0x{addr:x}");
                state.scroll_to_cursor = true;
                push_log(state, format!("hex goto 0x{addr:x}"));
            }
        }
    });
    ui.horizontal(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut state.hex_search_input)
                .hint_text("search hex (e.g. 4D 5A)"),
        );
        if ui.button("Find Hex").clicked() && !state.hex_search_input.trim().is_empty() {
            let q = state.hex_search_input.clone();
            let hit = active_source(state)
                .and_then(|(src, _, _)| search_hex(src.as_ref(), &q).ok())
                .and_then(|v| v.into_iter().next());
            if let Some(h) = hit {
                state.cursor_addr = h.address;
                state.hex_addr_input = format!("0x{:x}", h.address);
                state.scroll_to_cursor = true;
                push_log(state, format!("hex match at 0x{:x}", h.address));
            }
        }
    });
    let started = std::time::Instant::now();
    let source_info = active_source(state).map(|(src, _, default_addr)| {
        let addr = if state.cursor_addr != 0 {
            state.cursor_addr
        } else {
            default_addr
        };
        let (base, size) = hex_view_region(src.as_ref(), addr);
        (src, addr, base, size)
    });
    if let Some((_, _, region_base, region_size)) = &source_info {
        let source = source_key(state);
        log_once(
            state,
            "hex",
            format!("{source}|{region_base:x}|{region_size:x}"),
            format!(
                "hex region 0x{region_base:x} ({region_size} bytes) loaded in {:.3} ms",
                started.elapsed().as_secs_f64() * 1000.0
            ),
        );
    }
    if let Some((_, _, region_base, region_size)) = &source_info {
        let region_base = *region_base;
        let region_size = (*region_size).min(0x10000);
        let mut messages: Vec<String> = Vec::new();
        let mut new_diff: Option<Vec<MemoryByteDiff>> = None;
        let mut clear_diff = false;
        ui.horizontal(|ui| {
            ui.label("Snapshot:");
            ui.add(
                egui::TextEdit::singleline(&mut state.hex_snapshot_name)
                    .hint_text("snapshot name"),
            );
            if ui.button("Save region").clicked() {
                let name = if state.hex_snapshot_name.trim().is_empty() {
                    format!("snap_{region_base:x}")
                } else {
                    state.hex_snapshot_name.trim().to_string()
                };
                state.hex_snapshot_name = name.clone();
                let mcp = mcp_arc(state);
                let mut guard = lock_mcp(&mcp);
                let line = match guard.session.as_mut() {
                    Some(sess) => match sess.save_memory_snapshot(&name, region_base, region_size as usize) {
                        Ok(()) => format!("snapshot saved: {name} ({region_size} bytes at 0x{region_base:x})"),
                        Err(e) => format!("snapshot failed: {e}"),
                    },
                    None => String::from("snapshot: no active debug session"),
                };
                messages.push(line);
            }
            if ui.button("Diff last").clicked() {
                let mcp = mcp_arc(state);
                let mut guard = lock_mcp(&mcp);
                match guard.session.as_mut() {
                    Some(sess) => match sess.snapshots.last().cloned() {
                        Some(snapshot) => match sess.diff_memory_snapshot(&snapshot.name) {
                            Ok(diffs) => {
                                messages.extend(rdbg_core::format_snapshot_diff(&snapshot, &diffs));
                                new_diff = Some(diffs);
                            }
                            Err(e) => messages.push(format!("snapshot diff failed: {e}")),
                        },
                        None => messages.push(String::from("no snapshot saved")),
                    },
                    None => messages.push(String::from("snapshot: no active debug session")),
                }
            }
            if !state.hex_diff.is_empty() && ui.button("Clear diff").clicked() {
                clear_diff = true;
            }
            if !state.hex_diff.is_empty() {
                ui.label(format!("{} changed byte(s)", state.hex_diff.len()));
            }
        });
        for line in messages {
            push_log(state, line);
        }
        if let Some(diffs) = new_diff {
            state.hex_diff = diffs;
        }
        if clear_diff {
            state.hex_diff.clear();
        }
    }
    let row_h = 20.0;
    if let Some((src, cursor_addr, region_base, region_size)) = source_info {
        let total_rows = ((region_size / 16).max(1)).min(usize::MAX as u64) as usize;
        let scroll_target = if state.scroll_to_cursor {
            Some((((cursor_addr.saturating_sub(region_base)) / 16) as f32) * row_h)
        } else {
            None
        };
        if state.scroll_to_cursor {
            state.scroll_to_cursor = false;
        }
        let mut nav: Option<Address> = None;
        let mut goto_disasm: Option<Address> = None;
        let mut hex_edit_req: Option<(Address, String)> = None;
        let mut bp_action: Option<RowMenuAction> = None;
        egui::ScrollArea::both()
            .id_salt("hex_main")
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
                    .min(total_rows);
                let visible = ((view_h / row_h).ceil() as usize).saturating_add(8);
                let last = first.saturating_add(visible).min(total_rows);
                if first > 0 {
                    ui.add_space(first as f32 * row_h);
                }
                for row in first..last {
                    let row_addr = region_base.saturating_add((row as u64).saturating_mul(16));
                    let mut bytes = [0u8; 16];
                    let n = src.read_bytes(row_addr, &mut bytes).unwrap_or(0);
                    let hex_compact: String = bytes[..n]
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>();
                    let hex: String = bytes[..n]
                        .iter()
                        .map(|b| format!("{b:02x} "))
                        .collect::<String>();
                    let ascii: String = bytes[..n]
                        .iter()
                        .map(|&b| {
                            if (0x20..=0x7E).contains(&b) {
                                b as char
                            } else {
                                '.'
                            }
                        })
                        .collect();
                    let is_cursor = cursor_addr >= row_addr
                        && cursor_addr < row_addr.saturating_add(16);
                    ui.allocate_ui_with_layout(
                        egui::vec2(ui.available_width().max(600.0), row_h),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            let mut frame = egui::Frame::none();
                            if is_cursor {
                                frame = frame.fill(egui::Color32::from_rgb(34, 52, 58));
                            }
                            frame.show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.set_min_height(row_h - 2.0);
                                ui.horizontal(|ui| {
                                    let addr_resp = ui.add(
                                        egui::Label::new(
                                            egui::RichText::new(format!("0x{row_addr:016x}"))
                                                .monospace()
                                                .color(theme::orange()),
                                        )
                                        .sense(egui::Sense::click()),
                                    );
                                    if addr_resp.clicked() {
                                        nav = Some(row_addr);
                                    }
                                    if let Some((color, _)) = bookmarks.get(&row_addr) {
                                        ui.label(
                                            egui::RichText::new("★")
                                                .monospace()
                                                .color(*color),
                                        );
                                    }
                                    addr_resp.context_menu(|ui| {
                                        if ui.button("Copy address").clicked() {
                                            ui.ctx().copy_text(format!("0x{row_addr:x}"));
                                            ui.close_menu();
                                        }
                                        if ui.button("Copy hex bytes").clicked() {
                                            ui.ctx().copy_text(format_copy_bytes(&hex_compact));
                                            ui.close_menu();
                                        }
                                        if ui.button("Copy ASCII").clicked() {
                                            ui.ctx().copy_text(ascii.clone());
                                            ui.close_menu();
                                        }
                                        ui.separator();
                                        if ui.button("Set RIP here").clicked() {
                                            bp_action = Some(RowMenuAction::SetRip(row_addr));
                                            ui.close_menu();
                                        }
                                        if ui.button("Run to here (F4)").clicked() {
                                            bp_action = Some(RowMenuAction::RunToCursor(row_addr));
                                            ui.close_menu();
                                        }
                                        if ui.button("Add to Watch").clicked() {
                                            bp_action = Some(RowMenuAction::AddWatch(row_addr));
                                            ui.close_menu();
                                        }
                                        if ui.button("Add / edit bookmark").clicked() {
                                            bp_action = Some(RowMenuAction::Bookmark(row_addr));
                                            ui.close_menu();
                                        }
                                        if ui.button("Edit bytes...").clicked() {
                                            hex_edit_req = Some((row_addr, format_copy_bytes(&hex_compact)));
                                            ui.close_menu();
                                        }
                                        ui.menu_button("Breakpoints", |ui| {
                                            if let Some(chosen) = breakpoint_menu_items(ui, row_addr) {
                                                bp_action = Some(chosen);
                                            }
                                        });
                                        ui.separator();
                                        if ui.button("Go to Disassembly").clicked() {
                                            goto_disasm = Some(row_addr);
                                            ui.close_menu();
                                        }
                                    });
                                    let hex_widget = if state.hex_diff.is_empty() {
                                        egui::Label::new(
                                            egui::RichText::new(format!("{hex:<48}"))
                                                .monospace()
                                                .color(theme::text()),
                                        )
                                    } else {
                                        let font_id = egui::TextStyle::Monospace
                                            .resolve(ui.style());
                                        egui::Label::new(hex_layout_job(
                                            &bytes,
                                            n,
                                            row_addr,
                                            &state.hex_diff,
                                            font_id,
                                        ))
                                    };
                                    let hex_resp = ui.add(hex_widget.sense(egui::Sense::click()));
                                    if hex_resp.double_clicked() {
                                        hex_edit_req = Some((row_addr, format_copy_bytes(&hex_compact)));
                                    } else if hex_resp.clicked() {
                                        nav = Some(row_addr);
                                    }
                                    ui.label(
                                        egui::RichText::new(format!("|{ascii:<16}|"))
                                            .monospace()
                                            .color(theme::muted()),
                                    );
                                });
                            });
                        },
                    );
                }
                if last < total_rows {
                    ui.add_space((total_rows - last) as f32 * row_h);
                }
            });
        if let Some(dst) = nav {
            state.cursor_addr = dst;
            state.hex_addr_input = format!("0x{dst:x}");
        }
        if let Some(dst) = goto_disasm {
            navigate_to(state, dst);
            state.center_tab = CenterTab::Disassembly;
            state.main_open = true;
        }
        if let Some(req) = hex_edit_req {
            state.hex_edit = Some(req);
        }
        if let Some(action) = bp_action {
            apply_row_action(state, action);
        }
    }
    ui.horizontal(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut state.hex_write_input)
                .hint_text("write hex bytes at current address (e.g. 9090)"),
        );
        if ui.button("Write").clicked() && state.cursor_addr != 0 {
            if let Some(bytes) = decode_hex_bytes(&state.hex_write_input) {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                if let Some(sess) = &guard.session {
                    let started = std::time::Instant::now();
                    match sess.memory().write_bytes(state.cursor_addr, &bytes) {
                        Ok(written) => push_log(
                            state,
                            format!(
                                "wrote {written} bytes at 0x{:x} in {:.3} ms",
                                state.cursor_addr,
                                started.elapsed().as_secs_f64() * 1000.0
                            ),
                        ),
                        Err(e) => push_log(state, format!("write 0x{:x} failed: {e}", state.cursor_addr)),
                    }
                }
            }
        }
    });
}

pub(crate) fn render_imports_tab(ui: &mut egui::Ui, state: &mut GuiState) {
    let started = std::time::Instant::now();
    let source = source_key(state);
    let (module_count, function_count) = {
        let mcp = mcp_arc(state);
        let guard = lock_mcp(&mcp);
        guard
            .pe
            .as_ref()
            .map(|pe| {
                (
                    pe.imports.len(),
                    pe.imports.iter().map(|m| m.functions.len()).sum::<usize>(),
                )
            })
            .unwrap_or_default()
    };
    let elapsed = started.elapsed().as_secs_f64() * 1000.0;
    log_once(
        state,
        "imports",
        format!("{source}|{module_count}|{function_count}"),
        format!(
            "{function_count} imports across {module_count} DLLs resolved in {:.3} ms",
            elapsed
        ),
    );
    let mcp = mcp_arc(state);
    let guard = lock_mcp(&mcp);
    egui::ScrollArea::both()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            if let Some(pe) = &guard.pe {
                for m in &pe.imports {
                    ui.label(egui::RichText::new(&m.dll_name).strong());
                    for f in &m.functions {
                        let name = f.name.as_deref().unwrap_or("<ordinal>");
                        ui.label(
                            egui::RichText::new(format!("  0x{:08x}  {name}", f.iat_rva))
                                .monospace(),
                        );
                    }
                }
            }
        });
}

pub(crate) fn render_exports_tab(ui: &mut egui::Ui, state: &mut GuiState) {
    let started = std::time::Instant::now();
    let source = source_key(state);
    let export_count = {
        let mcp = mcp_arc(state);
        let guard = lock_mcp(&mcp);
        guard.pe.as_ref().map(|pe| pe.exports.len()).unwrap_or(0)
    };
    let elapsed = started.elapsed().as_secs_f64() * 1000.0;
    log_once(
        state,
        "exports",
        format!("{source}|{export_count}"),
        format!("{export_count} exports resolved in {:.3} ms", elapsed),
    );
    let mcp = mcp_arc(state);
    let guard = lock_mcp(&mcp);
    egui::ScrollArea::both()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            if let Some(pe) = &guard.pe {
                for e in pe.exports.iter().take(400) {
                    let name = e.name.as_deref().unwrap_or("<ordinal>");
                    ui.label(
                        egui::RichText::new(format!("#{}  0x{:08x}  {name}", e.ordinal, e.rva))
                            .monospace(),
                    );
                }
            }
        });
}

pub(crate) fn render_sections_tab(ui: &mut egui::Ui, state: &mut GuiState) {
    let started = std::time::Instant::now();
    let sections: Vec<(String, u64, u32, u32, u32, u32, f64, bool, bool, bool)> = {
        let mcp = mcp_arc(state);
        let guard = lock_mcp(&mcp);
        match &guard.pe {
            Some(pe) => pe
                .sections
                .iter()
                .map(|s| {
                    (
                        s.name.clone(),
                        pe.info.image_base + s.virtual_address as u64,
                        s.virtual_address,
                        s.virtual_size,
                        s.raw_address,
                        s.raw_size,
                        s.entropy,
                        s.protection.read,
                        s.protection.write,
                        s.protection.execute,
                    )
                })
                .collect(),
            None => Vec::new(),
        }
    };
    let source = source_key(state);
    let elapsed = started.elapsed().as_secs_f64() * 1000.0;
    log_once(
        state,
        "sections",
        format!("{source}|{}", sections.len()),
        format!("{} sections parsed in {:.3} ms", sections.len(), elapsed),
    );
    if sections.is_empty() {
        ui.label(egui::RichText::new("No PE sections loaded").weak());
        return;
    }
    egui::ScrollArea::both()
        .id_salt("sections_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            egui::Grid::new("sections_grid")
                .striped(true)
                .num_columns(8)
                .spacing([20.0, 6.0])
                .show(ui, |ui| {
                    for h in ["NAME", "VA", "VSIZE", "RAW", "RAW SIZE", "ENTROPY", "PROTECTION", ""] {
                        ui.label(egui::RichText::new(h).weak().small());
                    }
                    ui.end_row();
                    for (name, va, _rva, vsize, raw, raw_size, entropy, read, write, execute) in &sections {
                        ui.label(egui::RichText::new(name).monospace().strong());
                        if ui
                            .link(
                                egui::RichText::new(format!("0x{va:08x}"))
                                    .monospace()
                                    .color(egui::Color32::from_rgb(230, 170, 130)),
                            )
                            .clicked()
                        {
                            navigate_to(state, *va);
                            state.center_tab = CenterTab::Disassembly;
                        }
                        ui.label(egui::RichText::new(format!("0x{vsize:x}")).monospace());
                        ui.label(egui::RichText::new(format!("0x{raw:x}")).monospace().weak());
                        ui.label(egui::RichText::new(format!("0x{raw_size:x}")).monospace().weak());
                        let (rect, _) = ui.allocate_exact_size(egui::vec2(120.0, 14.0), egui::Sense::hover());
                        let painter = ui.painter_at(rect);
                        painter.rect_filled(rect, 3.0, egui::Color32::from_rgb(40, 42, 48));
                        let frac = (entropy / 8.0).clamp(0.0, 1.0) as f32;
                        let fill = egui::Rect::from_min_size(rect.min, egui::vec2(rect.width() * frac, rect.height()));
                        let color = if *entropy >= 7.0 {
                            egui::Color32::from_rgb(230, 100, 100)
                        } else if *entropy >= 5.0 {
                            egui::Color32::from_rgb(230, 180, 100)
                        } else {
                            egui::Color32::from_rgb(120, 190, 140)
                        };
                        painter.rect_filled(fill, 2.0, color);
                        painter.text(
                            rect.center(),
                            egui::Align2::CENTER_CENTER,
                            format!("{entropy:.2}"),
                            egui::FontId::monospace(10.0),
                            egui::Color32::from_rgb(235, 235, 240),
                        );
                        ui.horizontal(|ui| {
                            let flag = |ui: &mut egui::Ui, on: bool, c: char, color: egui::Color32| {
                                let text = if on { c.to_string() } else { "-".to_string() };
                                ui.label(egui::RichText::new(text).monospace().strong().color(color));
                            };
                            flag(ui, *read, 'R', egui::Color32::from_rgb(120, 190, 140));
                            flag(ui, *write, 'W', egui::Color32::from_rgb(230, 180, 100));
                            flag(ui, *execute, 'X', egui::Color32::from_rgb(230, 100, 100));
                        });
                        ui.end_row();
                    }
                });
        });
}

pub(crate) fn render_file_info_tab(ui: &mut egui::Ui, state: &mut GuiState) {
    let started = std::time::Instant::now();
    let source = source_key(state);
    let info_key = {
        let mcp = mcp_arc(state);
        let guard = lock_mcp(&mcp);
        guard.pe.as_ref().map(|pe| {
            (
                pe.info.image_base,
                pe.info.entry_point_rva,
                pe.info.pdb_path.clone().unwrap_or_default(),
            )
        })
    };
    if let Some((base, entry, pdb)) = &info_key {
        let elapsed = started.elapsed().as_secs_f64() * 1000.0;
        log_once(
            state,
            "fileinfo",
            format!("{source}|{base:x}|{entry:x}|{pdb}"),
            format!("PE info (image base 0x{base:x}, entry RVA 0x{entry:x}) loaded in {:.3} ms", elapsed),
        );
    }
    let mcp = mcp_arc(state);
    let guard = lock_mcp(&mcp);
    egui::ScrollArea::both()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            if let Some(pe) = &guard.pe {
                let i = &pe.info;
                ui.label(format!(
                    "Arch: {:?} | ImageBase: 0x{:x} | EP: 0x{:x}",
                    i.arch, i.image_base, i.entry_point_rva
                ));
                ui.label(format!("Characteristics: {:?}", i.characteristics_flags));
                ui.label(format!(
                    "DLL Characteristics: {:?}",
                    i.dll_characteristics_flags
                ));
                if let Some(pdb) = &i.pdb_path {
                    ui.label(format!("PDB: {pdb}"));
                }
            }
        });
}

pub(crate) fn render_iocs_tab(ui: &mut egui::Ui, state: &mut GuiState) {
    let started = std::time::Instant::now();
    let source = source_key(state);
    let ioc_lines: Vec<String> = {
        let mcp = mcp_arc(state);
        let guard = lock_mcp(&mcp);
        if let Some(pe) = &guard.pe {
            let strings = extract_strings(pe, 4);
            extract_iocs(&strings)
                .into_iter()
                .map(|ioc| format!("[{:?}] {}", ioc.kind, ioc.value))
                .collect()
        } else if let Some(sess) = &guard.session {
            let mem = sess.memory();
            scan_live_iocs(&mem, &sess.regions, 262_144)
                .into_iter()
                .map(|ioc| format!("[{:?}] {}", ioc.kind, ioc.value))
                .collect()
        } else {
            Vec::new()
        }
    };
    let elapsed = started.elapsed().as_secs_f64() * 1000.0;
    log_once(
        state,
        "iocs",
        format!("{source}|{}", ioc_lines.len()),
        format!("{} IOCs extracted in {:.3} ms", ioc_lines.len(), elapsed),
    );
    egui::ScrollArea::both()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for line in &ioc_lines {
                ui.label(egui::RichText::new(line).monospace());
            }
        });
}

pub(crate) fn render_security_tab(ui: &mut egui::Ui, state: &mut GuiState) {
    let started = std::time::Instant::now();
    ui.checkbox(
        &mut state.tls_keylog_enabled,
        "Enable TLS Key Logging (SSLKEYLOGFILE) on launch",
    );
    ui.horizontal(|ui| {
        if ui.button("Apply Anti-BSOD Guards").clicked() {
            let applied = {
                let mcp = mcp_arc(state);
                let mut guard = lock_mcp(&mcp);
                let outcome = guard.session.as_ref().map(|sess| {
                    let (report, guards) =
                        apply_anti_bsod_guards(sess.process_handle(), sess.pid, &sess.modules);
                    (format_guard_report_lines(&report), guards)
                });
                if let Some((lines, guards)) = outcome {
                    guard.applied_guards.extend(guards);
                    Some(lines)
                } else {
                    None
                }
            };
            if let Some(lines) = applied {
                for line in lines {
                    push_log(state, line);
                }
            }
        }
        if ui.button("Revert Guards").clicked() {
            let reverted = {
                let mcp = mcp_arc(state);
                let mut guard = lock_mcp(&mcp);
                let guards = std::mem::take(&mut guard.applied_guards);
                let outcome = guard.session.as_ref().map(|sess| {
                    revert_anti_bsod_guards(sess.process_handle(), &guards)
                });
                match outcome {
                    Some(Ok(n)) => Some(n),
                    Some(Err(e)) => {
                        guard.applied_guards = guards;
                        push_log(state, format!("revert guards failed: {e}"));
                        None
                    }
                    None => {
                        guard.applied_guards = guards;
                        None
                    }
                }
            };
            if reverted.is_some() {
                push_log(state, "anti-BSOD guards reverted".into());
            }
        }
        if ui.button("MessageBox Tracer").clicked() {
            let res = {
                let mcp = mcp_arc(state);
                let mut guard = lock_mcp(&mcp);
                guard.session.as_mut().map(|sess| {
                    install_messagebox_tracer(
                        sess.process_handle(),
                        &sess.modules,
                        &mut sess.breakpoints,
                    )
                })
            };
            if let Some(res) = res {
                state.console_log.push(format!("MessageBox tracer: {res:?}"));
            }
        }
    });

    let snapshot = {
        let mcp = mcp_arc(state);
        let guard = lock_mcp(&mcp);
        guard.session.as_ref().map(|sess| {
            let inj = scan_live_injection(&sess.regions, &sess.threads, &sess.modules);
            let mem = sess.memory();
            let threats = scan_memory_threats(&mem, &sess.regions);
            let input = inspect_input_state(sess.pid, sess.active_tid);
            (
                inj.len(),
                threats.len(),
                input.foreground_belongs_to_target,
                input.focus_hwnd,
                input.active_hwnd,
            )
        })
    };
    if let Some((inj_count, threat_count, fg_target, focus_hwnd, active_hwnd)) = snapshot {
        let source = source_key(state);
        log_once(
            state,
            "security",
            format!("{source}|{inj_count}|{threat_count}"),
            format!(
                "security scan: {inj_count} injection findings, {threat_count} memory threat candidates in {:.3} ms",
                started.elapsed().as_secs_f64() * 1000.0
            ),
        );
        ui.label(format!("Live Injection Monitor findings: {inj_count}"));
        ui.label(format!("Memory Threats candidates: {threat_count}"));
        ui.label(format!(
            "Input Tracer: fg_target={fg_target} focus=0x{focus_hwnd:x} active=0x{active_hwnd:x} (no keystrokes recorded)"
        ));
    }

}

pub(crate) fn parse_search_mode(token: &str) -> SearchMode {
    match token.to_ascii_lowercase().as_str() {
        "wide" => SearchMode::Wide,
        "hex" => SearchMode::Hex,
        "asm" | "assembly" => SearchMode::Assembly,
        "rop" => SearchMode::RopGadgets,
        "value" => SearchMode::Value,
        "coderefs" | "refs" => SearchMode::CodeRefs,
        "magic" => SearchMode::Magic,
        _ => SearchMode::Ascii,
    }
}


