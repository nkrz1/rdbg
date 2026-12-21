use super::*;

pub(crate) fn discover_functions(state: &mut GuiState) {
    let started = std::time::Instant::now();
    let functions = {
        let mcp = mcp_arc(state);
        let guard = lock_mcp(&mcp);
        guard
            .pe
            .as_ref()
            .map(rdbg_mcp::discover_pe_functions)
            .unwrap_or_default()
    };
    state.functions = functions
        .into_iter()
        .map(|f| FunctionEntry {
            address: f.address,
            name: f.name,
            size: f.size,
            kind: f.kind,
        })
        .collect();
    let pdb_functions: Vec<(Address, String)> = state
        .pdb_symbols
        .iter()
        .filter(|s| s.kind == "Function")
        .map(|s| (s.address, s.name.clone()))
        .collect();
    for (address, name) in pdb_functions {
        if let Some(existing) = state.functions.iter_mut().find(|f| f.address == address) {
            existing.name = name;
            existing.kind = "pdb";
        } else {
            state.functions.push(FunctionEntry {
                address,
                name,
                size: 0,
                kind: "pdb",
            });
        }
    }
    state.functions.sort_by_key(|f| f.address);
    state.functions_loaded = true;
    let elapsed = started.elapsed().as_secs_f64() * 1000.0;
    push_log(
        state,
        format!(
            "{} functions discovered in {:.3} ms",
            state.functions.len(),
            elapsed
        ),
    );
}

pub(crate) fn render_functions_tab(ui: &mut egui::Ui, state: &mut GuiState) {
    if !state.functions_loaded {
        discover_functions(state);
    }
    let translation = current_address_translation(state);
    ui.horizontal_wrapped(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut state.function_filter)
                .hint_text("filter functions by name or address...")
                .desired_width(280.0),
        );
        let needle = state.function_filter.trim().to_ascii_lowercase();
        let filtered: Vec<&FunctionEntry> = state
            .functions
            .iter()
            .filter(|f| {
                needle.is_empty()
                    || f.name.to_ascii_lowercase().contains(&needle)
                    || format!(
                        "{:x}",
                        rdbg_mcp::apply_address_translation(translation, f.address)
                    )
                    .contains(&needle)
            })
            .collect();
        ui.label(
            egui::RichText::new(format!("{} functions", filtered.len()))
                .weak()
                .monospace(),
        );
        if ui.button("Reload").clicked() {
            state.functions_loaded = false;
            state.functions.clear();
        }
        if let Some(selected) = state.selected_function {
            if ui.button("Disassemble").clicked() {
                navigate_to(state, selected);
                state.center_tab = CenterTab::Disassembly;
            }
            if ui.button("Decompile").clicked() {
                navigate_to(state, selected);
                state.center_tab = CenterTab::Decompiler;
                state.pending_ai_decompile = true;
            }
            if ui.button("CFG").clicked() {
                navigate_to(state, selected);
                state.center_tab = CenterTab::Cfg;
            }
            if ui.button("☆ Favorite").clicked() {
                let label = state
                    .functions
                    .iter()
                    .find(|f| f.address == selected)
                    .map(|f| {
                        format!(
                            "{} (0x{:x})",
                            f.name,
                            rdbg_mcp::apply_address_translation(translation, f.address)
                        )
                    })
                    .unwrap_or_else(|| {
                        format!(
                            "Address: 0x{:x}",
                            rdbg_mcp::apply_address_translation(translation, selected)
                        )
                    });
                add_favorite(
                    state,
                    Favorite {
                        label,
                        action: FavoriteAction::Address(selected),
                    },
                );
            }
        }
    });
    ui.separator();
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new("ADDRESS").weak().small());
        ui.add_space(120.0);
        ui.label(egui::RichText::new("FUNCTION").weak().small());
        ui.add_space(250.0);
        ui.label(egui::RichText::new("KIND").weak().small());
        ui.add_space(60.0);
        ui.label(egui::RichText::new("SIZE").weak().small());
    });
    let filtered: Vec<FunctionEntry> = {
        let needle = state.function_filter.trim().to_ascii_lowercase();
        state
            .functions
            .iter()
            .filter(|f| {
                needle.is_empty()
                    || f.name.to_ascii_lowercase().contains(&needle)
                    || format!(
                        "{:x}",
                        rdbg_mcp::apply_address_translation(translation, f.address)
                    )
                    .contains(&needle)
            })
            .cloned()
            .collect()
    };

    let row_h = 22.0;
    let mut row_action: Option<RowMenuAction> = None;
    egui::ScrollArea::both()
        .id_salt("functions_list")
        .auto_shrink([false, false])
        .show_rows(ui, row_h, filtered.len(), |ui, range| {
            for entry in &filtered[range] {
                let selected = state.selected_function == Some(entry.address);
                let runtime_addr = rdbg_mcp::apply_address_translation(translation, entry.address);
                ui.allocate_ui_with_layout(
                    egui::vec2(ui.available_width(), row_h),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        let row_resp = ui.interact(
                            ui.max_rect(),
                            ui.id().with(("func_row_ctx", entry.address)),
                            egui::Sense::click(),
                        );
                        if row_resp.clicked() {
                            state.selected_function = Some(entry.address);
                            state.cursor_addr = runtime_addr;
                            state.cursor_input = format!("0x{runtime_addr:x}");
                        }
                        if row_resp.double_clicked() {
                            navigate_to(state, entry.address);
                            state.center_tab = CenterTab::Disassembly;
                        }
                        row_resp.context_menu(|ui| {
                            if let Some(action) = address_actions_menu(ui, entry.address) {
                                row_action = Some(action);
                            }
                        });
                        ui.horizontal(|ui| {
                            let resp = ui.selectable_label(
                                selected,
                                egui::RichText::new(format!("0x{:016x}", runtime_addr))
                                    .monospace()
                                    .color(egui::Color32::from_rgb(230, 170, 130)),
                            );
                            if resp.clicked() {
                                state.selected_function = Some(entry.address);
                                state.cursor_addr = runtime_addr;
                                state.cursor_input = format!("0x{runtime_addr:x}");
                            }
                            if resp.double_clicked() {
                                navigate_to(state, entry.address);
                                state.center_tab = CenterTab::Disassembly;
                            }
                            resp.context_menu(|ui| {
                                if let Some(action) = address_actions_menu(ui, entry.address) {
                                    row_action = Some(action);
                                }
                            });
                            ui.label(
                                egui::RichText::new(format!("{:<40}", entry.name))
                                    .monospace()
                                    .strong(),
                            );
                            let kind_color = match entry.kind {
                                "entry" => egui::Color32::from_rgb(240, 180, 110),
                                "export" => egui::Color32::from_rgb(120, 180, 255),
                                _ => egui::Color32::from_rgb(160, 170, 185),
                            };
                            ui.label(
                                egui::RichText::new(format!("{:<8}", entry.kind))
                                    .monospace()
                                    .small()
                                    .color(kind_color),
                            );
                            ui.label(
                                egui::RichText::new(format!("0x{:x}", entry.size))
                                    .monospace()
                                    .weak(),
                            );
                        });
                    },
                );
            }
        });
    if let Some(action) = row_action {
        apply_row_action(state, action);
    }
}
