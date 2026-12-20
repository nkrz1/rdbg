use super::*;

pub(crate) fn collect_module_exports(
    modules: &[rdbg_core::ModuleInfo],
) -> Vec<ModuleSymbolEntry> {
    let mut rows = Vec::new();
    for module in modules {
        let Ok(bytes) = fs::read(&module.path) else {
            continue;
        };
        let Ok(pe) = rdbg_pe::PeImage::parse(bytes) else {
            continue;
        };
        for export in &pe.exports {
            let name = export
                .name
                .clone()
                .unwrap_or_else(|| format!("ord_{}", export.ordinal));
            rows.push(ModuleSymbolEntry {
                address: module.base.wrapping_add(export.rva as u64),
                module: module.name.clone(),
                name,
                kind: "export",
            });
        }
    }
    rows
}

pub(crate) fn render_symbols_tab(ui: &mut egui::Ui, state: &mut GuiState) {
    let started = std::time::Instant::now();
    let (mut module_names, mut rows): (
        Vec<String>,
        Vec<(String, Address, String, &'static str)>,
    ) = {
        let mcp = mcp_arc(state);
        let guard = lock_mcp(&mcp);
        let mut names: Vec<String> = Vec::new();
        let mut rows: Vec<(String, Address, String, &'static str)> = Vec::new();
        if let Some(pe) = &guard.pe {
            let name = guard
                .pe_path
                .as_deref()
                .and_then(|p| p.rsplit(['\\', '/']).next())
                .unwrap_or("<target>")
                .to_string();
            names.push(name.clone());
            for e in &pe.exports {
                let symbol = e.name.clone().unwrap_or_else(|| format!("#{}", e.ordinal));
                rows.push((
                    name.clone(),
                    pe.info.image_base + e.rva as u64,
                    symbol,
                    "export",
                ));
            }
            for imp in &pe.imports {
                for f in &imp.functions {
                    let symbol = match &f.name {
                        Some(n) => format!("{}!{}", imp.dll_name, n),
                        None => format!(
                            "{}!#{}",
                            imp.dll_name,
                            f.ordinal.unwrap_or_default()
                        ),
                    };
                    rows.push((
                        name.clone(),
                        pe.info.image_base + f.iat_rva as u64,
                        symbol,
                        "import",
                    ));
                }
            }
        }
        if let Some(sess) = &guard.session {
            for m in &sess.modules {
                if !names.contains(&m.name) {
                    names.push(m.name.clone());
                }
                rows.push((
                    m.name.clone(),
                    m.entry_point,
                    format!("{} base+0x{:x}", m.name, m.entry_point.saturating_sub(m.base)),
                    "module",
                ));
            }
        }
        (names, rows)
    };
    if !state.pdb_symbols.is_empty() || !state.pdb_types.is_empty() {
        let pdb_name = state
            .pdb_loaded_name
            .clone()
            .unwrap_or_else(|| "PDB".to_string());
        if !module_names.contains(&pdb_name) {
            module_names.push(pdb_name.clone());
        }
        for symbol in &state.pdb_symbols {
            rows.push((
                pdb_name.clone(),
                symbol.address,
                symbol.name.clone(),
                "pdb",
            ));
        }
        for ty in &state.pdb_types {
            rows.push((pdb_name.clone(), 0, ty.clone(), "type"));
        }
    }
    let translation = current_address_translation(state);
    for row in &mut rows {
        if row.1 != 0 {
            row.1 = rdbg_mcp::apply_address_translation(translation, row.1);
        }
    }
    if state.settings.engine.undecorate_symbols {
        for row in &mut rows {
            row.2 = undecorate_symbol(&row.2, true);
        }
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    let source = source_key(state);
    log_once(
        state,
        "symbols",
        format!("{source}|{}|{}", rows.len(), module_names.len()),
        format!(
            "{} symbols in {} modules loaded in {:.3} ms",
            rows.len(),
            module_names.len(),
            started.elapsed().as_secs_f64() * 1000.0
        ),
    );
    ui.horizontal_wrapped(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut state.symbols_filter)
                .hint_text("filter module / symbol / address...")
                .desired_width(280.0),
        );
        ui.label(
            egui::RichText::new(format!(
                "{} symbols in {} modules",
                rows.len(),
                module_names.len()
            ))
            .weak()
            .small()
            .monospace(),
        );
        if !module_names.is_empty() {
            ui.separator();
            let preview = module_names
                .iter()
                .take(5)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            ui.label(egui::RichText::new(preview).weak().small());
        }
    });
    ui.separator();
    let needle = state.symbols_filter.trim().to_ascii_lowercase();
    let filtered: Vec<&(String, Address, String, &'static str)> = rows
        .iter()
        .filter(|(module, addr, symbol, kind)| {
            needle.is_empty()
                || module.to_ascii_lowercase().contains(&needle)
                || symbol.to_ascii_lowercase().contains(&needle)
                || format!("{addr:x}").contains(&needle)
                || kind.contains(&needle)
        })
        .collect();
    if filtered.is_empty() {
        ui.label(
            egui::RichText::new(
                "No symbols loaded (PE exports and module entries are shown when available).",
            )
            .weak(),
        );
        return;
    }
    egui::ScrollArea::both()
        .id_salt("symbols_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            egui::Grid::new("symbols_grid")
                .striped(true)
                .num_columns(4)
                .spacing([18.0, 5.0])
                .show(ui, |ui| {
                    for h in ["MODULE", "SYMBOL", "ADDRESS", "TYPE"] {
                        ui.label(egui::RichText::new(h).weak().small());
                    }
                    ui.end_row();
                    for (module, addr, symbol, kind) in filtered {
                        let module_view = truncate_module_name(
                            module,
                            state.settings.disassembler.max_module_name_size,
                        );
                        ui.label(
                            egui::RichText::new(module_view)
                                .monospace()
                                .color(theme::yellow()),
                        );
                        ui.label(egui::RichText::new(symbol).monospace().strong());
                        if ui
                            .link(
                                egui::RichText::new(format!("0x{addr:016x}"))
                                    .monospace()
                                    .color(theme::cyan()),
                            )
                            .clicked()
                        {
                            navigate_to(state, *addr);
                            state.center_tab = CenterTab::Disassembly;
                        }
                        let kind_color = match *kind {
                            "export" => theme::orange(),
                            "import" => theme::purple(),
                            "pdb" => theme::green(),
                            "type" => theme::cyan(),
                            _ => theme::blue(),
                        };
                        ui.label(
                            egui::RichText::new(*kind)
                                .monospace()
                                .color(kind_color),
                        );
                        ui.end_row();
                    }
                });
        });
}
