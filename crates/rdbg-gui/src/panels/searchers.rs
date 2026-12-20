use super::*;

pub(crate) fn undecorate_symbol(name: &str, enabled: bool) -> String {
    if !enabled {
        return name.to_string();
    }
    let stripped = name.trim_start_matches('_');
    match stripped.rsplit_once('@') {
        Some((head, tail))
            if !head.is_empty() && !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit()) =>
        {
            head.to_string()
        }
        _ => stripped.to_string(),
    }
}

pub(crate) fn truncate_module_name(name: &str, max: i32) -> String {
    if max > 0 {
        let limit = max as usize;
        if name.chars().count() > limit {
            let mut cut: String = name.chars().take(limit).collect();
            cut.push_str("...");
            return cut;
        }
    }
    name.to_string()
}

pub(crate) fn module_label(modules: &[rdbg_core::ModuleInfo], addr: Address) -> String {
    modules
        .iter()
        .find(|m| addr >= m.base && addr < m.base + m.size)
        .map(|m| format!("{}+0x{:x}", m.name, addr - m.base))
        .unwrap_or_default()
}

pub(crate) fn source_key(state: &GuiState) -> String {
    let mcp = mcp_arc(state);
    let guard = lock_mcp(&mcp);
    if let Some(sess) = &guard.session {
        format!("live:{}", sess.pid)
    } else if let Some(path) = &guard.pe_path {
        path.clone()
    } else {
        String::new()
    }
}

pub(crate) fn populate_search_all(state: &mut GuiState, mode: SearchMode) {
    let started = std::time::Instant::now();
    let items: Vec<(Address, String)> = match mode {
        SearchMode::Ascii | SearchMode::Wide => {
            let want = if mode == SearchMode::Wide {
                StringEncoding::Utf16Le
            } else {
                StringEncoding::Ascii
            };
            let mcp = mcp_arc(state);
            let guard = lock_mcp(&mcp);
            if let Some(pe) = &guard.pe {
                let base = pe.info.image_base;
                extract_strings(pe, 4)
                    .into_iter()
                    .filter(|s| s.encoding == want)
                    .map(|s| {
                        let addr = s
                            .rva
                            .map(|r| base + r as u64)
                            .unwrap_or(s.offset as u64);
                        (addr, s.value)
                    })
                    .collect()
            } else {
                Vec::new()
            }
        }
        SearchMode::Magic => active_source(state)
            .and_then(|(src, _, _)| search_magic(src.as_ref()).ok())
            .map(|v| v.into_iter().map(|h| (h.address, h.detail)).collect())
            .unwrap_or_default(),
        SearchMode::RopGadgets => active_source(state)
            .and_then(|(src, arch, _)| search_rop_gadgets(src.as_ref(), arch, 3).ok())
            .map(|v| {
                v.into_iter()
                    .map(|g| (g.address, g.instructions.join(" ; ")))
                    .collect()
            })
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    state.search_items = items;
    let elapsed = started.elapsed().as_secs_f64() * 1000.0;
    push_log(
        state,
        format!(
            "{} results collected ({:?}) in {:.3} ms",
            state.search_items.len(),
            mode,
            elapsed
        ),
    );
    state.search_loaded_mode = Some(mode);
    state.search_loaded_source = source_key(state);
}

pub(crate) fn render_searchers_tab(ui: &mut egui::Ui, state: &mut GuiState) {
    let query_mode = matches!(
        state.search_mode,
        SearchMode::Hex | SearchMode::Assembly | SearchMode::Value | SearchMode::CodeRefs
    );
    ui.horizontal_wrapped(|ui| {
        for (m, label) in [
            (SearchMode::Ascii, "String"),
            (SearchMode::Wide, "Wide"),
            (SearchMode::Hex, "Hex"),
            (SearchMode::Assembly, "Assembly"),
            (SearchMode::RopGadgets, "ROP Gadgets"),
            (SearchMode::Value, "Value"),
            (SearchMode::CodeRefs, "Code Refs"),
            (SearchMode::Magic, "Magic"),
        ] {
            if ui.selectable_value(&mut state.search_mode, m, label).changed() {
                state.search_query.clear();
                state.search_items.clear();
                state.search_loaded_mode = None;
            }
        }
    });
    let key = source_key(state);
    if !query_mode
        && (state.search_loaded_mode != Some(state.search_mode)
            || state.search_loaded_source != key)
    {
        populate_search_all(state, state.search_mode);
    } else if query_mode && state.search_loaded_source != key {
        state.search_items.clear();
        state.search_loaded_mode = None;
    }
    ui.horizontal(|ui| {
        let hint = if query_mode {
            "query (hex bytes, assembly text, value, address)..."
        } else {
            "filter results..."
        };
        let resp = ui.add(
            egui::TextEdit::singleline(&mut state.search_query)
                .hint_text(hint)
                .desired_width(300.0),
        );
        let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        if query_mode {
            if ui.button("Search").clicked() || enter {
                run_gui_search(state);
            }
            if ui.button("Clear").clicked() {
                state.search_query.clear();
                state.search_items.clear();
                state.search_loaded_mode = None;
            }
        } else if ui.button("Refresh").clicked() {
            state.search_loaded_mode = None;
        }
    });
    let needle = state.search_query.trim().to_ascii_lowercase();
    let filtered: Vec<usize> = state
        .search_items
        .iter()
        .enumerate()
        .filter(|(_, (addr, text))| {
            needle.is_empty()
                || text.to_ascii_lowercase().contains(&needle)
                || format!("{addr:x}").contains(&needle)
        })
        .map(|(i, _)| i)
        .collect();
    ui.label(
        egui::RichText::new(format!(
            "{} / {} items",
            filtered.len(),
            state.search_items.len()
        ))
        .weak()
        .small()
        .monospace(),
    );
    let row_h = 20.0;
    let mut clicked_addr: Option<Address> = None;
    egui::ScrollArea::both()
        .id_salt("search_results")
        .auto_shrink([false, false])
        .show_rows(ui, row_h, filtered.len(), |ui, range| {
            for &idx in &filtered[range] {
                let (addr, text) = &state.search_items[idx];
                ui.horizontal(|ui| {
                    if ui
                        .link(
                            egui::RichText::new(format!("0x{addr:016x}"))
                                .monospace()
                                .color(egui::Color32::from_rgb(230, 170, 130)),
                        )
                        .clicked()
                    {
                        clicked_addr = Some(*addr);
                    }
                    ui.label(egui::RichText::new(text).monospace());
                });
            }
        });
    if let Some(addr) = clicked_addr {
        navigate_to(state, addr);
        state.center_tab = CenterTab::Disassembly;
    }
}

pub(crate) fn run_gui_search(state: &mut GuiState) {
    let started = std::time::Instant::now();
    let mode = state.search_mode;
    if !matches!(
        mode,
        SearchMode::Hex | SearchMode::Assembly | SearchMode::Value | SearchMode::CodeRefs
    ) {
        populate_search_all(state, mode);
        return;
    }
    let q = state.search_query.clone();
    let items: Vec<(Address, String)> = {
        let Some((src, arch, default_addr)) = active_source(state) else {
            state.search_items.clear();
            return;
        };
        match mode {
            SearchMode::Hex => search_hex(src.as_ref(), &q)
                .map(|v| v.into_iter().map(|h| (h.address, h.detail)).collect())
                .unwrap_or_default(),
            SearchMode::Assembly => search_assembly(src.as_ref(), arch, &q)
                .map(|v| v.into_iter().map(|h| (h.address, h.detail)).collect())
                .unwrap_or_default(),
            SearchMode::Value => parse_hex(&q)
                .and_then(|v| search_value(src.as_ref(), v, 8).ok())
                .map(|v| v.into_iter().map(|h| (h.address, h.detail)).collect())
                .unwrap_or_default(),
            SearchMode::CodeRefs => {
                let target = parse_hex(&q).unwrap_or(default_addr);
                search_code_refs_in_source(src.as_ref(), arch, target)
                    .map(|xrefs| {
                        xrefs
                            .into_iter()
                            .map(|x| {
                                (
                                    x.from,
                                    format!("0x{:x} -> 0x{:x} ({:?})", x.from, x.to, x.kind),
                                )
                            })
                            .collect()
                    })
                    .unwrap_or_default()
            }
            _ => Vec::new(),
        }
    };
    state.search_items = items;
    let elapsed = started.elapsed().as_secs_f64() * 1000.0;
    push_log(
        state,
        format!(
            "{} results collected ({:?}) in {:.3} ms",
            state.search_items.len(),
            mode,
            elapsed
        ),
    );
    state.search_loaded_mode = Some(mode);
    state.search_loaded_source = source_key(state);
}


