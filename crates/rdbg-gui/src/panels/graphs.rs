use super::*;

pub(crate) fn decompile_at_cursor(state: &mut GuiState) {
    let started = std::time::Instant::now();
    let out = active_source(state).map(|(src, arch, default_addr)| {
        let target = if state.cursor_addr != 0 {
            state.cursor_addr
        } else {
            default_addr
        };
        (
            target,
            decompile_to_text(state, src.as_ref(), arch, target),
        )
    });
    if let Some((target, result)) = out {
        let elapsed = started.elapsed().as_secs_f64() * 1000.0;
        match result {
            Ok(code) => {
                push_log(
                    state,
                    format!(
                        "decompiled 0x{target:x} ({} chars) in {:.3} ms",
                        code.len(),
                        elapsed
                    ),
                );
                open_decompiler_tab(state, target, code);
            }
            Err(e) => {
                push_log(
                    state,
                    format!("decompile 0x{target:x} failed in {:.3} ms: {e}", elapsed),
                );
                open_decompiler_tab(state, target, format!("decompile error: {e}"));
            }
        }
    }
}

pub(crate) fn decompile_shortcut(state: &mut GuiState) {
    state.center_tab = CenterTab::Decompiler;
    state.main_open = true;
    decompile_at_cursor(state);
}

pub(crate) fn open_xrefs_at_cursor(state: &mut GuiState) {
    state.center_tab = CenterTab::References;
    state.main_open = true;
    state.refs_cache_key.clear();
}

pub(crate) fn open_decompiler_tab(state: &mut GuiState, addr: Address, code: String) {
    sync_active_decompiler_text(state);
    let title = resolve_decompile_name(state, addr).unwrap_or_else(|| format!("sub_{addr:x}"));
    let index = if let Some(idx) = state
        .decompiler_tabs
        .iter()
        .position(|tab| tab.addr == addr)
    {
        if let Some(tab) = state.decompiler_tabs.get_mut(idx) {
            tab.title = title;
            tab.text = code.clone();
        }
        idx
    } else {
        state.decompiler_tabs.push(DecompilerTab {
            addr,
            title,
            text: code.clone(),
        });
        state.decompiler_tabs.len() - 1
    };
    state.active_decompiler_tab = Some(index);
    state.decompiled_text = code;
}

fn sync_active_decompiler_text(state: &mut GuiState) {
    if let Some(idx) = state.active_decompiler_tab {
        if let Some(tab) = state.decompiler_tabs.get_mut(idx) {
            tab.text = state.decompiled_text.clone();
        }
    }
}

fn select_decompiler_tab(state: &mut GuiState, idx: usize) {
    if idx >= state.decompiler_tabs.len() {
        return;
    }
    sync_active_decompiler_text(state);
    state.active_decompiler_tab = Some(idx);
    if let Some(tab) = state.decompiler_tabs.get(idx) {
        state.decompiled_text = tab.text.clone();
    }
}

fn close_decompiler_tab(state: &mut GuiState, idx: usize) {
    if idx >= state.decompiler_tabs.len() {
        return;
    }
    sync_active_decompiler_text(state);
    state.decompiler_tabs.remove(idx);
    if state.decompiler_tabs.is_empty() {
        state.active_decompiler_tab = None;
        state.decompiled_text.clear();
        return;
    }
    let next = idx.min(state.decompiler_tabs.len() - 1);
    state.active_decompiler_tab = Some(next);
    if let Some(tab) = state.decompiler_tabs.get(next) {
        state.decompiled_text = tab.text.clone();
    }
}

pub(crate) fn parse_sub_token(token: &str) -> Option<Address> {
    let rest = token.strip_prefix("sub_")?;
    let hex = rest
        .strip_prefix("0x")
        .or_else(|| rest.strip_prefix("0X"))
        .unwrap_or(rest);
    if hex.is_empty() || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

fn token_at_char(text: &str, char_idx: usize) -> Option<String> {
    let chars: Vec<char> = text.chars().collect();
    let is_token_char = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut idx = char_idx.min(chars.len());
    if idx == chars.len() || !is_token_char(chars[idx]) {
        if idx > 0 && is_token_char(chars[idx - 1]) {
            idx -= 1;
        } else {
            return None;
        }
    }
    let mut start = idx;
    while start > 0 && is_token_char(chars[start - 1]) {
        start -= 1;
    }
    let mut end = idx;
    while end < chars.len() && is_token_char(chars[end]) {
        end += 1;
    }
    Some(chars[start..end].iter().collect())
}

pub(crate) fn decompile_token_address(
    text: &str,
    char_idx: usize,
    known: &[(Address, String)],
) -> Option<Address> {
    let token = token_at_char(text, char_idx)?;
    if let Some(addr) = parse_sub_token(&token) {
        return Some(addr);
    }
    known
        .iter()
        .find(|(_, name)| name == &token)
        .map(|(addr, _)| *addr)
}

pub(crate) fn render_decompiler_tab(ui: &mut egui::Ui, state: &mut GuiState) {
    if state.active_decompiler_tab.is_none() && !state.decompiled_text.is_empty() {
        let addr = state.cursor_addr;
        let text = state.decompiled_text.clone();
        open_decompiler_tab(state, addr, text);
    }
    ui.horizontal(|ui| {
        let decompile_resp = ui.button("Decompile at cursor / RIP (F5)");
        state.action_targets.insert("btn.decompile", decompile_resp.rect);
        if decompile_resp.clicked() {
            decompile_at_cursor(state);
        }
        ui.label(
            egui::RichText::new("Ctrl+Click on a known function name or sub_<addr> opens a new tab · X shows xrefs to cursor")
                .weak()
                .small(),
        );
    });
    let mut select: Option<usize> = None;
    let mut close: Option<usize> = None;
    egui::ScrollArea::horizontal()
        .id_salt("decompiler_tabs_scroll")
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                for (idx, tab) in state.decompiler_tabs.iter().enumerate() {
                    let active = state.active_decompiler_tab == Some(idx);
                    let fill = if active {
                        theme::selection_bg()
                    } else {
                        theme::header()
                    };
                    ui.push_id(("decomp_tab", tab.addr, idx), |ui| {
                        egui::Frame::none()
                            .fill(fill)
                            .stroke(egui::Stroke::new(1.0_f32, theme::border()))
                            .inner_margin(egui::Margin::symmetric(4.0, 2.0))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    let title_color = if active { theme::orange() } else { theme::text() };
                                    let title = ui
                                        .add(
                                            egui::Label::new(
                                                egui::RichText::new(&tab.title)
                                                    .monospace()
                                                    .color(title_color),
                                            )
                                            .sense(egui::Sense::click()),
                                        )
                                        .on_hover_cursor(egui::CursorIcon::PointingHand);
                                    if title.clicked() {
                                        select = Some(idx);
                                    }
                                    let x = ui
                                        .add(
                                            egui::Label::new(
                                                egui::RichText::new("✖")
                                                    .small()
                                                    .color(theme::muted()),
                                            )
                                            .sense(egui::Sense::click()),
                                        )
                                        .on_hover_cursor(egui::CursorIcon::PointingHand);
                                    if x.clicked() {
                                        close = Some(idx);
                                    }
                                });
                            });
                    });
                }
            });
        });
    if let Some(idx) = select {
        select_decompiler_tab(state, idx);
    }
    if let Some(idx) = close {
        close_decompiler_tab(state, idx);
    }
    ui.separator();
    if state.decompiler_tabs.is_empty() {
        ui.label(
            egui::RichText::new("No decompiled function. Press F5 or click Decompile at cursor / RIP.")
                .weak(),
        );
    }
    let known_symbols = known_function_symbols(state);
    egui::ScrollArea::both()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let mut layouter = |ui: &egui::Ui, text: &str, wrap_width: f32| {
                let mut job = highlight_cpp(text, 13.0);
                job.wrap.max_width = wrap_width;
                ui.fonts(|fonts| fonts.layout_job(job))
            };
            let output = egui::TextEdit::multiline(&mut state.decompiled_text)
                .font(egui::TextStyle::Monospace)
                .desired_width(f32::INFINITY)
                .desired_rows(28)
                .layouter(&mut layouter)
                .show(ui);
            let ctrl_click = output.response.clicked()
                && ui.input(|i| i.modifiers.ctrl || i.modifiers.command);
            if ctrl_click {
                if let Some(pointer) = output.response.interact_pointer_pos() {
                    let cursor = output.galley.cursor_from_pos(pointer - output.galley_pos);
                    if let Some(addr) = decompile_token_address(
                        &state.decompiled_text,
                        cursor.ccursor.index,
                        &known_symbols,
                    ) {
                        navigate_to(state, addr);
                        decompile_at_cursor(state);
                    }
                }
            }
        });
}

fn sync_cursor_after_graph(state: &mut GuiState, before: Address) {
    if state.cursor_addr != before {
        state.cursor_input = format!("0x{:x}", state.cursor_addr);
        state.scroll_to_cursor = true;
    }
}

pub(crate) fn render_cfg_tab(ui: &mut egui::Ui, state: &mut GuiState) {
    ui.horizontal(|ui| {
        ui.label(format!(
            "Zoom: {:.0}% (drag boxes to move, drag background to pan, scroll to zoom)",
            state.graph_zoom * 100.0
        ));
        if ui.button("Reset View").clicked() {
            state.graph_pan = egui::Vec2::ZERO;
            state.graph_zoom = 1.0;
        }
        if ui.button("Auto Layout").clicked() {
            state.cfg_node_pos.clear();
        }
    });
    let key = format!("{}|{:x}", source_key(state), state.cursor_addr);
    if state.cfg_cache_key != key {
        let started = std::time::Instant::now();
        let cfg_opt = active_source(state).and_then(|(src, arch, default_addr)| {
            let target = if state.cursor_addr != 0 {
                state.cursor_addr
            } else {
                default_addr
            };
            build_cfg(src.as_ref(), arch, target, 2048)
                .ok()
                .map(|cfg| (cfg, target))
        });
        state.cfg_cache_key = key.clone();
        state.cfg_cache = None;
        if let Some((cfg, target)) = cfg_opt {
            let edges: usize = cfg.blocks.values().map(|block| block.edges.len()).sum();
            log_once(
                state,
                "cfg",
                format!("{key}|{target:x}|{}|{edges}", cfg.blocks.len()),
                format!(
                    "CFG at 0x{target:x}: {} blocks, {edges} edges built in {:.3} ms",
                    cfg.blocks.len(),
                    started.elapsed().as_secs_f64() * 1000.0
                ),
            );
            state.cfg_cache = Some(cfg);
        }
    }
    if let Some(cfg) = state.cfg_cache.take() {
        let image_base = {
            let mcp = mcp_arc(state);
            let guard = lock_mcp(&mcp);
            guard.pe.as_ref().map(|pe| pe.info.image_base)
        };
        let show_rva = state.settings.interface.show_rva_in_graph;
        let settings = state.settings.clone();
        let labels = state.asm_labels.clone();
        let before = state.cursor_addr;
        draw_cfg_canvas(
            ui,
            &cfg,
            &mut state.graph_pan,
            &mut state.graph_zoom,
            &mut state.cursor_addr,
            &mut state.cfg_node_pos,
            image_base,
            show_rva,
            &settings,
            &labels,
        );
        state.cfg_cache = Some(cfg);
        sync_cursor_after_graph(state, before);
    }
}

pub(crate) fn render_callgraph_tab(ui: &mut egui::Ui, state: &mut GuiState) {
    ui.horizontal(|ui| {
        ui.label(format!(
            "Zoom: {:.0}% (drag boxes to move, drag background to pan, scroll to zoom)",
            state.graph_zoom * 100.0
        ));
        if ui.button("Reset View").clicked() {
            state.graph_pan = egui::Vec2::ZERO;
            state.graph_zoom = 1.0;
        }
        if ui.button("Auto Layout").clicked() {
            state.callgraph_node_pos.clear();
        }
    });
    let key = format!("{}|{:x}", source_key(state), state.cursor_addr);
    if state.callgraph_cache_key != key {
        let started = std::time::Instant::now();
        let cg_opt = active_source(state).and_then(|(src, arch, default_addr)| {
            let target = if state.cursor_addr != 0 {
                state.cursor_addr
            } else {
                default_addr
            };
            disassemble_from(src.as_ref(), arch, target, 4096, 256)
                .ok()
                .map(|insns| {
                    (
                        build_call_graph(&insns, &[(target, format!("sub_{target:x}"))]),
                        target,
                    )
                })
        });
        state.callgraph_cache_key = key.clone();
        state.callgraph_cache = None;
        if let Some((cg, entry)) = cg_opt {
            log_once(
                state,
                "callgraph",
                format!("{key}|{entry:x}|{}", cg.nodes.len()),
                format!(
                    "call graph at 0x{entry:x}: {} nodes built in {:.3} ms",
                    cg.nodes.len(),
                    started.elapsed().as_secs_f64() * 1000.0
                ),
            );
            state.callgraph_cache = Some((entry, cg));
        }
    }
    if let Some((entry, cg)) = state.callgraph_cache.take() {
        let image_base = {
            let mcp = mcp_arc(state);
            let guard = lock_mcp(&mcp);
            guard.pe.as_ref().map(|pe| pe.info.image_base)
        };
        let show_rva = state.settings.interface.show_rva_in_graph;
        let before = state.cursor_addr;
        let labels = state.asm_labels.clone();
        draw_callgraph_canvas(
            ui,
            &cg,
            entry,
            &mut state.graph_pan,
            &mut state.graph_zoom,
            &mut state.cursor_addr,
            &mut state.callgraph_node_pos,
            image_base,
            show_rva,
            &labels,
        );
        state.callgraph_cache = Some((entry, cg));
        sync_cursor_after_graph(state, before);
    }
}

pub(crate) fn render_refs_tab(ui: &mut egui::Ui, state: &mut GuiState) {
    let started = std::time::Instant::now();
    let mut target: Address = 0;
    let mut refreshed: Option<(String, Address, Vec<Xref>)> = None;
    if let Some((src, arch, default_addr)) = active_source(state) {
        let addr = if state.cursor_addr != 0 {
            state.cursor_addr
        } else {
            default_addr
        };
        target = addr;
        let key = format!("{}|{addr:x}|{arch:?}", source_key(state));
        if state.refs_cache_key != key {
            let xrefs = search_code_refs_in_source(src.as_ref(), arch, addr).unwrap_or_default();
            refreshed = Some((key, addr, xrefs));
        }
    }
    if let Some((key, addr, xrefs)) = refreshed {
        state.refs_cache = xrefs;
        state.refs_cache_key = key;
        let source = source_key(state);
        log_once(
            state,
            "refs_xrefs",
            format!("{source}|{addr:x}"),
            format!(
                "{} xrefs to 0x{addr:x} collected in {:.3} ms",
                state.refs_cache.len(),
                started.elapsed().as_secs_f64() * 1000.0
            ),
        );
    }
    let xrefs: Vec<Xref> = state.refs_cache.clone();
    let insn_map: BTreeMap<Address, (String, InsnFlow)> = state
        .disasm_lines
        .iter()
        .map(|line| (line.address, (line.text.clone(), line.flow)))
        .collect();

    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new(format!("{} xrefs to 0x{target:x}", xrefs.len()))
                .strong()
                .monospace(),
        );
        ui.separator();
        ui.add(
            egui::TextEdit::singleline(&mut state.refs_filter)
                .hint_text("filter by kind, address or instruction...")
                .desired_width(300.0),
        );
    });
    let needle = state.refs_filter.trim().to_ascii_lowercase();
    let filtered: Vec<Xref> = xrefs
        .into_iter()
        .filter(|x| {
            if needle.is_empty() {
                return true;
            }
            let kind = format!("{:?}", x.kind).to_ascii_lowercase();
            let text = insn_map
                .get(&x.from)
                .map(|line| line.0.to_ascii_lowercase())
                .unwrap_or_default();
            kind.contains(&needle)
                || format!("{:x}", x.from).contains(&needle)
                || format!("{:x}", x.to).contains(&needle)
                || text.contains(&needle)
        })
        .take(500)
        .collect();
    let settings = state.settings.clone();
    egui::ScrollArea::both()
        .id_salt("refs_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            egui::Grid::new("refs_grid")
                .striped(true)
                .num_columns(4)
                .spacing([18.0, 5.0])
                .show(ui, |ui| {
                    ui.label(egui::RichText::new("KIND").weak().small());
                    ui.label(egui::RichText::new("FROM").weak().small());
                    ui.label(egui::RichText::new("TO").weak().small());
                    ui.label(egui::RichText::new("INSTRUCTION").weak().small());
                    ui.end_row();
                    for x in &filtered {
                        let (label, color) = match x.kind {
                            XrefKind::Call => ("CALL", egui::Color32::from_rgb(120, 180, 255)),
                            XrefKind::Jump => ("JUMP", egui::Color32::from_rgb(240, 180, 110)),
                            XrefKind::DataRef => ("DATA", egui::Color32::from_rgb(150, 210, 150)),
                        };
                        ui.label(
                            egui::RichText::new(label)
                                .monospace()
                                .strong()
                                .color(color),
                        );
                        if ui
                            .link(egui::RichText::new(format!("0x{:x}", x.from)).monospace())
                            .clicked()
                        {
                            navigate_to(state, x.from);
                            state.center_tab = CenterTab::Disassembly;
                            state.main_open = true;
                        }
                        if ui
                            .link(egui::RichText::new(format!("0x{:x}", x.to)).monospace())
                            .clicked()
                        {
                            navigate_to(state, x.to);
                            state.center_tab = CenterTab::Disassembly;
                            state.main_open = true;
                        }
                        let (raw, flow) = insn_map
                            .get(&x.from)
                            .map(|(text, flow)| (text.as_str(), *flow))
                            .unwrap_or_else(|| ("", InsnFlow::Next));
                        let text = settings::format_disasm_text(raw, &settings);
                        ui.add(egui::Label::new(highlight_asm(&text, flow, 12.0)));
                        ui.end_row();
                    }
                });
        });
}

pub(crate) fn render_seh_tab(ui: &mut egui::Ui, state: &mut GuiState) {
    let started = std::time::Instant::now();
    let (candidates, has_session): (Vec<(Address, Address, String)>, bool) = {
        let mcp = mcp_arc(state);
        let guard = lock_mcp(&mcp);
        match &guard.session {
            Some(sess) => {
                let rsp = sess.registers().map(|r| r.rsp).unwrap_or(0);
                let mut found: BTreeMap<Address, (Address, String)> = BTreeMap::new();
                if rsp != 0 {
                    let stack = sess.memory().read_exact(rsp, 0x1000).unwrap_or_default();
                    for (i, chunk) in stack.chunks_exact(8).enumerate() {
                        let val = u64::from_le_bytes([
                            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5],
                            chunk[6], chunk[7],
                        ]);
                        if val < 0x10000 {
                            continue;
                        }
                        if let Some(m) = sess
                            .modules
                            .iter()
                            .find(|m| val >= m.base && val < m.base + m.size)
                        {
                            found.entry(val).or_insert((
                                rsp + (i * 8) as u64,
                                format!("{}+0x{:x}", m.name, val - m.base),
                            ));
                        } else if sess.regions.iter().any(|r| {
                            r.protection.execute && val >= r.base && val < r.base + r.size
                        }) {
                            found.entry(val).or_insert((
                                rsp + (i * 8) as u64,
                                String::from("<exec region>"),
                            ));
                        }
                    }
                }
                let list = found
                    .into_iter()
                    .map(|(handler, (slot, module))| (slot, handler, module))
                    .collect();
                (list, true)
            }
            None => (Vec::new(), false),
        }
    };
    if has_session {
        let source = source_key(state);
        log_once(
            state,
            "seh",
            format!("{source}|{}", candidates.len()),
            format!(
                "{} SEH handler candidates scanned in {:.3} ms",
                candidates.len(),
                started.elapsed().as_secs_f64() * 1000.0
            ),
        );
    }
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new("SEH Chain").strong().color(theme::orange()));
        ui.label(
            egui::RichText::new(format!(
                "{} handler candidates on stack",
                candidates.len()
            ))
            .weak()
            .small(),
        );
    });
    ui.separator();
    if !has_session {
        ui.label(
            egui::RichText::new(
                "Launch or attach a debug session to inspect the SEH chain (stack scan for handlers).",
            )
            .weak(),
        );
        return;
    }
    egui::ScrollArea::both()
        .id_salt("seh_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            egui::Grid::new("seh_grid")
                .striped(true)
                .num_columns(4)
                .spacing([18.0, 5.0])
                .show(ui, |ui| {
                    for h in ["TYPE", "STACK SLOT", "HANDLER", "MODULE"] {
                        ui.label(egui::RichText::new(h).weak().small());
                    }
                    ui.end_row();
                    for (slot, handler, module) in &candidates {
                        ui.label(
                            egui::RichText::new("SEH")
                                .monospace()
                                .strong()
                                .color(theme::orange()),
                        );
                        ui.label(
                            egui::RichText::new(format!("0x{slot:016x}"))
                                .monospace()
                                .color(theme::muted()),
                        );
                        if ui
                            .link(
                                egui::RichText::new(format!("0x{handler:016x}"))
                                    .monospace()
                                    .color(theme::cyan()),
                            )
                            .clicked()
                        {
                            navigate_to(state, *handler);
                            state.center_tab = CenterTab::Disassembly;
                        }
                        ui.label(egui::RichText::new(module).monospace());
                        ui.end_row();
                    }
                });
        });
}
