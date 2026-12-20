use super::*;

pub fn add_favorite(state: &mut GuiState, fav: Favorite) {
    if favorites::add_favorite(&mut state.favorites, fav) {
        if let Err(e) = favorites::save_favorites(&state.favorites) {
            state
                .console_log
                .push(format!("[favorites] save error: {e}"));
        }
    }
}

pub fn reload_plugins(state: &mut GuiState) {
    if let Err(e) = plugins::ensure_defaults() {
        state.console_log.push(format!("[plugins] {e}"));
    }
    state.plugins = plugins::load_plugins();
    state.plugins_loaded = true;
    if let Some(idx) = state.selected_plugin {
        if let Some(plugin) = state.plugins.get(idx) {
            state.plugin_editor_text = plugin.source.clone();
        } else {
            state.selected_plugin = None;
            state.plugin_editor_text.clear();
        }
    }
    state
        .console_log
        .push(format!("[plugins] loaded {}", state.plugins.len()));
}

pub(crate) enum PluginUiEvent {
    RunScript(String),
    ToggleDisabled(usize, bool),
    Edit(usize),
    CloseEditor,
    SaveEditor,
    Reload,
    NewPlugin,
    AddFavorite(usize, String),
}

pub(crate) fn apply_plugin_event(state: &mut GuiState, event: PluginUiEvent) {
    match event {
        PluginUiEvent::RunScript(script) => run_plugin_script(state, &script),
        PluginUiEvent::ToggleDisabled(idx, disabled) => {
            if let Some(plugin) = state.plugins.get_mut(idx) {
                plugin.disabled = disabled;
                plugin.source = plugins::source_with_disabled(&plugin.source, disabled);
                if let Err(e) = plugins::save_plugin(plugin) {
                    state.console_log.push(format!("[plugins] save error: {e}"));
                }
            }
        }
        PluginUiEvent::Edit(idx) => {
            if state.selected_plugin == Some(idx) {
                state.selected_plugin = None;
                state.plugin_editor_text.clear();
            } else if let Some(plugin) = state.plugins.get(idx) {
                state.selected_plugin = Some(idx);
                state.plugin_editor_text = plugin.source.clone();
            }
        }
        PluginUiEvent::CloseEditor => {
            state.selected_plugin = None;
            state.plugin_editor_text.clear();
        }
        PluginUiEvent::SaveEditor => {
            let Some(idx) = state.selected_plugin else {
                return;
            };
            let Some(path) = state.plugins.get(idx).map(|p| p.path.clone()) else {
                return;
            };
            match fs::write(&path, &state.plugin_editor_text) {
                Ok(()) => {
                    reload_plugins(state);
                    state.selected_plugin = Some(idx.min(state.plugins.len().saturating_sub(1)));
                    if let Some(plugin) = state.plugins.get(state.selected_plugin.unwrap_or(0)) {
                        state.plugin_editor_text = plugin.source.clone();
                    }
                    state.console_log.push("[plugins] saved".into());
                }
                Err(e) => state.console_log.push(format!("[plugins] save error: {e}")),
            }
        }
        PluginUiEvent::Reload => reload_plugins(state),
        PluginUiEvent::NewPlugin => match plugins::create_plugin_file("plugin") {
            Ok(path) => {
                reload_plugins(state);
                if let Some(idx) = state.plugins.iter().position(|p| p.path == path) {
                    state.selected_plugin = Some(idx);
                    state.plugin_editor_text = state.plugins[idx].source.clone();
                }
                state
                    .console_log
                    .push(format!("[plugins] created {}", path.display()));
            }
            Err(e) => state.console_log.push(format!("[plugins] create error: {e}")),
        },
        PluginUiEvent::AddFavorite(idx, action_label) => {
            let Some(plugin) = state.plugins.get(idx) else {
                return;
            };
            let name = plugin.name.clone();
            let label = if action_label.is_empty() {
                format!("Plugin: {name}")
            } else {
                format!("Plugin: {name} › {action_label}")
            };
            add_favorite(
                state,
                Favorite {
                    label,
                    action: FavoriteAction::PluginAction {
                        plugin: name,
                        action: action_label,
                    },
                },
            );
        }
    }
}

pub(crate) fn render_plugins_tab(ui: &mut egui::Ui, state: &mut GuiState) {
    if !state.plugins_loaded {
        reload_plugins(state);
    }
    let mut events: Vec<PluginUiEvent> = Vec::new();
    ui.horizontal_wrapped(|ui| {
        ui.label(egui::RichText::new("Plugins").strong().color(theme::ORANGE));
        if ui.button("Reload").clicked() {
            events.push(PluginUiEvent::Reload);
        }
        if ui.button("New Plugin").clicked() {
            events.push(PluginUiEvent::NewPlugin);
        }
        ui.label(
            egui::RichText::new(
                "scripts in plugins/*.rdbg: open, goto, tab, bottom, search, decompile, cmd, mcp, log",
            )
            .weak()
            .small(),
        );
    });
    ui.separator();
    egui::ScrollArea::vertical()
        .id_salt("plugins_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            if state.plugins.is_empty() {
                ui.label(egui::RichText::new("No plugins found in plugins/").weak());
            }
            for (idx, plugin) in state.plugins.iter().enumerate() {
                egui::Frame::group(ui.style())
                    .fill(theme::BG)
                    .stroke(egui::Stroke::new(1.0_f32, theme::BORDER))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            let color = if plugin.disabled {
                                theme::MUTED
                            } else {
                                theme::ORANGE
                            };
                            ui.label(
                                egui::RichText::new(&plugin.name)
                                    .monospace()
                                    .strong()
                                    .color(color),
                            );
                            ui.label(
                                egui::RichText::new(format!("v{}", plugin.version))
                                    .weak()
                                    .small()
                                    .monospace(),
                            );
                            let mut disabled = plugin.disabled;
                            if ui.checkbox(&mut disabled, "disabled").changed() {
                                events.push(PluginUiEvent::ToggleDisabled(idx, disabled));
                            }
                            if ui.small_button("Edit").clicked() {
                                events.push(PluginUiEvent::Edit(idx));
                            }
                            if !plugin.default_script.is_empty() {
                                if ui.small_button("Run").clicked() {
                                    events.push(PluginUiEvent::RunScript(
                                        plugin.default_script.clone(),
                                    ));
                                }
                                if ui
                                    .small_button("☆")
                                    .on_hover_text("Add default script to Favorites")
                                    .clicked()
                                {
                                    events.push(PluginUiEvent::AddFavorite(idx, String::new()));
                                }
                            }
                        });
                        if !plugin.description.is_empty() {
                            ui.label(egui::RichText::new(&plugin.description).weak());
                        }
                        for action in &plugin.actions {
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new(format!("  {}", action.label))
                                        .monospace()
                                        .color(theme::CYAN),
                                );
                                if ui.small_button("Run").clicked() {
                                    events.push(PluginUiEvent::RunScript(action.script.clone()));
                                }
                                if ui
                                    .small_button("☆")
                                    .on_hover_text("Add action to Favorites")
                                    .clicked()
                                {
                                    events
                                        .push(PluginUiEvent::AddFavorite(idx, action.label.clone()));
                                }
                            });
                        }
                    });
            }
            if let Some(idx) = state.selected_plugin {
                let path_label = state
                    .plugins
                    .get(idx)
                    .map(|p| p.path.display().to_string());
                if let Some(path_label) = path_label {
                    ui.separator();
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new(format!("Editing {path_label}"))
                                .monospace()
                                .color(theme::YELLOW),
                        );
                        if ui.button("Save").clicked() {
                            events.push(PluginUiEvent::SaveEditor);
                        }
                        if ui.button("Close Editor").clicked() {
                            events.push(PluginUiEvent::CloseEditor);
                        }
                    });
                    ui.add(
                        egui::TextEdit::multiline(&mut state.plugin_editor_text)
                            .code_editor()
                            .desired_width(f32::INFINITY)
                            .desired_rows(14),
                    );
                }
            }
        });
    for event in events {
        apply_plugin_event(state, event);
    }
}

pub fn run_plugin_script(state: &mut GuiState, script: &str) {
    for raw in script.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        run_plugin_line(state, line);
    }
}

pub(crate) fn run_plugin_line(state: &mut GuiState, line: &str) {
    let (cmd, rest) = match line.split_once(char::is_whitespace) {
        Some((head, tail)) => (head, tail.trim()),
        None => (line, ""),
    };
    match cmd {
        "open" => {
            if rest.is_empty() {
                state.console_log.push("[plugin] usage: open <path>".into());
                return;
            }
            state.target_path = rest.to_string();
            crate::load_static_pe(state);
        }
        "goto" => match parse_hex(rest) {
            Some(addr) => {
                navigate_to(state, addr);
                state.center_tab = CenterTab::Disassembly;
            }
            None => state.console_log.push("[plugin] usage: goto 0xADDR".into()),
        },
        "tab" => match favorites::center_tab_from_key(rest) {
            Some(tab) if tab.visible_in(state.mode) => state.center_tab = tab,
            Some(_) => state
                .console_log
                .push(format!("[plugin] tab not available in {} mode: {rest}", state.mode.label())),
            None => state
                .console_log
                .push(format!("[plugin] unknown tab: {rest}")),
        },
        "bottom" => match favorites::bottom_tab_from_key(rest) {
            Some(tab) if tab.visible_in(state.mode) => state.bottom_tab = tab,
            Some(_) => state.console_log.push(format!(
                "[plugin] panel not available in {} mode: {rest}",
                state.mode.label()
            )),
            None => state
                .console_log
                .push(format!("[plugin] unknown panel: {rest}")),
        },
        "cmd" => execute_console_cmd(state, rest),
        "log" => state.console_log.push(rest.to_string()),
        "decompile" => {
            let target = active_source(state).map(|(src, arch, default_addr)| {
                let addr = if state.cursor_addr != 0 {
                    state.cursor_addr
                } else {
                    default_addr
                };
                (
                    addr,
                    decompile_to_text(state, src.as_ref(), arch, addr)
                        .unwrap_or_else(|e| format!("decompile error: {e}")),
                )
            });
            if let Some((addr, text)) = target {
                state.decompiled_text = text;
                state.center_tab = CenterTab::Decompiler;
                state
                    .console_log
                    .push(format!("[plugin] decompiled 0x{addr:x}"));
            }
        }
        "search" => {
            let (mode_token, query) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
            state.search_mode = match mode_token.to_ascii_lowercase().as_str() {
                "wide" => SearchMode::Wide,
                "hex" => SearchMode::Hex,
                "asm" | "assembly" => SearchMode::Assembly,
                "rop" => SearchMode::RopGadgets,
                "value" => SearchMode::Value,
                "coderefs" | "refs" => SearchMode::CodeRefs,
                "magic" => SearchMode::Magic,
                _ => SearchMode::Ascii,
            };
            state.search_query = query.trim().trim_matches('"').to_string();
            state.search_items.clear();
            state.search_loaded_mode = None;
            if matches!(
                state.search_mode,
                SearchMode::Hex
                    | SearchMode::Assembly
                    | SearchMode::Value
                    | SearchMode::CodeRefs
            ) {
                run_gui_search(state);
            }
            state.center_tab = CenterTab::Searchers;
        }
        "mcp" => {
            let (tool, args_text) = rest.split_once(char::is_whitespace).unwrap_or((rest, "{}"));
            let tool = tool.trim();
            if tool.is_empty() {
                state
                    .console_log
                    .push("[plugin] usage: mcp <tool> <json args>".into());
                return;
            }
            let args: serde_json::Value = if args_text.trim().is_empty() {
                serde_json::json!({})
            } else {
                match serde_json::from_str(args_text.trim()) {
                    Ok(value) => value,
                    Err(e) => {
                        state
                            .console_log
                            .push(format!("[plugin] bad mcp args: {e}"));
                        return;
                    }
                }
            };
            let result = {
                let mcp = mcp_arc(state);
                let mut guard = lock_mcp(&mcp);
                let before = guard.activity.last_sequence();
                let result = rdbg_mcp::call_tool(&mut guard, tool, &args);
                guard.activity.remove_after(before);
                result
            };
            let is_err = result
                .get("isError")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let text = result
                .pointer("/content/0/text")
                .and_then(|v| v.as_str())
                .unwrap_or("(no output)")
                .to_string();
            state.console_log.push(format!(
                "[plugin] mcp {tool}: {}",
                if is_err { "error" } else { "ok" }
            ));
            for output_line in text.lines().take(30) {
                state.console_log.push(output_line.to_string());
            }
            if tool == "pe_open" && !is_err {
                let entry = {
                    let mcp = mcp_arc(state);
                    let guard = lock_mcp(&mcp);
                    guard
                        .pe
                        .as_ref()
                        .map(|pe| pe.info.image_base + pe.info.entry_point_rva as u64)
                };
                if let Some(addr) = entry {
                    state.cursor_addr = addr;
                    state.cursor_input = format!("0x{addr:x}");
                }
                state.functions.clear();
                state.functions_loaded = false;
                state.search_items.clear();
                state.search_loaded_mode = None;
                state.disasm_lines.clear();
                state.disasm_key.clear();
                state.last_live_rip = 0;
            }
        }
        "help" => {
            for help_line in [
                "plugin commands:",
                "  open <path>",
                "  goto 0xADDR",
                "  tab <disassembly|functions|decompiler|cfg|callgraph|references|seh|symbols|script|plugins|searchers|hex|strings|imports|exports|sections|fileinfo|iocs|security>",
                "  bottom <breakpoints|watch|coverage|trace|maps|modules|threads|console>",
                "  search <ascii|wide|hex|asm|rop|value|coderefs|magic> <query>",
                "  decompile",
                "  cmd <debugger console command>",
                "  mcp <tool> <json args>",
                "  log <text>",
            ] {
                state.console_log.push(help_line.to_string());
            }
        }
        _ => execute_console_cmd(state, line),
    }
}

pub fn run_plugin_action(state: &mut GuiState, plugin_name: &str, action_label: &str) {
    let script = state.plugins.iter().find(|p| p.name == plugin_name).and_then(|p| {
        if p.disabled {
            return None;
        }
        if action_label.is_empty() {
            Some(p.default_script.clone())
        } else {
            p.actions
                .iter()
                .find(|a| a.label == action_label)
                .map(|a| a.script.clone())
        }
    });
    match script {
        Some(script) => {
            if action_label.is_empty() {
                state.console_log.push(format!("[plugin] {plugin_name}"));
            } else {
                state
                    .console_log
                    .push(format!("[plugin] {plugin_name} › {action_label}"));
            }
            run_plugin_script(state, &script);
        }
        None => state
            .console_log
            .push(format!("[plugin] unavailable: {plugin_name} / {action_label}")),
    }
}

pub fn execute_favorite(state: &mut GuiState, fav: &Favorite) {
    match &fav.action {
        FavoriteAction::CenterTab(tab) if tab.visible_in(state.mode) => state.center_tab = *tab,
        FavoriteAction::BottomTab(tab) if tab.visible_in(state.mode) => state.bottom_tab = *tab,
        FavoriteAction::CenterTab(_) | FavoriteAction::BottomTab(_) => {
            push_log(state, format!("Not available in {} mode", state.mode.label()));
        }
        FavoriteAction::Address(addr) => {
            navigate_to(state, *addr);
            state.center_tab = CenterTab::Disassembly;
        }
        FavoriteAction::Command(cmd) => execute_console_cmd(state, cmd),
        FavoriteAction::PluginAction { plugin, action } => {
            run_plugin_action(state, plugin, action)
        }
    }
}

pub fn render_favorites_button(ui: &mut egui::Ui, state: &mut GuiState) {
    let label = if state.settings.interface.disable_icons {
        format!("Favorites ({})", state.favorites.len())
    } else {
        format!("★ Favorites ({})", state.favorites.len())
    };
    let resp = ui.button(egui::RichText::new(label).color(theme::YELLOW));
    state.favorites_button_rect = Some(resp.rect);
    if resp.hovered() {
        state.favorites_open = true;
    }
}

pub fn render_favorites_overlay(ctx: &egui::Context, state: &mut GuiState) {
    let Some(btn_rect) = state.favorites_button_rect else {
        return;
    };
    let pointer = ctx.pointer_hover_pos();
    let previous_popup = state.favorites_popup_rect.unwrap_or(btn_rect);
    let zone = btn_rect.union(previous_popup).expand(10.0);
    if let Some(p) = pointer {
        if btn_rect.expand(2.0).contains(p) {
            state.favorites_open = true;
        } else if state.favorites_open && !zone.contains(p) {
            state.favorites_open = false;
            state.favorites_popup_rect = None;
            return;
        }
    }
    if !state.favorites_open {
        return;
    }
    let pos = egui::pos2(btn_rect.left(), btn_rect.bottom() + 2.0);
    let mut close = false;
    let area = egui::Area::new(egui::Id::new("favorites_popup"))
        .order(egui::Order::Foreground)
        .fixed_pos(pos)
        .show(ctx, |ui| {
            egui::Frame::popup(ui.style())
                .fill(theme::PANEL)
                .stroke(egui::Stroke::new(1.0_f32, theme::BORDER))
                .show(ui, |ui| {
                    ui.set_min_width(330.0);
                    ui.set_max_width(420.0);
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new("★ Favorites")
                                .strong()
                                .color(theme::YELLOW),
                        );
                        ui.label(egui::RichText::new("hover menu").weak().small());
                    });
                    ui.separator();
                    if state.favorites.is_empty() {
                        ui.label(
                            egui::RichText::new(
                                "No favorites yet. Right-click a tab, use ☆ buttons, or add below.",
                            )
                            .weak()
                            .small(),
                        );
                    }
                    let mut run_idx: Option<usize> = None;
                    let mut remove_idx: Option<usize> = None;
                    egui::ScrollArea::vertical()
                        .id_salt("favorites_list_scroll")
                        .max_height(320.0)
                        .show(ui, |ui| {
                            for (i, fav) in state.favorites.iter().enumerate() {
                                let (tag, color) = match &fav.action {
                                    FavoriteAction::CenterTab(_) => ("TAB", theme::ORANGE),
                                    FavoriteAction::BottomTab(_) => ("PAN", theme::BLUE),
                                    FavoriteAction::Address(_) => ("ADR", theme::CYAN),
                                    FavoriteAction::Command(_) => ("CMD", theme::GREEN),
                                    FavoriteAction::PluginAction { .. } => {
                                        ("PLG", theme::PURPLE)
                                    }
                                };
                                ui.horizontal(|ui| {
                                    ui.label(
                                        egui::RichText::new(tag)
                                            .monospace()
                                            .small()
                                            .strong()
                                            .color(color),
                                    );
                                    let resp = ui.add(
                                        egui::Button::new(
                                            egui::RichText::new(&fav.label).monospace(),
                                        )
                                        .frame(false),
                                    );
                                    if resp.clicked() {
                                        run_idx = Some(i);
                                    }
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui
                                                .small_button("x")
                                                .on_hover_text("Remove favorite")
                                                .clicked()
                                            {
                                                remove_idx = Some(i);
                                            }
                                        },
                                    );
                                });
                            }
                        });
                    ui.separator();
                    ui.horizontal_wrapped(|ui| {
                        if ui.small_button("+ Current Tab").clicked() {
                            let tab = state.center_tab;
                            add_favorite(
                                state,
                                Favorite {
                                    label: format!(
                                        "Tab: {}",
                                        favorites::center_tab_label(tab)
                                    ),
                                    action: FavoriteAction::CenterTab(tab),
                                },
                            );
                        }
                        if ui.small_button("+ Current Panel").clicked() {
                            let tab = state.bottom_tab;
                            add_favorite(
                                state,
                                Favorite {
                                    label: format!(
                                        "Panel: {}",
                                        favorites::bottom_tab_label(tab)
                                    ),
                                    action: FavoriteAction::BottomTab(tab),
                                },
                            );
                        }
                        if ui.small_button("+ Cursor Addr").clicked() && state.cursor_addr != 0 {
                            let addr = state.cursor_addr;
                            add_favorite(
                                state,
                                Favorite {
                                    label: format!("Address: 0x{addr:x}"),
                                    action: FavoriteAction::Address(addr),
                                },
                            );
                        }
                    });
                    ui.horizontal(|ui| {
                        let resp = ui.add(
                            egui::TextEdit::singleline(&mut state.favorite_command_input)
                                .hint_text("console command...")
                                .desired_width(210.0),
                        );
                        let enter = resp.lost_focus()
                            && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        if ui.small_button("+ Command").clicked() || enter {
                            let cmd = state.favorite_command_input.trim().to_string();
                            if !cmd.is_empty() {
                                add_favorite(
                                    state,
                                    Favorite {
                                        label: format!("Command: {cmd}"),
                                        action: FavoriteAction::Command(cmd),
                                    },
                                );
                                state.favorite_command_input.clear();
                            }
                        }
                    });
                    if let Some(i) = run_idx {
                        if let Some(fav) = state.favorites.get(i).cloned() {
                            execute_favorite(state, &fav);
                            close = true;
                        }
                    }
                    if let Some(i) = remove_idx {
                        if i < state.favorites.len() {
                            state.favorites.remove(i);
                            let _ = favorites::save_favorites(&state.favorites);
                        }
                    }
                });
        });
    state.favorites_popup_rect = Some(area.response.rect);
    if close {
        state.favorites_open = false;
        state.favorites_popup_rect = None;
    }
}


