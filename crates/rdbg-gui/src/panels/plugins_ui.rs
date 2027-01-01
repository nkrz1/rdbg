use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RdbgFileKind {
    Plugin,
    Script,
}

impl RdbgFileKind {
    fn title(self) -> &'static str {
        match self {
            RdbgFileKind::Plugin => "Plugins",
            RdbgFileKind::Script => "Scripts",
        }
    }

    fn prefix(self) -> &'static str {
        match self {
            RdbgFileKind::Plugin => "plugin",
            RdbgFileKind::Script => "script",
        }
    }

    fn items(self, state: &GuiState) -> &Vec<Plugin> {
        match self {
            RdbgFileKind::Plugin => &state.plugins,
            RdbgFileKind::Script => &state.scripts,
        }
    }

    fn items_mut(self, state: &mut GuiState) -> &mut Vec<Plugin> {
        match self {
            RdbgFileKind::Plugin => &mut state.plugins,
            RdbgFileKind::Script => &mut state.scripts,
        }
    }

    fn loaded(self, state: &GuiState) -> bool {
        match self {
            RdbgFileKind::Plugin => state.plugins_loaded,
            RdbgFileKind::Script => state.scripts_loaded,
        }
    }

    fn set_loaded(self, state: &mut GuiState, loaded: bool) {
        match self {
            RdbgFileKind::Plugin => state.plugins_loaded = loaded,
            RdbgFileKind::Script => state.scripts_loaded = loaded,
        }
    }

    fn selected(self, state: &GuiState) -> Option<usize> {
        match self {
            RdbgFileKind::Plugin => state.selected_plugin,
            RdbgFileKind::Script => state.selected_script,
        }
    }

    fn set_selected(self, state: &mut GuiState, selected: Option<usize>) {
        match self {
            RdbgFileKind::Plugin => state.selected_plugin = selected,
            RdbgFileKind::Script => state.selected_script = selected,
        }
    }

    fn editor_text(self, state: &GuiState) -> &String {
        match self {
            RdbgFileKind::Plugin => &state.plugin_editor_text,
            RdbgFileKind::Script => &state.script_editor_text,
        }
    }

    fn editor_text_mut(self, state: &mut GuiState) -> &mut String {
        match self {
            RdbgFileKind::Plugin => &mut state.plugin_editor_text,
            RdbgFileKind::Script => &mut state.script_editor_text,
        }
    }
}

pub fn add_favorite(state: &mut GuiState, fav: Favorite) {
    if favorites::add_favorite(&mut state.favorites, fav) {
        if let Err(e) = favorites::save_favorites(&state.favorites) {
            state
                .console_log
                .push(format!("[favorites] save error: {e}"));
        }
    }
}

fn reload_kind(state: &mut GuiState, kind: RdbgFileKind) {
    let ensured = match kind {
        RdbgFileKind::Plugin => plugins::ensure_defaults(),
        RdbgFileKind::Script => plugins::ensure_script_defaults(),
    };
    if let Err(e) = ensured {
        state.console_log.push(format!("[{}] {e}", kind.prefix()));
    }
    let loaded = match kind {
        RdbgFileKind::Plugin => plugins::load_plugins(),
        RdbgFileKind::Script => plugins::load_scripts(),
    };
    *kind.items_mut(state) = loaded;
    kind.set_loaded(state, true);
    if let Some(idx) = kind.selected(state) {
        let source = kind.items(state).get(idx).map(|p| p.source.clone());
        match source {
            Some(source) => *kind.editor_text_mut(state) = source,
            None => {
                kind.set_selected(state, None);
                kind.editor_text_mut(state).clear();
            }
        }
    }
    state.console_log.push(format!(
        "[{}] loaded {}",
        kind.prefix(),
        kind.items(state).len()
    ));
}

pub fn reload_plugins(state: &mut GuiState) {
    reload_kind(state, RdbgFileKind::Plugin);
}

pub fn reload_scripts(state: &mut GuiState) {
    reload_kind(state, RdbgFileKind::Script);
}

pub(crate) enum PluginUiEvent {
    RunScript(String),
    ToggleDisabled(RdbgFileKind, usize, bool),
    Edit(RdbgFileKind, usize),
    CloseEditor(RdbgFileKind),
    SaveEditor(RdbgFileKind),
    Reload(RdbgFileKind),
    NewFile(RdbgFileKind),
    AddFavorite(RdbgFileKind, usize, String),
}

pub(crate) fn apply_plugin_event(state: &mut GuiState, event: PluginUiEvent) {
    match event {
        PluginUiEvent::RunScript(script) => run_plugin_script(state, &script),
        PluginUiEvent::ToggleDisabled(kind, idx, disabled) => {
            if let Some(plugin) = kind.items_mut(state).get_mut(idx) {
                plugin.disabled = disabled;
                plugin.source = plugins::source_with_disabled(&plugin.source, disabled);
                if let Err(e) = plugins::save_plugin(plugin) {
                    state
                        .console_log
                        .push(format!("[{}] save error: {e}", kind.prefix()));
                }
            }
        }
        PluginUiEvent::Edit(kind, idx) => {
            if kind.selected(state) == Some(idx) {
                kind.set_selected(state, None);
                kind.editor_text_mut(state).clear();
            } else if let Some(source) = kind.items(state).get(idx).map(|p| p.source.clone()) {
                kind.set_selected(state, Some(idx));
                *kind.editor_text_mut(state) = source;
            }
        }
        PluginUiEvent::CloseEditor(kind) => {
            kind.set_selected(state, None);
            kind.editor_text_mut(state).clear();
        }
        PluginUiEvent::SaveEditor(kind) => {
            let Some(idx) = kind.selected(state) else {
                return;
            };
            let Some(path) = kind.items(state).get(idx).map(|p| p.path.clone()) else {
                return;
            };
            let text = kind.editor_text(state).clone();
            match fs::write(&path, text) {
                Ok(()) => {
                    reload_kind(state, kind);
                    let last = kind.items(state).len().saturating_sub(1);
                    kind.set_selected(state, Some(idx.min(last)));
                    if let Some(source) = kind
                        .items(state)
                        .get(kind.selected(state).unwrap_or(0))
                        .map(|p| p.source.clone())
                    {
                        *kind.editor_text_mut(state) = source;
                    }
                    state
                        .console_log
                        .push(format!("[{}] saved", kind.prefix()));
                }
                Err(e) => state
                    .console_log
                    .push(format!("[{}] save error: {e}", kind.prefix())),
            }
        }
        PluginUiEvent::Reload(kind) => reload_kind(state, kind),
        PluginUiEvent::NewFile(kind) => {
            let name = match kind {
                RdbgFileKind::Plugin => "plugin",
                RdbgFileKind::Script => "script",
            };
            let created = match kind {
                RdbgFileKind::Plugin => plugins::create_plugin_file(name),
                RdbgFileKind::Script => plugins::create_script_file(name),
            };
            match created {
                Ok(path) => {
                    reload_kind(state, kind);
                    if let Some(idx) = kind.items(state).iter().position(|p| p.path == path) {
                        let source = kind.items(state)[idx].source.clone();
                        kind.set_selected(state, Some(idx));
                        *kind.editor_text_mut(state) = source;
                    }
                    state
                        .console_log
                        .push(format!("[{}] created {}", kind.prefix(), path.display()));
                }
                Err(e) => state
                    .console_log
                    .push(format!("[{}] create error: {e}", kind.prefix())),
            }
        }
        PluginUiEvent::AddFavorite(kind, idx, action_label) => {
            let Some(plugin) = kind.items(state).get(idx) else {
                return;
            };
            let name = plugin.name.clone();
            let label = match kind {
                RdbgFileKind::Plugin => "Plugin",
                RdbgFileKind::Script => "Script",
            };
            let label = if action_label.is_empty() {
                format!("{label}: {name}")
            } else {
                format!("{label}: {name} › {action_label}")
            };
            let action = match kind {
                RdbgFileKind::Plugin => FavoriteAction::PluginAction {
                    plugin: name,
                    action: action_label,
                },
                RdbgFileKind::Script => FavoriteAction::ScriptAction {
                    script: name,
                    action: action_label,
                },
            };
            add_favorite(state, Favorite { label, action });
        }
    }
}

fn render_rdbg_tab(ui: &mut egui::Ui, state: &mut GuiState, kind: RdbgFileKind) {
    if !kind.loaded(state) {
        reload_kind(state, kind);
    }
    let mut events: Vec<PluginUiEvent> = Vec::new();
    ui.horizontal_wrapped(|ui| {
        ui.label(egui::RichText::new(kind.title()).strong().color(theme::orange()));
        if ui.button("Reload").clicked() {
            events.push(PluginUiEvent::Reload(kind));
        }
        if ui
            .button(match kind {
                RdbgFileKind::Plugin => "New Plugin",
                RdbgFileKind::Script => "New Script",
            })
            .clicked()
        {
            events.push(PluginUiEvent::NewFile(kind));
        }
        ui.label(
            egui::RichText::new(
                "*.rdbg with @action blocks; open, launch, attach, goto, tab, bottom, search, decompile, cmd, mcp, plugin, script, pdb, settings, sleep, log + all console commands",
            )
            .weak()
            .small(),
        );
    });
    ui.separator();
    let dir_label = match kind {
        RdbgFileKind::Plugin => "plugins/*.rdbg",
        RdbgFileKind::Script => "scripts/*.rdbg",
    };
    egui::ScrollArea::vertical()
        .id_salt(match kind {
            RdbgFileKind::Plugin => "plugins_scroll",
            RdbgFileKind::Script => "scripts_scroll",
        })
        .auto_shrink([false, false])
        .show(ui, |ui| {
            if kind.items(state).is_empty() {
                ui.label(egui::RichText::new(format!("No files found in {dir_label}")).weak());
            }
            for (idx, plugin) in kind.items(state).iter().enumerate() {
                egui::Frame::group(ui.style())
                    .fill(theme::bg())
                    .stroke(egui::Stroke::new(1.0_f32, theme::border()))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            let color = if plugin.disabled {
                                theme::muted()
                            } else {
                                theme::orange()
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
                                events.push(PluginUiEvent::ToggleDisabled(kind, idx, disabled));
                            }
                            if ui.small_button("Edit").clicked() {
                                events.push(PluginUiEvent::Edit(kind, idx));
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
                                    events.push(PluginUiEvent::AddFavorite(
                                        kind,
                                        idx,
                                        String::new(),
                                    ));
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
                                        .color(theme::cyan()),
                                );
                                if ui.small_button("Run").clicked() {
                                    events.push(PluginUiEvent::RunScript(action.script.clone()));
                                }
                                if ui
                                    .small_button("☆")
                                    .on_hover_text("Add action to Favorites")
                                    .clicked()
                                {
                                    events.push(PluginUiEvent::AddFavorite(
                                        kind,
                                        idx,
                                        action.label.clone(),
                                    ));
                                }
                            });
                        }
                    });
            }
            if let Some(idx) = kind.selected(state) {
                let path_label = kind.items(state).get(idx).map(|p| p.path.display().to_string());
                if let Some(path_label) = path_label {
                    ui.separator();
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new(format!("Editing {path_label}"))
                                .monospace()
                                .color(theme::yellow()),
                        );
                        if ui.button("Save").clicked() {
                            events.push(PluginUiEvent::SaveEditor(kind));
                        }
                        if ui.button("Close Editor").clicked() {
                            events.push(PluginUiEvent::CloseEditor(kind));
                        }
                    });
                    let mut layouter = |ui: &egui::Ui, text: &str, wrap_width: f32| {
                        let mut job = highlight_rdbg(text, 13.0);
                        job.wrap.max_width = wrap_width;
                        ui.fonts(|fonts| fonts.layout_job(job))
                    };
                    ui.add(
                        egui::TextEdit::multiline(kind.editor_text_mut(state))
                            .code_editor()
                            .desired_width(f32::INFINITY)
                            .desired_rows(14)
                            .layouter(&mut layouter),
                    );
                }
            }
        });
    for event in events {
        apply_plugin_event(state, event);
    }
}

pub(crate) fn render_plugins_tab(ui: &mut egui::Ui, state: &mut GuiState) {
    render_rdbg_tab(ui, state, RdbgFileKind::Plugin);
}

pub(crate) fn render_script_tab(ui: &mut egui::Ui, state: &mut GuiState) {
    render_rdbg_tab(ui, state, RdbgFileKind::Script);
    ui.separator();
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new("OUTPUT").weak().small());
        if ui.button("Clear Output").clicked() {
            state.console_log.clear();
        }
    });
    egui::ScrollArea::vertical()
        .id_salt("script_output")
        .max_height(240.0)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for line in &state.console_log {
                let mut rich = egui::RichText::new(line).monospace().size(12.0);
                if line.starts_with(ERROR_LOG_PREFIX) {
                    rich = rich.color(theme::red()).strong();
                }
                ui.label(rich);
            }
        });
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

pub fn run_plugin_line(state: &mut GuiState, line: &str) {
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
        "launch" => {
            if rest.is_empty() {
                state.console_log.push("[plugin] usage: launch <path>".into());
                return;
            }
            state.target_path = rest.to_string();
            crate::app::launch_debug(state);
        }
        "attach" => match rest.parse::<u32>() {
            Ok(pid) => {
                submit_mcp_call(
                    state,
                    "debug_attach",
                    serde_json::json!({ "pid": pid }),
                    |state, is_err, text| {
                        if is_err {
                            state.console_log.push(format!("[plugin] attach failed: {text}"));
                        }
                    },
                );
            }
            Err(_) => state.console_log.push("[plugin] usage: attach <pid>".into()),
        },
        "goto" => match parse_hex(rest) {
            Some(addr) => {
                navigate_to(state, addr);
                state.center_tab = CenterTab::Disassembly;
            }
            None => state.console_log.push("[plugin] usage: goto 0xADDR".into()),
        },
        "tab" => match favorites::center_tab_from_key(rest) {
            Some(tab) if tab.visible_in(state.mode) => {
                state.center_tab = tab;
                state.main_open = true;
            }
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
                open_decompiler_tab(state, addr, text);
                state.center_tab = CenterTab::Decompiler;
                state.main_open = true;
                state
                    .console_log
                    .push(format!("[plugin] decompiled 0x{addr:x}"));
            }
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
            let tool_owned = tool.to_string();
            submit_mcp_call(state, tool, args, move |state, is_err, text| {
                handle_mcp_result(state, "[plugin] ", &tool_owned, is_err, text);
            });
        }
        "plugin" => {
            let (name, action) = resolve_target_action(state, RdbgFileKind::Plugin, rest);
            run_plugin_action(state, &name, &action);
        }
        "script" => {
            let (name, action) = resolve_target_action(state, RdbgFileKind::Script, rest);
            run_script_action(state, &name, &action);
        }
        "pdb" => run_pdb_command(state, rest),
        "settings" => run_settings_command(state, rest),
        "reload" => {
            reload_kind(state, RdbgFileKind::Plugin);
            reload_kind(state, RdbgFileKind::Script);
        }
        "sleep" => match rest.parse::<u64>() {
            Ok(ms) => std::thread::sleep(std::time::Duration::from_millis(ms.min(60_000))),
            Err(_) => state.console_log.push("[plugin] usage: sleep <ms>".into()),
        },
        "help" => {
            for help_line in [
                "plugin commands / script commands:",
                "  open <path> | launch <path> | attach <pid> | reload | sleep <ms>",
                "  goto 0xADDR | tab <name> | bottom <panel> | search <mode> <query> | decompile",
                "  cmd <debugger console command> | <any console command>",
                "  mcp <tool> <json args> (all MCP tools, same as AI/MCP clients)",
                "  plugin <name> [action] | script <name> [action]",
                "  pdb auto | pdb <file.pdb> | settings [events|engine|exceptions|disassembler|interface|fonts|shortcuts|theme]",
                "  log <text>",
                "console commands: c, si, so, sout, sb, untilret, untilsyscall, runtouser, runtocursor <addr>, restart, refresh, detach, stop, regs, bt, stack, bp/bph/bpm/bl/bpc/bc/bd/be, suspend/resume/kill/select <tid>, loadlib <path>, freelib <module>, pdb [auto|file], label <addr> [text], comment <addr> [text], bookmark <addr> [color] [text], patch, guards, antidebug [on|off|status], watch, coverage, trace, snapshot, apitrace, hook <addr|module!api> [name]|list|remove|clear, addr <addr|module!api>, bindiff, shortcut, e dbg.*, disasm, functions, decompile, cfg, refs, search, hex, write, calc, info, sections, imports, exports, strings, iocs, symbols, seh, maps, modules, threads, open, goto, tab, bottom, clear, help",
            ] {
                state.console_log.push(help_line.to_string());
            }
        }
        _ => execute_console_cmd(state, line),
    }
}

fn resolve_target_action(
    state: &GuiState,
    kind: RdbgFileKind,
    rest: &str,
) -> (String, String) {
    let rest = rest.trim();
    let matched = kind
        .items(state)
        .iter()
        .filter_map(|item| {
            if rest == item.name {
                Some((item.name.clone(), String::new()))
            } else {
                rest.strip_prefix(&item.name)
                    .and_then(|tail| tail.strip_prefix(char::is_whitespace))
                    .map(|tail| (item.name.clone(), tail.trim().to_string()))
            }
        })
        .max_by_key(|(name, _)| name.len());
    matched.unwrap_or_else(|| (rest.to_string(), String::new()))
}

pub(crate) fn submit_mcp_call<F>(
    state: &mut GuiState,
    tool: &str,
    args: serde_json::Value,
    on_done: F,
) where
    F: FnOnce(&mut GuiState, bool, &str) + Send + 'static,
{
    if let Some(engine) = state.engine.as_ref() {
        let submitted = engine.submit_mcp(tool, args, Box::new(on_done));
        if !submitted {
            push_log(state, format!("{tool}: engine busy"));
        }
        return;
    }
    let (is_err, text) = run_mcp_call(state, tool, &args);
    on_done(state, is_err, &text);
}

pub(crate) fn handle_mcp_result(
    state: &mut GuiState,
    log_prefix: &str,
    tool: &str,
    is_err: bool,
    text: &str,
) {
    push_log(
        state,
        format!(
            "{log_prefix}mcp {tool}: {}",
            if is_err { "error" } else { "ok" }
        ),
    );
    for line in text.lines().take(120) {
        push_log(state, line.to_string());
    }
    if !is_err && matches!(tool, "memory_write" | "debug_patch" | "debug_security") {
        invalidate_disasm_cache(state);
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
        state.search_saved.clear();
        state.disasm_lines.clear();
        state.disasm_key.clear();
        state.last_live_rip = 0;
    }
}

pub(crate) fn run_mcp_call(state: &mut GuiState, tool: &str, args: &serde_json::Value) -> (bool, String) {
    let result = {
        let mcp = mcp_arc(state);
        let mut guard = lock_mcp(&mcp);
        let before = guard.activity.last_sequence();
        let result = rdbg_mcp::call_tool(&mut guard, tool, args);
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
    (is_err, text)
}

pub(crate) fn run_pdb_command(state: &mut GuiState, rest: &str) {
    let path = if rest.is_empty() || rest.eq_ignore_ascii_case("auto") {
        let declared = {
            let mcp = mcp_arc(state);
            let guard = lock_mcp(&mcp);
            guard.pe.as_ref().and_then(|pe| pe.info.pdb_path.clone())
        };
        let Some(declared) = declared else {
            state.console_log.push("[plugin] no PDB declared for current PE".into());
            return;
        };
        if let Some(prompt) = pdb_prompt_for(&state.target_path, &declared) {
            start_pdb_load(state, prompt);
            return;
        }
        let download = {
            let mcp = mcp_arc(state);
            let guard = lock_mcp(&mcp);
            guard
                .pe
                .as_ref()
                .and_then(|pe| pdb_download_for(pe, &state.target_path))
        };
        match download {
            Some(request) => start_pdb_download(state, request),
            None => state.console_log.push(format!("[plugin] PDB not found: {declared}")),
        }
        return;
    } else {
        rest.trim_matches('"').to_string()
    };
    if !std::path::Path::new(&path).is_file() {
        state.console_log.push(format!("[plugin] PDB not found: {path}"));
        return;
    }
    let display_name = std::path::Path::new(&path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&path)
        .to_string();
    start_pdb_load(
        state,
        PdbPrompt {
            display_name,
            pdb_path: path,
            load_types: true,
            load_names: true,
        },
    );
}

fn run_settings_command(state: &mut GuiState, rest: &str) {
    settings::open_settings(state);
    let tab = match rest.trim().to_ascii_lowercase().as_str() {
        "engine" => settings::SettingsTab::Engine,
        "exceptions" => settings::SettingsTab::Exceptions,
        "disassembler" => settings::SettingsTab::Disassembler,
        "interface" => settings::SettingsTab::Interface,
        "fonts" => settings::SettingsTab::Fonts,
        "shortcuts" => settings::SettingsTab::Shortcuts,
        "theme" => settings::SettingsTab::Theme,
        _ => settings::SettingsTab::Events,
    };
    state.settings_tab = tab;
}

fn run_rdbg_action(
    state: &mut GuiState,
    kind: RdbgFileKind,
    name: &str,
    action_label: &str,
) {
    let script = kind.items(state).iter().find(|p| p.name == name).and_then(|p| {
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
                state
                    .console_log
                    .push(format!("[{}] {name}", kind.prefix()));
            } else {
                state.console_log.push(format!(
                    "[{}] {name} › {action_label}",
                    kind.prefix()
                ));
            }
            run_plugin_script(state, &script);
        }
        None => state.console_log.push(format!(
            "[{}] unavailable: {name} / {action_label}",
            kind.prefix()
        )),
    }
}

pub fn run_plugin_action(state: &mut GuiState, plugin_name: &str, action_label: &str) {
    run_rdbg_action(state, RdbgFileKind::Plugin, plugin_name, action_label);
}

pub fn run_script_action(state: &mut GuiState, script_name: &str, action_label: &str) {
    run_rdbg_action(state, RdbgFileKind::Script, script_name, action_label);
}

pub fn execute_favorite(state: &mut GuiState, fav: &Favorite) {
    match &fav.action {
        FavoriteAction::CenterTab(tab) if tab.visible_in(state.mode) => {
            state.center_tab = *tab;
            state.main_open = true;
        }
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
        FavoriteAction::ScriptAction { script, action } => {
            run_script_action(state, script, action)
        }
    }
}

pub fn render_favorites_button(ui: &mut egui::Ui, state: &mut GuiState) {
    let label = if state.settings.interface.disable_icons {
        format!("Favorites ({})", state.favorites.len())
    } else {
        format!("★ Favorites ({})", state.favorites.len())
    };
    let resp = ui.button(egui::RichText::new(label).color(theme::yellow()));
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
    if let Some(p) = pointer {
        let over_button = btn_rect.expand(2.0).contains(p);
        let over_popup = state
            .favorites_popup_rect
            .map(|rect| rect.expand(2.0).contains(p))
            .unwrap_or(false);
        if over_button {
            state.favorites_open = true;
        } else if state.favorites_open && !over_popup {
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
                .fill(theme::panel())
                .stroke(egui::Stroke::new(1.0_f32, theme::border()))
                .show(ui, |ui| {
                    ui.set_min_width(330.0);
                    ui.set_max_width(420.0);
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new("★ Favorites")
                                .strong()
                                .color(theme::yellow()),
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
                                    FavoriteAction::CenterTab(_) => ("TAB", theme::orange()),
                                    FavoriteAction::BottomTab(_) => ("PAN", theme::blue()),
                                    FavoriteAction::Address(_) => ("ADR", theme::cyan()),
                                    FavoriteAction::Command(_) => ("CMD", theme::green()),
                                    FavoriteAction::PluginAction { .. } => {
                                        ("PLG", theme::purple())
                                    }
                                    FavoriteAction::ScriptAction { .. } => {
                                        ("SCR", theme::yellow())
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
