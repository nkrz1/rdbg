use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use eframe::egui;
use rdbg_core::StopReason;
use rdbg_mcp::{spawn_auto_mcp, McpEngineState};
use rdbg_pe::{export_1337, parse_1337, PeImage};
use rdbg_win32::{build_sslkeylogfile_env, DebugSession};

use crate::engine::{EngineEvent, EngineHandle};
use crate::favorites;
use crate::overlay::{self, AiOverlay};
use crate::panels;
use crate::panels::{
    render_bottom_panel, render_center_panel, render_favorites_button, render_registers_panel,
    CenterTab, GuiState, StopEntry,
};
use crate::settings;
use crate::theme;
use crate::GuiMode;

struct RdbgApp {
    state: GuiState,
    mcp_addr: Option<String>,
    overlay: AiOverlay,
    themed: bool,
    last_title: String,
}

impl RdbgApp {
    fn new(mode: GuiMode) -> Self {
        let shared = Arc::new(Mutex::new(McpEngineState::default()));
        let activity = shared
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .activity
            .clone();
        let mut state = GuiState::for_mode(mode);
        state.mcp = Arc::clone(&shared);
        state.engine = Some(EngineHandle::spawn(Arc::clone(&shared)));
        state.activity = activity;
        state.favorites = favorites::load_favorites();
        state.settings = settings::load_settings();
        theme::set_active(state.settings.theme);
        panels::reload_plugins(&mut state);
        panels::reload_scripts(&mut state);

        let args: Vec<String> = std::env::args().collect();
        let mut enable_mcp = true;
        let mut i = 1;
        while i < args.len() {
            match args[i].as_str() {
                "--open" if i + 1 < args.len() => {
                    state.target_path = args[i + 1].clone();
                    if mode == GuiMode::Runtime {
                        launch_debug(&mut state);
                    } else {
                        load_static_pe(&mut state);
                    }
                    i += 2;
                }
                "--tab" if i + 1 < args.len() => {
                    state.center_tab = match args[i + 1].as_str() {
                        "cpu" => CenterTab::Cpu,
                        "functions" => CenterTab::Functions,
                        "searchers" | "strings" => CenterTab::Searchers,
                        "seh" => CenterTab::Seh,
                        "symbols" => CenterTab::Symbols,
                        "script" => CenterTab::Script,
                        "plugins" => CenterTab::Plugins,
                        "cfg" => CenterTab::Cfg,
                        "callgraph" => CenterTab::CallGraph,
                        "decompiler" => CenterTab::Decompiler,
                        "references" => CenterTab::References,
                        "sections" => CenterTab::Sections,
                        "bindiff" | "diff" => CenterTab::BinDiff,
                        "hex" => CenterTab::Hex,
                        _ => CenterTab::Disassembly,
                    };
                    i += 2;
                }
                "--settings" => {
                    settings::open_settings(&mut state);
                    i += 1;
                }
                "--settings-tab" if i + 1 < args.len() => {
                    state.settings_tab = match args[i + 1].as_str() {
                        "engine" => settings::SettingsTab::Engine,
                        "exceptions" => settings::SettingsTab::Exceptions,
                        "disassembler" => settings::SettingsTab::Disassembler,
                        "interface" => settings::SettingsTab::Interface,
                        "fonts" => settings::SettingsTab::Fonts,
                        "shortcuts" => settings::SettingsTab::Shortcuts,
                        "theme" => settings::SettingsTab::Theme,
                        _ => settings::SettingsTab::Events,
                    };
                    i += 2;
                }
                "--no-mcp" => {
                    enable_mcp = false;
                    i += 1;
                }
                _ => i += 1,
            }
        }
        let mcp_addr = if enable_mcp {
            let bound = spawn_auto_mcp(Arc::clone(&shared));
            if let Some(ref addr) = bound {
                state.console_log.push(format!("MCP auto-started on {addr}"));
            }
            bound
        } else {
            None
        };
        Self {
            state,
            mcp_addr,
            overlay: AiOverlay::default(),
            themed: false,
            last_title: String::new(),
        }
    }
}

impl eframe::App for RdbgApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if !self.themed {
            theme::apply(ctx);
            settings::apply_fonts(ctx, &self.state.settings.fonts);
            self.themed = true;
        }
        let now = Instant::now();
        let RdbgApp {
            state,
            mcp_addr,
            overlay,
            last_title,
            ..
        } = self;
        handle_dropped_files(ctx, state);
        render_drop_overlay(ctx, state.mode);
        poll_continue(state);
        if state
            .engine
            .as_ref()
            .map(|engine| engine.holds_state_lock())
            .unwrap_or(false)
        {
            render_engine_busy(ctx, state);
            return;
        }
        settings::sync_session(state);
        settings::sync_fonts(state, ctx);
        settings::sync_shortcuts(state);
        let title = if state.settings.interface.full_executable_path_in_title {
            format!("rdbg {} — {}", state.mode.label(), state.target_path)
        } else {
            let name = Path::new(&state.target_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&state.target_path);
            format!("rdbg {} — {name}", state.mode.label())
        };
        if *last_title != title {
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(title.clone()));
            *last_title = title;
        }
        let entries = state.activity.entries();
        let locked = overlay::lock_remaining(&state.activity, now).is_some();
        let modal_open = state.goto_open
            || state.calc_open
            || state.assemble_dialog.is_some()
            || state.comment_edit.is_some()
            || state.label_edit.is_some()
            || state.palette_open
            || state.shortcuts_open
            || state.bp_condition_edit.is_some()
            || state.hex_edit.is_some()
            || state.bookmark_edit.is_some()
            || state.pdb_prompt.is_some();
        if !locked && !modal_open && !ctx.wants_keyboard_input() {
            handle_shortcuts(ctx, state);
        }
        state.action_targets.clear();
        overlay::sync_ai_console(&mut state.console_log, &mut state.ai_seen_sequence, &entries);
        panels::update_pending_ai_decompile(state);
        panels::poll_pdb_load(state);

        egui::TopBottomPanel::top("toolbar")
            .resizable(false)
            .show(ctx, |ui| {
                ui.add_enabled_ui(!locked, |ui| {
                    render_toolbar(ui, state, mcp_addr.as_deref());
                });
            });

        egui::TopBottomPanel::bottom("status_bar")
            .exact_height(24.0)
            .show(ctx, |ui| {
                render_status_bar(ui, state, mcp_addr.as_deref());
            });

        egui::TopBottomPanel::bottom("bottom_panel")
            .resizable(true)
            .default_height(210.0)
            .min_height(120.0)
            .max_height(420.0)
            .show(ctx, |ui| {
                ui.add_enabled_ui(!locked, |ui| {
                    render_bottom_panel(ui, state);
                });
            });

        if state.mode == GuiMode::Runtime {
            egui::SidePanel::right("registers_panel")
                .resizable(true)
                .default_width(340.0)
                .min_width(240.0)
                .max_width(560.0)
                .show(ctx, |ui| {
                    ui.add_enabled_ui(!locked, |ui| {
                        render_registers_panel(ui, state);
                    });
                });
        }

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.add_enabled_ui(!locked, |ui| {
                render_center_panel(ui, state);
            });
        });

        if !locked {
            panels::render_favorites_overlay(ctx, state);
        } else {
            state.favorites_open = false;
        }
        settings::render_settings_window(ctx, state);
        panels::render_pdb_dialog(ctx, state);
        if !locked {
            panels::render_comment_dialog(ctx, state);
            panels::render_label_dialog(ctx, state);
            panels::render_bookmark_dialog(ctx, state);
            panels::render_goto_dialog(ctx, state);
            panels::render_calculator_dialog(ctx, state);
            panels::render_assemble_dialog(ctx, state);
            panels::render_bp_condition_dialog(ctx, state);
            panels::render_hex_edit_dialog(ctx, state);
            panels::render_palette(ctx, state);
            panels::render_shortcuts_dialog(ctx, state);
        }
        render_notifications(ctx, state);

        let clicked = overlay.render(
            ctx,
            &entries,
            &state.action_targets,
            mcp_addr.as_deref(),
            now,
        );
        if let Some(entry) = clicked {
            panels::apply_ai_click(state, &entry);
            panels::update_pending_ai_decompile(state);
            ctx.request_repaint();
        }
        let polling = mcp_lock(state)
            .session
            .as_ref()
            .map(|sess| sess.is_polling())
            .unwrap_or(false);
        let engine_busy = state.engine.as_ref().map(|e| e.is_busy()).unwrap_or(false);
        if polling || locked || engine_busy {
            ctx.request_repaint_after(std::time::Duration::from_millis(16));
        }
        if let Some(engine) = state.engine.as_ref() {
            engine.flush();
        }
    }
}

fn render_engine_busy(ctx: &egui::Context, state: &GuiState) {
    egui::CentralPanel::default().show(ctx, |ui| {
        ui.vertical_centered(|ui| {
            ui.add_space(ui.available_height() * 0.4);
            ui.add(egui::Spinner::new().size(28.0));
            let label = state
                .engine
                .as_ref()
                .and_then(|engine| engine.busy_label())
                .unwrap_or_default();
            ui.label(
                egui::RichText::new(format!("Working: {label}"))
                    .strong()
                    .color(theme::orange()),
            );
            ui.label(
                egui::RichText::new("Debugger action is running on the worker thread").weak(),
            );
        });
    });
    ctx.request_repaint_after(std::time::Duration::from_millis(16));
}

fn first_dropped_file(ctx: &egui::Context) -> Option<String> {
    ctx.input(|input| {
        input.raw.dropped_files.iter().find_map(|file| {
            file.path
                .as_ref()
                .map(|path| path.to_string_lossy().into_owned())
        })
    })
}

fn files_hovered(ctx: &egui::Context) -> bool {
    ctx.input(|input| !input.raw.hovered_files.is_empty())
}

fn handle_dropped_files(ctx: &egui::Context, state: &mut GuiState) {
    let Some(path) = first_dropped_file(ctx) else {
        return;
    };
    state.target_path = path;
    if state.mode == GuiMode::Runtime {
        launch_debug(state);
    } else {
        load_static_pe(state);
    }
}

fn render_drop_overlay(ctx: &egui::Context, mode: GuiMode) {
    if !files_hovered(ctx) {
        return;
    }
    let text = match mode {
        GuiMode::Static => "Drop PE file to analyze",
        GuiMode::Runtime => "Drop PE file to launch",
    };
    egui::Area::new(egui::Id::new("pe_drop_overlay"))
        .order(egui::Order::Foreground)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            egui::Frame::popup(ui.style())
                .fill(egui::Color32::from_rgba_unmultiplied(30, 30, 30, 230))
                .stroke(egui::Stroke::new(2.0_f32, theme::orange()))
                .inner_margin(egui::Margin::same(18.0))
                .show(ui, |ui| {
                    ui.label(
                        egui::RichText::new(text)
                            .size(18.0)
                            .strong()
                            .color(theme::orange()),
                    );
                });
        });
}

fn icon_btn(ui: &mut egui::Ui, glyph: &str, color: egui::Color32, tooltip: &str) -> egui::Response {
    ui.add(
        egui::Button::new(egui::RichText::new(glyph).size(14.0).color(color))
            .min_size(egui::vec2(26.0, 22.0))
            .frame(false),
    )
    .on_hover_text(tooltip)
}

fn menu_action_row(
    ui: &mut egui::Ui,
    glyph: &str,
    color: egui::Color32,
    label: &str,
    shortcut: &str,
) -> bool {
    let mut job = egui::text::LayoutJob::default();
    let mono = egui::FontId::monospace(12.5);
    job.append(
        &format!("{glyph:<2} "),
        0.0,
        egui::TextFormat {
            font_id: egui::FontId::proportional(13.5),
            color,
            ..Default::default()
        },
    );
    let label_text = if shortcut.is_empty() {
        label.to_string()
    } else {
        format!("{label:<22} ")
    };
    job.append(
        &label_text,
        0.0,
        egui::TextFormat {
            font_id: mono.clone(),
            color: theme::text(),
            ..Default::default()
        },
    );
    if !shortcut.is_empty() {
        job.append(
            shortcut,
            0.0,
            egui::TextFormat {
                font_id: mono,
                color: theme::muted(),
                ..Default::default()
            },
        );
    }
    ui.button(job).clicked()
}

fn render_menu_bar(ui: &mut egui::Ui, state: &mut GuiState, mcp_addr: Option<&str>) {
    let polling_pid = {
        let guard = mcp_lock(state);
        guard.session.as_ref().filter(|s| s.is_polling()).map(|s| s.pid)
    };
    let has_session = polling_pid.is_none() && mcp_lock(state).session.is_some();

    egui::menu::bar(ui, |ui| {
        ui.menu_button("File", |ui| {
            if menu_action_row(ui, "📂", theme::orange(), "Open / Load PE", "Ctrl+O") {
                if state.mode == GuiMode::Static {
                    load_static_pe(state);
                } else {
                    launch_debug(state);
                }
                ui.close_menu();
            }
            if has_session && menu_action_row(ui, "💾", theme::orange(), "Save Minidump", "") {
                timed_session_action(state, "Save Minidump", |sess| {
                    sess.save_minidump(Path::new("rdbg_dump.dmp"), false)
                });
                ui.close_menu();
            }
            if has_session {
                ui.separator();
                if menu_action_row(ui, "📥", theme::cyan(), "Import .1337 Patch", "") {
                    import_1337_into_session(state);
                    ui.close_menu();
                }
                if menu_action_row(ui, "📤", theme::orange(), "Export .1337 Patch", "") {
                    export_1337_from_session(state);
                    ui.close_menu();
                }
            }
        });

        if state.mode == GuiMode::Runtime {
            ui.menu_button("Debug", |ui| {
                if menu_action_row(ui, "▶", theme::green(), "Launch Debug", "")
                    && polling_pid.is_none()
                {
                    launch_debug(state);
                    ui.close_menu();
                }
                if has_session {
                    if menu_action_row(ui, "➡", theme::cyan(), "Run / Continue", "F9") {
                        start_continue(state);
                        ui.close_menu();
                    }
                    if menu_action_row(ui, "⇥", theme::cyan(), "Run to Cursor", "F4")
                        && state.cursor_addr != 0
                    {
                        let cursor = state.cursor_addr;
                        timed_control_action(state, "Run to Cursor", move |sess| {
                            sess.run_to_cursor(cursor)
                        });
                        ui.close_menu();
                    }
                }
                if polling_pid.is_some()
                    && menu_action_row(ui, "⏸", theme::orange(), "Pause", "F12")
                {
                    break_running_session(state);
                    ui.close_menu();
                }
                if has_session {
                    if menu_action_row(ui, "↻", theme::cyan(), "Restart", "Ctrl+F2") {
                        timed_session_action(state, "Restart", |sess| sess.restart());
                        ui.close_menu();
                    }
                    if menu_action_row(ui, "⏹", theme::red(), "Stop", "Alt+F2") {
                        stop_active_session(state);
                        ui.close_menu();
                    }
                    if menu_action_row(ui, "⏏", theme::muted(), "Detach", "") {
                        detach_active_session(state);
                        ui.close_menu();
                    }
                    ui.separator();
                    if menu_action_row(ui, "⇣", theme::cyan(), "Step Into", "F7") {
                        timed_control_action(state, "Step Into", |sess| sess.step_into());
                        ui.close_menu();
                    }
                    if menu_action_row(ui, "↷", theme::cyan(), "Step Over", "F8") {
                        timed_control_action(state, "Step Over", |sess| sess.step_over());
                        ui.close_menu();
                    }
                    if menu_action_row(ui, "⇡", theme::cyan(), "Step Out", "Ctrl+F9") {
                        timed_control_action(state, "Step Out", |sess| sess.step_out());
                        ui.close_menu();
                    }
                    if menu_action_row(ui, "↩", theme::text(), "Until Return", "") {
                        timed_control_action(state, "Until Return", |sess| sess.until_return());
                        ui.close_menu();
                    }
                    if menu_action_row(ui, "⚡", theme::orange(), "Until Syscall", "") {
                        timed_control_action(state, "Until Syscall", |sess| sess.until_syscall());
                        ui.close_menu();
                    }
                    if menu_action_row(ui, "👤", theme::cyan(), "Run to User Code", "Alt+F9") {
                        timed_control_action(state, "Run to User Code", |sess| {
                            sess.run_to_user_code()
                        });
                        ui.close_menu();
                    }
                    ui.separator();
                    if menu_action_row(ui, "◀", theme::muted(), "Step Back", "") {
                        timed_session_action(state, "Step Back", |sess| {
                            sess.step_back().map(|_| ())
                        });
                        ui.close_menu();
                    }
                    if menu_action_row(ui, "▶", theme::muted(), "Step Forward", "") {
                        timed_session_action(state, "Step Forward", |sess| {
                            sess.step_forward().map(|_| ())
                        });
                        ui.close_menu();
                    }
                    if menu_action_row(ui, "🔄", theme::text(), "Refresh State", "") {
                        timed_session_action(state, "Refresh", |sess| sess.refresh_state());
                        ui.close_menu();
                    }
                } else if polling_pid.is_some()
                    && menu_action_row(ui, "⏹", theme::red(), "Stop", "Alt+F2")
                {
                    stop_active_session(state);
                    ui.close_menu();
                }
            });
        }

        ui.menu_button("Options", |ui| {
            if menu_action_row(ui, "⚙", theme::text(), "Settings", "") {
                settings::open_settings(state);
                ui.close_menu();
            }
            if has_session {
                let (mut break_dll, mut break_exc) = {
                    let guard = mcp_lock(state);
                    guard
                        .session
                        .as_ref()
                        .map(|s| (s.break_on_dll_load, s.break_on_exception))
                        .unwrap_or((false, false))
                };
                ui.separator();
                if ui.checkbox(&mut break_dll, "Break on DLL Load").changed() {
                    with_session(state, |sess| sess.break_on_dll_load = break_dll);
                }
                if ui.checkbox(&mut break_exc, "Break on Exception").changed() {
                    with_session(state, |sess| sess.break_on_exception = break_exc);
                }
            }
        });

        ui.menu_button("Tools", |ui| {
            if menu_action_row(ui, "fx", theme::cyan(), "Calculator", "Ctrl+Shift+C") {
                panels::open_calculator_dialog(state);
                ui.close_menu();
            }
        });

        render_favorites_button(ui, state);

        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if let Some(addr) = mcp_addr {
                ui.colored_label(
                    egui::Color32::from_rgb(110, 210, 140),
                    format!("MCP {addr}"),
                );
            }
        });
    });
}

fn import_1337_into_session(state: &mut GuiState) {
    let started = Instant::now();
    let outcome = if let Ok(text) = fs::read_to_string(&state.patch_1337_path) {
        if let Ok(recs) = parse_1337(&text) {
            match with_session(state, |sess| sess.import_1337(&recs).map(|_| ())) {
                Some(Ok(())) => format!("{} records imported", recs.len()),
                Some(Err(e)) => format!("error: {e}"),
                None => "no active session".to_string(),
            }
        } else {
            "invalid .1337 file".to_string()
        }
    } else {
        "cannot read .1337 file".to_string()
    };
    state.console_log.push(format!(
        "Import .1337: {outcome} in {:.3} ms",
        started.elapsed().as_secs_f64() * 1000.0
    ));
}

fn export_1337_from_session(state: &mut GuiState) {
    let started = Instant::now();
    let records = with_session(state, |sess| sess.export_1337());
    if let Some(records) = records {
        let text = export_1337(&records);
        let count = records.len();
        match fs::write(&state.patch_1337_path, text) {
            Ok(()) => state.console_log.push(format!(
                "Export .1337: {count} records written in {:.3} ms",
                started.elapsed().as_secs_f64() * 1000.0
            )),
            Err(e) => state.console_log.push(format!("Export .1337 failed: {e}")),
        }
    }
}

pub(crate) fn break_running_session(state: &mut GuiState) {
    let requested = state
        .engine
        .as_ref()
        .map(|engine| engine.submit_break_now());
    match requested {
        Some(true) => {
            state.console_log.push("Break requested".into());
        }
        Some(false) => {
            state.console_log.push("Break now: engine busy".into());
        }
        None => run_control_action(state, "Break now", |sess| sess.break_now()),
    }
}

pub(crate) fn stop_active_session(state: &mut GuiState) {
    let submitted = state.engine.as_ref().map(|engine| engine.submit_stop());
    match submitted {
        Some(true) => {
            state.console_log.push("Stopping debuggee...".into());
        }
        Some(false) => {
            state.console_log.push("Stop: engine channel closed".into());
        }
        None => {
            let started = Instant::now();
            if let Some(sess) = take_session(state) {
                let _ = sess.stop();
            }
            panels::reset_view_after_live_session(state);
            state.console_log.push(format!(
                "Stopped debuggee in {:.3} ms",
                started.elapsed().as_secs_f64() * 1000.0
            ));
        }
    }
}

pub(crate) fn detach_active_session(state: &mut GuiState) {
    let submitted = state
        .engine
        .as_ref()
        .map(|engine| engine.submit_detach());
    match submitted {
        Some(true) => {
            state.console_log.push("Detaching debuggee...".into());
        }
        Some(false) => {
            state.console_log.push("Detach: engine channel closed".into());
        }
        None => {
            let started = Instant::now();
            if let Some(sess) = take_session(state) {
                let _ = sess.detach();
            }
            panels::reset_view_after_live_session(state);
            state.console_log.push(format!(
                "Detached in {:.3} ms",
                started.elapsed().as_secs_f64() * 1000.0
            ));
        }
    }
}

fn render_status_bar(ui: &mut egui::Ui, state: &GuiState, mcp_addr: Option<&str>) {
    let (has_session, running, bp_count, patch_count) = {
        let guard = mcp_lock(state);
        match guard.session.as_ref() {
            Some(sess) => (
                true,
                sess.is_polling(),
                sess.breakpoints.list().len(),
                sess.live_patches.len(),
            ),
            None => (false, false, 0, 0),
        }
    };
    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new(state.mode.label())
                .strong()
                .color(theme::orange()),
        );
        ui.separator();
        let name = Path::new(&state.target_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&state.target_path);
        ui.label(egui::RichText::new(name).monospace());
        ui.separator();
        ui.label(
            egui::RichText::new(format!("cursor 0x{:x}", state.cursor_addr))
                .monospace()
                .color(theme::cyan()),
        );
        ui.separator();
        ui.label(format!("BP {bp_count}"));
        ui.separator();
        ui.label(format!("Patches {patch_count}"));
        if let Some(label) = state.engine.as_ref().and_then(|e| e.busy_label()) {
            ui.separator();
            ui.spinner();
            ui.colored_label(theme::yellow(), format!("busy: {label}"));
        }
        if state.mode == GuiMode::Runtime {
            ui.separator();
            ui.label(if !has_session {
                "no session"
            } else if running {
                "running"
            } else {
                "stopped"
            });
        }
        if let Some(addr) = mcp_addr {
            ui.separator();
            ui.colored_label(
                egui::Color32::from_rgb(110, 210, 140),
                format!("MCP {addr}"),
            );
        }
    });
}

fn render_path_bar(ui: &mut egui::Ui, state: &mut GuiState) {
    let changed = panels::render_path_input(
        ui,
        &mut state.target_path,
        &mut state.path_edit,
        "target",
        "Browse for PE...",
        "Click to browse for a PE file",
        "Select PE file",
        "Executable",
        "*.exe;*.dll",
        240.0,
        false,
    );
    if changed && state.mode == GuiMode::Static {
        load_static_pe(state);
    }
}

fn render_toolbar(ui: &mut egui::Ui, state: &mut GuiState, mcp_addr: Option<&str>) {
    render_menu_bar(ui, state, mcp_addr);
    ui.separator();
    ui.horizontal(|ui| {
        render_path_bar(ui, state);
        if state.mode == GuiMode::Static {
            let open_resp = icon_btn(ui, "📂", theme::orange(), "Open PE");
            state.action_targets.insert("btn.open_pe", open_resp.rect);
            if open_resp.clicked() {
                load_static_pe(state);
            }
            ui.separator();
            let calc_resp = icon_btn(ui, "fx", theme::cyan(), "Calculator (Ctrl+Shift+C)");
            state.action_targets.insert("btn.calculator", calc_resp.rect);
            if calc_resp.clicked() {
                panels::open_calculator_dialog(state);
            }
            if icon_btn(ui, "⚙", theme::text(), "Settings").clicked() {
                settings::open_settings(state);
            }
            return;
        }
        let polling_pid = {
            let guard = mcp_lock(state);
            guard
                .session
                .as_ref()
                .filter(|sess| sess.is_polling())
                .map(|sess| sess.pid)
        };
        let launch_resp = ui
            .add_enabled(
                polling_pid.is_none(),
                egui::Button::new(egui::RichText::new("▶").size(14.0).color(theme::green()))
                    .min_size(egui::vec2(26.0, 22.0))
                    .frame(false),
            )
            .on_hover_text("Launch Debug");
        state.action_targets.insert("btn.launch_debug", launch_resp.rect);
        if launch_resp.clicked() {
            launch_debug(state);
        }

        if let Some(pid) = polling_pid {
            ui.separator();
            ui.label(
                egui::RichText::new(format!("PID {pid}"))
                    .monospace()
                    .color(theme::green()),
            );
            let break_resp = icon_btn(ui, "⏸", theme::orange(), "Pause (F12)");
            state.action_targets.insert("btn.break_now", break_resp.rect);
            if break_resp.clicked() {
                break_running_session(state);
            }
            if icon_btn(ui, "⏹", theme::red(), "Stop (Alt+F2)").clicked() {
                stop_active_session(state);
            }
        }
        let has_session = polling_pid.is_none() && mcp_lock(state).session.is_some();
        if has_session {
            ui.separator();
            let continue_resp = icon_btn(ui, "➡", theme::cyan(), "Run / Continue (F9)");
            state.action_targets.insert("btn.continue", continue_resp.rect);
            if continue_resp.clicked() {
                start_continue(state);
            }
            if icon_btn(ui, "⇥", theme::cyan(), "Run to Cursor (F4)").clicked()
                && state.cursor_addr != 0
            {
                let cursor = state.cursor_addr;
                timed_control_action(state, "Run to Cursor", move |sess| sess.run_to_cursor(cursor));
            }
            if icon_btn(ui, "↻", theme::cyan(), "Restart (Ctrl+F2)").clicked() {
                timed_session_action(state, "Restart", |sess| sess.restart());
            }
            let stop_resp = icon_btn(ui, "⏹", theme::red(), "Stop (Alt+F2)");
            state.action_targets.insert("btn.stop", stop_resp.rect);
            if stop_resp.clicked() {
                stop_active_session(state);
            }
            let detach_resp = icon_btn(ui, "⏏", theme::muted(), "Detach");
            state.action_targets.insert("btn.detach", detach_resp.rect);
            if detach_resp.clicked() {
                detach_active_session(state);
                return;
            }
            ui.separator();
            if icon_btn(ui, "⇣", theme::cyan(), "Step Into (F7)").clicked() {
                timed_control_action(state, "Step Into", |sess| sess.step_into());
            }
            if icon_btn(ui, "↷", theme::cyan(), "Step Over (F8)").clicked() {
                timed_control_action(state, "Step Over", |sess| sess.step_over());
            }
            if icon_btn(ui, "⇡", theme::cyan(), "Step Out (Ctrl+F9)").clicked() {
                timed_control_action(state, "Step Out", |sess| sess.step_out());
            }
            if icon_btn(ui, "↩", theme::text(), "Until Return").clicked() {
                timed_control_action(state, "Until Return", |sess| sess.until_return());
            }
            if icon_btn(ui, "⚡", theme::orange(), "Until Syscall").clicked() {
                timed_control_action(state, "Until Syscall", |sess| sess.until_syscall());
            }
            if icon_btn(ui, "👤", theme::cyan(), "Run to User Code (Alt+F9)").clicked() {
                timed_control_action(state, "Run to User Code", |sess| sess.run_to_user_code());
            }
            ui.separator();
            if icon_btn(ui, "◀", theme::muted(), "Step Back").clicked() {
                timed_session_action(state, "Step Back", |sess| sess.step_back().map(|_| ()));
            }
            if icon_btn(ui, "▶", theme::muted(), "Step Forward").clicked() {
                timed_session_action(state, "Step Forward", |sess| sess.step_forward().map(|_| ()));
            }
            if icon_btn(ui, "🔄", theme::text(), "Refresh State").clicked() {
                timed_session_action(state, "Refresh", |sess| sess.refresh_state());
            }
            let dump_resp = icon_btn(ui, "💾", theme::orange(), "Save Minidump");
            state.action_targets.insert("btn.minidump", dump_resp.rect);
            if dump_resp.clicked() {
                timed_session_action(state, "Save Minidump", |sess| {
                    sess.save_minidump(Path::new("rdbg_dump.dmp"), false)
                });
            }
        }
        ui.separator();
        let calc_resp = icon_btn(ui, "fx", theme::cyan(), "Calculator (Ctrl+Shift+C)");
        state.action_targets.insert("btn.calculator", calc_resp.rect);
        if calc_resp.clicked() {
            panels::open_calculator_dialog(state);
        }
        if icon_btn(ui, "⚙", theme::text(), "Settings").clicked() {
            settings::open_settings(state);
        }
    });
}

fn mcp_lock(state: &GuiState) -> std::sync::MutexGuard<'_, McpEngineState> {
    state.mcp.lock().unwrap_or_else(|p| p.into_inner())
}

fn with_session<R>(
    state: &GuiState,
    action: impl FnOnce(&mut DebugSession) -> R,
) -> Option<R> {
    let mut guard = mcp_lock(state);
    guard.session.as_mut().map(action)
}

fn take_session(state: &GuiState) -> Option<DebugSession> {
    mcp_lock(state).session.take()
}

fn timed_session_action(
    state: &mut GuiState,
    label: &str,
    action: impl FnOnce(&mut DebugSession) -> rdbg_core::Result<()> + Send + 'static,
) {
    if state.engine.is_some() {
        let submitted = state
            .engine
            .as_ref()
            .map(|engine| engine.submit_session(label, Box::new(action)))
            .unwrap_or(false);
        if !submitted {
            state
                .console_log
                .push(format!("{label}: engine busy"));
        }
        return;
    }
    let started = Instant::now();
    let result = with_session(state, action);
    let elapsed = started.elapsed().as_secs_f64() * 1000.0;
    let outcome = match result {
        Some(Ok(_)) => "ok".to_string(),
        Some(Err(e)) => format!("error: {e}"),
        None => "no active session".to_string(),
    };
    state
        .console_log
        .push(format!("{label}: {outcome} in {elapsed:.3} ms"));
}

fn record_stop(state: &mut GuiState, reason: &str) {
    state.selected_frame = None;
    let info = {
        let guard = mcp_lock(state);
        guard.session.as_ref().map(|sess| {
            let addr = sess.registers().map(|r| r.rip).unwrap_or(state.cursor_addr);
            (addr, sess.active_tid)
        })
    };
    if let Some((address, tid)) = info {
        state.stop_history.push(StopEntry {
            address,
            tid,
            reason: reason.to_string(),
        });
        if state.stop_history.len() > 200 {
            state.stop_history.remove(0);
        }
    }
}

fn finish_control_result(
    state: &mut GuiState,
    label: &str,
    result: Option<rdbg_core::Result<StopReason>>,
    elapsed: f64,
) {
    match result {
        Some(Ok(reason)) => {
            let notification = match &reason {
                StopReason::Breakpoint(id) => {
                    Some((format!("Breakpoint #{id} hit"), "warn"))
                }
                StopReason::Exception { code, first_chance } => Some((
                    format!(
                        "Exception: {} (0x{code:08x}, {} chance)",
                        rdbg_win32::events::exception_name(*code),
                        if *first_chance { "first" } else { "second" }
                    ),
                    "error",
                )),
                StopReason::ProcessExit(code) => {
                    let message = if *code >= 0xC000_0000 {
                        format!(
                            "Process exited with exception {} (0x{:08x})",
                            rdbg_win32::events::exception_name(*code),
                            code
                        )
                    } else {
                        format!("Process exited (code {code})")
                    };
                    Some((message, "error"))
                }
                StopReason::InitialBreak => Some((String::from("System breakpoint"), "info")),
                StopReason::UserPause => Some((String::from("Break now"), "info")),
                _ => None,
            };
            if matches!(reason, StopReason::ProcessExit(_)) {
                let _ = take_session(state);
                panels::reset_view_after_live_session(state);
            } else {
                record_stop(state, &format!("{reason:?}"));
            }
            if let Some((message, level)) = notification {
                panels::notify_state(state, message, level);
            }
            state
                .console_log
                .push(format!("{label}: {reason:?} in {elapsed:.3} ms"));
        }
        Some(Err(e)) => state
            .console_log
            .push(format!("{label}: error: {e} in {elapsed:.3} ms")),
        None => state
            .console_log
            .push(format!("{label}: no active session")),
    }
}

fn timed_control_action(
    state: &mut GuiState,
    label: &str,
    action: impl FnOnce(&mut DebugSession) -> rdbg_core::Result<StopReason> + Send + 'static,
) {
    run_control_action(state, label, action);
}

pub(crate) fn run_control_action(
    state: &mut GuiState,
    label: &str,
    action: impl FnOnce(&mut DebugSession) -> rdbg_core::Result<StopReason> + Send + 'static,
) {
    if state.engine.is_some() {
        let submitted = state
            .engine
            .as_ref()
            .map(|engine| engine.submit_control(label, Box::new(action)))
            .unwrap_or(false);
        if !submitted {
            state.console_log.push(format!("{label}: engine busy"));
        }
        return;
    }
    let started = Instant::now();
    let result = with_session(state, action);
    let elapsed = started.elapsed().as_secs_f64() * 1000.0;
    finish_control_result(state, label, result, elapsed);
}

fn shortcut_triggered(ctx: &egui::Context, spec: &str) -> bool {
    let Some(chords) = rdbg_core::parse_binding_list(spec) else {
        return false;
    };
    let mut fired = false;
    for chord in chords {
        let Some(key) = egui::Key::from_name(&chord.key) else {
            continue;
        };
        let modifiers = egui::Modifiers {
            alt: chord.alt,
            ctrl: chord.ctrl,
            shift: chord.shift,
            mac_cmd: false,
            command: chord.ctrl,
        };
        if ctx.input_mut(|i| i.consume_key(modifiers, key)) {
            fired = true;
        }
    }
    fired
}

fn handle_shortcuts(ctx: &egui::Context, state: &mut GuiState) {
    for action in rdbg_core::SHORTCUT_ACTIONS {
        let spec = state
            .settings
            .shortcuts
            .bindings
            .get(action.id)
            .cloned()
            .unwrap_or_else(|| action.default_binding.to_string());
        if shortcut_triggered(ctx, &spec) {
            apply_shortcut_action(state, action.id);
        }
    }
}

fn apply_shortcut_action(state: &mut GuiState, action: &str) {
    match action {
        "help" => state.shortcuts_open = true,
        "toggle_breakpoint" => {
            if state.cursor_addr != 0 {
                panels::toggle_breakpoint_at(state, state.cursor_addr);
            }
        }
        "next_breakpoint" => goto_next_breakpoint(state),
        "run_to_cursor" => {
            let has_session = mcp_lock(state).session.is_some();
            if has_session && state.cursor_addr != 0 {
                let cursor = state.cursor_addr;
                run_control_action(state, "Run to Cursor", move |sess| sess.run_to_cursor(cursor));
            }
        }
        "decompile" => panels::decompile_shortcut(state),
        "step_into" | "step_over" | "continue_run" | "until_return" => {
            let has_session = mcp_lock(state).session.is_some();
            if !has_session {
                return;
            }
            let polling = mcp_lock(state)
                .session
                .as_ref()
                .map(|sess| sess.is_polling())
                .unwrap_or(false);
            if polling {
                return;
            }
            match action {
                "step_into" => run_control_action(state, "Step Into", |sess| sess.step_into()),
                "step_over" => run_control_action(state, "Step Over", |sess| sess.step_over()),
                "continue_run" => start_continue(state),
                _ => run_control_action(state, "Until Return", |sess| sess.until_return()),
            }
        }
        "xrefs" => panels::open_xrefs_at_cursor(state),
        "cfg" => {
            state.center_tab = CenterTab::Cfg;
            state.main_open = true;
        }
        "hex" => {
            if state.cursor_addr != 0 {
                state.hex_addr_input = format!("0x{:x}", state.cursor_addr);
            }
            state.center_tab = CenterTab::Hex;
            state.main_open = true;
        }
        "maps" => state.bottom_tab = panels::BottomTab::Maps,
        "breakpoints" => state.bottom_tab = panels::BottomTab::Breakpoints,
        "cpu" => {
            state.center_tab = CenterTab::Cpu;
            state.main_open = true;
        }
        "disassembly" => {
            state.center_tab = CenterTab::Disassembly;
            state.main_open = true;
        }
        "goto" => panels::open_goto_dialog(state),
        "calculator" => panels::open_calculator_dialog(state),
        "palette" => {
            state.palette_open = true;
            state.palette_query.clear();
            state.palette_focus = true;
        }
        "patch_undo" => apply_patch_history_shortcut(state, true),
        "patch_redo" => apply_patch_history_shortcut(state, false),
        "assemble" => {
            let asm_view = state.main_open
                && matches!(state.center_tab, CenterTab::Disassembly | CenterTab::Cpu);
            if asm_view {
                panels::open_assemble_dialog(state);
            }
        }
        "comment" => {
            let asm_view = state.main_open
                && matches!(state.center_tab, CenterTab::Disassembly | CenterTab::Cpu);
            if asm_view {
                panels::open_comment_editor_at_cursor(state);
            }
        }
        "label" => {
            let asm_view = state.main_open
                && matches!(state.center_tab, CenterTab::Disassembly | CenterTab::Cpu);
            if asm_view {
                panels::open_label_editor_at_cursor(state);
            }
        }
        "bookmark" => panels::open_bookmark_editor_at_cursor(state),
        _ => {}
    }
}

fn apply_patch_history_shortcut(state: &mut GuiState, undo: bool) {
    let message = {
        let mut guard = mcp_lock(state);
        match guard.session.as_mut() {
            Some(sess) => {
                if undo {
                    match sess.live_patches.len().checked_sub(1) {
                        Some(index) => match sess.revert_patch(index) {
                            Ok((addr, len)) => format!("reverted patch at 0x{addr:x} ({len} bytes)"),
                            Err(e) => format!("patch revert failed: {e}"),
                        },
                        None => String::from("no live patches to revert"),
                    }
                } else {
                    match sess.redo_patches.len().checked_sub(1) {
                        Some(index) => match sess.redo_patch(index) {
                            Ok((addr, len)) => format!("redid patch at 0x{addr:x} ({len} bytes)"),
                            Err(e) => format!("patch redo failed: {e}"),
                        },
                        None => String::from("no patches to redo"),
                    }
                }
            }
            None => String::from("patch undo/redo: no active debug session"),
        }
    };
    let level = if message.starts_with("reverted") || message.starts_with("redid") {
        "success"
    } else {
        "warn"
    };
    panels::notify_state(state, message.clone(), level);
    state.console_log.push(message);
    panels::invalidate_disasm_cache(state);
}

fn render_notifications(ctx: &egui::Context, state: &mut GuiState) {
    let now = rdbg_mcp::activity::now_epoch_ms();
    let notifications = {
        let mut guard = mcp_lock(state);
        guard.expire_notifications();
        guard.notifications.clone()
    };
    if notifications.is_empty() {
        return;
    }
    let mut dismiss: Vec<u64> = Vec::new();
    egui::Area::new(egui::Id::new("rdbg_notifications"))
        .anchor(egui::Align2::RIGHT_BOTTOM, [-12.0, -30.0])
        .order(egui::Order::Foreground)
        .interactable(true)
        .show(ctx, |ui| {
            ui.vertical(|ui| {
                for n in &notifications {
                    let color = match n.level.as_str() {
                        "error" => theme::red(),
                        "warn" | "warning" => theme::yellow(),
                        "success" => theme::green(),
                        _ => theme::blue(),
                    };
                    let remaining = n.expires_ms.saturating_sub(now) as f64 / 1000.0;
                    egui::Frame::none()
                        .fill(theme::panel())
                        .stroke(egui::Stroke::new(1.0_f32, color))
                        .rounding(4.0_f32)
                        .inner_margin(egui::Margin::same(8.0))
                        .show(ui, |ui| {
                            ui.set_max_width(360.0);
                            ui.horizontal(|ui| {
                                ui.label(egui::RichText::new(&n.message).color(theme::text()));
                                if ui.small_button("x").clicked() {
                                    dismiss.push(n.id);
                                }
                            });
                            ui.label(
                                egui::RichText::new(format!("{remaining:.1}s"))
                                    .weak()
                                    .small(),
                            );
                        });
                    ui.add_space(4.0);
                }
            });
        });
    if !dismiss.is_empty() {
        let mut guard = mcp_lock(state);
        guard.notifications.retain(|n| !dismiss.contains(&n.id));
    }
    ctx.request_repaint_after(std::time::Duration::from_millis(200));
}

fn goto_next_breakpoint(state: &mut GuiState) {
    let mut addrs: Vec<u64> = {
        let guard = mcp_lock(state);
        guard
            .session
            .as_ref()
            .map(|sess| sess.breakpoints.list().into_iter().map(|bp| bp.address).collect())
            .unwrap_or_default()
    };
    if addrs.is_empty() {
        state.console_log.push(String::from("F3: no breakpoints"));
        return;
    }
    addrs.sort_unstable();
    let target = addrs
        .iter()
        .copied()
        .find(|addr| *addr > state.cursor_addr)
        .unwrap_or(addrs[0]);
    panels::navigate_to(state, target);
    state.console_log.push(format!("F3: breakpoint 0x{target:x}"));
}

pub(crate) fn start_continue(state: &mut GuiState) {
    let submitted = state.engine.as_ref().map(|engine| engine.submit_continue());
    match submitted {
        Some(true) => {
            state.console_log.push("Continue: running".into());
            return;
        }
        Some(false) => {
            state.console_log.push("Continue: engine busy".into());
            return;
        }
        None => {}
    }
    let started = Instant::now();
    let result = with_session(state, |session| session.continue_poll(0));
    match result {
        Some(Ok(None)) => state.console_log.push("Continue: running".into()),
        Some(Ok(Some(reason))) => {
            finish_control_result(state, "Continue", Some(Ok(reason)), started.elapsed().as_secs_f64() * 1000.0);
        }
        Some(Err(e)) => {
            finish_control_result(state, "Continue", Some(Err(e)), started.elapsed().as_secs_f64() * 1000.0);
        }
        None => finish_control_result(state, "Continue", None, 0.0),
    }
}

fn poll_continue(state: &mut GuiState) {
    if state.engine.is_some() {
        poll_engine(state);
        return;
    }
    let result = {
        let mut guard = mcp_lock(state);
        let Some(session) = guard.session.as_mut() else {
            return;
        };
        if !session.is_polling() {
            return;
        }
        session.continue_poll(0)
    };
    match result {
        Ok(Some(reason)) => {
            if matches!(reason, StopReason::ProcessExit(_)) {
                let _ = take_session(state);
                panels::reset_view_after_live_session(state);
            } else {
                record_stop(state, &format!("{reason:?}"));
            }
            state.console_log.push(format!("Continue: {reason:?}"));
        }
        Ok(None) => {}
        Err(e) => {
            let _ = take_session(state);
            panels::reset_view_after_live_session(state);
            state.console_log.push(format!("Continue: error: {e}"));
        }
    }
}

fn poll_engine(state: &mut GuiState) {
    let events: Vec<EngineEvent> = {
        let Some(engine) = state.engine.as_ref() else {
            return;
        };
        engine.drain()
    };
    for event in events {
        apply_engine_event(state, event);
    }
}

fn apply_engine_event(state: &mut GuiState, event: EngineEvent) {
    match event {
        EngineEvent::ControlDone {
            label,
            result,
            elapsed_ms,
        } => finish_control_result(state, &label, Some(result), elapsed_ms),
        EngineEvent::SessionDone {
            label,
            result,
            elapsed_ms,
        } => {
            let outcome = match result {
                Ok(()) => String::from("ok"),
                Err(e) => format!("error: {e}"),
            };
            state
                .console_log
                .push(format!("{label}: {outcome} in {elapsed_ms:.3} ms"));
        }
        EngineEvent::LaunchDone {
            result,
            elapsed_ms,
        } => match result {
            Ok((_pid, rip)) => {
                state.cursor_addr = rip;
                record_stop(state, "start");
                settings::apply_to_session(state);
                state.console_log.push(format!(
                    "Launched debuggee (RIP 0x{rip:x}) in {elapsed_ms:.3} ms"
                ));
            }
            Err(e) => state
                .console_log
                .push(format!("Launch failed in {elapsed_ms:.3} ms: {e}")),
        },
        EngineEvent::Continued { result, elapsed_ms } => match result {
            Ok(reason) => {
                if matches!(reason, StopReason::ProcessExit(_)) {
                    let _ = take_session(state);
                    panels::reset_view_after_live_session(state);
                } else {
                    record_stop(state, &format!("{reason:?}"));
                }
                let label = match &reason {
                    StopReason::Breakpoint(id) => format!("Breakpoint #{id} hit"),
                    StopReason::Exception { .. } => String::from("Exception"),
                    _ => String::new(),
                };
                if !label.is_empty() {
                    panels::notify_state(state, label, "warn");
                }
                state
                    .console_log
                    .push(format!("Continue: {reason:?} in {elapsed_ms:.3} ms"));
            }
            Err(e) => {
                let _ = take_session(state);
                panels::reset_view_after_live_session(state);
                state.console_log.push(format!("Continue: error: {e}"));
            }
        },
        EngineEvent::Stopped { elapsed_ms } => {
            panels::reset_view_after_live_session(state);
            state.console_log.push(format!(
                "Stopped debuggee in {elapsed_ms:.3} ms"
            ));
        }
        EngineEvent::Detached { elapsed_ms } => {
            panels::reset_view_after_live_session(state);
            state
                .console_log
                .push(format!("Detached in {elapsed_ms:.3} ms"));
        }
        EngineEvent::ConsoleDone { outcome } => {
            panels::apply_console_outcome(state, outcome);
        }
        EngineEvent::McpDone {
            is_err,
            text,
            on_done,
        } => {
            on_done(state, is_err, &text);
        }
        EngineEvent::Log(line) => {
            state.console_log.push(line);
        }
    }
}

pub(crate) fn launch_debug(state: &mut GuiState) {
    load_static_pe(state);
    let submitted = state.engine.as_ref().map(|engine| {
        engine.submit_launch(state.target_path.clone(), state.tls_keylog_enabled)
    });
    match submitted {
        Some(true) => {
            state
                .console_log
                .push(format!("Launching {}...", state.target_path));
            return;
        }
        Some(false) => {
            state
                .console_log
                .push(String::from("Launch: engine busy"));
            return;
        }
        None => {}
    }
    let env = state
        .tls_keylog_enabled
        .then(|| build_sslkeylogfile_env(Path::new("sslkeylog_session.log")));
    let started = Instant::now();
    let outcome = {
        let mut guard = mcp_lock(state);
        match DebugSession::launch(&state.target_path, "", env.as_deref()) {
            Ok(sess) => {
                let rip = sess.registers().map(|r| r.rip).unwrap_or(0);
                guard.session = Some(sess);
                guard.sync_bookmarks();
                Ok(rip)
            }
            Err(e) => Err(e.to_string()),
        }
    };
    let elapsed = started.elapsed().as_secs_f64() * 1000.0;
    match outcome {
        Ok(rip) => {
            state.cursor_addr = rip;
            record_stop(state, "start");
            settings::apply_to_session(state);
            state
                .console_log
                .push(format!("Launched debuggee (RIP 0x{rip:x}) in {elapsed:.3} ms"));
        }
        Err(e) => state
            .console_log
            .push(format!("Launch failed in {elapsed:.3} ms: {e}")),
    }
}

pub(crate) fn load_static_pe(state: &mut GuiState) {
    let started = Instant::now();
    match fs::read(&state.target_path) {
        Ok(bytes) => match PeImage::parse(bytes) {
            Ok(pe) => {
                let section_count = pe.sections.len();
                                state.search_saved.clear();
                let pdb_prompt = pe
                        .info
                        .pdb_path
                        .as_deref()
                        .and_then(|declared| panels::pdb_prompt_for(&state.target_path, declared));
                let pdb_download = if pdb_prompt.is_none() {
                    panels::pdb_download_for(&pe, &state.target_path)
                } else {
                    None
                };
                state.cursor_addr = pe.info.image_base + pe.info.entry_point_rva as u64;
                {
                    let mut guard = mcp_lock(state);
                    guard.pe_path = Some(state.target_path.clone());
                    guard.pe = Some(pe);
                    guard.sync_bookmarks();
                }
                state.pdb_prompt = pdb_prompt;
                state.pdb_loading = false;
                state.pdb_rx = None;
                state.pdb_loaded_name = None;
                state.pdb_symbols.clear();
                state.pdb_types.clear();
                state.module_symbols_key.clear();
                state.module_symbols.clear();
                if let Some(request) = pdb_download {
                    panels::start_pdb_download(state, request);
                }
                state.functions.clear();
                state.functions_loaded = false;
                state.selected_function = None;
                state.search_items.clear();
                state.search_loaded_mode = None;
                state.search_loaded_source.clear();
                state.cfg_node_pos.clear();
                state.callgraph_node_pos.clear();
                state.nav_back.clear();
                state.nav_forward.clear();
                panels::load_annotations(state);
                state.disasm_lines.clear();
                state.disasm_key.clear();
                state.last_live_rip = 0;
                state.console_log.push(format!(
                    "Loaded PE: {} ({section_count} sections) in {:.3} ms",
                    state.target_path,
                    started.elapsed().as_secs_f64() * 1000.0
                ));
            }
            Err(e) => state
                .console_log
                .push(format!("Failed to parse PE: {e}")),
        },
        Err(e) => state
            .console_log
            .push(format!("Failed to read {}: {e}", state.target_path)),
    }
}

pub fn run(mode: GuiMode) -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--headless") {
        let mut mcp_state = McpEngineState::default();
        if let Some(pos) = args.iter().position(|a| a == "--open") {
            if let Some(path) = args.get(pos + 1) {
                if let Ok(bytes) = fs::read(path) {
                    if let Ok(pe) = PeImage::parse(bytes) {
                        mcp_state.pe = Some(pe);
                        mcp_state.pe_path = Some(path.clone());
                    }
                }
            }
        }
        let shared = Arc::new(Mutex::new(mcp_state));
        if let Some(bound) = spawn_auto_mcp(shared) {
            println!("rdbg-gui-{} headless MCP listening on {bound}", mode.label());
            loop {
                std::thread::park();
            }
        }
        return Ok(());
    }

    let mut options = eframe::NativeOptions::default();
    options.viewport = egui::ViewportBuilder::default()
        .with_inner_size([1360.0, 860.0])
        .with_title(mode.window_title());
    eframe::run_native(
        mode.window_title(),
        options,
        Box::new(move |_cc| Ok(Box::new(RdbgApp::new(mode)))),
    )
}
