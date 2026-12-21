use std::fs;
use std::io;
use std::path::PathBuf;

use eframe::egui;
use serde::{Deserialize, Serialize};

use crate::panels::{run_mcp_call, GuiState};
use crate::theme::{self, ThemeColors};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HexNotation {
    None,
    Uppercase,
    Lowercase,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExceptionBreakMode {
    FirstChance,
    SecondChance,
    DoNotBreak,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExceptionHandler {
    Debugger,
    Debuggee,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SettingsTab {
    #[default]
    Events,
    Engine,
    Exceptions,
    Disassembler,
    Interface,
    Fonts,
    Shortcuts,
    Theme,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct EventSettings {
    pub thread_entry_breakpoint: bool,
    pub thread_create: bool,
    pub thread_exit: bool,
    pub debug_strings: bool,
    pub user_dll_load: bool,
    pub system_dll_load: bool,
    pub user_dll_unload: bool,
    pub system_dll_unload: bool,
}

impl Default for EventSettings {
    fn default() -> Self {
        Self {
            thread_entry_breakpoint: false,
            thread_create: false,
            thread_exit: false,
            debug_strings: false,
            user_dll_load: true,
            system_dll_load: false,
            user_dll_unload: false,
            system_dll_unload: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct EngineSettings {
    pub undecorate_symbols: bool,
    pub activate_debug_privileges: bool,
    pub anti_debug_guards: bool,
    pub max_trace_count: u32,
}

impl Default for EngineSettings {
    fn default() -> Self {
        Self {
            undecorate_symbols: false,
            activate_debug_privileges: true,
            anti_debug_guards: true,
            max_trace_count: 50_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExceptionSettings {
    pub filters: Vec<String>,
    pub break_mode: ExceptionBreakMode,
    pub handled_by: ExceptionHandler,
}

impl Default for ExceptionSettings {
    fn default() -> Self {
        Self {
            filters: Vec::new(),
            break_mode: ExceptionBreakMode::FirstChance,
            handled_by: ExceptionHandler::Debuggee,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DisassemblerSettings {
    pub argument_spaces: bool,
    pub tab_between_mnemonic_and_args: bool,
    pub hide_pointer_sizes: bool,
    pub memory_spaces: bool,
    pub uppercase: bool,
    pub hex_notation: HexNotation,
    pub max_module_name_size: i32,
    pub show_address: bool,
    pub show_bytes: bool,
    pub show_arrows: bool,
    pub show_info: bool,
}

impl Default for DisassemblerSettings {
    fn default() -> Self {
        Self {
            argument_spaces: true,
            tab_between_mnemonic_and_args: true,
            hide_pointer_sizes: false,
            memory_spaces: false,
            uppercase: false,
            hex_notation: HexNotation::None,
            max_module_name_size: -1,
            show_address: true,
            show_bytes: true,
            show_arrows: true,
            show_info: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct InterfaceSettings {
    pub show_rva_in_graph: bool,
    pub full_executable_path_in_title: bool,
    pub disable_icons: bool,
}

impl Default for InterfaceSettings {
    fn default() -> Self {
        Self {
            show_rva_in_graph: false,
            full_executable_path_in_title: false,
            disable_icons: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FontSettings {
    pub ui_family: String,
    pub mono_family: String,
    pub ui_size: f32,
    pub mono_size: f32,
}

impl Default for FontSettings {
    fn default() -> Self {
        Self {
            ui_family: String::from("Default"),
            mono_family: String::from("Default"),
            ui_size: 14.0,
            mono_size: 13.0,
        }
    }
}

impl FontSettings {
    pub fn from_config(config: &rdbg_mcp::FontConfig) -> Self {
        Self {
            ui_family: config.ui_family.clone(),
            mono_family: config.mono_family.clone(),
            ui_size: config.ui_size,
            mono_size: config.mono_size,
        }
    }

    pub fn to_config(&self) -> rdbg_mcp::FontConfig {
        rdbg_mcp::FontConfig {
            ui_family: self.ui_family.clone(),
            mono_family: self.mono_family.clone(),
            ui_size: self.ui_size,
            mono_size: self.mono_size,
        }
    }
}

pub const UI_FONT_FILES: &[(&str, &str)] = &[
    ("Default", ""),
    ("Segoe UI", "segoeui.ttf"),
    ("Arial", "arial.ttf"),
    ("Tahoma", "tahoma.ttf"),
    ("Verdana", "verdana.ttf"),
];

pub const MONO_FONT_FILES: &[(&str, &str)] = &[
    ("Default", ""),
    ("Consolas", "consola.ttf"),
    ("Cascadia Mono", "CascadiaMono.ttf"),
    ("Lucida Console", "lucon.ttf"),
    ("Courier New", "cour.ttf"),
];

const FONTS_PREVIEW_KEY: &str = "rdbg_fonts_preview";
const PREVIEW_UI_FAMILY: &str = "rdbg_preview_ui";
const PREVIEW_MONO_FAMILY: &str = "rdbg_preview_mono";

fn font_file_for<'a>(choices: &'a [(&'a str, &'a str)], family: &str) -> Option<&'a str> {
    choices
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(family))
        .map(|(_, file)| *file)
        .filter(|file| !file.is_empty())
}

fn read_windows_font(file: &str) -> Option<Vec<u8>> {
    let windir = std::env::var("WINDIR").unwrap_or_else(|_| String::from("C:\\Windows"));
    fs::read(PathBuf::from(windir).join("Fonts").join(file)).ok()
}

fn add_font_choice(
    definitions: &mut egui::FontDefinitions,
    key: &str,
    choices: &[(&str, &str)],
    family: &str,
    target: egui::FontFamily,
) {
    if !definitions.families.contains_key(&target) {
        let fallback = definitions
            .families
            .get(&egui::FontFamily::Proportional)
            .cloned()
            .unwrap_or_default();
        definitions.families.insert(target.clone(), fallback);
    }
    let Some(file) = font_file_for(choices, family) else {
        return;
    };
    let Some(bytes) = read_windows_font(file) else {
        return;
    };
    definitions
        .font_data
        .insert(key.to_string(), egui::FontData::from_owned(bytes));
    definitions
        .families
        .get_mut(&target)
        .map(|list| list.insert(0, key.to_string()));
}

fn base_font_definitions(settings: &FontSettings) -> egui::FontDefinitions {
    let mut definitions = egui::FontDefinitions::default();
    add_font_choice(
        &mut definitions,
        "rdbg_ui",
        UI_FONT_FILES,
        &settings.ui_family,
        egui::FontFamily::Proportional,
    );
    add_font_choice(
        &mut definitions,
        "rdbg_mono",
        MONO_FONT_FILES,
        &settings.mono_family,
        egui::FontFamily::Monospace,
    );
    definitions
}

pub fn apply_fonts(ctx: &egui::Context, settings: &FontSettings) {
    let definitions = base_font_definitions(settings);
    ctx.set_fonts(definitions);
    ctx.data_mut(|data| data.remove::<String>(egui::Id::new(FONTS_PREVIEW_KEY)));
    let ui_size = settings.ui_size.clamp(8.0, 32.0);
    let mono_size = settings.mono_size.clamp(8.0, 32.0);
    ctx.style_mut(|style| {
        style.text_styles.insert(
            egui::TextStyle::Body,
            egui::FontId::new(ui_size, egui::FontFamily::Proportional),
        );
        style.text_styles.insert(
            egui::TextStyle::Button,
            egui::FontId::new(ui_size, egui::FontFamily::Proportional),
        );
        style.text_styles.insert(
            egui::TextStyle::Small,
            egui::FontId::new((ui_size - 2.0).max(8.0), egui::FontFamily::Proportional),
        );
        style.text_styles.insert(
            egui::TextStyle::Heading,
            egui::FontId::new(ui_size + 6.0, egui::FontFamily::Proportional),
        );
        style.text_styles.insert(
            egui::TextStyle::Monospace,
            egui::FontId::new(mono_size, egui::FontFamily::Monospace),
        );
    });
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ShortcutSettings {
    pub bindings: std::collections::BTreeMap<String, String>,
}

impl Default for ShortcutSettings {
    fn default() -> Self {
        Self {
            bindings: rdbg_core::default_shortcut_bindings(),
        }
    }
}

impl ShortcutSettings {
    pub fn from_config(config: &rdbg_mcp::ShortcutConfig) -> Self {
        Self {
            bindings: config.bindings.clone(),
        }
    }

    pub fn to_config(&self) -> rdbg_mcp::ShortcutConfig {
        rdbg_mcp::ShortcutConfig {
            bindings: self.bindings.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub events: EventSettings,
    pub engine: EngineSettings,
    pub exceptions: ExceptionSettings,
    pub disassembler: DisassemblerSettings,
    pub interface: InterfaceSettings,
    pub fonts: FontSettings,
    pub shortcuts: ShortcutSettings,
    pub theme: ThemeColors,
}

pub fn settings_path() -> PathBuf {
    PathBuf::from("settings.json")
}

pub fn load_settings() -> Settings {
    fs::read_to_string(settings_path())
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

pub fn save_settings(settings: &Settings) -> io::Result<()> {
    let text = serde_json::to_string_pretty(settings)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    fs::write(settings_path(), text)
}

pub fn open_settings(state: &mut GuiState) {
    state.settings_draft = Some(state.settings.clone());
    state.settings_open = true;
}

fn parse_hex_u32(text: &str) -> Option<u32> {
    u32::from_str_radix(text.trim().trim_start_matches("0x").trim_start_matches("0X"), 16).ok()
}

fn parse_exception_filters(filters: &[String]) -> (bool, Vec<(u32, u32)>) {
    let mut ignore_first = false;
    let mut ranges = Vec::new();
    for filter in filters {
        let trimmed = filter.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.to_ascii_lowercase().contains("first-chance") {
            ignore_first = true;
            continue;
        }
        if let Some((lo, hi)) = trimmed.split_once('-') {
            if let (Some(a), Some(b)) = (parse_hex_u32(lo), parse_hex_u32(hi)) {
                ranges.push((a.min(b), a.max(b)));
            }
        } else if let Some(v) = parse_hex_u32(trimmed) {
            ranges.push((v, v));
        }
    }
    (ignore_first, ranges)
}

pub fn sync_session(state: &mut GuiState) {
    let events = &state.settings.events;
    let exceptions = &state.settings.exceptions;
    let (ignore_first, ranges) = parse_exception_filters(&exceptions.filters);
    let first_chance = matches!(exceptions.break_mode, ExceptionBreakMode::FirstChance);
    let second_chance = matches!(
        exceptions.break_mode,
        ExceptionBreakMode::FirstChance | ExceptionBreakMode::SecondChance
    );
    let handled_by_debugger = matches!(exceptions.handled_by, ExceptionHandler::Debugger);
    let max_trace = state.settings.engine.max_trace_count as usize;
    let mcp = std::sync::Arc::clone(&state.mcp);
    let mut guard = mcp.lock().unwrap_or_else(|p| p.into_inner());
    let Some(sess) = guard.session.as_mut() else {
        return;
    };
    sess.break_on_dll_load = events.user_dll_load || events.system_dll_load;
    sess.break_on_dll_unload = events.user_dll_unload || events.system_dll_unload;
    sess.break_on_thread_create = events.thread_create || events.thread_entry_breakpoint;
    sess.break_on_thread_exit = events.thread_exit;
    sess.break_on_debug_strings = events.debug_strings;
    sess.break_on_exception = first_chance;
    sess.break_on_second_chance = second_chance;
    sess.ignore_first_chance = ignore_first;
    sess.exception_ignore_ranges = ranges;
    sess.exception_handled_by_debugger = handled_by_debugger;
    sess.trace.max_entries = max_trace;
}

pub fn apply_to_session(state: &mut GuiState) {
    if state.settings.engine.activate_debug_privileges {
        let _ = rdbg_win32::enable_debug_privilege();
    }
    sync_session(state);
    let enabled = state.settings.engine.anti_debug_guards;
    let mcp = std::sync::Arc::clone(&state.mcp);
    let mut guard = mcp.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(sess) = guard.session.as_mut() {
        let _ = sess.set_anti_debug_guards(enabled);
    }
}

pub fn format_disasm_text(text: &str, settings: &Settings) -> String {
    let d = &settings.disassembler;
    let mut out = text.to_string();
    if d.hide_pointer_sizes {
        for size in [
            "qword ptr ",
            "dword ptr ",
            "word ptr ",
            "byte ptr ",
            "xmmword ptr ",
            "tbyte ptr ",
        ] {
            out = out.replace(size, "");
        }
    }
    if d.argument_spaces {
        out = out.replace(',', ", ");
        while out.contains(",  ") {
            out = out.replace(",  ", ", ");
        }
    } else {
        out = out.replace(", ", ",");
    }
    if d.memory_spaces {
        out = out.replace(':', " : ").replace("  ", " ");
    }
    if d.tab_between_mnemonic_and_args {
        if let Some(pos) = out.find(' ') {
            out.replace_range(pos..pos + 1, "    ");
        }
    }
    if d.uppercase {
        out = out.to_uppercase();
    }
    if d.hex_notation == HexNotation::Uppercase {
        out = out.to_uppercase();
    } else if d.hex_notation == HexNotation::Lowercase {
        out = out.to_lowercase();
    }
    out
}

pub fn render_settings_window(ctx: &egui::Context, state: &mut GuiState) {
    if !state.settings_open {
        return;
    }
    let mut draft = state
        .settings_draft
        .take()
        .unwrap_or_else(|| state.settings.clone());
    let mut window_open = true;
    let mut save = false;
    let mut cancel = false;
    let mut reset = false;

    let theme_tab = state.settings_tab == SettingsTab::Theme;
    let (win_w, win_h, inner_w, scroll_h) = if theme_tab {
        (940.0, 660.0, 900.0, 520.0)
    } else {
        (580.0, 580.0, 540.0, 440.0)
    };
    egui::Window::new("⚙ Preferences")
        .open(&mut window_open)
        .collapsible(false)
        .resizable(false)
        .fixed_size(egui::vec2(win_w, win_h))
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
            ui.set_max_width(inner_w);
            ui.horizontal_wrapped(|ui| {
                for (tab, label) in [
                    (SettingsTab::Events, "Events"),
                    (SettingsTab::Engine, "Engine"),
                    (SettingsTab::Exceptions, "Exceptions"),
                    (SettingsTab::Disassembler, "Disassembler"),
                    (SettingsTab::Interface, "Interface"),
                    (SettingsTab::Fonts, "Fonts"),
                    (SettingsTab::Shortcuts, "Shortcuts"),
                    (SettingsTab::Theme, "Theme"),
                ] {
                    ui.selectable_value(&mut state.settings_tab, tab, label);
                }
            });
            ui.separator();
            egui::ScrollArea::vertical()
                .id_salt("settings_scroll")
                .max_height(scroll_h)
                .max_width(inner_w)
                .auto_shrink([false, true])
                .show(ui, |ui| match state.settings_tab {
                    SettingsTab::Events => render_events_tab(ui, &mut draft),
                    SettingsTab::Engine => render_engine_tab(ui, &mut draft),
                    SettingsTab::Exceptions => render_exceptions_tab(ui, state, &mut draft),
                    SettingsTab::Disassembler => render_disassembler_tab(ui, &mut draft),
                    SettingsTab::Interface => render_interface_tab(ui, &mut draft),
                    SettingsTab::Fonts => render_fonts_tab(ui, state, &mut draft),
                    SettingsTab::Shortcuts => render_shortcuts_tab(ui, &mut draft),
                    SettingsTab::Theme => render_theme_tab(ui, &mut draft),
                });
            ui.separator();
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("* Requires debuggee restart")
                        .weak()
                        .small(),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Save").clicked() {
                        save = true;
                    }
                    if ui.button("Cancel").clicked() {
                        cancel = true;
                    }
                    if ui.button("Reset Defaults").clicked() {
                        reset = true;
                    }
                });
            });
        });

    if reset {
        draft = Settings::default();
    }
    if save {
        match rdbg_core::normalize_shortcut_bindings(&draft.shortcuts.bindings) {
            Ok(bindings) => {
                draft.shortcuts.bindings = bindings;
                let new_theme = draft.theme;
                state.settings = draft;
                theme::set_active(new_theme);
                theme::apply(ctx);
                apply_fonts(ctx, &state.settings.fonts);
                if let Err(e) = save_settings(&state.settings) {
                    state
                        .console_log
                        .push(format!("[settings] save error: {e}"));
                } else {
                    state.console_log.push("[settings] saved".into());
                }
                apply_to_session(state);
                state.settings_open = false;
                state.settings_draft = None;
            }
            Err(e) => {
                state.console_log.push(format!("[settings] {e}"));
                state.settings_draft = Some(draft);
            }
        }
    } else if cancel || !window_open {
        state.settings_open = false;
        state.settings_draft = None;
    } else {
        state.settings_draft = Some(draft);
    }
}

fn render_events_tab(ui: &mut egui::Ui, draft: &mut Settings) {
    ui.label(egui::RichText::new("Pause on:").strong());
    ui.add_space(4.0);
    for (value, label) in [
        (&mut draft.events.thread_entry_breakpoint, "Thread entry point"),
        (&mut draft.events.thread_create, "Thread create"),
        (&mut draft.events.thread_exit, "Thread exit"),
        (&mut draft.events.debug_strings, "Debug strings"),
        (&mut draft.events.user_dll_load, "User DLL load"),
        (&mut draft.events.system_dll_load, "System DLL load"),
        (&mut draft.events.user_dll_unload, "User DLL unload"),
        (&mut draft.events.system_dll_unload, "System DLL unload"),
    ] {
        ui.checkbox(value, label);
    }
}

fn render_engine_tab(ui: &mut egui::Ui, draft: &mut Settings) {
    for (value, label) in [
        (&mut draft.engine.undecorate_symbols, "Undecorate symbol names"),
        (&mut draft.engine.activate_debug_privileges, "Activate debug privileges"),
        (&mut draft.engine.anti_debug_guards, "Enable anti-anti-debug guards (PEB cleanup, API guards)"),
    ] {
        ui.checkbox(value, label);
    }
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        ui.label("Default maximum trace count");
        ui.add(egui::DragValue::new(&mut draft.engine.max_trace_count).speed(500.0));
    });
}

fn render_exceptions_tab(ui: &mut egui::Ui, state: &mut GuiState, draft: &mut Settings) {
    ui.label(egui::RichText::new("Exception filters:").strong());
    ui.horizontal_top(|ui| {
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.set_min_width(230.0);
            ui.set_min_height(180.0);
            egui::ScrollArea::vertical()
                .id_salt("exception_filters")
                .max_height(180.0)
                .show(ui, |ui| {
                    let mut remove = None;
                    for (i, filter) in draft.exceptions.filters.iter().enumerate() {
                        let selected = state.settings_exception_selected == Some(i);
                        if ui.selectable_label(selected, filter).clicked() {
                            state.settings_exception_selected = Some(i);
                        }
                        if selected && ui.input(|inp| inp.key_pressed(egui::Key::Delete)) {
                            remove = Some(i);
                        }
                    }
                    if let Some(i) = remove {
                        draft.exceptions.filters.remove(i);
                        state.settings_exception_selected = None;
                    }
                });
        });
        ui.vertical(|ui| {
            if ui.button("Ignore Range").clicked() {
                let filter = state.settings_exception_input.trim().to_string();
                if !filter.is_empty() && !draft.exceptions.filters.contains(&filter) {
                    draft.exceptions.filters.push(filter);
                }
            }
            if ui.button("Delete Range").clicked() {
                let filter = state.settings_exception_input.trim().to_string();
                if let Some(pos) = draft.exceptions.filters.iter().position(|f| f == &filter) {
                    draft.exceptions.filters.remove(pos);
                    state.settings_exception_selected = None;
                } else if let Some(i) = state.settings_exception_selected {
                    if i < draft.exceptions.filters.len() {
                        draft.exceptions.filters.remove(i);
                        state.settings_exception_selected = None;
                    }
                }
            }
            if ui.button("Ignore Last").clicked() {
                draft.exceptions.filters.pop();
                state.settings_exception_selected = None;
            }
            if ui.button("Ignore First-Chance").clicked() {
                let marker = String::from("First-chance ignored");
                if !draft.exceptions.filters.contains(&marker) {
                    draft.exceptions.filters.push(marker);
                }
            }
            ui.separator();
            ui.label(egui::RichText::new("Break On").strong().small());
            ui.radio_value(
                &mut draft.exceptions.break_mode,
                ExceptionBreakMode::FirstChance,
                "First chance",
            );
            ui.radio_value(
                &mut draft.exceptions.break_mode,
                ExceptionBreakMode::SecondChance,
                "Second chance",
            );
            ui.radio_value(
                &mut draft.exceptions.break_mode,
                ExceptionBreakMode::DoNotBreak,
                "Do not break",
            );
            ui.separator();
            ui.label(egui::RichText::new("Exception handled by").strong().small());
            ui.radio_value(
                &mut draft.exceptions.handled_by,
                ExceptionHandler::Debugger,
                "Debugger",
            );
            ui.radio_value(
                &mut draft.exceptions.handled_by,
                ExceptionHandler::Debuggee,
                "Debuggee",
            );
        });
    });
    ui.horizontal(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut state.settings_exception_input)
                .hint_text("filter name or range (e.g. 0xC0000005) ...")
                .desired_width(240.0),
        );
        if ui.button("Add Filter").clicked() {
            let filter = state.settings_exception_input.trim().to_string();
            if !filter.is_empty() && !draft.exceptions.filters.contains(&filter) {
                draft.exceptions.filters.push(filter);
                state.settings_exception_input.clear();
            }
        }
    });
}

fn render_disassembler_tab(ui: &mut egui::Ui, draft: &mut Settings) {
    for (value, label) in [
        (&mut draft.disassembler.argument_spaces, "Argument spaces"),
        (&mut draft.disassembler.tab_between_mnemonic_and_args, "Tab between mnemonic and arguments"),
        (&mut draft.disassembler.hide_pointer_sizes, "Hide pointer sizes"),
        (&mut draft.disassembler.memory_spaces, "Memory spaces"),
        (&mut draft.disassembler.uppercase, "Uppercase"),
    ] {
        ui.checkbox(value, label);
    }
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        ui.label("Hexadecimal value notation:");
        egui::ComboBox::from_id_salt("hex_notation")
            .selected_text(match draft.disassembler.hex_notation {
                HexNotation::None => "None",
                HexNotation::Uppercase => "Uppercase",
                HexNotation::Lowercase => "Lowercase",
            })
            .width(160.0)
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut draft.disassembler.hex_notation, HexNotation::None, "None");
                ui.selectable_value(&mut draft.disassembler.hex_notation, HexNotation::Uppercase, "Uppercase");
                ui.selectable_value(&mut draft.disassembler.hex_notation, HexNotation::Lowercase, "Lowercase");
            });
    });
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        ui.label("Maximum module name size");
        ui.add(
            egui::DragValue::new(&mut draft.disassembler.max_module_name_size).speed(1.0),
        );
    });
    ui.separator();
    ui.label(egui::RichText::new("Columns:").strong());
    for (value, label) in [
        (&mut draft.disassembler.show_address, "Show address column"),
        (&mut draft.disassembler.show_bytes, "Show bytes column"),
        (&mut draft.disassembler.show_arrows, "Show jump arrows in CPU view"),
        (&mut draft.disassembler.show_info, "Show info column in CPU view"),
    ] {
        ui.checkbox(value, label);
    }
}

fn theme_color_row(ui: &mut egui::Ui, label: &str, value: &mut [u8; 3]) {
    ui.horizontal(|ui| {
        ui.add_sized([150.0, 18.0], egui::Label::new(egui::RichText::new(label)));
        ui.color_edit_button_srgb(value);
        ui.label(
            egui::RichText::new(format!("#{:02X}{:02X}{:02X}", value[0], value[1], value[2]))
                .monospace()
                .weak(),
        );
    });
}

fn render_theme_tab(ui: &mut egui::Ui, draft: &mut Settings) {
    ui.horizontal_wrapped(|ui| {
        ui.label(egui::RichText::new("Presets:").strong());
        if ui.button("Default Dark").clicked() {
            draft.theme = ThemeColors::default();
        }
        if ui.button("Light").clicked() {
            draft.theme = ThemeColors::light();
        }
        if ui.button("High Contrast").clicked() {
            draft.theme = ThemeColors::high_contrast();
        }
    });
    ui.separator();
    ui.horizontal_top(|ui| {
        ui.vertical(|ui| {
            ui.set_width(340.0);
            ui.label(egui::RichText::new("Colors:").strong());
            let t = &mut draft.theme;
            theme_color_row(ui, "Text", &mut t.text);
            theme_color_row(ui, "Muted text", &mut t.muted);
            theme_color_row(ui, "Accent (addresses, titles)", &mut t.accent);
            theme_color_row(ui, "Blue (links, calls)", &mut t.blue);
            theme_color_row(ui, "Green (jumps, ok)", &mut t.green);
            theme_color_row(ui, "Red (errors, returns)", &mut t.red);
            theme_color_row(ui, "Cyan (branches)", &mut t.cyan);
            theme_color_row(ui, "Yellow (comments)", &mut t.yellow);
            theme_color_row(ui, "Purple (interrupts)", &mut t.purple);
            ui.add_space(4.0);
            theme_color_row(ui, "Background", &mut t.bg);
            theme_color_row(ui, "Panel", &mut t.panel);
            theme_color_row(ui, "Header", &mut t.header);
            theme_color_row(ui, "Border", &mut t.border);
            theme_color_row(ui, "Extreme background", &mut t.extreme_bg);
            theme_color_row(ui, "Faint background", &mut t.faint_bg);
            theme_color_row(ui, "Widget background", &mut t.widget_bg);
            theme_color_row(ui, "Widget hover", &mut t.widget_hover);
            theme_color_row(ui, "Widget active", &mut t.widget_active);
            theme_color_row(ui, "Selection background", &mut t.selection_bg);
        });
        ui.separator();
        ui.vertical(|ui| {
            ui.label(egui::RichText::new("Preview:").strong());
            render_theme_preview(ui, &draft.theme);
        });
    });
}

fn render_theme_preview(ui: &mut egui::Ui, t: &ThemeColors) {
    egui::Frame::none()
        .fill(t.panel())
        .stroke(egui::Stroke::new(1.0_f32, t.border()))
        .inner_margin(8.0)
        .show(ui, |ui| {
            ui.set_width(480.0);
            egui::Frame::none()
                .fill(t.header())
                .inner_margin(4.0)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new("Disassembly").monospace().strong().color(t.accent()));
                        ui.label(egui::RichText::new("CPU").monospace().color(t.text()));
                        ui.label(egui::RichText::new("Console").monospace().color(t.muted()));
                    });
                });
            ui.add_space(4.0);
            egui::Frame::none()
                .fill(t.selection_bg())
                .inner_margin(2.0)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new("0x7FF8B15262").monospace().color(t.accent()));
                        ui.label(egui::RichText::new("41 B8 30 00 01 00").monospace().color(t.muted()));
                        ui.label(egui::RichText::new("mov r8d, 0x10030").monospace().color(t.text()));
                        ui.label(egui::RichText::new("; comment").monospace().color(t.yellow()));
                    });
                });
            egui::Frame::none()
                .fill(t.bg())
                .inner_margin(4.0)
                .show(ui, |ui| {
                    ui.label(egui::RichText::new("entry_0:  jmp 0x140001020").monospace().color(t.green()));
                    ui.label(egui::RichText::new("call 0x140002000    ; call").monospace().color(t.blue()));
                    ui.label(egui::RichText::new("cmp eax, 0x10       ; value").monospace().color(t.yellow()));
                    ui.label(egui::RichText::new("int 2e              ; syscall").monospace().color(t.purple()));
                    ui.label(egui::RichText::new("ret                 ; return").monospace().color(t.red()));
                    ui.label(egui::RichText::new("je 0x140001040      ; branch").monospace().color(t.cyan()));
                    ui.label(egui::RichText::new("error: invalid address").color(t.red()));
                    ui.label(egui::RichText::new("muted helper text").color(t.muted()));
                });
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                for (label, fill, stroke, text) in [
                    ("Normal", t.widget_bg(), t.border(), t.text()),
                    ("Hover", t.widget_hover(), t.accent(), t.text()),
                    ("Active", t.widget_active(), t.accent(), t.text()),
                ] {
                    egui::Frame::none()
                        .fill(fill)
                        .stroke(egui::Stroke::new(1.0_f32, stroke))
                        .inner_margin(egui::Margin::symmetric(8.0, 3.0))
                        .show(ui, |ui| {
                            ui.label(egui::RichText::new(label).color(text));
                        });
                }
            });
            ui.add_space(4.0);
            egui::Frame::none()
                .fill(t.extreme_bg())
                .stroke(egui::Stroke::new(1.0_f32, t.border()))
                .inner_margin(4.0)
                .show(ui, |ui| {
                    ui.label(egui::RichText::new("0x140001000").monospace().color(t.accent()));
                    ui.label(egui::RichText::new("command input...").monospace().color(t.muted()));
                });
        });
}

fn apply_fonts_preview(
    ctx: &egui::Context,
    saved: &FontSettings,
    draft: &FontSettings,
) {
    let key = format!(
        "{}|{}|{}|{}",
        draft.ui_family, draft.mono_family, draft.ui_size, draft.mono_size
    );
    let current = ctx.data(|data| data.get_temp::<String>(egui::Id::new(FONTS_PREVIEW_KEY)));
    if current.as_deref() == Some(key.as_str()) {
        return;
    }
    let mut definitions = base_font_definitions(saved);
    let ui_target = egui::FontFamily::Name(std::sync::Arc::from(PREVIEW_UI_FAMILY));
    let mono_target = egui::FontFamily::Name(std::sync::Arc::from(PREVIEW_MONO_FAMILY));
    add_font_choice(
        &mut definitions,
        "rdbg_preview_ui",
        UI_FONT_FILES,
        &draft.ui_family,
        ui_target,
    );
    add_font_choice(
        &mut definitions,
        "rdbg_preview_mono",
        MONO_FONT_FILES,
        &draft.mono_family,
        mono_target,
    );
    ctx.set_fonts(definitions);
    ctx.data_mut(|data| data.insert_temp(egui::Id::new(FONTS_PREVIEW_KEY), key));
}

fn render_fonts_preview(ui: &mut egui::Ui, saved: &FontSettings, draft: &FontSettings) {
    let ctx = ui.ctx().clone();
    apply_fonts_preview(&ctx, saved, draft);
    let ready = ctx.fonts(|fonts| {
        let families = fonts.families();
        let has_ui = families
            .iter()
            .any(|family| matches!(family, egui::FontFamily::Name(name) if &**name == PREVIEW_UI_FAMILY));
        let has_mono = families
            .iter()
            .any(|family| matches!(family, egui::FontFamily::Name(name) if &**name == PREVIEW_MONO_FAMILY));
        has_ui && has_mono
    });
    if !ready {
        ctx.request_repaint();
        ui.label(egui::RichText::new("Preview loading...").weak());
        return;
    }
    let ui_family = egui::FontFamily::Name(std::sync::Arc::from(PREVIEW_UI_FAMILY));
    let mono_family = egui::FontFamily::Name(std::sync::Arc::from(PREVIEW_MONO_FAMILY));
    ui.label(egui::RichText::new("Preview").strong());
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.set_min_width(480.0);
        ui.label(
            egui::RichText::new("The quick brown fox jumps over the lazy dog 0123456789")
                .font(egui::FontId::new(draft.ui_size, ui_family)),
        );
        ui.label(
            egui::RichText::new("mov rax, [rbx+rcx*4+0x10]  ; example comment")
                .font(egui::FontId::new(draft.mono_size, mono_family.clone())),
        );
        ui.label(
            egui::RichText::new("call sub_140001000  |  push rbp  |  cmp eax, 0x10")
                .font(egui::FontId::new(draft.mono_size, mono_family)),
        );
    });
}

fn render_fonts_tab(ui: &mut egui::Ui, state: &GuiState, draft: &mut Settings) {
    render_fonts_preview(ui, &state.settings.fonts, &draft.fonts);
    ui.add_space(6.0);
    ui.label(egui::RichText::new("UI font").strong());
    ui.horizontal(|ui| {
        ui.label("Family:");
        egui::ComboBox::from_id_salt("fonts_ui_family")
            .selected_text(draft.fonts.ui_family.clone())
            .show_ui(ui, |ui| {
                for (name, _) in UI_FONT_FILES {
                    ui.selectable_value(&mut draft.fonts.ui_family, name.to_string(), *name);
                }
            });
        ui.label("Size:");
        ui.add(egui::Slider::new(&mut draft.fonts.ui_size, 8.0..=32.0).step_by(1.0));
    });
    ui.add_space(8.0);
    ui.label(egui::RichText::new("Monospace font").strong());
    ui.horizontal(|ui| {
        ui.label("Family:");
        egui::ComboBox::from_id_salt("fonts_mono_family")
            .selected_text(draft.fonts.mono_family.clone())
            .show_ui(ui, |ui| {
                for (name, _) in MONO_FONT_FILES {
                    ui.selectable_value(&mut draft.fonts.mono_family, name.to_string(), *name);
                }
            });
        ui.label("Size:");
        ui.add(egui::Slider::new(&mut draft.fonts.mono_size, 8.0..=32.0).step_by(1.0));
    });
    ui.add_space(8.0);
    ui.label(
        egui::RichText::new(
            "Font files are loaded from the Windows Fonts folder. Changes apply when you click Save.",
        )
        .small(),
    );
}

fn render_shortcuts_tab(ui: &mut egui::Ui, draft: &mut Settings) {
    ui.label(
        egui::RichText::new(
            "Type keys like F2, Ctrl+Shift+P or Ctrl+K. Separate alternatives with commas. Leave empty to disable an action.",
        )
        .small(),
    );
    ui.add_space(4.0);
    egui::Grid::new("shortcuts_settings_grid")
        .num_columns(3)
        .striped(true)
        .spacing([12.0, 5.0])
        .show(ui, |ui| {
            for action in rdbg_core::SHORTCUT_ACTIONS {
                ui.label(format!("{} ({})", action.label, action.id));
                let spec = draft
                    .shortcuts
                    .bindings
                    .entry(action.id.to_string())
                    .or_insert_with(|| action.default_binding.to_string());
                ui.add(
                    egui::TextEdit::singleline(spec)
                        .desired_width(180.0)
                        .hint_text(action.default_binding),
                );
                let valid = spec.trim().is_empty()
                    || rdbg_core::normalize_shortcut_spec(spec).is_ok();
                if valid {
                    ui.label(
                        egui::RichText::new(if spec.trim().is_empty() {
                            "disabled"
                        } else {
                            "ok"
                        })
                        .small()
                        .weak(),
                    );
                } else {
                    ui.label(egui::RichText::new("invalid").small().color(theme::red()));
                }
                ui.end_row();
            }
        });
    ui.add_space(6.0);
    if ui.button("Reset shortcuts to defaults").clicked() {
        draft.shortcuts.bindings = rdbg_core::default_shortcut_bindings();
    }
}

pub fn shortcut_rows(shortcuts: &ShortcutSettings) -> Vec<(String, String)> {
    rdbg_core::SHORTCUT_ACTIONS
        .iter()
        .filter_map(|action| {
            let spec = shortcuts
                .bindings
                .get(action.id)
                .map(String::as_str)
                .unwrap_or(action.default_binding);
            if spec.trim().is_empty() {
                None
            } else {
                Some((spec.to_string(), action.label.to_string()))
            }
        })
        .collect()
}

pub fn run_shortcuts_command(state: &mut GuiState, _head: &str, rest: &str) {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let payload = match tokens.first().copied().unwrap_or("list").to_ascii_lowercase().as_str() {
        "list" | "get" => serde_json::json!({ "action": "get" }),
        "reset" => serde_json::json!({ "action": "reset" }),
        "set" => match tokens.get(1) {
            Some(id) => serde_json::json!({
                "action": "set",
                "shortcut": id,
                "keys": tokens.get(2..).map(|parts| parts.join(" ")).unwrap_or_default()
            }),
            None => {
                state.console_log.push(
                    "usage: shortcut [list | set <action> <keys> | reset] | shortcut <action> <keys>".into(),
                );
                return;
            }
        },
        other => serde_json::json!({
            "action": "set",
            "shortcut": other,
            "keys": tokens.get(1..).map(|parts| parts.join(" ")).unwrap_or_default()
        }),
    };
    let is_err;
    let text;
    {
        let (err, out) = run_mcp_call(state, "debug_shortcuts", &payload);
        is_err = err;
        text = out;
    }
    for line in text.lines() {
        state.console_log.push(if is_err {
            format!("shortcut: {line}")
        } else {
            line.to_string()
        });
    }
}

pub fn sync_shortcuts(state: &mut GuiState) {
    let mcp = std::sync::Arc::clone(&state.mcp);
    let mut guard = mcp.lock().unwrap_or_else(|p| p.into_inner());
    if guard.shortcuts_revision != state.shortcuts_revision {
        state.settings.shortcuts = ShortcutSettings::from_config(&guard.shortcuts);
        state.shortcuts_revision = guard.shortcuts_revision;
        let _ = save_settings(&state.settings);
        return;
    }
    let config = state.settings.shortcuts.to_config();
    if guard.shortcuts != config {
        guard.shortcuts = config;
        guard.shortcuts_revision = guard.shortcuts_revision.wrapping_add(1);
        state.shortcuts_revision = guard.shortcuts_revision;
    }
}

pub fn sync_fonts(state: &mut GuiState, ctx: &egui::Context) {
    let mcp = std::sync::Arc::clone(&state.mcp);
    let mut guard = mcp.lock().unwrap_or_else(|p| p.into_inner());
    if guard.fonts_revision != state.fonts_revision {
        state.settings.fonts = FontSettings::from_config(&guard.fonts);
        state.fonts_revision = guard.fonts_revision;
        apply_fonts(ctx, &state.settings.fonts);
        let _ = save_settings(&state.settings);
        return;
    }
    let config = state.settings.fonts.to_config();
    if guard.fonts != config {
        guard.fonts = config;
        guard.fonts_revision = guard.fonts_revision.wrapping_add(1);
        state.fonts_revision = guard.fonts_revision;
    }
}

fn render_interface_tab(ui: &mut egui::Ui, draft: &mut Settings) {
    for (value, label) in [
        (&mut draft.interface.show_rva_in_graph, "Show RVA addresses in graph view"),
        (&mut draft.interface.full_executable_path_in_title, "Full executable path in title"),
        (&mut draft.interface.disable_icons, "Disable icons"),
    ] {
        ui.checkbox(value, label);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plain_disasm_settings() -> Settings {
        let mut settings = Settings::default();
        settings.disassembler.argument_spaces = false;
        settings.disassembler.tab_between_mnemonic_and_args = false;
        settings
    }

    #[test]
    fn default_settings_match_documented_values() {
        let settings = Settings::default();
        assert!(settings.events.user_dll_load);
        assert!(!settings.events.thread_create);
        assert!(!settings.engine.undecorate_symbols);
        assert!(settings.engine.activate_debug_privileges);
        assert_eq!(settings.engine.max_trace_count, 50_000);
        assert!(settings.exceptions.filters.is_empty());
        assert_eq!(settings.exceptions.break_mode, ExceptionBreakMode::FirstChance);
        assert_eq!(settings.exceptions.handled_by, ExceptionHandler::Debuggee);
        assert!(settings.disassembler.argument_spaces);
        assert!(settings.disassembler.tab_between_mnemonic_and_args);
        assert!(!settings.disassembler.hide_pointer_sizes);
        assert_eq!(settings.disassembler.max_module_name_size, -1);
        assert_eq!(settings.interface, InterfaceSettings::default());
        assert_eq!(settings.fonts, FontSettings::default());
        assert_eq!(settings.shortcuts, ShortcutSettings::default());
        assert_eq!(
            settings.shortcuts.bindings.get("toggle_breakpoint").map(String::as_str),
            Some("F2")
        );
        assert_eq!(settings.theme, ThemeColors::default());
        assert!(settings.disassembler.show_address);
    }

    #[test]
    fn settings_tab_default_is_events() {
        assert_eq!(SettingsTab::default(), SettingsTab::Events);
    }

    #[test]
    fn shortcut_settings_roundtrip_and_rows_skip_disabled() {
        let mut shortcuts = ShortcutSettings::default();
        shortcuts.bindings.insert(String::from("help"), String::new());
        shortcuts.bindings.insert(String::from("goto"), String::from("Ctrl+J"));
        let text = serde_json::to_string(&shortcuts).expect("serialize");
        let decoded: ShortcutSettings = serde_json::from_str(&text).expect("deserialize");
        assert_eq!(decoded, shortcuts);
        let rows = shortcut_rows(&shortcuts);
        assert!(rows.iter().any(|(keys, label)| keys == "Ctrl+J" && label.contains("Go to")));
        assert!(!rows.iter().any(|(keys, _)| keys == "F1"));
    }

    #[test]
    fn settings_serialize_deserialize_roundtrip() {
        let mut settings = Settings::default();
        settings.events.debug_strings = true;
        settings.engine.max_trace_count = 1234;
        settings.exceptions.filters = vec![String::from("0xC0000005"), String::from("First-chance ignored")];
        settings.exceptions.break_mode = ExceptionBreakMode::SecondChance;
        settings.exceptions.handled_by = ExceptionHandler::Debuggee;
        settings.disassembler.hex_notation = HexNotation::Uppercase;
        settings.interface.disable_icons = true;
        let text = serde_json::to_string(&settings).expect("serialize");
        let decoded: Settings = serde_json::from_str(&text).expect("deserialize");
        assert_eq!(decoded, settings);
    }

    #[test]
    fn settings_partial_json_fills_missing_fields_from_defaults() {
        let decoded: Settings = serde_json::from_str("{\"engine\":{\"max_trace_count\":99}}").expect("partial");
        assert_eq!(decoded.engine.max_trace_count, 99);
        assert!(decoded.engine.activate_debug_privileges);
        assert!(decoded.events.user_dll_load);
        assert_eq!(decoded.disassembler.hex_notation, HexNotation::None);
    }

    #[test]
    fn parse_exception_filters_handles_marker_and_ranges() {
        let filters = vec![
            String::from("First-chance ignored"),
            String::from("0xC0000005"),
            String::from("0x1000-0x2000"),
            String::from("0x3000-0x2500"),
            String::from(""),
            String::from("invalid"),
        ];
        let (ignore_first, ranges) = parse_exception_filters(&filters);
        assert!(ignore_first);
        assert_eq!(ranges, vec![(0xC000_0005, 0xC000_0005), (0x1000, 0x2000), (0x2500, 0x3000)]);
    }

    #[test]
    fn parse_exception_filters_without_marker() {
        let (ignore_first, ranges) = parse_exception_filters(&[String::from("0x80000001")]);
        assert!(!ignore_first);
        assert_eq!(ranges, vec![(0x8000_0001, 0x8000_0001)]);
    }

    #[test]
    fn format_disasm_text_removes_pointer_sizes() {
        let mut settings = plain_disasm_settings();
        settings.disassembler.hide_pointer_sizes = true;
        let out = format_disasm_text("mov rax, qword ptr [rcx]", &settings);
        assert_eq!(out, "mov rax,[rcx]");
    }

    #[test]
    fn format_disasm_text_argument_spacing_toggle() {
        let mut spaced = plain_disasm_settings();
        spaced.disassembler.argument_spaces = true;
        assert_eq!(format_disasm_text("mov rax,rcx", &spaced), "mov rax, rcx");
        let tight = plain_disasm_settings();
        assert_eq!(format_disasm_text("mov rax, rcx", &tight), "mov rax,rcx");
    }

    #[test]
    fn format_disasm_text_tab_between_mnemonic_and_args() {
        let mut settings = plain_disasm_settings();
        settings.disassembler.tab_between_mnemonic_and_args = true;
        assert_eq!(format_disasm_text("push rbp", &settings), "push    rbp");
    }

    #[test]
    fn format_disasm_text_memory_spaces() {
        let mut settings = plain_disasm_settings();
        settings.disassembler.memory_spaces = true;
        assert_eq!(format_disasm_text("mov rax,fs:[0x30]", &settings), "mov rax,fs : [0x30]");
    }

    #[test]
    fn format_disasm_text_uppercase_and_hex_notation() {
        let mut settings = plain_disasm_settings();
        settings.disassembler.uppercase = true;
        assert_eq!(format_disasm_text("mov rax, rcx", &settings), "MOV RAX,RCX");
        let mut lower = plain_disasm_settings();
        lower.disassembler.hex_notation = HexNotation::Lowercase;
        assert_eq!(format_disasm_text("MOV EAX, 0XFF", &lower), "mov eax,0xff");
        let mut upper = plain_disasm_settings();
        upper.disassembler.hex_notation = HexNotation::Uppercase;
        assert_eq!(format_disasm_text("mov eax, 0xff", &upper), "MOV EAX,0XFF");
    }
}
