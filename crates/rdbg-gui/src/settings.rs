use std::fs;
use std::io;
use std::path::PathBuf;

use eframe::egui;
use serde::{Deserialize, Serialize};

use crate::panels::GuiState;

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
    pub max_trace_count: u32,
}

impl Default for EngineSettings {
    fn default() -> Self {
        Self {
            undecorate_symbols: false,
            activate_debug_privileges: true,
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
            handled_by: ExceptionHandler::Debugger,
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

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub events: EventSettings,
    pub engine: EngineSettings,
    pub exceptions: ExceptionSettings,
    pub disassembler: DisassemblerSettings,
    pub interface: InterfaceSettings,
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

    egui::Window::new("⚙ Preferences")
        .open(&mut window_open)
        .collapsible(false)
        .resizable(false)
        .fixed_size(egui::vec2(580.0, 580.0))
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
            ui.set_max_width(540.0);
            ui.horizontal_wrapped(|ui| {
                for (tab, label) in [
                    (SettingsTab::Events, "Events"),
                    (SettingsTab::Engine, "Engine"),
                    (SettingsTab::Exceptions, "Exceptions"),
                    (SettingsTab::Disassembler, "Disassembler"),
                    (SettingsTab::Interface, "Interface"),
                ] {
                    ui.selectable_value(&mut state.settings_tab, tab, label);
                }
            });
            ui.separator();
            egui::ScrollArea::vertical()
                .id_salt("settings_scroll")
                .max_height(440.0)
                .max_width(540.0)
                .auto_shrink([false, true])
                .show(ui, |ui| match state.settings_tab {
                    SettingsTab::Events => render_events_tab(ui, &mut draft),
                    SettingsTab::Engine => render_engine_tab(ui, &mut draft),
                    SettingsTab::Exceptions => render_exceptions_tab(ui, state, &mut draft),
                    SettingsTab::Disassembler => render_disassembler_tab(ui, &mut draft),
                    SettingsTab::Interface => render_interface_tab(ui, &mut draft),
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
        state.settings = draft;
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
        assert_eq!(settings.exceptions.handled_by, ExceptionHandler::Debugger);
        assert!(settings.disassembler.argument_spaces);
        assert!(settings.disassembler.tab_between_mnemonic_and_args);
        assert!(!settings.disassembler.hide_pointer_sizes);
        assert_eq!(settings.disassembler.max_module_name_size, -1);
        assert_eq!(settings.interface, InterfaceSettings::default());
    }

    #[test]
    fn settings_tab_default_is_events() {
        assert_eq!(SettingsTab::default(), SettingsTab::Events);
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
