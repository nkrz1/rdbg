use std::collections::BTreeMap;
use std::fs;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::sync::{Arc, Mutex};

use eframe::egui;
use rdbg_core::{Address, MemorySource};
use rdbg_disasm::{
    build_call_graph, build_cfg, collect_xrefs, disassemble_around, disassemble_from,
    search_assembly, search_code_refs_in_source,
    search_hex, search_magic, search_rop_gadgets, search_value, DecodedInstruction, InsnFlow, Xref,
    XrefKind,
};
use rdbg_mcp::{ActivityFeed, AiActivity, McpEngineState};
use rdbg_pe::{export_1337, extract_iocs, extract_strings, parse_1337, StringEncoding};
use rdbg_win32::{
    apply_anti_bsod_guards, format_guard_report_lines, inspect_input_state,
    install_messagebox_tracer, parse_coverage_action, parse_patch_action, parse_trace_action,
    revert_anti_bsod_guards, scan_live_injection, scan_live_iocs, scan_memory_threats,
    CoverageAction, PatchAction, TraceAction,
};

use crate::favorites::{self, Favorite, FavoriteAction};
use crate::graph::{draw_callgraph_canvas, draw_cfg_canvas};
use crate::mode::GuiMode;
use crate::plugins::{self, Plugin};
use crate::settings;
use crate::theme;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CenterTab {
    Disassembly,
    Functions,
    Decompiler,
    Cfg,
    CallGraph,
    References,
    Seh,
    Symbols,
    Script,
    Plugins,
    Searchers,
    Hex,
    Strings,
    Imports,
    Exports,
    Sections,
    FileInfo,
    Iocs,
    Security,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BottomTab {
    Breakpoints,
    Watch,
    Coverage,
    Trace,
    Maps,
    Modules,
    Threads,
    Console,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchMode {
    Ascii,
    Wide,
    Hex,
    Assembly,
    RopGadgets,
    Value,
    CodeRefs,
    Magic,
}

#[derive(Debug, Clone)]
pub struct FunctionEntry {
    pub address: Address,
    pub name: String,
    pub size: u64,
    pub kind: &'static str,
}

pub struct PdbPrompt {
    pub display_name: String,
    pub load_types: bool,
    pub load_names: bool,
}

pub struct PdbSymbolEntry {
    pub address: Address,
    pub name: String,
    pub kind: String,
}

pub struct DisasmLine {
    address: Address,
    hex: String,
    text: String,
    target: Option<Address>,
    is_call: bool,
    flow: InsnFlow,
}

pub struct GuiState {
    pub mode: GuiMode,
    pub target_path: String,
    pub mcp: Arc<Mutex<McpEngineState>>,
    pub activity: ActivityFeed,
    pub ai_seen_sequence: u64,
    pub action_targets: std::collections::HashMap<&'static str, egui::Rect>,
    pub pending_ai_decompile: bool,
    pub center_tab: CenterTab,
    pub bottom_tab: BottomTab,
    pub cursor_addr: Address,
    pub cursor_input: String,
    pub decompiled_text: String,
    pub hex_addr_input: String,
    pub hex_search_input: String,
    pub hex_write_input: String,
    pub bp_addr_input: String,
    pub watch_input: String,
    pub filter_text: String,
    pub search_mode: SearchMode,
    pub search_query: String,
    pub search_items: Vec<(Address, String)>,
    pub search_loaded_mode: Option<SearchMode>,
    pub search_loaded_source: String,
    pub functions: Vec<FunctionEntry>,
    pub functions_loaded: bool,
    pub function_filter: String,
    pub selected_function: Option<Address>,
    pub refs_filter: String,
    pub script_text: String,
    pub symbols_filter: String,
    pub pdb_prompt: Option<PdbPrompt>,
    pub pdb_loading: bool,
    pub pdb_loaded_name: Option<String>,
    pub pdb_symbols: Vec<PdbSymbolEntry>,
    pub pdb_types: Vec<String>,
    pub pdb_request_types: bool,
    pub pdb_request_names: bool,
    pub pdb_rx: Option<Receiver<std::result::Result<rdbg_decompiler::ghidra::PdbInfo, String>>>,

    pub plugins: Vec<Plugin>,
    pub plugins_loaded: bool,
    pub selected_plugin: Option<usize>,
    pub plugin_editor_text: String,
    pub favorites: Vec<Favorite>,
    pub favorites_open: bool,
    pub favorites_button_rect: Option<egui::Rect>,
    pub favorites_popup_rect: Option<egui::Rect>,
    pub favorite_command_input: String,
    pub settings: settings::Settings,
    pub settings_open: bool,
    pub settings_draft: Option<settings::Settings>,
    pub settings_tab: settings::SettingsTab,
    pub settings_exception_input: String,
    pub settings_exception_selected: Option<usize>,
    pub cfg_node_pos: std::collections::HashMap<Address, egui::Pos2>,
    pub callgraph_node_pos: std::collections::HashMap<Address, egui::Pos2>,
    pub nav_back: Vec<Address>,
    pub nav_forward: Vec<Address>,
    pub scroll_to_cursor: bool,
    pub disasm_lines: Vec<DisasmLine>,
    pub disasm_key: String,
    pub last_live_rip: Address,
    pub console_input: String,
    pub console_log: Vec<String>,
    pub log_sigs: std::collections::HashMap<&'static str, String>,
    pub tls_keylog_enabled: bool,
    pub patch_1337_path: String,
    pub graph_pan: egui::Vec2,
    pub graph_zoom: f32,
    pub editing_reg: Option<(String, String)>,
}

impl Default for GuiState {
    fn default() -> Self {
        Self {
            mode: GuiMode::Static,
            target_path: String::from(r"C:\Windows\System32\notepad.exe"),
            mcp: Arc::new(Mutex::new(McpEngineState::default())),
            activity: ActivityFeed::default(),
            ai_seen_sequence: 0,
            action_targets: std::collections::HashMap::new(),
            pending_ai_decompile: false,
            center_tab: CenterTab::Disassembly,
            bottom_tab: BottomTab::Console,
            cursor_addr: 0,
            cursor_input: String::new(),
            decompiled_text: String::new(),
            hex_addr_input: String::from("rip"),
            hex_search_input: String::new(),
            hex_write_input: String::new(),
            bp_addr_input: String::new(),
            watch_input: String::new(),
            editing_reg: None,
            filter_text: String::new(),
            search_mode: SearchMode::Ascii,
            search_query: String::new(),
            search_items: Vec::new(),
            search_loaded_mode: None,
            search_loaded_source: String::new(),
            functions: Vec::new(),
            functions_loaded: false,
            function_filter: String::new(),
            selected_function: None,
            refs_filter: String::new(),
            script_text: String::from("regs\nbl\nrefresh\n"),
            symbols_filter: String::new(),
            pdb_prompt: None,
            pdb_loading: false,
            pdb_loaded_name: None,
            pdb_symbols: Vec::new(),
            pdb_types: Vec::new(),
            pdb_request_types: false,
            pdb_request_names: false,
            pdb_rx: None,
            plugins: Vec::new(),
            plugins_loaded: false,
            selected_plugin: None,
            plugin_editor_text: String::new(),
            favorites: Vec::new(),
            favorites_open: false,
            favorites_button_rect: None,
            favorites_popup_rect: None,
            favorite_command_input: String::new(),
            settings: settings::Settings::default(),
            settings_open: false,
            settings_draft: None,
            settings_tab: settings::SettingsTab::default(),
            settings_exception_input: String::new(),
            settings_exception_selected: None,
            cfg_node_pos: std::collections::HashMap::new(),
            callgraph_node_pos: std::collections::HashMap::new(),
            nav_back: Vec::new(),
            nav_forward: Vec::new(),
            scroll_to_cursor: false,
            disasm_lines: Vec::new(),
            disasm_key: String::new(),
            last_live_rip: 0,
            console_input: String::new(),
            console_log: vec!["rdbg workbench ready.".into()],
            log_sigs: std::collections::HashMap::new(),
            tls_keylog_enabled: false,
            patch_1337_path: String::from("patch.1337"),
            graph_pan: egui::Vec2::ZERO,
            graph_zoom: 1.0,
        }
    }
}

impl GuiState {
    pub fn for_mode(mode: GuiMode) -> Self {
        let mut state = Self::default();
        state.mode = mode;
        if mode == GuiMode::Static {
            state.bottom_tab = BottomTab::Console;
        }
        state
    }
}

impl CenterTab {
    pub fn visible_in(self, mode: GuiMode) -> bool {
        match mode {
            GuiMode::Static => !matches!(self, CenterTab::Security | CenterTab::Seh),
            GuiMode::Runtime => !matches!(
                self,
                CenterTab::Imports
                    | CenterTab::Exports
                    | CenterTab::Sections
                    | CenterTab::FileInfo
                    | CenterTab::Iocs
            ),
        }
    }
}

impl BottomTab {
    pub fn visible_in(self, mode: GuiMode) -> bool {
        match mode {
            GuiMode::Static => matches!(self, BottomTab::Console),
            GuiMode::Runtime => true,
        }
    }
}

fn mcp_arc(state: &GuiState) -> Arc<Mutex<McpEngineState>> {
    Arc::clone(&state.mcp)
}

fn lock_mcp(mcp: &Arc<Mutex<McpEngineState>>) -> std::sync::MutexGuard<'_, McpEngineState> {
    mcp.lock().unwrap_or_else(|p| p.into_inner())
}

pub fn render_registers_panel(ui: &mut egui::Ui, state: &mut GuiState) {
    let started = std::time::Instant::now();
    let (mut regs, frames, stack, has_session, is_32bit) = {
        let mcp = mcp_arc(state);
        let guard = lock_mcp(&mcp);
        let is_32bit = guard.pe.as_ref().map(|p| !p.info.is_64bit).unwrap_or(false);
        match &guard.session {
            Some(sess) => (
                sess.registers().unwrap_or_default(),
                sess.callstack(12).unwrap_or_default(),
                sess.read_stack(12).unwrap_or_default(),
                true,
                is_32bit,
            ),
            None => (
                rdbg_core::RegisterState::default(),
                Vec::new(),
                Vec::new(),
                false,
                is_32bit,
            ),
        }
    };
    if has_session {
        let source = source_key(state);
        log_once(
            state,
            "registers",
            format!("{source}|{:x}|{}|{}", regs.rip, frames.len(), stack.len()),
            format!(
                "got registers, {} callstack frames, {} stack rows in {:.3} ms",
                frames.len(),
                stack.len(),
                started.elapsed().as_secs_f64() * 1000.0
            ),
        );
    }

    let heading_resp = ui.heading(if is_32bit {
        "Registers (32-bit)"
    } else {
        "Registers (64-bit)"
    });
    state
        .action_targets
        .insert("panel.registers", heading_resp.rect);
    ui.horizontal_wrapped(|ui| {
        const FLAGS: &[(&str, u64)] = &[
            ("CF", 0),
            ("PF", 2),
            ("AF", 4),
            ("ZF", 6),
            ("SF", 7),
            ("TF", 8),
            ("IF", 9),
            ("DF", 10),
            ("OF", 11),
        ];
        for &(name, bit) in FLAGS {
            let active = (regs.rflags & (1 << bit)) != 0;
            let color = if active { theme::ORANGE } else { theme::MUTED };
            let text = egui::RichText::new(name).monospace().strong().color(color);
            let resp = if active {
                ui.selectable_label(true, text)
            } else {
                ui.selectable_label(false, text)
            };
            if resp.clicked() && has_session {
                regs.rflags ^= 1 << bit;
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                if let Some(sess) = &guard.session {
                    let _ = sess.set_registers(&regs);
                }
            }
        }
    });
    ui.separator();

    egui::ScrollArea::both()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let rows_64: [(&str, &str, u64); 19] = [
                ("R0", "rax", regs.rax),
                ("A0", "rcx", regs.rcx),
                ("A1", "rdx", regs.rdx),
                ("SP", "rsp", regs.rsp),
                ("BP", "rbp", regs.rbp),
                ("A2", "r8", regs.r8),
                ("A3", "r9", regs.r9),
                ("PC", "rip", regs.rip),
                ("", "rflags", regs.rflags),
                ("", "mxcsr", regs.mxcsr as u64),
                ("", "rbx", regs.rbx),
                ("", "rsi", regs.rsi),
                ("", "rdi", regs.rdi),
                ("", "r10", regs.r10),
                ("", "r11", regs.r11),
                ("", "r12", regs.r12),
                ("", "r13", regs.r13),
                ("", "r14", regs.r14),
                ("", "r15", regs.r15),
            ];
            let rows_32: [(&str, &str, u64); 11] = [
                ("R0", "eax", regs.rax & 0xFFFF_FFFF),
                ("A0", "ecx", regs.rcx & 0xFFFF_FFFF),
                ("A1", "edx", regs.rdx & 0xFFFF_FFFF),
                ("SP", "esp", regs.rsp & 0xFFFF_FFFF),
                ("BP", "ebp", regs.rbp & 0xFFFF_FFFF),
                ("PC", "eip", regs.rip & 0xFFFF_FFFF),
                ("", "eflags", regs.rflags & 0xFFFF_FFFF),
                ("", "mxcsr", regs.mxcsr as u64),
                ("", "ebx", regs.rbx & 0xFFFF_FFFF),
                ("", "esi", regs.rsi & 0xFFFF_FFFF),
                ("", "edi", regs.rdi & 0xFFFF_FFFF),
            ];
            let rows: &[(&str, &str, u64)] = if is_32bit { &rows_32 } else { &rows_64 };
            egui::Grid::new("regs_grid")
                .striped(true)
                .spacing([10.0, 3.0])
                .show(ui, |ui| {
                for &(tag, name, val) in rows {
                    ui.label(egui::RichText::new(tag).monospace().color(theme::MUTED));
                    ui.label(
                        egui::RichText::new(name)
                            .monospace()
                            .strong()
                            .color(egui::Color32::from_rgb(236, 132, 132)),
                    );
                    let is_editing = state
                        .editing_reg
                        .as_ref()
                        .map(|(n, _)| n == name)
                        .unwrap_or(false);
                    if is_editing {
                        let mut cancel = false;
                        let mut commit: Option<u64> = None;
                        if let Some((_, ref mut buf)) = state.editing_reg {
                            let resp = ui.add(
                                egui::TextEdit::singleline(buf)
                                    .desired_width(130.0)
                                    .font(egui::TextStyle::Monospace),
                            );
                            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                                if let Some(parsed) = parse_hex(buf) {
                                    commit = Some(parsed);
                                } else {
                                    cancel = true;
                                }
                            } else if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                                cancel = true;
                            }
                        }
                        if let Some(new_val) = commit {
                            apply_reg_edit(&mut regs, name, new_val);
                            if has_session {
                                let mcp = mcp_arc(state);
                                let guard = lock_mcp(&mcp);
                                if let Some(sess) = &guard.session {
                                    let _ = sess.set_registers(&regs);
                                }
                            }
                            state.editing_reg = None;
                        } else if cancel {
                            state.editing_reg = None;
                        }
                    } else {
                        let formatted = if is_32bit || name == "mxcsr" {
                            format!("0x{val:08x}")
                        } else {
                            format!("0x{val:016x}")
                        };
                        let resp = ui.link(
                            egui::RichText::new(formatted)
                                .monospace()
                                .color(theme::CYAN),
                        );
                        if resp.double_clicked() && has_session {
                            state.editing_reg = Some((name.to_string(), format!("0x{val:x}")));
                        } else if resp.clicked() {
                            state.cursor_addr = val;
                            state.hex_addr_input = format!("0x{val:x}");
                        }
                        if has_session {
                            resp.context_menu(|ui| {
                                if ui.button("Edit value").clicked() {
                                    state.editing_reg = Some((name.to_string(), format!("0x{val:x}")));
                                    ui.close_menu();
                                }
                            });
                        }
                    }
                    ui.end_row();
                }
            });

            ui.separator();
            ui.heading("Callstack");
            if has_session {
                for f in frames {
                    if ui
                        .link(
                            egui::RichText::new(format!(
                                "#{}  0x{:x}  sp 0x{:x}  {}",
                                f.index, f.address, f.sp, f.symbol
                            ))
                            .monospace(),
                        )
                        .clicked()
                    {
                        state.cursor_addr = f.address;
                    }
                }
            }

            ui.separator();
            ui.heading("Stack");
            if has_session {
                for (sp, val) in stack {
                    if ui
                        .link(egui::RichText::new(format!("0x{sp:x}: 0x{val:x}")).monospace())
                        .clicked()
                    {
                        state.cursor_addr = val;
                        state.hex_addr_input = format!("0x{val:x}");
                    }
                }
            }
        });
}

fn apply_reg_edit(regs: &mut rdbg_core::RegisterState, name: &str, val: u64) {
    match name {
        "rax" | "eax" => regs.rax = val,
        "rbx" | "ebx" => regs.rbx = val,
        "rcx" | "ecx" => regs.rcx = val,
        "rdx" | "edx" => regs.rdx = val,
        "rsi" | "esi" => regs.rsi = val,
        "rdi" | "edi" => regs.rdi = val,
        "rbp" | "ebp" => regs.rbp = val,
        "rsp" | "esp" => regs.rsp = val,
        "r8" => regs.r8 = val,
        "r9" => regs.r9 = val,
        "r10" => regs.r10 = val,
        "r11" => regs.r11 = val,
        "r12" => regs.r12 = val,
        "r13" => regs.r13 = val,
        "r14" => regs.r14 = val,
        "r15" => regs.r15 = val,
        "rip" | "eip" => regs.rip = val,
        "rflags" | "eflags" => regs.rflags = val,
        "mxcsr" => regs.mxcsr = val as u32,
        _ => {}
    }
}

pub fn render_center_panel(ui: &mut egui::Ui, state: &mut GuiState) {
    let mode = state.mode;
    ui.horizontal_wrapped(|ui| {
        let tabs = [
            (CenterTab::Disassembly, "Disassembly"),
            (CenterTab::Functions, "Functions"),
            (CenterTab::Decompiler, "Decompiler"),
            (CenterTab::Cfg, "Control Flow"),
            (CenterTab::CallGraph, "Call Graph"),
            (CenterTab::References, "References"),
            (CenterTab::Seh, "SEH"),
            (CenterTab::Symbols, "Symbols"),
            (CenterTab::Script, "Script"),
            (CenterTab::Plugins, "Plugins"),
            (CenterTab::Searchers, "Searchers"),
            (CenterTab::Hex, "Hex"),
            (CenterTab::Strings, "Strings"),
            (CenterTab::Imports, "Imports"),
            (CenterTab::Exports, "Exports"),
            (CenterTab::Sections, "Sections"),
            (CenterTab::FileInfo, "File Info & Flags"),
            (CenterTab::Iocs, "IOCs"),
            (CenterTab::Security, "Security & Monitors"),
        ]
        .into_iter()
        .filter(|(tab, _)| tab.visible_in(mode));
        for (tab, label) in tabs {
            let resp = ui.selectable_value(&mut state.center_tab, tab, label);
            state.action_targets.insert(center_tab_key(tab), resp.rect);
            resp.context_menu(|ui| {
                if ui.button("☆ Add tab to Favorites").clicked() {
                    add_favorite(
                        state,
                        Favorite {
                            label: format!("Tab: {label}"),
                            action: FavoriteAction::CenterTab(tab),
                        },
                    );
                    ui.close_menu();
                }
            });
        }
    });
    if !state.center_tab.visible_in(state.mode) {
        state.center_tab = CenterTab::Disassembly;
    }
    ui.separator();

    match state.center_tab {
        CenterTab::Disassembly => render_disasm_tab(ui, state),
        CenterTab::Functions => render_functions_tab(ui, state),
        CenterTab::Decompiler => render_decompiler_tab(ui, state),
        CenterTab::Cfg => render_cfg_tab(ui, state),
        CenterTab::CallGraph => render_callgraph_tab(ui, state),
        CenterTab::References => render_refs_tab(ui, state),
        CenterTab::Seh => render_seh_tab(ui, state),
        CenterTab::Symbols => render_symbols_tab(ui, state),
        CenterTab::Script => render_script_tab(ui, state),
        CenterTab::Plugins => render_plugins_tab(ui, state),
        CenterTab::Searchers => render_searchers_tab(ui, state),
        CenterTab::Hex => render_hex_tab(ui, state),
        CenterTab::Strings => render_strings_tab(ui, state),
        CenterTab::Imports => render_imports_tab(ui, state),
        CenterTab::Exports => render_exports_tab(ui, state),
        CenterTab::Sections => render_sections_tab(ui, state),
        CenterTab::FileInfo => render_file_info_tab(ui, state),
        CenterTab::Iocs => render_iocs_tab(ui, state),
        CenterTab::Security => render_security_tab(ui, state),
    }
}

pub fn render_bottom_panel(ui: &mut egui::Ui, state: &mut GuiState) {
    let mode = state.mode;
    ui.horizontal_wrapped(|ui| {
        let tabs = [
            (BottomTab::Breakpoints, "Breakpoints"),
            (BottomTab::Watch, "Watch"),
            (BottomTab::Coverage, "Coverage"),
            (BottomTab::Trace, "Trace"),
            (BottomTab::Maps, "Maps"),
            (BottomTab::Modules, "Modules"),
            (BottomTab::Threads, "Threads"),
            (BottomTab::Console, "Console"),
        ]
        .into_iter()
        .filter(|(tab, _)| tab.visible_in(mode));
        for (tab, label) in tabs {
            let resp = ui.selectable_value(&mut state.bottom_tab, tab, label);
            state.action_targets.insert(bottom_tab_key(tab), resp.rect);
            resp.context_menu(|ui| {
                if ui.button("☆ Add tab to Favorites").clicked() {
                    add_favorite(
                        state,
                        Favorite {
                            label: format!("Panel: {label}"),
                            action: FavoriteAction::BottomTab(tab),
                        },
                    );
                    ui.close_menu();
                }
            });
        }
    });
    if !state.bottom_tab.visible_in(state.mode) {
        state.bottom_tab = BottomTab::Console;
    }
    ui.separator();

    match state.bottom_tab {
        BottomTab::Breakpoints => {
            let started = std::time::Instant::now();
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut state.bp_addr_input)
                        .hint_text("address (e.g. 0x1400019c0)"),
                );
                let add_bp_resp = ui.button("Add SW Breakpoint");
                state.action_targets.insert("btn.add_bp", add_bp_resp.rect);
                if add_bp_resp.clicked() {
                    if let Some(addr) = parse_hex(&state.bp_addr_input) {
                        let started = std::time::Instant::now();
                        let result = {
                            let mcp = mcp_arc(state);
                            let mut guard = lock_mcp(&mcp);
                            guard.session.as_mut().map(|sess| {
                                sess.breakpoints
                                    .add_software(sess.process_handle(), addr)
                            })
                        };
                        let elapsed = started.elapsed().as_secs_f64() * 1000.0;
                        let outcome = match result {
                            Some(Ok(id)) => format!("breakpoint #{id:?} at 0x{addr:x}"),
                            Some(Err(e)) => format!("0x{addr:x} failed: {e}"),
                            None => format!("0x{addr:x} (no active session)"),
                        };
                        push_log(
                            state,
                            format!("add breakpoint {outcome} in {elapsed:.3} ms"),
                        );
                        state.bp_addr_input.clear();
                    }
                }
            });
            let breakpoints = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                guard
                    .session
                    .as_ref()
                    .map(|sess| {
                        sess.breakpoints
                            .list()
                            .into_iter()
                            .cloned()
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default()
            };
            let source = source_key(state);
            log_once(
                state,
                "breakpoints",
                format!("{source}|{}", breakpoints.len()),
                format!(
                    "got {} breakpoints in {:.3} ms",
                    breakpoints.len(),
                    started.elapsed().as_secs_f64() * 1000.0
                ),
            );
            egui::ScrollArea::both()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for bp in breakpoints {
                        let cond = bp
                            .condition
                            .as_deref()
                            .map(|c| format!("  if {c}"))
                            .unwrap_or_default();
                        ui.label(
                            egui::RichText::new(format!(
                                "#{}  0x{:x}  {:?}  enabled={}  hits={}{}",
                                bp.id, bp.address, bp.kind, bp.enabled, bp.hit_count, cond
                            ))
                            .monospace(),
                        );
                    }
                });
        }
        BottomTab::Watch => {
            let started = std::time::Instant::now();
            let watches: Vec<(String, std::result::Result<u64, String>)> = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                guard
                    .session
                    .as_ref()
                    .map(|sess| {
                        sess.evaluate_watches()
                            .into_iter()
                            .map(|w| (w.expression, w.value))
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let source = source_key(state);
            log_once(
                state,
                "watch",
                format!("{source}|{}", watches.len()),
                format!(
                    "evaluated {} watch expressions in {:.3} ms",
                    watches.len(),
                    started.elapsed().as_secs_f64() * 1000.0
                ),
            );
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut state.watch_input)
                        .hint_text("expression (rax, [rsp+8], 0x401000)"),
                );
                if ui.button("Add").clicked() && !state.watch_input.trim().is_empty() {
                    let text = state.watch_input.trim().to_string();
                    let mcp = mcp_arc(state);
                    let mut guard = lock_mcp(&mcp);
                    if let Some(sess) = guard.session.as_mut() {
                        sess.watches.push(text.clone());
                    }
                    drop(guard);
                    state.watch_input.clear();
                    push_log(state, format!("watch added: {text}"));
                }
            });
            egui::ScrollArea::both()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for (expression, value) in watches {
                        let val = match value {
                            Ok(v) => format!("0x{v:x}"),
                            Err(e) => e,
                        };
                        ui.label(
                            egui::RichText::new(format!("{expression} = {val}")).monospace(),
                        );
                    }
                });
        }
        BottomTab::Coverage => {
            let started = std::time::Instant::now();
            let snapshot = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                guard.session.as_ref().map(|sess| {
                    (
                        sess.coverage.recording,
                        sess.coverage
                            .hits()
                            .iter()
                            .take(200)
                            .map(|(a, c)| (*a, *c))
                            .collect::<Vec<_>>(),
                    )
                })
            };
            if let Some((recording, hits)) = snapshot {
                let source = source_key(state);
                log_once(
                    state,
                    "coverage",
                    format!("{source}|{recording}|{}", hits.len()),
                    format!(
                        "got {} coverage addresses in {:.3} ms",
                        hits.len(),
                        started.elapsed().as_secs_f64() * 1000.0
                    ),
                );
                ui.horizontal(|ui| {
                    let label = if recording {
                        "Stop recording"
                    } else {
                        "Start recording"
                    };
                    if ui.button(label).clicked() {
                        let mcp = mcp_arc(state);
                        let mut guard = lock_mcp(&mcp);
                        if let Some(sess) = guard.session.as_mut() {
                            sess.coverage.recording = !sess.coverage.recording;
                        }
                    }
                    ui.label(format!("{} addresses observed", hits.len()));
                });
                egui::ScrollArea::both()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for (addr, count) in hits {
                            ui.label(
                                egui::RichText::new(format!("0x{addr:x}: {count} hits")).monospace(),
                            );
                        }
                    });
            }
        }
        BottomTab::Trace => {
            let started = std::time::Instant::now();
            let snapshot = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                guard.session.as_ref().map(|sess| {
                    (
                        sess.trace.enabled,
                        sess.trace
                            .entries()
                            .iter()
                            .rev()
                            .take(200)
                            .map(|e| (e.index, e.address, e.instruction.clone()))
                            .collect::<Vec<_>>(),
                    )
                })
            };
            if let Some((enabled, entries)) = snapshot {
                let source = source_key(state);
                log_once(
                    state,
                    "trace",
                    format!("{source}|{enabled}|{}", entries.len()),
                    format!(
                        "got {} trace entries (trace {}) in {:.3} ms",
                        entries.len(),
                        if enabled { "on" } else { "off" },
                        started.elapsed().as_secs_f64() * 1000.0
                    ),
                );
                ui.horizontal(|ui| {
                    if ui.button("Enable trace").clicked() {
                        let mcp = mcp_arc(state);
                        let mut guard = lock_mcp(&mcp);
                        if let Some(sess) = guard.session.as_mut() {
                            sess.trace.enabled = true;
                        }
                    }
                    if ui.button("Disable").clicked() {
                        let mcp = mcp_arc(state);
                        let mut guard = lock_mcp(&mcp);
                        if let Some(sess) = guard.session.as_mut() {
                            sess.trace.enabled = false;
                        }
                    }
                    let state_label = if enabled { "on" } else { "off" };
                    ui.label(format!("{} traced ({state_label})", entries.len()));
                });
                egui::ScrollArea::both()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for (index, address, instruction) in entries {
                            ui.label(
                                egui::RichText::new(format!(
                                    "[{index}] 0x{address:x}  {instruction}"
                                ))
                                .monospace(),
                            );
                        }
                    });
            }
        }
        BottomTab::Maps => {
            let started = std::time::Instant::now();
            ui.add(egui::TextEdit::singleline(&mut state.filter_text).hint_text("Filter..."));
            let regions = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                guard.session.as_ref().map(|sess| sess.regions.clone())
            };
            if let Some(regions) = regions {
                let source = source_key(state);
                log_once(
                    state,
                    "maps",
                    format!("{source}|{}", regions.len()),
                    format!(
                        "got {} memory regions in {:.3} ms",
                        regions.len(),
                        started.elapsed().as_secs_f64() * 1000.0
                    ),
                );
                let q = state.filter_text.to_ascii_lowercase();
                egui::ScrollArea::both()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for r in &regions {
                            let line = format!(
                                "0x{:016x}  size=0x{:x}  {}{}{}  priv={}",
                                r.base,
                                r.size,
                                if r.protection.read { 'R' } else { '-' },
                                if r.protection.write { 'W' } else { '-' },
                                if r.protection.execute { 'X' } else { '-' },
                                r.is_private
                            );
                            if q.is_empty() || line.to_ascii_lowercase().contains(&q) {
                                ui.label(egui::RichText::new(line).monospace());
                            }
                        }
                    });
            }
        }
        BottomTab::Modules => {
            let started = std::time::Instant::now();
            ui.add(egui::TextEdit::singleline(&mut state.filter_text).hint_text("Filter..."));
            let modules = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                guard.session.as_ref().map(|sess| sess.modules.clone())
            };
            if let Some(modules) = modules {
                let source = source_key(state);
                log_once(
                    state,
                    "modules",
                    format!("{source}|{}", modules.len()),
                    format!(
                        "got {} modules in {:.3} ms",
                        modules.len(),
                        started.elapsed().as_secs_f64() * 1000.0
                    ),
                );
                let q = state.filter_text.to_ascii_lowercase();
                egui::ScrollArea::both()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for m in &modules {
                            if q.is_empty()
                                || m.name.to_ascii_lowercase().contains(&q)
                                || m.path.to_ascii_lowercase().contains(&q)
                            {
                                ui.label(
                                    egui::RichText::new(format!(
                                        "0x{:x}  0x{:x}  {:<24}  {}",
                                        m.base,
                                        m.base + m.size,
                                        m.name,
                                        m.path
                                    ))
                                    .monospace(),
                                );
                            }
                        }
                    });
            }
        }
        BottomTab::Threads => {
            let started = std::time::Instant::now();
            let snapshot = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                guard.session.as_ref().map(|sess| {
                    (
                        sess.threads.clone(),
                        sess.active_tid,
                        sess.modules.clone(),
                    )
                })
            };
            if let Some((threads, active_tid, modules)) = snapshot {
                let source = source_key(state);
                log_once(
                    state,
                    "threads",
                    format!("{source}|{}", threads.len()),
                    format!(
                        "got {} threads in {:.3} ms",
                        threads.len(),
                        started.elapsed().as_secs_f64() * 1000.0
                    ),
                );
                egui::ScrollArea::both()
                    .id_salt("threads_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        egui::Grid::new("threads_grid")
                            .striped(true)
                            .num_columns(7)
                            .spacing([16.0, 4.0])
                            .show(ui, |ui| {
                                for h in [
                                    "TID",
                                    "CURRENT",
                                    "START",
                                    "IP",
                                    "TEB",
                                    "SUSPENDED",
                                    "MODULE",
                                ] {
                                    ui.label(egui::RichText::new(h).weak().small());
                                }
                                ui.end_row();
                                let mut clicked: Option<Address> = None;
                                for t in &threads {
                                    let current = t.tid == active_tid;
                                    ui.label(
                                        egui::RichText::new(format!("{}", t.tid))
                                            .monospace()
                                            .strong()
                                            .color(if current {
                                                theme::ORANGE
                                            } else {
                                                theme::TEXT
                                            }),
                                    );
                                    ui.label(
                                        egui::RichText::new(if current { "*" } else { "" })
                                            .monospace()
                                            .color(theme::GREEN),
                                    );
                                    ui.label(
                                        egui::RichText::new(format!("0x{:x}", t.start_address))
                                            .monospace()
                                            .color(theme::MUTED),
                                    );
                                    if ui
                                        .link(
                                            egui::RichText::new(format!(
                                                "0x{:x}",
                                                t.instruction_pointer
                                            ))
                                            .monospace()
                                            .color(theme::CYAN),
                                        )
                                        .clicked()
                                    {
                                        clicked = Some(t.instruction_pointer);
                                    }
                                    ui.label(
                                        egui::RichText::new(format!("0x{:x}", t.teb_address))
                                            .monospace()
                                            .color(theme::MUTED),
                                    );
                                    ui.label(
                                        egui::RichText::new(if t.suspended { "yes" } else { "no" })
                                            .monospace()
                                            .color(if t.suspended {
                                                theme::YELLOW
                                            } else {
                                                theme::GREEN
                                            }),
                                    );
                                    ui.label(
                                        egui::RichText::new(module_label(
                                            &modules,
                                            t.instruction_pointer,
                                        ))
                                        .monospace()
                                        .color(theme::YELLOW),
                                    );
                                    ui.end_row();
                                }
                                if let Some(addr) = clicked {
                                    navigate_to(state, addr);
                                    state.center_tab = CenterTab::Disassembly;
                                }
                            });
                    });
            }
        }
        BottomTab::Console => {
            ui.horizontal(|ui| {
                if ui.button("Clear Console").clicked() {
                    state.console_log.clear();
                }
                ui.label(
                    egui::RichText::new(format!("{} lines", state.console_log.len()))
                        .weak()
                        .small(),
                );
            });
            egui::ScrollArea::both()
                .id_salt("console_log_scroll")
                .stick_to_bottom(true)
                .auto_shrink([false, false])
                .max_height(120.0)
                .show(ui, |ui| {
                    for line in &state.console_log {
                        ui.label(egui::RichText::new(line).monospace());
                    }
                });
            ui.horizontal(|ui| {
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut state.console_input)
                        .desired_width(f32::INFINITY)
                        .hint_text("debug command (regs, si, so, c, stack, bt, e dbg.trace=true)..."),
                );
                if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    let cmd = state.console_input.trim().to_string();
                    if !cmd.is_empty() {
                        execute_console_cmd(state, &cmd);
                    }
                    state.console_input.clear();
                }
            });
        }
    }
}

fn active_source(state: &GuiState) -> Option<(Box<dyn MemorySource>, rdbg_core::Arch, Address)> {
    let mcp = mcp_arc(state);
    let guard = lock_mcp(&mcp);
    if let Some(sess) = &guard.session {
        let rip = sess.registers().map(|r| r.rip).unwrap_or(state.cursor_addr);
        return Some((Box::new(sess.memory()), rdbg_core::Arch::X64, rip));
    }
    if let Some(pe) = &guard.pe {
        let entry = pe.info.image_base + pe.info.entry_point_rva as u64;
        return Some((Box::new(pe.clone()), pe.info.arch, entry));
    }
    None
}

fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let raw = bytes.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([raw[0], raw[1]]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let raw = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

fn mapped_exec_section(
    source: &dyn MemorySource,
    module_base: Address,
    module_size: u64,
    anchor: Address,
) -> Option<(Address, u64)> {
    if anchor < module_base || anchor >= module_base.saturating_add(module_size) {
        return None;
    }
    let mut header = source.read_exact(module_base, 0x1000).ok()?;
    if header.get(0..2) != Some(b"MZ".as_slice()) {
        return None;
    }
    let pe_off = read_u32_le(&header, 0x3c)? as usize;
    if header.get(pe_off..pe_off.checked_add(4)?) != Some(b"PE\0\0".as_slice()) {
        return None;
    }
    let num_sections = read_u16_le(&header, pe_off.checked_add(6)?)? as usize;
    let opt_size = read_u16_le(&header, pe_off.checked_add(20)?)? as usize;
    let opt_off = pe_off.checked_add(24)?;
    let size_of_image = read_u32_le(&header, opt_off.checked_add(56)?)? as u64;
    let section_off = opt_off.checked_add(opt_size)?;
    let need = section_off.checked_add(num_sections.checked_mul(40)?)?;
    if need > header.len() && need <= 0x20000 {
        header = source.read_exact(module_base, need).ok()?;
    }
    let span_limit = size_of_image.min(module_size).max(1);
    let anchor_rva = anchor - module_base;
    for idx in 0..num_sections {
        let off = section_off.checked_add(idx.checked_mul(40)?)?;
        let section = header.get(off..off.checked_add(40)?)?;
        let vsize = read_u32_le(section, 8)? as u64;
        let va = read_u32_le(section, 12)? as u64;
        let raw_size = read_u32_le(section, 16)? as u64;
        let characteristics = read_u32_le(section, 36)?;
        let executable = characteristics & 0x2000_0000 != 0;
        let span = vsize.max(raw_size);
        if executable && anchor_rva >= va && anchor_rva < va.saturating_add(span) {
            let available = span_limit.saturating_sub(va).max(1);
            let len = span.min(available).min(4_000_000).max(1);
            return Some((module_base + va, len));
        }
    }
    None
}

fn resolve_decompile_name(state: &GuiState, addr: Address) -> Option<String> {
    let (export_name, static_addr) = {
        let mcp = mcp_arc(state);
        let guard = lock_mcp(&mcp);
        match guard.pe.as_ref() {
            Some(pe) => {
                let modules = guard
                    .session
                    .as_ref()
                    .map(|s| s.modules.as_slice())
                    .unwrap_or(&[]);
                (
                    rdbg_mcp::resolve_function_name(pe, modules, guard.pe_path.as_deref(), addr),
                    rdbg_mcp::pe_static_address(pe, modules, guard.pe_path.as_deref(), addr),
                )
            }
            None => (None, None),
        }
    };
    if export_name.is_some() {
        return export_name;
    }
    let target = static_addr.unwrap_or(addr);
    state
        .pdb_symbols
        .iter()
        .find(|s| s.address == target && s.kind == "Function")
        .map(|s| s.name.clone())
}

fn decompile_to_text(
    state: &GuiState,
    src: &dyn rdbg_core::MemorySource,
    arch: rdbg_core::Arch,
    addr: Address,
) -> rdbg_core::Result<String> {
    let fn_name = resolve_decompile_name(state, addr);
    let ghidra_target = {
        let mcp = mcp_arc(state);
        let guard = lock_mcp(&mcp);
        guard.pe.as_ref().and_then(|pe| {
            let path = guard.pe_path.as_deref()?;
            let modules = guard
                .session
                .as_ref()
                .map(|s| s.modules.as_slice())
                .unwrap_or(&[]);
            rdbg_mcp::pe_static_address(pe, modules, Some(path), addr)
                .map(|static_addr| (path.to_string(), static_addr))
        })
    };
    rdbg_decompiler::decompile_pseudocode(
        src,
        arch,
        addr,
        fn_name.as_deref(),
        ghidra_target.as_ref().map(|(path, a)| (path.as_str(), *a)),
    )
}

fn current_address_translation(state: &GuiState) -> Option<(Address, Address, u64)> {
    let mcp = mcp_arc(state);
    let guard = lock_mcp(&mcp);
    let pe = guard.pe.as_ref()?;
    let modules = guard.session.as_ref()?.modules.as_slice();
    rdbg_mcp::address_translation(pe, modules, guard.pe_path.as_deref())
}

fn translate_address(state: &GuiState, addr: Address) -> Address {
    rdbg_mcp::apply_address_translation(current_address_translation(state), addr)
}

fn current_live_rip(state: &GuiState) -> Option<Address> {
    let mcp = mcp_arc(state);
    let guard = lock_mcp(&mcp);
    guard
        .session
        .as_ref()
        .and_then(|sess| sess.registers().ok())
        .map(|regs| regs.rip)
        .filter(|rip| *rip != 0)
}

fn build_disasm_lines(state: &mut GuiState) {
    let live_rip = current_live_rip(state);
    let Some((src, arch, default_addr)) = active_source(state) else {
        state.disasm_lines.clear();
        state.disasm_key.clear();
        return;
    };
    let anchor = if state.cursor_addr != 0 {
        state.cursor_addr
    } else {
        live_rip.unwrap_or(default_addr)
    };
    let (session_modules, pe_info): (
        Option<Vec<rdbg_core::ModuleInfo>>,
        Option<(u64, String, Vec<(u64, u64, u64, bool)>)>,
    ) = {
        let mcp = mcp_arc(state);
        let guard = lock_mcp(&mcp);
        let modules = guard.session.as_ref().map(|sess| sess.modules.clone());
        let pe = guard.pe.as_ref().map(|pe| {
            let name = guard
                .pe_path
                .as_deref()
                .and_then(|p| p.rsplit(['\\', '/']).next())
                .unwrap_or("")
                .to_ascii_lowercase();
            let sections = pe
                .sections
                .iter()
                .map(|s| {
                    (
                        s.virtual_address as u64,
                        s.virtual_size.max(s.raw_size) as u64,
                        s.raw_size as u64,
                        s.protection.execute,
                    )
                })
                .collect();
            (pe.info.image_base, name, sections)
        });
        (modules, pe)
    };
    let mut range: Option<(Address, u64)> = None;
    if let Some(modules) = &session_modules {
        if let Some(module) = modules
            .iter()
            .find(|m| anchor >= m.base && anchor < m.base.saturating_add(m.size))
        {
            range = mapped_exec_section(src.as_ref(), module.base, module.size, anchor);
        }
    } else if let Some((base, _, sections)) = &pe_info {
        if let Some((va, _, raw, true)) = sections
            .iter()
            .find(|(va, vs, _raw, exec)| {
                *exec && anchor >= base + *va && anchor < base + *va + *vs
            })
            .copied()
        {
            if raw > 0 {
                range = Some((base + va, raw.min(4_000_000)));
            }
        }
    }
    let (start, len) = range.unwrap_or((anchor, 0x1000));
    let section_key = format!("{}|{start:x}|{len:x}|{arch:?}", source_key(state));
    let fallback_key = format!("{section_key}|fb:{anchor:x}");
    let anchor_present = state.disasm_lines.iter().any(|line| line.address == anchor);
    if state.disasm_key == fallback_key || (anchor_present && state.disasm_key == section_key) {
        return;
    }
    if state.disasm_key != section_key {
        let started = std::time::Instant::now();
        let insns = disassemble_from(src.as_ref(), arch, start, len as usize, 600_000)
            .unwrap_or_default();
        state.disasm_lines = map_disasm_lines(insns);
        let elapsed = started.elapsed().as_secs_f64() * 1000.0;
        push_log(
            state,
            format!(
                "{} instructions disassembled in {:.3} ms",
                state.disasm_lines.len(),
                elapsed
            ),
        );
        state.disasm_key = section_key;
        if state.disasm_lines.iter().any(|line| line.address == anchor) {
            state.scroll_to_cursor = true;
            return;
        }
    }
    let started = std::time::Instant::now();
    let insns = disassemble_around(
        src.as_ref(),
        arch,
        start,
        len,
        anchor,
        0x4000,
        0x400000,
        1_200,
        200_000,
    )
    .unwrap_or_default();
    state.disasm_lines = map_disasm_lines(insns);
    let elapsed = started.elapsed().as_secs_f64() * 1000.0;
    push_log(
        state,
        format!(
            "{} instructions disassembled around 0x{:x} in {:.3} ms",
            state.disasm_lines.len(),
            anchor,
            elapsed
        ),
    );
    state.disasm_key = fallback_key;
    state.scroll_to_cursor = true;
}

fn map_disasm_lines(insns: Vec<DecodedInstruction>) -> Vec<DisasmLine> {
    insns
        .into_iter()
        .map(|insn| {
            let hex: String = insn.bytes.iter().map(|b| format!("{b:02x}")).collect();
            let is_call = matches!(insn.flow, InsnFlow::Call | InsnFlow::IndirectCall);
            DisasmLine {
                address: insn.address,
                hex,
                text: insn.text,
                target: insn.branch_target,
                is_call,
                flow: insn.flow,
            }
        })
        .collect()
}

fn render_disasm_tab(ui: &mut egui::Ui, state: &mut GuiState) {
    let live_rip = current_live_rip(state);
    if let Some(rip) = live_rip {
        if rip != state.last_live_rip {
            state.last_live_rip = rip;
            if state.cursor_addr != rip {
                state.cursor_addr = rip;
                state.cursor_input = format!("0x{rip:x}");
                state.scroll_to_cursor = true;
            }
        }
    } else if state.last_live_rip != 0 {
        reset_view_after_live_session(state);
    }
    ui.horizontal(|ui| {
        if ui
            .add_enabled(!state.nav_back.is_empty(), egui::Button::new("Back"))
            .clicked()
        {
            if let Some(prev) = state.nav_back.pop() {
                let cur = state.cursor_addr;
                if cur != 0 {
                    state.nav_forward.push(cur);
                }
                state.cursor_addr = prev;
                state.cursor_input = format!("0x{prev:x}");
                state.scroll_to_cursor = true;
            }
        }
        if ui
            .add_enabled(!state.nav_forward.is_empty(), egui::Button::new("Forward"))
            .clicked()
        {
            if let Some(next) = state.nav_forward.pop() {
                let cur = state.cursor_addr;
                if cur != 0 {
                    state.nav_back.push(cur);
                }
                state.cursor_addr = next;
                state.cursor_input = format!("0x{next:x}");
                state.scroll_to_cursor = true;
            }
        }
        let go = ui.add(
            egui::TextEdit::singleline(&mut state.cursor_input)
                .hint_text("0x140001000")
                .desired_width(170.0),
        );
        let enter = go.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        if ui.button("Go").clicked() || enter {
            if let Some(a) = parse_hex(&state.cursor_input) {
                navigate_to(state, a);
            }
        }
        if ui.button("BP @ Cursor").clicked() && state.cursor_addr != 0 {
            let mcp = mcp_arc(state);
            let mut guard = lock_mcp(&mcp);
            if let Some(sess) = guard.session.as_mut() {
                let _ = sess
                    .breakpoints
                    .add_software(sess.process_handle(), state.cursor_addr);
            }
        }
        if let Some(rip) = live_rip {
            ui.label(
                egui::RichText::new(format!("RIP 0x{rip:x}"))
                    .monospace()
                    .strong()
                    .color(egui::Color32::from_rgb(130, 225, 150)),
            );
        } else {
            ui.label(
                egui::RichText::new(format!("{} instructions", state.disasm_lines.len()))
                    .weak()
                    .small(),
            );
        }
    });
    build_disasm_lines(state);
    let row_h = 20.0;
    let total = state.disasm_lines.len();
    let cursor_addr = state.cursor_addr;
    let scroll_target = if state.scroll_to_cursor {
        state
            .disasm_lines
            .iter()
            .position(|line| line.address == cursor_addr)
            .map(|idx| idx as f32 * row_h)
    } else {
        None
    };
    if state.scroll_to_cursor {
        state.scroll_to_cursor = false;
    }
    let mut nav: Option<Address> = None;
    egui::ScrollArea::both()
        .id_salt("disasm_main")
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
                .min(total);
            let visible = ((view_h / row_h).ceil() as usize).saturating_add(8);
            let last = first.saturating_add(visible).min(total);
            if first > 0 {
                ui.add_space(first as f32 * row_h);
            }
            let lines = &state.disasm_lines;
            let settings_ref = &state.settings;
            for line in &lines[first..last] {
                let is_rip = live_rip == Some(line.address);
                let is_cursor = cursor_addr == line.address;
                let fill = if is_cursor {
                    Some(egui::Color32::from_rgb(34, 52, 58))
                } else if is_rip {
                    Some(egui::Color32::from_rgb(30, 46, 38))
                } else {
                    None
                };
                ui.allocate_ui_with_layout(
                    egui::vec2(ui.available_width().max(900.0), row_h),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        let mut frame = egui::Frame::none();
                        if let Some(color) = fill {
                            frame = frame.fill(color);
                        }
                        frame.show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.set_min_height(row_h - 2.0);
                            ui.horizontal(|ui| {
                                ui.allocate_ui_with_layout(
                                    egui::vec2(62.0, 18.0),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        if is_rip {
                                            ui.label(
                                                egui::RichText::new("RIP →")
                                                    .monospace()
                                                    .strong()
                                                    .color(egui::Color32::from_rgb(130, 225, 150)),
                                            );
                                        }
                                    },
                                );
                                let addr_color = if is_rip {
                                    egui::Color32::from_rgb(130, 225, 150)
                                } else {
                                    theme::ORANGE
                                };
                                let addr_resp = ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(format!("0x{:016x}", line.address))
                                            .monospace()
                                            .color(addr_color),
                                    )
                                    .sense(egui::Sense::click()),
                                );
                                if addr_resp.clicked() {
                                    nav = Some(line.address);
                                }
                                ui.label(
                                    egui::RichText::new(format!("{:<24}", line.hex))
                                        .monospace()
                                        .color(theme::MUTED),
                                );
                                let text = settings::format_disasm_text(&line.text, settings_ref);
                                ui.label(
                                    egui::RichText::new(text)
                                        .monospace()
                                        .color(disasm_flow_color(line.flow)),
                                );
                                if let Some(dst) = line.target {
                                    let (label, btn_color) = if line.is_call {
                                        (format!("call 0x{dst:x}"), theme::BLUE)
                                    } else {
                                        (format!("-> 0x{dst:x}"), theme::GREEN)
                                    };
                                    if ui
                                        .small_button(
                                            egui::RichText::new(label).monospace().color(btn_color),
                                        )
                                        .clicked()
                                    {
                                        nav = Some(dst);
                                    }
                                }
                            });
                        });
                    },
                );
            }
            if last < total {
                ui.add_space((total - last) as f32 * row_h);
            }
        });
    if let Some(dst) = nav {
        navigate_to(state, dst);
    }
}

fn disasm_flow_color(flow: InsnFlow) -> egui::Color32 {
    match flow {
        InsnFlow::Call | InsnFlow::IndirectCall => egui::Color32::from_rgb(140, 190, 255),
        InsnFlow::ConditionalBranch | InsnFlow::UnconditionalBranch => theme::CYAN,
        InsnFlow::Return => theme::RED,
        InsnFlow::Syscall | InsnFlow::Interrupt => theme::PURPLE,
        _ => theme::TEXT,
    }
}

fn navigate_to(state: &mut GuiState, addr: Address) {
    let addr = translate_address(state, addr);
    if state.cursor_addr != 0 && state.cursor_addr != addr {
        state.nav_back.push(state.cursor_addr);
        if state.nav_back.len() > 200 {
            state.nav_back.remove(0);
        }
    }
    state.nav_forward.clear();
    state.cursor_addr = addr;
    state.cursor_input = format!("0x{addr:x}");
    state.scroll_to_cursor = true;
}

fn discover_functions(state: &mut GuiState) {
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

fn render_functions_tab(ui: &mut egui::Ui, state: &mut GuiState) {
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
    egui::ScrollArea::both()
        .id_salt("functions_list")
        .auto_shrink([false, false])
        .show_rows(ui, row_h, filtered.len(), |ui, range| {
            for entry in &filtered[range] {
                let selected = state.selected_function == Some(entry.address);
                let runtime_addr = rdbg_mcp::apply_address_translation(translation, entry.address);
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
            }
        });
}

fn render_decompiler_tab(ui: &mut egui::Ui, state: &mut GuiState) {
    ui.horizontal(|ui| {
        let decompile_resp = ui.button("Decompile at cursor / RIP");
        state.action_targets.insert("btn.decompile", decompile_resp.rect);
        if decompile_resp.clicked() {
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
                        state.decompiled_text = code;
                    }
                    Err(e) => {
                        push_log(state, format!("decompile 0x{target:x} failed in {:.3} ms: {e}", elapsed));
                        state.decompiled_text = format!("decompile error: {e}");
                    }
                }
            }
        }
    });
    egui::ScrollArea::both()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.add(
                egui::TextEdit::multiline(&mut state.decompiled_text)
                    .font(egui::TextStyle::Monospace)
                    .desired_width(f32::INFINITY)
                    .desired_rows(28),
            );
        });
}

fn render_cfg_tab(ui: &mut egui::Ui, state: &mut GuiState) {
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
    if let Some((cfg, target)) = cfg_opt {
        let edges: usize = cfg.blocks.values().map(|block| block.edges.len()).sum();
        let source = source_key(state);
        log_once(
            state,
            "cfg",
            format!("{source}|{target:x}|{}|{edges}", cfg.blocks.len()),
            format!(
                "CFG at 0x{target:x}: {} blocks, {edges} edges built in {:.3} ms",
                cfg.blocks.len(),
                started.elapsed().as_secs_f64() * 1000.0
            ),
        );
        let image_base = {
            let mcp = mcp_arc(state);
            let guard = lock_mcp(&mcp);
            guard.pe.as_ref().map(|pe| pe.info.image_base)
        };
        let show_rva = state.settings.interface.show_rva_in_graph;
        draw_cfg_canvas(
            ui,
            &cfg,
            &mut state.graph_pan,
            &mut state.graph_zoom,
            &mut state.cursor_addr,
            &mut state.cfg_node_pos,
            image_base,
            show_rva,
        );
    }
}

fn render_callgraph_tab(ui: &mut egui::Ui, state: &mut GuiState) {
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
    if let Some((cg, entry)) = cg_opt {
        let source = source_key(state);
        log_once(
            state,
            "callgraph",
            format!("{source}|{entry:x}|{}", cg.nodes.len()),
            format!(
                "call graph at 0x{entry:x}: {} nodes built in {:.3} ms",
                cg.nodes.len(),
                started.elapsed().as_secs_f64() * 1000.0
            ),
        );
        let image_base = {
            let mcp = mcp_arc(state);
            let guard = lock_mcp(&mcp);
            guard.pe.as_ref().map(|pe| pe.info.image_base)
        };
        let show_rva = state.settings.interface.show_rva_in_graph;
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
        );
    }
}

fn render_refs_tab(ui: &mut egui::Ui, state: &mut GuiState) {
    let started = std::time::Instant::now();
    let (xrefs, texts, ref_target): (Vec<Xref>, BTreeMap<Address, String>, Address) =
        active_source(state)
            .and_then(|(src, arch, default_addr)| {
                let target = if state.cursor_addr != 0 {
                    state.cursor_addr
                } else {
                    default_addr
                };
                disassemble_from(src.as_ref(), arch, target, 4096, 400)
                    .ok()
                    .map(|insns| {
                        let texts: BTreeMap<Address, String> = insns
                            .iter()
                            .map(|i| (i.address, i.text.clone()))
                            .collect();
                        (collect_xrefs(&insns), texts, target)
                    })
            })
            .unwrap_or_default();
    let source = source_key(state);
    log_once(
        state,
        "refs",
        format!("{source}|{ref_target:x}|{}", xrefs.len()),
        format!(
            "{} references collected at 0x{ref_target:x} in {:.3} ms",
            xrefs.len(),
            started.elapsed().as_secs_f64() * 1000.0
        ),
    );

    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new(format!("{} references", xrefs.len()))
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
            let text = texts
                .get(&x.from)
                .map(|t| t.to_ascii_lowercase())
                .unwrap_or_default();
            kind.contains(&needle)
                || format!("{:x}", x.from).contains(&needle)
                || format!("{:x}", x.to).contains(&needle)
                || text.contains(&needle)
        })
        .take(500)
        .collect();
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
                        }
                        if ui
                            .link(egui::RichText::new(format!("0x{:x}", x.to)).monospace())
                            .clicked()
                        {
                            navigate_to(state, x.to);
                            state.center_tab = CenterTab::Disassembly;
                        }
                        let text = texts.get(&x.from).cloned().unwrap_or_default();
                        ui.label(egui::RichText::new(text).monospace());
                        ui.end_row();
                    }
                });
        });
}

fn render_seh_tab(ui: &mut egui::Ui, state: &mut GuiState) {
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
        ui.label(egui::RichText::new("SEH Chain").strong().color(theme::ORANGE));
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
                                .color(theme::ORANGE),
                        );
                        ui.label(
                            egui::RichText::new(format!("0x{slot:016x}"))
                                .monospace()
                                .color(theme::MUTED),
                        );
                        if ui
                            .link(
                                egui::RichText::new(format!("0x{handler:016x}"))
                                    .monospace()
                                    .color(theme::CYAN),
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

fn render_symbols_tab(ui: &mut egui::Ui, state: &mut GuiState) {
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
                                .color(theme::YELLOW),
                        );
                        ui.label(egui::RichText::new(symbol).monospace().strong());
                        if ui
                            .link(
                                egui::RichText::new(format!("0x{addr:016x}"))
                                    .monospace()
                                    .color(theme::CYAN),
                            )
                            .clicked()
                        {
                            navigate_to(state, *addr);
                            state.center_tab = CenterTab::Disassembly;
                        }
                        let kind_color = match *kind {
                            "export" => theme::ORANGE,
                            "import" => theme::PURPLE,
                            "pdb" => theme::GREEN,
                            "type" => theme::CYAN,
                            _ => theme::BLUE,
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

fn render_script_tab(ui: &mut egui::Ui, state: &mut GuiState) {
    let mut run = false;
    ui.horizontal_wrapped(|ui| {
        ui.label(egui::RichText::new("Script").strong().color(theme::ORANGE));
        if ui.button("Run Script").clicked() {
            run = true;
        }
        if ui.button("Clear Output").clicked() {
            state.console_log.clear();
        }
        ui.label(
            egui::RichText::new(
                "one command per line: c, si, so, sout, regs, bt, stack, bp 0xADDR, bl, bc, refresh, e dbg.trace=true",
            )
            .weak()
            .small(),
        );
    });
    egui::ScrollArea::vertical()
        .id_salt("script_editor")
        .max_height(300.0)
        .show(ui, |ui| {
            ui.add(
                egui::TextEdit::multiline(&mut state.script_text)
                    .code_editor()
                    .desired_width(f32::INFINITY)
                    .desired_rows(16),
            );
        });
    if run {
        let lines: Vec<String> = state
            .script_text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with("//") && !l.starts_with('#'))
            .map(str::to_string)
            .collect();
        for line in lines {
            execute_console_cmd(state, &line);
        }
    }
    ui.separator();
    ui.label(egui::RichText::new("OUTPUT").weak().small());
    egui::ScrollArea::vertical()
        .id_salt("script_output")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for line in &state.console_log {
                ui.label(
                    egui::RichText::new(line)
                        .monospace()
                        .size(12.0),
                );
            }
        });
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

enum PluginUiEvent {
    RunScript(String),
    ToggleDisabled(usize, bool),
    Edit(usize),
    CloseEditor,
    SaveEditor,
    Reload,
    NewPlugin,
    AddFavorite(usize, String),
}

fn apply_plugin_event(state: &mut GuiState, event: PluginUiEvent) {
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

fn render_plugins_tab(ui: &mut egui::Ui, state: &mut GuiState) {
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

fn run_plugin_line(state: &mut GuiState, line: &str) {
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

fn undecorate_symbol(name: &str, enabled: bool) -> String {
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

fn truncate_module_name(name: &str, max: i32) -> String {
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

fn module_label(modules: &[rdbg_core::ModuleInfo], addr: Address) -> String {
    modules
        .iter()
        .find(|m| addr >= m.base && addr < m.base + m.size)
        .map(|m| format!("{}+0x{:x}", m.name, addr - m.base))
        .unwrap_or_default()
}

fn source_key(state: &GuiState) -> String {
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

fn populate_search_all(state: &mut GuiState, mode: SearchMode) {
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

fn render_searchers_tab(ui: &mut egui::Ui, state: &mut GuiState) {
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

fn run_gui_search(state: &mut GuiState) {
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

fn hex_view_region(source: &dyn MemorySource, addr: Address) -> (Address, u64) {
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

fn render_hex_tab(ui: &mut egui::Ui, state: &mut GuiState) {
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
                                                .color(theme::ORANGE),
                                        )
                                        .sense(egui::Sense::click()),
                                    );
                                    if addr_resp.clicked() {
                                        nav = Some(row_addr);
                                    }
                                    ui.label(
                                        egui::RichText::new(format!("{hex:<48}"))
                                            .monospace()
                                            .color(theme::TEXT),
                                    );
                                    ui.label(
                                        egui::RichText::new(format!("|{ascii:<16}|"))
                                            .monospace()
                                            .color(theme::MUTED),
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

fn render_strings_tab(ui: &mut egui::Ui, state: &mut GuiState) {
    let started = std::time::Instant::now();
    let source = source_key(state);
    let strings = {
        let mcp = mcp_arc(state);
        let guard = lock_mcp(&mcp);
        guard
            .pe
            .as_ref()
            .map(|pe| extract_strings(pe, 5))
            .unwrap_or_default()
    };
    let elapsed = started.elapsed().as_secs_f64() * 1000.0;
    log_once(
        state,
        "strings",
        format!("{source}|{}", strings.len()),
        format!("{} strings extracted in {:.3} ms", strings.len(), elapsed),
    );
    egui::ScrollArea::both()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for s in strings.iter().take(400) {
                ui.label(
                    egui::RichText::new(format!("0x{:08x}: {}", s.offset, s.value)).monospace(),
                );
            }
        });
}

fn render_imports_tab(ui: &mut egui::Ui, state: &mut GuiState) {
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

fn render_exports_tab(ui: &mut egui::Ui, state: &mut GuiState) {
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

fn render_sections_tab(ui: &mut egui::Ui, state: &mut GuiState) {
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

fn render_file_info_tab(ui: &mut egui::Ui, state: &mut GuiState) {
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

fn render_iocs_tab(ui: &mut egui::Ui, state: &mut GuiState) {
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

fn render_security_tab(ui: &mut egui::Ui, state: &mut GuiState) {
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

fn parse_search_mode(token: &str) -> SearchMode {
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

fn execute_console_static(state: &mut GuiState, head: &str, rest: &str, parts: &[&str]) -> bool {
    match head {
        "clear" | "cls" => {
            state.console_log.clear();
        }
        "goto" => match parse_hex(rest) {
            Some(addr) => {
                navigate_to(state, addr);
                state.center_tab = CenterTab::Disassembly;
                push_log(state, format!("goto 0x{addr:x}"));
            }
            None => push_log(state, "usage: goto 0xADDR".into()),
        },
        "tab" => match favorites::center_tab_from_key(rest) {
            Some(tab) => {
                state.center_tab = tab;
                push_log(state, format!("tab -> {rest}"));
            }
            None => push_log(state, format!("unknown tab: {rest}")),
        },
        "bottom" => match favorites::bottom_tab_from_key(rest) {
            Some(tab) => {
                state.bottom_tab = tab;
                push_log(state, format!("bottom -> {rest}"));
            }
            None => push_log(state, format!("unknown panel: {rest}")),
        },
        "disasm" => {
            let started = std::time::Instant::now();
            let Some((src, arch, default_addr)) = active_source(state) else {
                push_log(state, "no PE or session loaded".into());
                return true;
            };
            let addr = translate_address(
                state,
                parts
                    .get(1)
                    .and_then(|s| parse_hex(s))
                    .unwrap_or(if state.cursor_addr != 0 {
                        state.cursor_addr
                    } else {
                        default_addr
                    }),
            );
            let count = parts
                .get(2)
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(32)
                .clamp(1, 200);
            match disassemble_from(src.as_ref(), arch, addr, count * 15, count) {
                Ok(insns) => {
                    for insn in &insns {
                        push_log(state, format!("0x{:016x}: {}", insn.address, insn.text));
                    }
                    push_log(
                        state,
                        format!(
                            "{} instructions disassembled at 0x{addr:x} in {:.3} ms",
                            insns.len(),
                            started.elapsed().as_secs_f64() * 1000.0
                        ),
                    );
                }
                Err(e) => push_log(state, format!("disasm at 0x{addr:x} failed: {e}")),
            }
        }
        "functions" => {
            if !state.functions_loaded {
                discover_functions(state);
            }
            let lines: Vec<String> = state
                .functions
                .iter()
                .take(200)
                .map(|f| {
                    format!(
                        "0x{:016x} {:<40} {:<8} size=0x{:x}",
                        f.address, f.name, f.kind, f.size
                    )
                })
                .collect();
            if lines.is_empty() {
                push_log(state, "(no functions discovered)".into());
            }
            for line in lines {
                push_log(state, line);
            }
            push_log(state, format!("{} functions listed", state.functions.len()));
        }
        "decompile" => {
            let started = std::time::Instant::now();
            let Some((src, arch, default_addr)) = active_source(state) else {
                push_log(state, "no PE or session loaded".into());
                return true;
            };
            let addr = translate_address(
                state,
                parts
                    .get(1)
                    .and_then(|s| parse_hex(s))
                    .unwrap_or(if state.cursor_addr != 0 {
                        state.cursor_addr
                    } else {
                        default_addr
                    }),
            );
            match decompile_to_text(state, src.as_ref(), arch, addr) {
                Ok(code) => {
                    for line in code.lines().take(120) {
                        push_log(state, line.to_string());
                    }
                    state.decompiled_text = code.clone();
                    state.center_tab = CenterTab::Decompiler;
                    push_log(
                        state,
                        format!(
                            "decompiled 0x{addr:x} ({} chars) in {:.3} ms",
                            code.len(),
                            started.elapsed().as_secs_f64() * 1000.0
                        ),
                    );
                }
                Err(e) => push_log(state, format!("decompile 0x{addr:x} failed: {e}")),
            }
        }
        "cfg" => {
            let started = std::time::Instant::now();
            let Some((src, arch, default_addr)) = active_source(state) else {
                push_log(state, "no PE or session loaded".into());
                return true;
            };
            let addr = translate_address(
                state,
                parts
                    .get(1)
                    .and_then(|s| parse_hex(s))
                    .unwrap_or(if state.cursor_addr != 0 {
                        state.cursor_addr
                    } else {
                        default_addr
                    }),
            );
            match build_cfg(src.as_ref(), arch, addr, 2048) {
                Ok(cfg) => {
                    let edges: usize = cfg.blocks.values().map(|b| b.edges.len()).sum();
                    state.cursor_addr = addr;
                    state.center_tab = CenterTab::Cfg;
                    push_log(
                        state,
                        format!(
                            "CFG at 0x{addr:x}: {} blocks, {edges} edges in {:.3} ms",
                            cfg.blocks.len(),
                            started.elapsed().as_secs_f64() * 1000.0
                        ),
                    );
                }
                Err(e) => push_log(state, format!("CFG at 0x{addr:x} failed: {e}")),
            }
        }
        "refs" => {
            let started = std::time::Instant::now();
            let Some((src, arch, default_addr)) = active_source(state) else {
                push_log(state, "no PE or session loaded".into());
                return true;
            };
            let addr = translate_address(
                state,
                parts
                    .get(1)
                    .and_then(|s| parse_hex(s))
                    .unwrap_or(if state.cursor_addr != 0 {
                        state.cursor_addr
                    } else {
                        default_addr
                    }),
            );
            match disassemble_from(src.as_ref(), arch, addr, 4096, 400)
                .map(|insns| collect_xrefs(&insns))
            {
                Ok(xrefs) => {
                    for x in xrefs.iter().take(200) {
                        push_log(
                            state,
                            format!("{:?} 0x{:x} -> 0x{:x}", x.kind, x.from, x.to),
                        );
                    }
                    push_log(
                        state,
                        format!(
                            "{} references collected at 0x{addr:x} in {:.3} ms",
                            xrefs.len(),
                            started.elapsed().as_secs_f64() * 1000.0
                        ),
                    );
                }
                Err(e) => push_log(state, format!("refs at 0x{addr:x} failed: {e}")),
            }
        }
        "search" => {
            let (mode_token, query) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
            state.search_mode = parse_search_mode(mode_token);
            state.search_query = query.trim().trim_matches('"').to_string();
            state.search_items.clear();
            state.search_loaded_mode = None;
            run_gui_search(state);
            state.center_tab = CenterTab::Searchers;
        }
        "hex" => {
            let started = std::time::Instant::now();
            let Some((src, _, default_addr)) = active_source(state) else {
                push_log(state, "no PE or session loaded".into());
                return true;
            };
            let addr = translate_address(
                state,
                parts
                    .get(1)
                    .and_then(|s| parse_hex(s))
                    .unwrap_or(if state.cursor_addr != 0 {
                        state.cursor_addr
                    } else {
                        default_addr
                    }),
            );
            let len = parts
                .get(2)
                .and_then(|s| s.parse::<usize>().ok().or_else(|| parse_hex(s).map(|v| v as usize)))
                .unwrap_or(0x100)
                .clamp(16, 4096);
            match src.read_exact(addr, len) {
                Ok(bytes) => {
                    for (row, chunk) in bytes.chunks(16).enumerate() {
                        let row_addr = addr + (row * 16) as u64;
                        let hex: String = chunk.iter().map(|b| format!("{b:02x} ")).collect();
                        let ascii: String = chunk
                            .iter()
                            .map(|&b| if (0x20..=0x7E).contains(&b) { b as char } else { '.' })
                            .collect();
                        push_log(
                            state,
                            format!("0x{row_addr:016x}  {hex:<48} |{ascii}|"),
                        );
                    }
                    push_log(
                        state,
                        format!(
                            "{} bytes read at 0x{addr:x} in {:.3} ms",
                            bytes.len(),
                            started.elapsed().as_secs_f64() * 1000.0
                        ),
                    );
                }
                Err(e) => push_log(state, format!("hex read at 0x{addr:x} failed: {e}")),
            }
        }
        "write" => match decode_hex_bytes(rest) {
            Some(bytes) => {
                let addr = translate_address(state, state.cursor_addr);
                let result = {
                    let mcp = mcp_arc(state);
                    let mut guard = lock_mcp(&mcp);
                    guard
                        .session
                        .as_mut()
                        .map(|sess| sess.write_memory_patch(addr, &bytes))
                };
                match result {
                    Some(Ok(n)) => push_log(state, format!("wrote {n} bytes at 0x{addr:x}")),
                    Some(Err(e)) => push_log(state, format!("write failed: {e}")),
                    None => push_log(state, "(no active debug session)".into()),
                }
            }
            None => push_log(state, "usage: write <hex bytes>".into()),
        },
        "guards" => {
            let mcp = mcp_arc(state);
            let mut guard = lock_mcp(&mcp);
            let outcome = guard.session.as_ref().map(|sess| {
                let (report, guards) =
                    apply_anti_bsod_guards(sess.process_handle(), sess.pid, &sess.modules);
                (format_guard_report_lines(&report), guards)
            });
            match outcome {
                Some((lines, guards)) => {
                    guard.applied_guards.extend(guards);
                    for line in lines {
                        push_log(state, line);
                    }
                }
                None => push_log(state, "(no active debug session)".into()),
            }
        }
        "guards-revert" | "revert-guards" => {
            let mcp = mcp_arc(state);
            let mut guard = lock_mcp(&mcp);
            let guards = std::mem::take(&mut guard.applied_guards);
            let outcome = guard.session.as_ref().map(|sess| {
                revert_anti_bsod_guards(sess.process_handle(), &guards)
            });
            match outcome {
                Some(Ok(n)) => {
                    push_log(state, format!("{n} anti-BSOD guards reverted"));
                }
                Some(Err(e)) => {
                    guard.applied_guards = guards;
                    push_log(state, format!("revert guards failed: {e}"));
                }
                None => {
                    guard.applied_guards = guards;
                    push_log(state, "(no active debug session)".into());
                }
            }
        }
        "patch" => {
            match parse_patch_action(parts.get(1).copied()) {
                Some(PatchAction::List) => {
                    let mcp = mcp_arc(state);
                    let guard = lock_mcp(&mcp);
                    let Some(sess) = guard.session.as_ref() else {
                        push_log(state, "(no active debug session)".into());
                        return true;
                    };
                    let lines: Vec<String> = sess
                        .live_patches
                        .iter()
                        .enumerate()
                        .map(|(i, (addr, orig, patched, module, rva))| {
                            format!(
                                "#{} 0x{:x} {}+0x{:x} len={} {} -> {}",
                                i,
                                addr,
                                module,
                                rva,
                                patched.len(),
                                orig.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                                patched.iter().map(|b| format!("{b:02x}")).collect::<String>()
                            )
                        })
                        .collect();
                    if lines.is_empty() {
                        push_log(state, "(no live patches)".into());
                    }
                    for line in lines {
                        push_log(state, line);
                    }
                }
                Some(PatchAction::Import) => {
                    let path = parts[2..].join(" ");
                    if path.is_empty() {
                        push_log(state, "usage: patch import <file.1337>".into());
                        return true;
                    }
                    let started = std::time::Instant::now();
                    let text = match fs::read_to_string(&path) {
                        Ok(t) => t,
                        Err(e) => {
                            push_log(state, format!("patch import failed: {e}"));
                            return true;
                        }
                    };
                    let records = match parse_1337(&text) {
                        Ok(r) => r,
                        Err(e) => {
                            push_log(state, format!("patch import failed: {e}"));
                            return true;
                        }
                    };
                    let mcp = mcp_arc(state);
                    let mut guard = lock_mcp(&mcp);
                    match guard.session.as_mut() {
                        Some(sess) => match sess.import_1337(&records) {
                            Ok(n) => push_log(
                                state,
                                format!(
                                    "imported {n} byte patches from {path} in {:.3} ms",
                                    started.elapsed().as_secs_f64() * 1000.0
                                ),
                            ),
                            Err(e) => push_log(state, format!("patch import failed: {e}")),
                        },
                        None => push_log(state, "(no active debug session)".into()),
                    }
                }
                Some(PatchAction::Export) => {
                    let path = parts[2..].join(" ");
                    if path.is_empty() {
                        push_log(state, "usage: patch export <file.1337>".into());
                        return true;
                    }
                    let mcp = mcp_arc(state);
                    let guard = lock_mcp(&mcp);
                    let Some(sess) = guard.session.as_ref() else {
                        push_log(state, "(no active debug session)".into());
                        return true;
                    };
                    let records = sess.export_1337();
                    let count = records.len();
                    let text = export_1337(&records);
                    match fs::write(&path, text) {
                        Ok(()) => push_log(state, format!("exported {count} patch records -> {path}")),
                        Err(e) => push_log(state, format!("patch export failed: {e}")),
                    }
                }
                Some(PatchAction::Revert) => {
                    let index = parts.get(2).and_then(|s| s.parse::<usize>().ok());
                    let mcp = mcp_arc(state);
                    let mut guard = lock_mcp(&mcp);
                    match guard.session.as_mut() {
                        Some(sess) => match index {
                            Some(i) => match sess.revert_patch(i) {
                                Ok((addr, len)) => push_log(
                                    state,
                                    format!("reverted patch #{i}: {len} bytes at 0x{addr:x}"),
                                ),
                                Err(e) => push_log(state, format!("patch revert failed: {e}")),
                            },
                            None => match sess.revert_all_patches() {
                                Ok(len) => push_log(
                                    state,
                                    format!("reverted all live patches ({len} bytes)"),
                                ),
                                Err(e) => push_log(state, format!("patch revert failed: {e}")),
                            },
                        },
                        None => push_log(state, "(no active debug session)".into()),
                    }
                }
                None => push_log(
                    state,
                    "usage: patch [list|import <file.1337>|export <file.1337>|revert [index]]".into(),
                ),
            }
        },
        "info" => {
            let lines = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                match &guard.pe {
                    Some(pe) => {
                        let i = &pe.info;
                        let mut lines = vec![
                            format!(
                                "Arch: {:?} | ImageBase: 0x{:x} | EP RVA: 0x{:x}",
                                i.arch, i.image_base, i.entry_point_rva
                            ),
                            format!("Characteristics: {:?}", i.characteristics_flags),
                            format!("DLL Characteristics: {:?}", i.dll_characteristics_flags),
                        ];
                        if let Some(pdb) = &i.pdb_path {
                            lines.push(format!("PDB: {pdb}"));
                        }
                        lines
                    }
                    None => vec!["no PE loaded".to_string()],
                }
            };
            for line in lines {
                push_log(state, line);
            }
        }
        "sections" => {
            let lines = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                match &guard.pe {
                    Some(pe) => pe
                        .sections
                        .iter()
                        .map(|s| {
                            format!(
                                "{:<8} va=0x{:x} vsize=0x{:x} raw=0x{:x} entropy={:.2} {}{}{}",
                                s.name,
                                pe.info.image_base + s.virtual_address as u64,
                                s.virtual_size,
                                s.raw_size,
                                s.entropy,
                                if s.protection.read { 'R' } else { '-' },
                                if s.protection.write { 'W' } else { '-' },
                                if s.protection.execute { 'X' } else { '-' }
                            )
                        })
                        .collect(),
                    None => vec!["no PE loaded".to_string()],
                }
            };
            for line in lines {
                push_log(state, line);
            }
        }
        "imports" => {
            let lines = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                let mut lines = Vec::new();
                if let Some(pe) = &guard.pe {
                    for m in &pe.imports {
                        for f in &m.functions {
                            lines.push(format!(
                                "{}!{} iat=0x{:x}",
                                m.dll_name,
                                f.name.as_deref().unwrap_or("<ordinal>"),
                                pe.info.image_base + f.iat_rva as u64
                            ));
                        }
                    }
                    if lines.is_empty() {
                        lines.push("(no imports)".to_string());
                    }
                } else {
                    lines.push("no PE loaded".to_string());
                }
                lines
            };
            for line in lines {
                push_log(state, line);
            }
        }
        "exports" => {
            let lines = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                match &guard.pe {
                    Some(pe) => pe
                        .exports
                        .iter()
                        .map(|e| {
                            format!(
                                "#{} rva=0x{:x} {}",
                                e.ordinal,
                                e.rva,
                                e.name.as_deref().unwrap_or("<ordinal>")
                            )
                        })
                        .collect(),
                    None => vec!["no PE loaded".to_string()],
                }
            };
            if lines.is_empty() {
                push_log(state, "(no exports)".into());
            }
            for line in lines {
                push_log(state, line);
            }
        }
        "strings" => {
            let lines = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                guard
                    .pe
                    .as_ref()
                    .map(|pe| {
                        extract_strings(pe, 5)
                            .into_iter()
                            .take(200)
                            .map(|s| format!("0x{:08x}: {}", s.offset, s.value))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_else(|| vec!["no PE loaded".to_string()])
            };
            if lines.is_empty() {
                push_log(state, "(no strings)".into());
            }
            for line in lines {
                push_log(state, line);
            }
        }
        "iocs" => {
            let lines = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                if let Some(pe) = &guard.pe {
                    extract_iocs(&extract_strings(pe, 4))
                        .into_iter()
                        .map(|ioc| format!("[{:?}] {}", ioc.kind, ioc.value))
                        .collect::<Vec<_>>()
                } else if let Some(sess) = &guard.session {
                    let mem = sess.memory();
                    scan_live_iocs(&mem, &sess.regions, 262_144)
                        .into_iter()
                        .map(|ioc| format!("[{:?}] {}", ioc.kind, ioc.value))
                        .collect()
                } else {
                    vec!["no PE or session loaded".to_string()]
                }
            };
            if lines.is_empty() {
                push_log(state, "(no IOCs found)".into());
            }
            for line in lines {
                push_log(state, line);
            }
        }
        "symbols" => {
            let lines = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                let mut lines = Vec::new();
                if let Some(pe) = &guard.pe {
                    let base = pe.info.image_base;
                    for e in &pe.exports {
                        lines.push(format!(
                            "export 0x{:x} {}",
                            base + e.rva as u64,
                            e.name.as_deref().unwrap_or("<ordinal>")
                        ));
                    }
                    for imp in &pe.imports {
                        for f in &imp.functions {
                            lines.push(format!(
                                "import 0x{:x} {}!{}",
                                base + f.iat_rva as u64,
                                imp.dll_name,
                                f.name.as_deref().unwrap_or("<ordinal>")
                            ));
                        }
                    }
                }
                if let Some(sess) = &guard.session {
                    for m in &sess.modules {
                        lines.push(format!(
                            "module 0x{:x} {} entry=0x{:x}",
                            m.base, m.name, m.entry_point
                        ));
                    }
                }
                if lines.is_empty() {
                    lines.push("no symbols available".to_string());
                }
                lines
            };
            for line in lines.into_iter().take(400) {
                push_log(state, line);
            }
        }
        "maps" => {
            let lines = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                match &guard.session {
                    Some(sess) => sess
                        .regions
                        .iter()
                        .map(|r| {
                            format!(
                                "0x{:016x} size=0x{:x} {}{}{} priv={}",
                                r.base,
                                r.size,
                                if r.protection.read { 'R' } else { '-' },
                                if r.protection.write { 'W' } else { '-' },
                                if r.protection.execute { 'X' } else { '-' },
                                r.is_private
                            )
                        })
                        .collect(),
                    None => vec!["(no active debug session)".to_string()],
                }
            };
            for line in lines {
                push_log(state, line);
            }
        }
        "modules" => {
            let lines = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                match &guard.session {
                    Some(sess) => sess
                        .modules
                        .iter()
                        .map(|m| {
                            format!(
                                "0x{:x}..0x{:x} {:<24} {}",
                                m.base,
                                m.base + m.size,
                                m.name,
                                m.path
                            )
                        })
                        .collect(),
                    None => vec!["(no active debug session)".to_string()],
                }
            };
            for line in lines {
                push_log(state, line);
            }
        }
        "threads" => {
            let lines = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                match &guard.session {
                    Some(sess) => sess
                        .threads
                        .iter()
                        .map(|t| {
                            format!(
                                "tid={} current={} ip=0x{:x} start=0x{:x} teb=0x{:x} suspended={}",
                                t.tid,
                                t.tid == sess.active_tid,
                                t.instruction_pointer,
                                t.start_address,
                                t.teb_address,
                                t.suspended
                            )
                        })
                        .collect(),
                    None => vec!["(no active debug session)".to_string()],
                }
            };
            for line in lines {
                push_log(state, line);
            }
        }
        "seh" => {
            let started = std::time::Instant::now();
            let lines = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                match &guard.session {
                    Some(sess) => {
                        let rsp = sess.registers().map(|r| r.rsp).unwrap_or(0);
                        let mut found: BTreeMap<Address, (Address, String)> = BTreeMap::new();
                        if rsp != 0 {
                            if let Ok(stack) = sess.memory().read_exact(rsp, 0x1000) {
                                for (i, chunk) in stack.chunks_exact(8).enumerate() {
                                    let val = u64::from_le_bytes([
                                        chunk[0], chunk[1], chunk[2], chunk[3], chunk[4],
                                        chunk[5], chunk[6], chunk[7],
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
                                        r.protection.execute
                                            && val >= r.base
                                            && val < r.base + r.size
                                    }) {
                                        found.entry(val).or_insert((
                                            rsp + (i * 8) as u64,
                                            String::from("<exec region>"),
                                        ));
                                    }
                                }
                            }
                        }
                        found
                            .into_iter()
                            .map(|(handler, (slot, module))| {
                                format!("slot=0x{slot:x} handler=0x{handler:x} {module}")
                            })
                            .collect::<Vec<_>>()
                    }
                    None => vec!["(no active debug session)".to_string()],
                }
            };
            for line in lines {
                push_log(state, line);
            }
            push_log(
                state,
                format!("SEH scan completed in {:.3} ms", started.elapsed().as_secs_f64() * 1000.0),
            );
        }
        "watch" => {
            let mcp = mcp_arc(state);
            let mut guard = lock_mcp(&mcp);
            let Some(sess) = guard.session.as_mut() else {
                push_log(state, "(no active debug session)".into());
                return true;
            };
            let action = parts.get(1).copied().unwrap_or("list");
            match action {
                "add" => {
                    let expr = parts[2..].join(" ");
                    if expr.is_empty() {
                        push_log(state, "usage: watch add <expr>".into());
                    } else {
                        sess.watches.push(expr.clone());
                        push_log(state, format!("watch added: {expr}"));
                    }
                }
                "remove" => match parts.get(2).and_then(|s| s.parse::<usize>().ok()) {
                    Some(i) if i < sess.watches.len() => {
                        let removed = sess.watches.remove(i);
                        push_log(state, format!("watch removed: {removed}"));
                    }
                    _ => push_log(state, "usage: watch remove <index>".into()),
                },
                "clear" => {
                    sess.watches.clear();
                    push_log(state, "watches cleared".into());
                }
                _ => {
                    let lines: Vec<String> = sess
                        .evaluate_watches()
                        .into_iter()
                        .map(|w| match w.value {
                            Ok(v) => format!("{} = 0x{v:x}", w.expression),
                            Err(e) => format!("{} = error: {e}", w.expression),
                        })
                        .collect();
                    if lines.is_empty() {
                        push_log(state, "(no watches)".into());
                    }
                    for line in lines {
                        push_log(state, line);
                    }
                }
            }
        }
        "coverage" => {
            let mcp = mcp_arc(state);
            let mut guard = lock_mcp(&mcp);
            let Some(sess) = guard.session.as_mut() else {
                push_log(state, "(no active debug session)".into());
                return true;
            };
            match parse_coverage_action(parts.get(1).copied()) {
                Some(CoverageAction::Start) => {
                    sess.coverage.recording = true;
                    push_log(state, "coverage recording started".into());
                }
                Some(CoverageAction::Stop) => {
                    sess.coverage.recording = false;
                    push_log(state, "coverage recording stopped".into());
                }
                Some(CoverageAction::Clear) => {
                    sess.coverage.clear();
                    push_log(state, "coverage cleared".into());
                }
                Some(CoverageAction::List) => {
                    for (addr, count) in sess.coverage.hits() {
                        push_log(state, format!("0x{addr:x}: {count} hits"));
                    }
                    push_log(state, format!("{} coverage addresses", sess.coverage.hits().len()));
                }
                None => push_log(state, "usage: coverage [start|stop|clear|list]".into()),
            }
        }
        "trace" => {
            let mcp = mcp_arc(state);
            let mut guard = lock_mcp(&mcp);
            let Some(sess) = guard.session.as_mut() else {
                push_log(state, "(no active debug session)".into());
                return true;
            };
            match parse_trace_action(parts.get(1).copied()) {
                Some(TraceAction::Enable) => {
                    sess.trace.enabled = true;
                    push_log(state, "trace enabled".into());
                }
                Some(TraceAction::Disable) => {
                    sess.trace.enabled = false;
                    push_log(state, "trace disabled".into());
                }
                Some(TraceAction::Clear) => {
                    sess.trace.clear();
                    push_log(state, "trace cleared".into());
                }
                Some(TraceAction::List) => {
                    for e in sess.trace.entries() {
                        push_log(
                            state,
                            format!("[{}] 0x{:x} {}", e.index, e.address, e.instruction),
                        );
                    }
                    push_log(
                        state,
                        format!("{} trace entries", sess.trace.entries().len()),
                    );
                }
                None => push_log(state, "usage: trace [on|off|clear|list]".into()),
            }
        }
        "help" => {
            let lines: &[&str] = if state.mode == GuiMode::Static {
                &[
                    "clear | cls | goto <addr> | tab <name> | bottom <panel>",
                    "disasm [addr] [count] | functions | decompile [addr] | cfg [addr] | refs [addr]",
                    "search <ascii|wide|hex|asm|rop|value|coderefs|magic> <query>",
                    "hex [addr] [len]",
                    "info | sections | imports | exports | strings | iocs | symbols",
                ]
            } else {
                &[
                    "clear | cls | goto <addr> | tab <name> | bottom <panel>",
                    "disasm [addr] [count] | functions | decompile [addr] | cfg [addr] | refs [addr]",
                    "search <ascii|wide|hex|asm|rop|value|coderefs|magic> <query>",
                    "hex [addr] [len] | write <hexbytes>",
                    "info | sections | imports | exports | strings | iocs | symbols",
                    "seh | maps | modules | threads",
                    "watch [list|add <expr>|remove <i>|clear] | coverage [start|stop|clear] | trace [on|off|clear]",
                    "patch [list|import <file>|export <file>|revert [index]] | guards | guards-revert",
                    "c/si/so/sout/stepback/untilret/untilsyscall/runtouser/runtocursor <addr>",
                    "regs | bt | stack | bp <addr> | bph <addr> [slot] [size] | bpm <addr> [size] | bl",
                    "bc [id|addr] | bd <id|addr> | be <id|addr> | refresh | restart | detach | stop",
                    "e dbg.trace=true|false",
                ]
            };
            for line in lines {
                push_log(state, line.to_string());
            }
        }
        _ => return false,
    }
    true
}

fn is_runtime_console_cmd(head: &str) -> bool {
    matches!(
        head,
        "c" | "continue"
            | "si"
            | "so"
            | "sout"
            | "stepback"
            | "sb"
            | "untilret"
            | "until_return"
            | "untilsyscall"
            | "until_syscall"
            | "runtouser"
            | "run_to_user_code"
            | "runtocursor"
            | "run_to_cursor"
            | "restart"
            | "regs"
            | "bt"
            | "stack"
            | "bp"
            | "bph"
            | "bpm"
            | "bl"
            | "bpc"
            | "bc"
            | "bd"
            | "be"
            | "e"
            | "refresh"
            | "detach"
            | "stop"
            | "attach"
            | "write"
            | "maps"
            | "modules"
            | "threads"
            | "seh"
            | "watch"
            | "coverage"
            | "cov"
            | "trace"
            | "patch"
            | "guards"
            | "guards-revert"
            | "revert-guards"
    )
}

fn execute_console_cmd(state: &mut GuiState, cmd: &str) {
    push_log(state, format!("> {cmd}"));
    let trimmed = cmd.trim();
    let (head, rest) = match trimmed.split_once(char::is_whitespace) {
        Some((h, t)) => (h, t.trim()),
        None => (trimmed, ""),
    };
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if state.mode == GuiMode::Static && is_runtime_console_cmd(head) {
        push_log(state, format!("{head}: runtime only"));
        return;
    }
    if execute_console_static(state, head, rest, &parts) {
        return;
    }
    let mcp = mcp_arc(state);
    let mut guard = lock_mcp(&mcp);
    let Some(sess) = guard.session.as_mut() else {
        let known = matches!(
            head,
            "c" | "continue"
                | "si"
                | "so"
                | "sout"
                | "stepback"
                | "sb"
                | "untilret"
                | "until_return"
                | "untilsyscall"
                | "until_syscall"
                | "runtouser"
                | "run_to_user_code"
                | "runtocursor"
                | "run_to_cursor"
                | "restart"
                | "regs"
                | "bt"
                | "stack"
                | "bp"
                | "bph"
                | "bpm"
                | "bl"
                | "bpc"
                | "bc"
                | "bd"
                | "be"
                | "e"
                | "refresh"
                | "detach"
                | "stop"
        );
        push_log(
            state,
            if known {
                "(no active debug session)".into()
            } else {
                "(unknown command; type help)".into()
            },
        );
        return;
    };
    let mut process_exited = false;
    match head {
        "c" | "continue" => {
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
            let mut final_result = None;
            loop {
                match sess.continue_poll(10) {
                    Ok(Some(reason)) => {
                        final_result = Some(Ok(reason));
                        break;
                    }
                    Ok(None) if std::time::Instant::now() >= deadline => {
                        push_log(state, "(running)".into());
                        break;
                    }
                    Ok(None) => {}
                    Err(e) => {
                        final_result = Some(Err(e));
                        break;
                    }
                }
            }
            if let Some(result) = final_result {
                process_exited = log_stop_result(state, result);
            }
        }
        "si" => {
            process_exited = log_stop_result(state, sess.step_into());
        }
        "so" => {
            process_exited = log_stop_result(state, sess.step_over());
        }
        "sout" => {
            process_exited = log_stop_result(state, sess.step_out());
        }
        "stepback" | "sb" => push_log(state, format!("{:?}", sess.step_back())),
        "untilret" | "until_return" => {
            process_exited = log_stop_result(state, sess.until_return());
        }
        "untilsyscall" | "until_syscall" => {
            process_exited = log_stop_result(state, sess.until_syscall());
        }
        "runtouser" | "run_to_user_code" => {
            process_exited = log_stop_result(state, sess.run_to_user_code());
        }
        "runtocursor" | "run_to_cursor" => match parts.get(1).and_then(|s| parse_hex(s)) {
            Some(addr) => {
                process_exited = log_stop_result(state, sess.run_to_cursor(addr));
            }
            None => push_log(state, "usage: runtocursor 0xADDR".into()),
        },
        "restart" => match sess.restart() {
            Ok(()) => push_log(state, "restarted".into()),
            Err(e) => push_log(state, format!("restart failed: {e}")),
        },
        "regs" => {
            if let Ok(r) = sess.registers() {
                push_log(
                    state,
                    format!(
                        "RIP=0x{:x} RSP=0x{:x} RAX=0x{:x} RFLAGS=0x{:x}",
                        r.rip, r.rsp, r.rax, r.rflags
                    ),
                );
            }
        }
        "bt" => {
            for f in sess.callstack(16).unwrap_or_default() {
                push_log(
                    state,
                    format!(
                        "#{}  0x{:x}  sp=0x{:x}  {}",
                        f.index, f.address, f.sp, f.symbol
                    ),
                );
            }
        }
        "stack" => {
            for (sp, val) in sess.read_stack(8).unwrap_or_default() {
                push_log(state, format!("0x{sp:x}: 0x{val:x}"));
            }
        }
        "bp" => match parts.get(1).and_then(|s| parse_hex(s)) {
            Some(addr) => {
                let process = sess.process_handle();
                match sess.breakpoints.add_software(process, addr) {
                    Ok(id) => push_log(state, format!("Breakpoint #{id} (software) set at 0x{addr:x}")),
                    Err(e) => push_log(state, format!("bp at 0x{addr:x} failed: {e}")),
                }
            }
            None => push_log(state, "usage: bp 0xADDR".into()),
        },
        "bph" => match parts.get(1).and_then(|s| parse_hex(s)) {
            Some(addr) => {
                let slot = parts
                    .get(2)
                    .and_then(|s| s.parse::<u8>().ok())
                    .unwrap_or(0);
                let size = parts
                    .get(3)
                    .and_then(|s| s.parse::<u8>().ok())
                    .unwrap_or(1);
                match sess.breakpoints.add_hardware(sess.active_tid, addr, slot, size) {
                    Ok(id) => push_log(
                        state,
                        format!("Breakpoint #{id} (hardware slot {slot} size {size}) set at 0x{addr:x}"),
                    ),
                    Err(e) => push_log(state, format!("bph at 0x{addr:x} failed: {e}")),
                }
            }
            None => push_log(state, "usage: bph 0xADDR [slot] [size]".into()),
        },
        "bpm" => match parts.get(1).and_then(|s| parse_hex(s)) {
            Some(addr) => {
                let size = parts
                    .get(2)
                    .and_then(|s| s.parse::<u64>().ok().or_else(|| parse_hex(s)))
                    .unwrap_or(0x1000);
                let process = sess.process_handle();
                match sess.breakpoints.add_memory(process, addr, size) {
                    Ok(id) => push_log(
                        state,
                        format!("Breakpoint #{id} (memory size 0x{size:x}) set at 0x{addr:x}"),
                    ),
                    Err(e) => push_log(state, format!("bpm at 0x{addr:x} failed: {e}")),
                }
            }
            None => push_log(state, "usage: bpm 0xADDR [size]".into()),
        },
        "bl" => {
            let lines: Vec<String> = sess
                .breakpoints
                .list()
                .into_iter()
                .map(|b| {
                    let cond = b
                        .condition
                        .as_deref()
                        .map(|c| format!("  if {c}"))
                        .unwrap_or_default();
                    format!(
                        "#{}  0x{:x}  {:?}  enabled={}  hits={}{}",
                        b.id, b.address, b.kind, b.enabled, b.hit_count, cond
                    )
                })
                .collect();
            if lines.is_empty() {
                push_log(state, "(no breakpoints)".into());
            }
            for line in lines {
                push_log(state, line);
            }
        }
        "bpc" => {
            if let Some(target) = parts.get(1) {
                let cond = if parts.len() > 2 {
                    Some(parts[2..].join(" "))
                } else {
                    None
                };
                match resolve_console_bp_ids(sess, Some(target)) {
                    Ok(ids) => {
                        for id in ids {
                            match sess.set_breakpoint_condition(id, cond.clone()) {
                                Ok(()) => push_log(
                                    state,
                                    format!("breakpoint #{id} condition updated"),
                                ),
                                Err(e) => push_log(state, format!("bpc #{id} failed: {e}")),
                            }
                        }
                    }
                    Err(e) => push_log(state, e),
                }
            } else {
                push_log(state, "usage: bpc <id|addr> [expr]".into());
            }
        }
        "bc" => {
            let ids: Vec<u32> = if parts.len() > 1 {
                match resolve_console_bp_ids(sess, Some(parts[1])) {
                    Ok(ids) => ids,
                    Err(e) => {
                        push_log(state, e);
                        Vec::new()
                    }
                }
            } else {
                sess.breakpoints.list().iter().map(|b| b.id).collect()
            };
            if ids.is_empty() && parts.len() <= 1 {
                push_log(state, "(no breakpoints)".into());
            }
            for id in ids {
                match sess.remove_breakpoint(id) {
                    Ok(()) => push_log(state, format!("breakpoint #{id} removed")),
                    Err(e) => push_log(state, format!("bc #{id} failed: {e}")),
                }
            }
        }
        "bd" | "be" => {
            let enable = head == "be";
            match resolve_console_bp_ids(sess, parts.get(1).copied()) {
                Ok(ids) => {
                    for id in ids {
                        match sess.set_breakpoint_enabled(id, enable) {
                            Ok(()) => push_log(
                                state,
                                format!("breakpoint #{id} {}", if enable { "enabled" } else { "disabled" }),
                            ),
                            Err(e) => push_log(state, format!("{head} #{id} failed: {e}")),
                        }
                    }
                }
                Err(e) => push_log(state, e),
            }
        }
        "e" if parts.get(1) == Some(&"dbg.trace=true") => {
            sess.trace.enabled = true;
            push_log(state, "(trace enabled)".into());
        }
        "e" if parts.get(1) == Some(&"dbg.trace=false") => {
            sess.trace.enabled = false;
            push_log(state, "(trace disabled)".into());
        }
        "refresh" => {
            let started = std::time::Instant::now();
            let _ = sess.refresh_state();
            push_log(
                state,
                format!("state refreshed in {:.3} ms", started.elapsed().as_secs_f64() * 1000.0),
            );
        }
        "detach" => {
            drop(guard);
            if let Some(sess) = take_session_from_state(state) {
                let _ = sess.detach();
            }
            reset_view_after_live_session(state);
            push_log(state, "detached".into());
            return;
        }
        "stop" => {
            drop(guard);
            if let Some(sess) = take_session_from_state(state) {
                let _ = sess.stop();
            }
            reset_view_after_live_session(state);
            push_log(state, "stopped".into());
            return;
        }
        _ => push_log(state, "(unknown command; type help)".into()),
    }
    if process_exited {
        drop(guard);
        if let Some(sess) = take_session_from_state(state) {
            drop(sess);
        }
        reset_view_after_live_session(state);
        push_log(state, "(process exited)".into());
    }
}

fn log_stop_result(state: &mut GuiState, result: rdbg_core::Result<rdbg_core::StopReason>) -> bool {
    let exited = matches!(&result, Ok(rdbg_core::StopReason::ProcessExit(_)));
    push_log(state, format!("{result:?}"));
    exited
}

fn take_session_from_state(state: &GuiState) -> Option<rdbg_win32::DebugSession> {
    mcp_arc(state).lock().unwrap_or_else(|p| p.into_inner()).session.take()
}

pub(crate) fn reset_view_after_live_session(state: &mut GuiState) {
    state.last_live_rip = 0;
    state.disasm_lines.clear();
    state.disasm_key.clear();
    let entry = {
        let mcp = mcp_arc(state);
        let guard = lock_mcp(&mcp);
        guard
            .pe
            .as_ref()
            .map(|pe| pe.info.image_base + pe.info.entry_point_rva as u64)
    };
    if let Some(entry) = entry {
        state.cursor_addr = entry;
        state.cursor_input = format!("0x{entry:x}");
        state.scroll_to_cursor = true;
    }
}

fn push_log(state: &mut GuiState, message: String) {
    state.console_log.push(message);
    if state.console_log.len() > 1000 {
        let excess = state.console_log.len() - 1000;
        state.console_log.drain(0..excess);
    }
}

fn log_once(state: &mut GuiState, key: &'static str, sig: String, message: String) {
    if state.log_sigs.get(key).map(|s| s == &sig).unwrap_or(false) {
        return;
    }
    state.log_sigs.insert(key, sig);
    push_log(state, message);
}

fn parse_hex(s: &str) -> Option<u64> {
    u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok()
}

fn resolve_console_bp_ids(
    sess: &rdbg_win32::DebugSession,
    token: Option<&str>,
) -> std::result::Result<Vec<u32>, String> {
    let Some(token) = token else {
        return Err("usage: <breakpoint id|address>".into());
    };
    sess.breakpoints
        .ids_from_token(token)
        .map_err(|e| e.to_string())
}

fn decode_hex_bytes(s: &str) -> Option<Vec<u8>> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.len() % 2 != 0 {
        return None;
    }
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).ok())
        .collect()
}

fn center_tab_key(tab: CenterTab) -> &'static str {
    match tab {
        CenterTab::Disassembly => "tab.disassembly",
        CenterTab::Functions => "tab.functions",
        CenterTab::Decompiler => "tab.decompiler",
        CenterTab::Cfg => "tab.cfg",
        CenterTab::CallGraph => "tab.callgraph",
        CenterTab::References => "tab.references",
        CenterTab::Seh => "tab.seh",
        CenterTab::Symbols => "tab.symbols",
        CenterTab::Script => "tab.script",
        CenterTab::Plugins => "tab.plugins",
        CenterTab::Searchers => "tab.searchers",
        CenterTab::Hex => "tab.hex",
        CenterTab::Strings => "tab.strings",
        CenterTab::Imports => "tab.imports",
        CenterTab::Exports => "tab.exports",
        CenterTab::Sections => "tab.sections",
        CenterTab::FileInfo => "tab.fileinfo",
        CenterTab::Iocs => "tab.iocs",
        CenterTab::Security => "tab.security",
    }
}

fn bottom_tab_key(tab: BottomTab) -> &'static str {
    match tab {
        BottomTab::Breakpoints => "btab.breakpoints",
        BottomTab::Watch => "btab.watch",
        BottomTab::Coverage => "btab.coverage",
        BottomTab::Trace => "btab.trace",
        BottomTab::Maps => "btab.maps",
        BottomTab::Modules => "btab.modules",
        BottomTab::Threads => "btab.threads",
        BottomTab::Console => "btab.console",
    }
}

fn extract_arg(args_text: &str, key: &str) -> String {
    let needle = format!("{key}=");
    let Some(pos) = args_text.find(&needle) else {
        return String::new();
    };
    args_text[pos + needle.len()..]
        .split(", ")
        .next()
        .unwrap_or("")
        .trim()
        .to_string()
}

pub fn apply_ai_click(state: &mut GuiState, entry: &AiActivity) {
    let address = extract_arg(&entry.args_text, "address")
        .trim_start_matches("0x")
        .parse::<u64>()
        .ok();
    match entry.tool.as_str() {
        "decompile" => {
            state.center_tab = CenterTab::Decompiler;
            if let Some(addr) = address {
                state.cursor_addr = addr;
                state.cursor_input = format!("0x{addr:x}");
            }
            state.pending_ai_decompile = true;
        }
        "disassemble" => {
            state.center_tab = CenterTab::Disassembly;
            if let Some(addr) = address {
                navigate_to(state, addr);
            }
        }
        "cfg" => {
            state.center_tab = CenterTab::Cfg;
            if let Some(addr) = address {
                navigate_to(state, addr);
            }
        }
        "search" => {
            state.center_tab = CenterTab::Searchers;
            let query = extract_arg(&entry.args_text, "query").trim_matches('"').to_string();
            if !query.is_empty() {
                state.search_query = query;
            }
            let mode = extract_arg(&entry.args_text, "mode");
            state.search_mode = match mode.as_str() {
                "wide" => SearchMode::Wide,
                "hex" => SearchMode::Hex,
                "asm" => SearchMode::Assembly,
                "rop" => SearchMode::RopGadgets,
                "value" => SearchMode::Value,
                "coderefs" | "refs" => SearchMode::CodeRefs,
                "magic" => SearchMode::Magic,
                _ => SearchMode::Ascii,
            };
            run_gui_search(state);
        }
        "pe_info" => state.center_tab = CenterTab::FileInfo,
        "pe_imports" => state.center_tab = CenterTab::Imports,
        "pe_exports" => state.center_tab = CenterTab::Exports,
        "pe_strings" => state.center_tab = CenterTab::Strings,
        "pe_iocs" => state.center_tab = CenterTab::Iocs,
        "debug_security" => state.center_tab = CenterTab::Security,
        "debug_bp_add" => {
            state.bottom_tab = BottomTab::Breakpoints;
            if let Some(addr) = address {
                state.bp_addr_input = format!("0x{addr:x}");
            }
        }
        "debug_state" => {
            let view = extract_arg(&entry.args_text, "view");
            state.bottom_tab = match view.as_str() {
                "modules" => BottomTab::Modules,
                "threads" => BottomTab::Threads,
                "maps" => BottomTab::Maps,
                "breakpoints" => BottomTab::Breakpoints,
                "stack" | "callstack" => BottomTab::Console,
                _ => state.bottom_tab,
            };
        }
        "debug_launch" | "debug_attach" => state.bottom_tab = BottomTab::Console,
        _ => {}
    }
}

pub(crate) fn pdb_prompt_for(pe_path: &str, declared: &str) -> Option<PdbPrompt> {
    let declared_path = std::path::Path::new(declared);
    let display_name = declared_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(declared)
        .to_string();
    let candidate = if declared_path.is_absolute() && declared_path.is_file() {
        declared_path.to_path_buf()
    } else {
        let dir = std::path::Path::new(pe_path).parent()?;
        dir.join(declared_path.file_name()?)
    };
    if !candidate.is_file() {
        return None;
    }
    Some(PdbPrompt {
        display_name,
        load_types: true,
        load_names: true,
    })
}

pub fn poll_pdb_load(state: &mut GuiState) {
    let Some(rx) = &state.pdb_rx else {
        return;
    };
    let result = match rx.try_recv() {
        Ok(result) => result,
        Err(TryRecvError::Empty) => return,
        Err(TryRecvError::Disconnected) => Err("PDB loader stopped".to_string()),
    };
    state.pdb_rx = None;
    state.pdb_loading = false;
    match result {
        Ok(info) => {
            let names = if state.pdb_request_names {
                let count = info.symbols.len();
                state.pdb_symbols = info
                    .symbols
                    .into_iter()
                    .map(|symbol| PdbSymbolEntry {
                        address: symbol.address,
                        name: symbol.name,
                        kind: symbol.kind,
                    })
                    .collect();
                state.functions_loaded = false;
                count
            } else {
                0
            };
            let types = if state.pdb_request_types {
                let count = info.types.len();
                state.pdb_types = info.types;
                count
            } else {
                0
            };
            push_log(
                state,
                format!("PDB loaded: {names} names, {types} types"),
            );
        }
        Err(e) => {
            state.pdb_loaded_name = None;
            push_log(state, format!("PDB load failed: {e}"));
        }
    }
}

fn start_pdb_load(state: &mut GuiState, prompt: PdbPrompt) {
    if !prompt.load_types && !prompt.load_names {
        push_log(state, "PDB skipped: nothing selected".into());
        rdbg_decompiler::ghidra::prewarm_ghidra(&state.target_path);
        return;
    }
    let pe_path = state.target_path.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    state.pdb_rx = Some(rx);
    state.pdb_loading = true;
    state.pdb_request_types = prompt.load_types;
    state.pdb_request_names = prompt.load_names;
    state.pdb_loaded_name = Some(prompt.display_name.clone());
    state.pdb_symbols.clear();
    state.pdb_types.clear();
    std::thread::spawn(move || {
        let result = rdbg_decompiler::ghidra::load_pdb_info(&pe_path).map_err(|e| e.to_string());
        let _ = tx.send(result);
    });
    push_log(state, format!("Loading PDB {}...", prompt.display_name));
}

pub fn render_pdb_dialog(ctx: &egui::Context, state: &mut GuiState) {
    let Some(mut prompt) = state.pdb_prompt.take() else {
        return;
    };
    let mut accept = false;
    let mut decline = false;
    egui::Window::new("Load PDB file")
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            ui.set_min_width(330.0);
            ui.label("The input file was linked with debug information stored here:");
            ui.label(egui::RichText::new(&prompt.display_name).strong().monospace());
            ui.add_space(6.0);
            ui.label("Do you want to look for this file at the specified path and the Microsoft Symbol Server?");
            ui.add_space(8.0);
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.checkbox(&mut prompt.load_types, "Load types");
                ui.checkbox(&mut prompt.load_names, "Load names");
            });
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui
                    .add_sized([90.0, 28.0], egui::Button::new("Yes"))
                    .clicked()
                {
                    accept = true;
                }
                if ui
                    .add_sized([90.0, 28.0], egui::Button::new("No"))
                    .clicked()
                {
                    decline = true;
                }
            });
        });
    if accept {
        start_pdb_load(state, prompt);
    } else if decline {
        push_log(state, format!("PDB load declined: {}", prompt.display_name));
        rdbg_decompiler::ghidra::prewarm_ghidra(&state.target_path);
    } else {
        state.pdb_prompt = Some(prompt);
    }
}

pub fn update_pending_ai_decompile(state: &mut GuiState) {
    if !state.pending_ai_decompile || state.activity.is_running() {
        return;
    }
    state.pending_ai_decompile = false;
    let Some((src, arch, default_addr)) = active_source(state) else {
        return;
    };
    let target = if state.cursor_addr != 0 {
        state.cursor_addr
    } else {
        default_addr
    };
    let started = std::time::Instant::now();
    match decompile_to_text(state, src.as_ref(), arch, target) {
        Ok(code) => {
            let elapsed = started.elapsed().as_secs_f64() * 1000.0;
            push_log(
                state,
                format!(
                    "decompiled 0x{target:x} ({} chars) in {:.3} ms",
                    code.len(),
                    elapsed
                ),
            );
            state.decompiled_text = code;
        }
        Err(e) => {
            let elapsed = started.elapsed().as_secs_f64() * 1000.0;
            push_log(state, format!("decompile 0x{target:x} failed in {:.3} ms: {e}", elapsed));
        }
    }
}

#[cfg(test)]
mod console_tests {
    use super::*;

    fn system_exe(name: &str) -> String {
        let dir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
        format!(r"{dir}\System32\{name}")
    }

    fn loaded_state(name: &str) -> GuiState {
        let mut state = GuiState::default();
        state.target_path = system_exe(name);
        crate::load_static_pe(&mut state);
        state
    }

    fn run_cmd(state: &mut GuiState, cmd: &str) -> String {
        state.console_log.clear();
        execute_console_cmd(state, cmd);
        state.console_log.join("\n")
    }

    fn assert_ok(state: &mut GuiState, cmd: &str, expected: &str) {
        let out = run_cmd(state, cmd);
        assert!(
            out.contains(expected),
            "command `{cmd}` expected `{expected}`, got:\n{out}"
        );
        if !expected.starts_with("(unknown") {
            assert!(!out.contains("unknown command"), "command `{cmd}` was unknown");
        }
    }

    #[test]
    fn console_static_commands_work() {
        let mut state = loaded_state("notepad.exe");
        let entry = state.cursor_addr;
        assert_ne!(entry, 0);
        let entry_hex = format!("0x{entry:x}");
        assert_ok(&mut state, "help", "info | sections");
        assert_ok(&mut state, "info", "Arch:");
        assert_ok(&mut state, "sections", "entropy=");
        assert_ok(&mut state, "imports", "!");
        assert_ok(&mut state, "exports", "(no exports)");
        assert_ok(&mut state, "strings", "0x");
        assert_ok(&mut state, "iocs", "> iocs");
        assert_ok(&mut state, "symbols", "import");
        assert_ok(&mut state, "functions", "size=0x");
        assert_ok(&mut state, &format!("disasm {entry_hex} 8"), "instructions disassembled");
        assert_ok(&mut state, &format!("decompile {entry_hex}"), "decompiled");
        assert_ok(&mut state, &format!("cfg {entry_hex}"), "CFG at");
        let refs_out = run_cmd(&mut state, &format!("refs {entry_hex}"));
        assert!(refs_out.contains("references collected"), "refs output:\n{refs_out}");
        let target_ref = refs_out
            .lines()
            .filter_map(|l| l.split_once("-> "))
            .filter_map(|(_, rhs)| rhs.split_whitespace().next())
            .next()
            .map(str::to_string);
        if let Some(target) = target_ref {
            let out = run_cmd(&mut state, &format!("search coderefs {target}"));
            assert!(out.contains("results collected (CodeRefs)"), "coderefs:\n{out}");
        }
        assert_ok(&mut state, "search ascii This", "results collected (Ascii)");
        assert_ok(&mut state, "search wide This", "results collected (Wide)");
        assert_ok(&mut state, "search hex 4D 5A", "results collected (Hex)");
        assert_ok(&mut state, "search asm ret", "results collected (Assembly)");
        assert_ok(&mut state, "search rop", "results collected (RopGadgets)");
        assert_ok(&mut state, "search value 0x5a4d", "results collected (Value)");
        assert_ok(&mut state, "search magic", "results collected (Magic)");
        assert_ok(&mut state, &format!("goto {entry_hex}"), "goto 0x");
        assert_ok(&mut state, "tab functions", "tab -> functions");
        assert_ok(&mut state, "tab bogus", "unknown tab");
        assert_ok(&mut state, "bottom console", "bottom -> console");
        assert_ok(&mut state, "bottom bogus", "unknown panel");
        assert_ok(&mut state, &format!("hex {entry_hex} 32"), "bytes read at");
        assert_ok(&mut state, "write 90 90", "write: runtime only");
        assert_ok(&mut state, "goto", "usage: goto");
        assert_ok(&mut state, "search bogus", "results collected");
        for cmd in [
            "regs", "bt", "stack", "bl", "bc", "bd", "be", "bph", "bpm", "refresh",
            "watch list", "coverage list", "trace list", "seh", "maps", "modules", "threads",
            "detach", "stop", "guards", "guards-revert", "patch list",
        ] {
            assert_ok(&mut state, cmd, ": runtime only");
        }
        assert_ok(&mut state, "bp", "bp: runtime only");
        assert_ok(&mut state, "runtocursor", "runtocursor: runtime only");
        assert_ok(&mut state, "watch add rax", "watch: runtime only");
        assert_ok(&mut state, "nope", "(unknown command; type help)");
    }

    #[test]
    fn console_clear_and_stale_disasm_do_not_spam() {
        let mut state = loaded_state("notepad.exe");
        let entry = state.cursor_addr;
        execute_console_cmd(&mut state, "clear");
        assert!(state.console_log.is_empty());
        state.console_log.push("line".into());
        execute_console_cmd(&mut state, "cls");
        assert!(state.console_log.is_empty());
        state.cursor_addr = 0x7ff9f7615246;
        build_disasm_lines(&mut state);
        let lines_after_first = state.console_log.len();
        build_disasm_lines(&mut state);
        build_disasm_lines(&mut state);
        assert_eq!(state.console_log.len(), lines_after_first);
        state.last_live_rip = 0x1234;
        reset_view_after_live_session(&mut state);
        assert_eq!(state.cursor_addr, entry);
        assert_eq!(state.last_live_rip, 0);
    }

    #[test]
    fn plugin_scripts_work() {
        let mut state = loaded_state("notepad.exe");
        let entry = state.cursor_addr;
        let script = format!(
            "log plugin-log\ncmd info\ntab hex\nbottom maps\ngoto 0x{entry:x}\nsearch ascii This\ndecompile\nmcp pe_info {{}}\nmcp nope {{}}\nopen {}\nhelp\n",
            system_exe("notepad.exe")
        );
        run_plugin_script(&mut state, &script);
        let log = state.console_log.join("\n");
        assert!(log.contains("plugin-log"), "{log}");
        assert!(log.contains("Arch:"), "{log}");
        assert!(log.contains("[plugin] decompiled 0x"), "{log}");
        assert!(log.contains("[plugin] mcp pe_info: ok"), "{log}");
        assert!(log.contains("[plugin] mcp nope: error"), "{log}");
        assert!(log.contains("plugin commands:"), "{log}");
        assert!(log.contains("Loaded PE:"), "{log}");
        assert_eq!(state.center_tab, CenterTab::Decompiler);
    }

    fn launch_session(state: &mut GuiState) {
        let exe = system_exe("cmd.exe");
        let result = {
            let mcp = mcp_arc(state);
            let mut guard = lock_mcp(&mcp);
            rdbg_mcp::call_tool(
                &mut guard,
                "debug_launch",
                &serde_json::json!({ "exe_path": exe, "args": "/c exit" }),
            )
        };
        let text = result.pointer("/content/0/text").and_then(|v| v.as_str()).unwrap_or("");
        assert!(text.contains("Launched"), "launch failed: {text}");
    }

    fn session_rip(state: &GuiState) -> Address {
        let mcp = mcp_arc(state);
        let guard = lock_mcp(&mcp);
        guard.session.as_ref().expect("session").registers().expect("regs").rip
    }

    #[test]
    fn console_live_commands_work() {
        let mut state = loaded_state("cmd.exe");
        state.mode = GuiMode::Runtime;
        launch_session(&mut state);
        let rip = session_rip(&state);
        let rip_hex = format!("0x{rip:x}");
        assert_ok(&mut state, "regs", "RIP=0x");
        assert_ok(&mut state, "bt", "#0");
        assert_ok(&mut state, "stack", "0x");
        assert_ok(&mut state, &format!("bp {rip_hex}"), "Breakpoint #");
        assert_ok(&mut state, "bpc 1 rax == 0", "breakpoint #1 condition updated");
        assert_ok(&mut state, "bl", "if rax == 0");
        assert_ok(&mut state, "bd 1", "breakpoint #1 disabled");
        assert_ok(&mut state, "be 1", "breakpoint #1 enabled");
        assert_ok(&mut state, "patch list", "(no live patches)");
        assert_ok(&mut state, "guards", "anti-BSOD guards:");
        assert_ok(&mut state, "guards-revert", "anti-BSOD guards reverted");
        assert_ok(&mut state, &format!("runtocursor {rip_hex}"), "SingleStep");
        assert_ok(&mut state, &format!("bph {rip_hex} 1 1"), "hardware slot 1 size 1");
        assert_ok(&mut state, &format!("bpm {rip_hex} 0x1000"), "memory size 0x1000");
        assert_ok(&mut state, "bl", "Memory");
        assert_ok(&mut state, "bc", "breakpoint #");
        assert_ok(&mut state, "refresh", "state refreshed in");
        assert_ok(&mut state, "watch add rax", "watch added: rax");
        assert_ok(&mut state, "watch add [rsp+8]", "watch added");
        assert_ok(&mut state, "watch", "rax = 0x");
        assert_ok(&mut state, "watch list", "rax = 0x");
        assert_ok(&mut state, "watch remove 0", "watch removed: rax");
        assert_ok(&mut state, "watch clear", "watches cleared");
        assert_ok(&mut state, "watch remove 99", "usage: watch remove");
        assert_ok(&mut state, "watch add", "usage: watch add");
        assert_ok(&mut state, "coverage start", "coverage recording started");
        assert_ok(&mut state, "coverage on", "coverage recording started");
        assert_ok(&mut state, "coverage list", "coverage addresses");
        assert_ok(&mut state, "coverage stop", "coverage recording stopped");
        assert_ok(&mut state, "coverage off", "coverage recording stopped");
        assert_ok(&mut state, "coverage clear", "coverage cleared");
        assert_ok(&mut state, "trace on", "trace enabled");
        assert_ok(&mut state, "trace list", "trace entries");
        assert_ok(&mut state, "trace off", "trace disabled");
        assert_ok(&mut state, "trace clear", "trace cleared");
        assert_ok(&mut state, "e dbg.trace=true", "trace enabled");
        assert_ok(&mut state, "e dbg.trace=false", "trace disabled");
        assert_ok(&mut state, "e dbg.trace=true", "trace enabled");
        assert_ok(&mut state, "si", "SingleStep");
        assert_ok(&mut state, "so", "SingleStep");
        assert_ok(&mut state, "sout", "SingleStep");
        assert_ok(&mut state, "sb", "rip:");
        assert_ok(&mut state, "trace list", "[");
        assert_ok(&mut state, "untilret", "SingleStep");
        let rip_now = session_rip(&state);
        assert_ok(&mut state, &format!("runtocursor 0x{rip_now:x}"), "SingleStep");
        assert_ok(&mut state, "restart", "restarted");
        assert_ok(&mut state, "detach", "detached");
        launch_session(&mut state);
        assert_ok(&mut state, "c", "ProcessExit");
        assert_ok(&mut state, "c", "(no active debug session)");
        assert_ok(&mut state, "regs", "(no active debug session)");
        launch_session(&mut state);
        assert_ok(&mut state, "stop", "stopped");
    }
}
