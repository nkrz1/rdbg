use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CenterTab {
    Disassembly,
    Cpu,
    Emulate,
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
    Imports,
    Exports,
    Sections,
    FileInfo,
    Iocs,
    BinDiff,
    Security,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DockSide {
    Bottom,
    Top,
    Left,
    Right,
}

#[derive(Debug, Clone, Copy)]
pub struct TabDrag {
    pub tab: CenterTab,
    pub original_main: CenterTab,
    pub start_pos: egui::Pos2,
    pub start_time: f64,
    pub active: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BottomTab {
    Breakpoints,
    Patches,
    Watch,
    Bookmarks,
    ApiCalls,
    Unpack,
    Coverage,
    Trace,
    Maps,
    Modules,
    Symbols,
    Threads,
    History,
    Diagnostics,
    Mcp,
    Console,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopEntry {
    pub address: Address,
    pub tid: u32,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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

#[derive(Debug, Clone, Default)]
pub struct SavedSearch {
    pub query: String,
    pub items: Vec<(Address, String)>,
    pub loaded: bool,
    pub source: String,
}

pub struct PdbPrompt {
    pub display_name: String,
    pub pdb_path: String,
    pub load_types: bool,
    pub load_names: bool,
}

#[derive(Debug, Clone)]
pub struct AssembleDialog {
    pub address: Address,
    pub input: String,
    pub keep_size: bool,
    pub fill_nops: bool,
    pub original_len: usize,
}

#[derive(Debug, Clone)]
pub struct DecompilerTab {
    pub addr: Address,
    pub title: String,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct ModuleSymbolEntry {
    pub address: Address,
    pub module: String,
    pub name: String,
    pub kind: &'static str,
}

pub struct DisasmLine {
    pub(crate) address: Address,
    pub(crate) hex: String,
    pub(crate) text: String,
    pub(crate) target: Option<Address>,
    pub(crate) is_call: bool,
    pub(crate) flow: InsnFlow,
}

pub struct GuiState {
    pub mode: GuiMode,
    pub target_path: String,
    pub path_edit: Option<&'static str>,
    pub mcp: Arc<Mutex<McpEngineState>>,
    pub engine: Option<crate::engine::EngineHandle>,
    pub activity: ActivityFeed,
    pub ai_seen_sequence: u64,
    pub action_targets: std::collections::HashMap<&'static str, egui::Rect>,
    pub pending_ai_decompile: bool,
    pub center_tab: CenterTab,
    pub main_open: bool,
    pub dock_tab: Option<CenterTab>,
    pub tab_drag: Option<TabDrag>,
    pub dock_side: DockSide,
    pub dock_height: f32,
    pub dock_width: f32,
    pub bottom_tab: BottomTab,
    pub cursor_addr: Address,
    pub cursor_input: String,
    pub decompiled_text: String,
    pub decompiler_tabs: Vec<DecompilerTab>,
    pub active_decompiler_tab: Option<usize>,
    pub asm_comments: std::collections::HashMap<Address, String>,
    pub asm_labels: std::collections::HashMap<Address, String>,
    pub comment_edit: Option<(Address, String)>,
    pub label_edit: Option<(Address, String)>,
    pub assemble_dialog: Option<AssembleDialog>,
    pub goto_open: bool,
    pub goto_focus: bool,
    pub goto_input: String,
    pub calc_open: bool,
    pub calc_focus: bool,
    pub calc_input: String,
    pub refs_cache_key: String,
    pub refs_cache: Vec<Xref>,
    pub hex_addr_input: String,
    pub hex_search_input: String,
    pub hex_write_input: String,
    pub bp_addr_input: String,
    pub watch_input: String,
    pub bindiff_path: String,
    pub bindiff_lines: Vec<String>,
    pub hex_snapshot_name: String,
    pub hex_diff: Vec<MemoryByteDiff>,
    pub filter_text: String,
    pub maps_suspicious_only: bool,
    pub api_filter: String,
    pub api_selected: Option<u64>,
    pub unpack_path: String,
    pub unpack_base: String,
    pub search_mode: SearchMode,
    pub search_query: String,
    pub search_items: Vec<(Address, String)>,
    pub search_loaded_mode: Option<SearchMode>,
    pub search_loaded_source: String,
    pub search_saved: std::collections::HashMap<SearchMode, SavedSearch>,
    pub functions: Vec<FunctionEntry>,
    pub functions_loaded: bool,
    pub function_filter: String,
    pub selected_function: Option<Address>,
    pub refs_filter: String,
    pub symbols_filter: String,
    pub pdb_prompt: Option<PdbPrompt>,
    pub pdb_loading: bool,
    pub pdb_loaded_name: Option<String>,
    pub pdb_symbols: Vec<rdbg_decompiler::pdb::PdbSymbol>,
    pub pdb_types: Vec<String>,
    pub pdb_request_types: bool,
    pub pdb_request_names: bool,
    pub pdb_rx: Option<Receiver<std::result::Result<rdbg_decompiler::pdb::PdbInfo, String>>>,

    pub plugins: Vec<Plugin>,
    pub plugins_loaded: bool,
    pub selected_plugin: Option<usize>,
    pub plugin_editor_text: String,
    pub scripts: Vec<Plugin>,
    pub scripts_loaded: bool,
    pub selected_script: Option<usize>,
    pub script_editor_text: String,
    pub favorites: Vec<Favorite>,
    pub favorites_open: bool,
    pub favorites_button_rect: Option<egui::Rect>,
    pub favorites_popup_rect: Option<egui::Rect>,
    pub favorite_command_input: String,
    pub settings: settings::Settings,
    pub settings_open: bool,
    pub settings_draft: Option<settings::Settings>,
    pub fonts_revision: u64,
    pub settings_tab: settings::SettingsTab,
    pub settings_exception_input: String,
    pub settings_exception_selected: Option<usize>,
    pub cfg_node_pos: std::collections::HashMap<Address, egui::Pos2>,
    pub callgraph_node_pos: std::collections::HashMap<Address, egui::Pos2>,
    pub cfg_cache_key: String,
    pub cfg_cache: Option<rdbg_disasm::ControlFlowGraph>,
    pub callgraph_cache_key: String,
    pub callgraph_cache: Option<(Address, rdbg_disasm::CallGraph)>,
    pub module_symbols_key: String,
    pub module_symbols: Vec<ModuleSymbolEntry>,
    pub symbols_bottom_filter: String,
    pub module_load_input: String,
    pub nav_back: Vec<Address>,
    pub nav_forward: Vec<Address>,
    pub stop_history: Vec<StopEntry>,
    pub palette_open: bool,
    pub palette_query: String,
    pub palette_focus: bool,
    pub shortcuts_open: bool,
    pub bp_condition_edit: Option<(u32, String, u32)>,
    pub hex_edit: Option<(Address, String)>,
    pub mcp_filter: String,
    pub diag_filter: String,
    pub diag_show_mcp: bool,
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
    pub selected_frame: Option<usize>,
    pub bookmark_edit: Option<(Address, String, String)>,
    pub shortcuts_revision: u64,
    pub emu_start: String,
    pub emu_stop: String,
    pub emu_max: String,
    pub emu_trace_limit: String,
    pub emu_trace: bool,
    pub emu_message: String,
    pub emu_reg_edit: Option<(String, String)>,
}

impl Default for GuiState {
    fn default() -> Self {
        Self {
            mode: GuiMode::Static,
            target_path: String::from(r"C:\Windows\System32\notepad.exe"),
            path_edit: None,
            mcp: Arc::new(Mutex::new(McpEngineState::default())),
            engine: None,
            activity: ActivityFeed::default(),
            ai_seen_sequence: 0,
            action_targets: std::collections::HashMap::new(),
            pending_ai_decompile: false,
            center_tab: CenterTab::Disassembly,
            main_open: true,
            dock_tab: Some(CenterTab::Cfg),
            tab_drag: None,
            dock_side: DockSide::Bottom,
            dock_height: 240.0,
            dock_width: 520.0,
            bottom_tab: BottomTab::Console,
            cursor_addr: 0,
            cursor_input: String::new(),
            decompiled_text: String::new(),
            decompiler_tabs: Vec::new(),
            active_decompiler_tab: None,
            asm_comments: std::collections::HashMap::new(),
            asm_labels: std::collections::HashMap::new(),
            comment_edit: None,
            label_edit: None,
            assemble_dialog: None,
            goto_open: false,
            goto_focus: false,
            goto_input: String::new(),
            calc_open: false,
            calc_focus: false,
            calc_input: String::new(),
            refs_cache_key: String::new(),
            refs_cache: Vec::new(),
            hex_addr_input: String::from("rip"),
            hex_search_input: String::new(),
            hex_write_input: String::new(),
            bp_addr_input: String::new(),
            watch_input: String::new(),
            bindiff_path: String::new(),
            bindiff_lines: Vec::new(),
            hex_snapshot_name: String::new(),
            hex_diff: Vec::new(),
            editing_reg: None,
            filter_text: String::new(),
            maps_suspicious_only: false,
            api_filter: String::new(),
            api_selected: None,
            unpack_path: String::new(),
            unpack_base: String::new(),
            search_mode: SearchMode::Ascii,
            search_query: String::new(),
            search_items: Vec::new(),
            search_loaded_mode: None,
            search_loaded_source: String::new(),
            search_saved: std::collections::HashMap::new(),
            functions: Vec::new(),
            functions_loaded: false,
            function_filter: String::new(),
            selected_function: None,
            refs_filter: String::new(),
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
            scripts: Vec::new(),
            scripts_loaded: false,
            selected_script: None,
            script_editor_text: String::new(),
            favorites: Vec::new(),
            favorites_open: false,
            favorites_button_rect: None,
            favorites_popup_rect: None,
            favorite_command_input: String::new(),
            settings: settings::Settings::default(),
            settings_open: false,
            settings_draft: None,
            fonts_revision: 0,
            settings_tab: settings::SettingsTab::default(),
            settings_exception_input: String::new(),
            settings_exception_selected: None,
            cfg_node_pos: std::collections::HashMap::new(),
            callgraph_node_pos: std::collections::HashMap::new(),
            cfg_cache_key: String::new(),
            cfg_cache: None,
            callgraph_cache_key: String::new(),
            callgraph_cache: None,
            module_symbols_key: String::new(),
            module_symbols: Vec::new(),
            symbols_bottom_filter: String::new(),
            module_load_input: String::new(),
            nav_back: Vec::new(),
            nav_forward: Vec::new(),
            stop_history: Vec::new(),
            palette_open: false,
            palette_query: String::new(),
            palette_focus: false,
            shortcuts_open: false,
            bp_condition_edit: None,
            hex_edit: None,
            mcp_filter: String::new(),
            diag_filter: String::new(),
            diag_show_mcp: true,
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
            selected_frame: None,
            bookmark_edit: None,
            shortcuts_revision: 0,
            emu_start: String::new(),
            emu_stop: String::new(),
            emu_max: String::from("100000"),
            emu_trace_limit: String::from("2000"),
            emu_trace: true,
            emu_message: String::new(),
            emu_reg_edit: None,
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

pub(crate) fn mcp_arc(state: &GuiState) -> Arc<Mutex<McpEngineState>> {
    Arc::clone(&state.mcp)
}

pub(crate) fn lock_mcp(mcp: &Arc<Mutex<McpEngineState>>) -> std::sync::MutexGuard<'_, McpEngineState> {
    mcp.lock().unwrap_or_else(|p| p.into_inner())
}


