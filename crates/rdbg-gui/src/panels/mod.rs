use std::collections::BTreeMap;
use std::fs;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::sync::{Arc, Mutex};

use eframe::egui;
use rdbg_core::{parse_hex_u64 as parse_hex, Address, MemoryByteDiff, MemorySource};
use rdbg_disasm::{
    assemble_instruction_keep_size, build_call_graph, build_cfg, collect_xrefs,
    describe_encoded_instruction, disassemble_around, disassemble_from,
    search_assembly, search_code_refs_in_source,
    search_hex, search_magic, search_rop_gadgets, search_value, DecodedInstruction, InsnFlow, Xref,
    XrefKind,
};
use rdbg_mcp::{ActivityFeed, AiActivity, McpEngineState};
use rdbg_pe::{extract_iocs, extract_strings, StringEncoding};
use rdbg_win32::console::{
    add_hardware_breakpoint, add_memory_breakpoint, add_software_breakpoint, api_trace_action,
    apply_guards, checkpoint_action, filter_api_call_indices, history_action, hook_parts,
    process_action, resolve_address_lines, resolve_address_token, seh_entries, snapshot_action,
    tls_action,
    coverage_action, export_live_patch_file, format_breakpoints, format_callstack,
    format_live_patches, format_memory_map, format_memory_map_header,
    format_memory_map_summary, format_modules, format_stack_rows, format_threads,
    import_live_patch_file, redo_live_patches, remove_breakpoints, resolve_breakpoint_ids,
    revert_guards, revert_live_patches, seh_candidates, set_breakpoints_condition,
    set_breakpoints_enabled, trace_action, unpack_action, watch_action,
};
use rdbg_win32::{
    apply_anti_bsod_guards, format_guard_report_lines, inspect_input_state,
    install_messagebox_tracer, parse_patch_action, revert_anti_bsod_guards, scan_live_injection,
    scan_live_iocs, scan_memory_threats, PatchAction,
};

use crate::favorites::{self, Favorite, FavoriteAction};
use crate::graph::{draw_callgraph_canvas, draw_cfg_canvas};
use crate::mode::GuiMode;
use crate::plugins::{self, Plugin};
use crate::settings;
use crate::theme;

pub(crate) fn notify_state(state: &GuiState, message: impl Into<String>, level: &str) {
    let mcp = Arc::clone(&state.mcp);
    let mut guard = lock_mcp(&mcp);
    guard.push_notification(message, level);
}

mod ai;
mod asm_menu;
mod asm_ui;
mod calc;
mod console;
mod console_runtime;
mod console_static;
mod cpu;
mod disasm;
mod emulate;
mod functions;
mod graphs;
mod palette;
mod path_input;
mod pdb;
mod plugins_ui;
mod runtime;
mod searchers;
mod source;
mod symbols;
mod syntax;
mod tabs;
mod types;

pub(crate) use ai::*;
pub(crate) use asm_menu::*;
pub(crate) use asm_ui::*;
pub(crate) use calc::*;
pub(crate) use console::*;
pub(crate) use console_runtime::*;
pub(crate) use console_static::*;
pub(crate) use cpu::*;
pub(crate) use disasm::*;
pub(crate) use emulate::*;
pub(crate) use functions::*;
pub(crate) use graphs::*;
pub(crate) use palette::*;
pub(crate) use path_input::*;
pub(crate) use pdb::*;
pub(crate) use plugins_ui::*;
pub(crate) use runtime::*;
pub(crate) use searchers::*;
pub(crate) use source::*;
pub(crate) use symbols::*;
pub(crate) use syntax::*;
pub(crate) use tabs::*;
pub(crate) use types::*;

#[cfg(test)]
mod tests;
