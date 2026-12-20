use std::collections::BTreeMap;
use std::fs;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::sync::{Arc, Mutex};

use eframe::egui;
use rdbg_core::{parse_hex_u64 as parse_hex, Address, MemorySource};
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

mod ai;
mod console;
mod console_runtime;
mod console_static;
mod disasm;
mod functions;
mod graphs;
mod pdb;
mod plugins_ui;
mod runtime;
mod searchers;
mod source;
mod symbols;
mod tabs;
mod types;

pub(crate) use ai::*;
pub(crate) use console::*;
pub(crate) use console_runtime::*;
pub(crate) use console_static::*;
pub(crate) use disasm::*;
pub(crate) use functions::*;
pub(crate) use graphs::*;
pub(crate) use pdb::*;
pub(crate) use plugins_ui::*;
pub(crate) use runtime::*;
pub(crate) use searchers::*;
pub(crate) use source::*;
pub(crate) use symbols::*;
pub(crate) use tabs::*;
pub(crate) use types::*;

#[cfg(test)]
mod tests;
