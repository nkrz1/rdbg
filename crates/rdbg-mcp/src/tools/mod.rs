use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use rdbg_core::{
    format_hex_dump, parse_hex_bytes as parse_core_hex_bytes, parse_hex_u64 as parse_hex, Address,
    Arch, HexByteError, MemorySource, ModuleInfo, TargetAnnotations,
};
use rdbg_decompiler::decompile_pseudocode_with_symbols;
use rdbg_disasm::{
    build_call_graph, build_cfg, collect_xrefs, disassemble_from, search_ascii, search_assembly,
    search_code_refs_in_source, search_hex, search_magic, search_rop_gadgets, search_value,
    search_wide, InsnFlow,
};
use rdbg_pe::{extract_iocs, extract_strings, parse_1337, PeImage, StaticHexBuffer};
use rdbg_win32::console::{
    add_hardware_breakpoint, add_memory_breakpoint, add_software_breakpoint, api_trace_action,
    apply_guards, checkpoint_action, hook_action, resolve_address_token, snapshot_action,
    coverage_action, export_live_patch_file, format_breakpoints, format_callstack,
    format_history, format_live_patches, format_memory_map, format_memory_map_header,
    format_memory_map_summary, format_modules, format_process_tree,
    format_stack_rows, format_threads, format_tls_callbacks, import_live_patch_file,
    process_action, redo_live_patches, revert_guards, revert_live_patches, seh_candidates,
    tls_action, trace_action, unpack_action, watch_action,
};
use rdbg_win32::{
    apply_reversible_threat_patch, build_sslkeylogfile_env, inspect_input_state,
    parse_patch_action, revert_threat_patch, scan_live_injection, scan_memory_threats,
    AppliedGuard, AppliedThreatPatch, DebugSession, PatchAction,
};
use serde_json::{json, Value};

use crate::activity::{summarize_text, ActivityFeed};
use crate::protocol::{mcp_tool_result, McpToolDef};
mod bindiff;
mod dispatch;
mod dispatch_analysis;
mod dispatch_debug;
mod dispatch_emulate;
mod dispatch_patch;
mod dispatch_pe;
mod dispatch_runtime;
mod schema;
mod state;

pub use bindiff::{
    diff_pe_files, diff_pe_images, format_bin_diff, BinDiff, FunctionDiff, FunctionDiffKind,
};
pub use dispatch::{call_tool, call_tool_local};
pub use schema::list_tools;
pub use state::{
    address_translation, apply_address_translation, discover_pe_functions, pe_static_address,
    resolve_function_name, FontConfig, FunctionInfo, McpEngineState, Notification, ShortcutConfig,
};

pub(crate) use dispatch_analysis::*;
pub(crate) use dispatch_debug::*;
pub(crate) use dispatch_emulate::*;
pub(crate) use dispatch_patch::*;
pub(crate) use dispatch_pe::*;
pub(crate) use dispatch_runtime::*;
pub(crate) use state::*;

pub(crate) fn load_pe(state: &mut McpEngineState, path: &str) -> std::result::Result<(), String> {
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    let pe = PeImage::parse(bytes).map_err(|e| e.to_string())?;
    state.pe = Some(pe);
    state.pe_path = Some(path.to_string());
    state.pdb_symbols.clear();
    state.pdb_loaded = None;
    Ok(())
}

pub(crate) fn req_tid(args: &Value) -> std::result::Result<u32, String> {
    args.get("tid")
        .and_then(|v| {
            v.as_u64()
                .map(|n| n as u32)
                .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u32>().ok()))
        })
        .ok_or_else(|| "missing tid".to_string())
}

fn ensure_pe_from_args(state: &mut McpEngineState, args: &Value) -> std::result::Result<(), String> {
    if let Some(path) = args.get("path").and_then(|v| v.as_str()) {
        if state.pe_path.as_deref() != Some(path) {
            load_pe(state, path)?;
        }
    }
    Ok(())
}

fn active_source<'a>(
    state: &'a McpEngineState,
) -> std::result::Result<(Box<dyn MemorySource + 'a>, Arch, Address), String> {
    if let Some(sess) = &state.session {
        let rip = sess.registers().map(|r| r.rip).unwrap_or(0);
        return Ok((Box::new(sess.memory()), sess.arch(), rip));
    }
    if let Some(pe) = &state.pe {
        let ep = pe.info.image_base + pe.info.entry_point_rva as u64;
        return Ok((Box::new(pe.clone()), pe.info.arch, ep));
    }
    Err("no PE or debug session loaded".into())
}

fn req_str<'a>(args: &'a Value, key: &str) -> std::result::Result<&'a str, String> {
    args.get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("missing string parameter '{key}'"))
}

fn resolve_breakpoint_ids(
    sess: &DebugSession,
    args: &Value,
) -> std::result::Result<Vec<u32>, String> {
    if let Some(id) = args.get("id").and_then(|v| v.as_u64()) {
        return Ok(vec![id as u32]);
    }
    if let Some(addr_text) = args.get("address").and_then(|v| v.as_str()) {
        let addr = parse_hex(addr_text.trim())
            .or_else(|| resolve_address_token(&sess.modules, addr_text).ok())
            .ok_or_else(|| format!("invalid address: {addr_text}"))?;
        let ids = sess.breakpoints.ids_for_address(addr);
        if ids.is_empty() {
            return Err(format!("no breakpoint at 0x{addr:x}"));
        }
        return Ok(ids);
    }
    Err("missing id or address".into())
}

fn parse_hex_bytes(s: &str) -> std::result::Result<Vec<u8>, String> {
    parse_core_hex_bytes(s).map_err(|e| match e {
        HexByteError::OddLength => "odd number of hex digits".into(),
        HexByteError::InvalidByte => "invalid hex byte: invalid digit found in string".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_hex_bytes_accepts_plain_hex() {
        assert_eq!(parse_hex_bytes("90cc").unwrap(), vec![0x90, 0xCC]);
    }

    #[test]
    fn parse_hex_bytes_ignores_spaces_and_commas() {
        assert_eq!(parse_hex_bytes("90 CC, 0f").unwrap(), vec![0x90, 0xCC, 0x0F]);
    }

    #[test]
    fn parse_hex_bytes_empty_input_is_empty() {
        assert_eq!(parse_hex_bytes("  ").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn parse_hex_bytes_rejects_odd_length() {
        assert_eq!(parse_hex_bytes("abc").unwrap_err(), "odd number of hex digits");
    }

    #[test]
    fn parse_hex_bytes_rejects_invalid_characters() {
        let err = parse_hex_bytes("zz").unwrap_err();
        assert!(err.starts_with("invalid hex byte:"));
    }

    #[test]
    fn req_str_returns_string_argument() {
        let args = json!({"path":"file.exe"});
        assert_eq!(req_str(&args, "path").unwrap(), "file.exe");
    }

    #[test]
    fn req_str_errors_on_missing_or_non_string() {
        let args = json!({"limit":3});
        assert_eq!(req_str(&args, "path").unwrap_err(), "missing string parameter 'path'");
        assert_eq!(req_str(&args, "limit").unwrap_err(), "missing string parameter 'limit'");
    }

    #[test]
    fn ensure_pe_from_args_without_path_is_noop() {
        let mut state = McpEngineState::default();
        assert!(ensure_pe_from_args(&mut state, &json!({})).is_ok());
        assert!(state.pe.is_none());
    }

    #[test]
    fn ensure_pe_from_args_reports_unreadable_file() {
        let mut state = McpEngineState::default();
        let missing = std::env::temp_dir().join("rdbg_mcp_missing_pe_file.exe");
        let err = ensure_pe_from_args(&mut state, &json!({"path": missing.to_string_lossy()}))
            .unwrap_err();
        assert!(!err.is_empty());
        assert!(state.pe.is_none());
    }

    #[test]
    fn load_pe_rejects_invalid_file() {
        let mut state = McpEngineState::default();
        let path = std::env::temp_dir().join(format!("rdbg_mcp_bad_{}.bin", std::process::id()));
        fs::write(&path, b"not a pe").unwrap();
        let result = load_pe(&mut state, &path.to_string_lossy());
        let _ = fs::remove_file(&path);
        assert!(result.is_err());
        assert!(state.pe.is_none());
    }

    #[test]
    fn active_source_without_pe_or_session_fails() {
        let state = McpEngineState::default();
        let err = active_source(&state).err().unwrap();
        assert_eq!(err, "no PE or debug session loaded");
    }
}
