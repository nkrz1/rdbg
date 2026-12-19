use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use rdbg_core::{Address, Arch, MemorySource, ModuleInfo};
use rdbg_decompiler::decompile_pseudocode;
use rdbg_disasm::{
    build_call_graph, build_cfg, collect_xrefs, disassemble_from, search_ascii, search_assembly,
    search_code_refs_in_source, search_hex, search_magic, search_rop_gadgets, search_value,
    search_wide, InsnFlow,
};
use rdbg_pe::{extract_iocs, extract_strings, parse_1337, PeImage, StaticHexBuffer};
use rdbg_pe::export_1337;
use rdbg_win32::{
    apply_anti_bsod_guards, apply_reversible_threat_patch, build_sslkeylogfile_env,
    format_guard_report_lines, inspect_input_state, parse_coverage_action, parse_patch_action,
    parse_trace_action, revert_anti_bsod_guards, revert_threat_patch, scan_live_injection,
    scan_memory_threats, AppliedGuard, AppliedThreatPatch, CoverageAction, DebugSession,
    PatchAction, TraceAction,
};
use serde_json::{json, Value};

use crate::activity::{summarize_text, ActivityFeed};
use crate::protocol::{mcp_tool_result, McpToolDef};

#[derive(Default)]
pub struct McpEngineState {
    pub pe: Option<PeImage>,
    pub pe_path: Option<String>,
    pub session: Option<DebugSession>,
    pub activity: ActivityFeed,
    pub applied_guards: Vec<AppliedGuard>,
    pub threat_patches: Vec<AppliedThreatPatch>,
}

#[derive(Debug, Clone)]
pub struct FunctionInfo {
    pub address: Address,
    pub name: String,
    pub size: u64,
    pub kind: &'static str,
}

pub fn discover_pe_functions(pe: &PeImage) -> Vec<FunctionInfo> {
    let mut discovered: BTreeMap<Address, (String, &'static str)> = BTreeMap::new();
    let mut exec_ranges: Vec<(Address, Address)> = Vec::new();
    let base = pe.info.image_base;
    let entry = base + pe.info.entry_point_rva as u64;
    discovered.insert(entry, (format!("entry_0x{entry:x}"), "entry"));
    for exp in &pe.exports {
        let addr = base + exp.rva as u64;
        let name = exp
            .name
            .clone()
            .unwrap_or_else(|| format!("sub_{addr:x}"));
        discovered.insert(addr, (name, "export"));
    }
    for sec in &pe.sections {
        if sec.protection.execute {
            let start = base + sec.virtual_address as u64;
            let end = start + sec.virtual_size.max(sec.raw_size) as u64;
            exec_ranges.push((start, end));
        }
    }
    let arch = pe.info.arch;
    for sec in &pe.sections {
        if !sec.protection.execute || sec.raw_size == 0 {
            continue;
        }
        let va = base + sec.virtual_address as u64;
        let len = (sec.raw_size as usize).min(2_000_000);
        let Ok(insns) = disassemble_from(pe, arch, va, len, 200_000) else {
            continue;
        };
        for insn in insns {
            if insn.flow != InsnFlow::Call {
                continue;
            }
            let Some(target) = insn.branch_target else {
                continue;
            };
            if exec_ranges
                .iter()
                .any(|(start, end)| target >= *start && target < *end)
            {
                discovered
                    .entry(target)
                    .or_insert((format!("sub_{target:x}"), "call"));
            }
        }
    }
    let addrs: Vec<Address> = discovered.keys().copied().collect();
    let mut entries = Vec::with_capacity(addrs.len());
    for (i, addr) in addrs.iter().enumerate() {
        let (name, kind) = discovered[addr].clone();
        let end = addrs
            .get(i + 1)
            .copied()
            .or_else(|| {
                exec_ranges
                    .iter()
                    .find(|(start, finish)| *addr >= *start && *addr < *finish)
                    .map(|(_, finish)| *finish)
            })
            .unwrap_or(*addr);
        entries.push(FunctionInfo {
            address: *addr,
            name,
            size: end.saturating_sub(*addr),
            kind,
        });
    }
    entries
}

pub fn resolve_function_name(
    pe: &PeImage,
    modules: &[ModuleInfo],
    pe_path: Option<&str>,
    addr: Address,
) -> Option<String> {
    let rva = address_to_rva(pe, modules, pe_path, addr)?;
    pe.exports
        .iter()
        .find(|e| e.rva as u64 == rva && e.forwarder.is_none())
        .and_then(|e| e.name.clone())
}

pub fn pe_static_address(
    pe: &PeImage,
    modules: &[ModuleInfo],
    pe_path: Option<&str>,
    addr: Address,
) -> Option<Address> {
    address_to_rva(pe, modules, pe_path, addr).map(|rva| pe.info.image_base + rva)
}

fn main_module<'a>(modules: &'a [ModuleInfo], pe_path: Option<&str>) -> Option<&'a ModuleInfo> {
    let name = pe_path.and_then(|p| p.rsplit(['\\', '/']).next())?;
    modules.iter().find(|m| m.name.eq_ignore_ascii_case(name))
}

fn image_span(pe: &PeImage) -> u64 {
    pe.sections
        .iter()
        .map(|s| s.virtual_address as u64 + s.virtual_size.max(s.raw_size) as u64)
        .max()
        .unwrap_or(0)
}

pub fn address_translation(
    pe: &PeImage,
    modules: &[ModuleInfo],
    pe_path: Option<&str>,
) -> Option<(Address, Address, u64)> {
    let module = main_module(modules, pe_path)?;
    Some((pe.info.image_base, module.base, image_span(pe)))
}

pub fn apply_address_translation(
    translation: Option<(Address, Address, u64)>,
    addr: Address,
) -> Address {
    let Some((pe_base, module_base, span)) = translation else {
        return addr;
    };
    if addr >= pe_base && addr < pe_base.saturating_add(span) {
        module_base + (addr - pe_base)
    } else {
        addr
    }
}

fn state_address_translation(state: &McpEngineState) -> Option<(Address, Address, u64)> {
    let pe = state.pe.as_ref()?;
    let modules = state
        .session
        .as_ref()
        .map(|s| s.modules.as_slice())
        .unwrap_or(&[]);
    address_translation(pe, modules, state.pe_path.as_deref())
}

fn address_to_rva(
    pe: &PeImage,
    modules: &[ModuleInfo],
    pe_path: Option<&str>,
    addr: Address,
) -> Option<u64> {
    let pe_name = pe_path.and_then(|p| p.rsplit(['\\', '/']).next());
    if let Some(module) = pe_name.and_then(|name| {
        modules.iter().find(|m| {
            m.name.eq_ignore_ascii_case(name)
                && addr >= m.base
                && addr < m.base.saturating_add(m.size)
        })
    }) {
        return Some(addr - module.base);
    }
    let rva = addr.checked_sub(pe.info.image_base)?;
    (rva < image_span(pe)).then_some(rva)
}

pub fn list_tools() -> Vec<McpToolDef> {
    vec![
        tool("pe_open", "Load a static PE32/PE32+ file", json!({
            "type": "object",
            "properties": { "path": { "type": "string" } },
            "required": ["path"]
        })),
        tool("pe_info", "Get PE file metadata, flags, and sections", json!({
            "type": "object",
            "properties": { "path": { "type": "string" } }
        })),
        tool("pe_imports", "List PE imported DLLs and functions", json!({
            "type": "object",
            "properties": { "path": { "type": "string" } }
        })),
        tool("pe_exports", "List PE exported functions", json!({
            "type": "object",
            "properties": { "path": { "type": "string" }, "limit": { "type": "integer" } }
        })),
        tool("pe_strings", "Extract ASCII and UTF-16LE strings", json!({
            "type": "object",
            "properties": { "path": { "type": "string" }, "min_len": { "type": "integer" }, "limit": { "type": "integer" } }
        })),
        tool("pe_iocs", "Extract IOCs (URLs, IPs, domains, paths, registry)", json!({
            "type": "object",
            "properties": { "path": { "type": "string" } }
        })),
        tool("disassemble", "Disassemble x86/x64 instructions (static PE or live process)", json!({
            "type": "object",
            "properties": { "address": { "type": "string" }, "count": { "type": "integer" } }
        })),
        tool("decompile", "Decompile function at address to C-like pseudocode", json!({
            "type": "object",
            "properties": { "address": { "type": "string" }, "name": { "type": "string" } }
        })),
        tool("cfg", "Build Control Flow Graph blocks and edges", json!({
            "type": "object",
            "properties": { "address": { "type": "string" } }
        })),
        tool("search", "Search static PE or live memory (ascii, wide, hex, asm, rop, value, magic, coderefs)", json!({
            "type": "object",
            "properties": { "mode": { "type": "string" }, "query": { "type": "string" } },
            "required": ["mode"]
        })),
        tool("patch_apply_1337", "Apply a .1337 patch to a static PE and write output", json!({
            "type": "object",
            "properties": {
                "pe_path": { "type": "string" },
                "patch_path": { "type": "string" },
                "out_path": { "type": "string" }
            },
            "required": ["pe_path", "patch_path", "out_path"]
        })),
        tool("debug_launch", "Launch an executable under the native Win32 debugger", json!({
            "type": "object",
            "properties": {
                "exe_path": { "type": "string" },
                "args": { "type": "string" },
                "tls_keylog": { "type": "boolean" }
            },
            "required": ["exe_path"]
        })),
        tool("debug_attach", "Attach the debugger to a running PID", json!({
            "type": "object",
            "properties": { "pid": { "type": "integer" } },
            "required": ["pid"]
        })),
        tool("debug_control", "Control execution: continue, step_into, step_over, step_out, step_back, until_return, until_syscall, run_to_user_code, run_to_cursor, refresh, restart, detach, stop", json!({
            "type": "object",
            "properties": { "action": { "type": "string" }, "address": { "type": "string" } },
            "required": ["action"]
        })),
        tool("debug_state", "Inspect live registers, callstack, stack, modules, threads, maps, or breakpoints", json!({
            "type": "object",
            "properties": { "view": { "type": "string" } },
            "required": ["view"]
        })),
        tool("debug_bp_add", "Set a breakpoint at hex address (kind: software, hardware, memory)", json!({
            "type": "object",
            "properties": {
                "address": { "type": "string" },
                "kind": { "type": "string" },
                "slot": { "type": "integer" },
                "size": { "type": "integer" },
                "condition": { "type": "string" }
            },
            "required": ["address"]
        })),
        tool("debug_bp_list", "List breakpoints with kind, enabled state, hit count and condition", json!({
            "type": "object",
            "properties": {}
        })),
        tool("debug_bp_remove", "Remove a breakpoint by id or hex address", json!({
            "type": "object",
            "properties": { "id": { "type": "integer" }, "address": { "type": "string" } }
        })),
        tool("debug_bp_toggle", "Enable, disable, toggle or set condition on a breakpoint by id or hex address", json!({
            "type": "object",
            "properties": {
                "id": { "type": "integer" },
                "address": { "type": "string" },
                "enabled": { "type": "boolean" },
                "condition": { "type": "string" }
            }
        })),
        tool("debug_eval", "Evaluate expression (rax, [rsp+8], 0x401000) in live target", json!({
            "type": "object",
            "properties": { "expr": { "type": "string" } },
            "required": ["expr"]
        })),
        tool("debug_security", "Run guards/monitors: anti_bsod, revert_anti_bsod, live_injection, memory_threats, threats_list, threats_apply, threats_revert, input_tracer", json!({
            "type": "object",
            "properties": {
                "action": { "type": "string" },
                "address": { "type": "string" },
                "data": { "type": "string" },
                "index": { "type": "integer" }
            },
            "required": ["action"]
        })),
        tool("debug_minidump", "Save a Windows minidump (.dmp) of the target process", json!({
            "type": "object",
            "properties": { "out_path": { "type": "string" }, "full_memory": { "type": "boolean" } },
            "required": ["out_path"]
        })),
        tool("functions", "Discover functions (entry, exports, call targets) in the static PE", json!({
            "type": "object",
            "properties": { "path": { "type": "string" } }
        })),
        tool("callgraph", "Build a call graph from disassembly at an address", json!({
            "type": "object",
            "properties": { "address": { "type": "string" } }
        })),
        tool("references", "Collect cross-references from disassembly at an address", json!({
            "type": "object",
            "properties": { "address": { "type": "string" }, "count": { "type": "integer" } }
        })),
        tool("seh", "Scan the live stack for SEH handler candidates", json!({
            "type": "object",
            "properties": {}
        })),
        tool("symbols", "List symbols from static imports/exports and live modules", json!({
            "type": "object",
            "properties": { "path": { "type": "string" } }
        })),
        tool("memory_read", "Read memory as a hex dump from static PE or live process", json!({
            "type": "object",
            "properties": { "address": { "type": "string" }, "size": { "type": "integer" } },
            "required": ["address"]
        })),
        tool("memory_write", "Write hex bytes to live process memory", json!({
            "type": "object",
            "properties": { "address": { "type": "string" }, "data": { "type": "string" } },
            "required": ["address", "data"]
        })),
        tool("debug_watch", "Manage watches: list, add, remove, clear", json!({
            "type": "object",
            "properties": { "action": { "type": "string" }, "expr": { "type": "string" }, "index": { "type": "integer" } },
            "required": ["action"]
        })),
        tool("debug_coverage", "Control coverage tracking: start, stop, clear, list", json!({
            "type": "object",
            "properties": { "action": { "type": "string" } },
            "required": ["action"]
        })),
        tool("debug_trace", "Control instruction trace: enable, disable, clear, list", json!({
            "type": "object",
            "properties": { "action": { "type": "string" } },
            "required": ["action"]
        })),
        tool("debug_patch", "Inspect, import, export or revert live patches: list, import, export, revert", json!({
            "type": "object",
            "properties": {
                "action": { "type": "string" },
                "path": { "type": "string" },
                "out_path": { "type": "string" },
                "index": { "type": "integer" }
            },
            "required": ["action"]
        })),
    ]
}

pub fn call_tool(state: &mut McpEngineState, name: &str, args: &Value) -> Value {
    let sequence = state.activity.begin(name, args);
    let outcome = dispatch_tool(state, name, args);
    let (is_error, summary) = match &outcome {
        Ok(text) => (false, summarize_text(text, 160)),
        Err(err) => (true, summarize_text(err, 160)),
    };
    state.activity.finish(sequence, is_error, summary);
    match outcome {
        Ok(text) => mcp_tool_result(text, false),
        Err(err) => mcp_tool_result(err, true),
    }
}

fn dispatch_tool(
    state: &mut McpEngineState,
    name: &str,
    args: &Value,
) -> std::result::Result<String, String> {
    match name {
        "pe_open" => {
            let path = req_str(args, "path")?;
            load_pe(state, path)?;
            Ok(format!("Loaded PE: {path}"))
        }
        "pe_info" => {
            ensure_pe_from_args(state, args)?;
            let pe = state.pe.as_ref().ok_or("no PE loaded")?;
            let i = &pe.info;
            Ok(json!({
                "arch": format!("{:?}", i.arch),
                "image_base": format!("0x{:x}", i.image_base),
                "entry_point_rva": format!("0x{:x}", i.entry_point_rva),
                "characteristics": i.characteristics_flags,
                "dll_characteristics": i.dll_characteristics_flags,
                "pdb": i.pdb_path,
                "sections": pe.sections.iter().map(|s| json!({
                    "name": s.name,
                    "va": format!("0x{:x}", s.virtual_address),
                    "vsize": s.virtual_size,
                    "entropy": s.entropy,
                })).collect::<Vec<_>>()
            })
            .to_string())
        }
        "pe_imports" => {
            ensure_pe_from_args(state, args)?;
            let pe = state.pe.as_ref().ok_or("no PE loaded")?;
            let out: Vec<Value> = pe
                .imports
                .iter()
                .map(|m| {
                    json!({
                        "dll": m.dll_name,
                        "functions": m.functions.iter().map(|f| f.name.clone().unwrap_or_else(|| format!("#{}", f.ordinal.unwrap_or(0)))).collect::<Vec<_>>()
                    })
                })
                .collect();
            Ok(serde_json::to_string_pretty(&out).unwrap_or_default())
        }
        "pe_exports" => {
            ensure_pe_from_args(state, args)?;
            let pe = state.pe.as_ref().ok_or("no PE loaded")?;
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(200) as usize;
            let out: Vec<Value> = pe
                .exports
                .iter()
                .take(limit)
                .map(|e| json!({ "ordinal": e.ordinal, "rva": format!("0x{:x}", e.rva), "name": e.name, "forwarder": e.forwarder }))
                .collect();
            Ok(serde_json::to_string_pretty(&out).unwrap_or_default())
        }
        "pe_strings" => {
            ensure_pe_from_args(state, args)?;
            let pe = state.pe.as_ref().ok_or("no PE loaded")?;
            let min_len = args.get("min_len").and_then(|v| v.as_u64()).unwrap_or(5) as usize;
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(200) as usize;
            let out: Vec<String> = extract_strings(pe, min_len)
                .into_iter()
                .take(limit)
                .map(|s| format!("0x{:08x}: {}", s.offset, s.value))
                .collect();
            Ok(out.join("\n"))
        }
        "pe_iocs" => {
            ensure_pe_from_args(state, args)?;
            let pe = state.pe.as_ref().ok_or("no PE loaded")?;
            let strings = extract_strings(pe, 4);
            let out: Vec<String> = extract_iocs(&strings)
                .into_iter()
                .map(|i| format!("[{:?}] {}", i.kind, i.value))
                .collect();
            Ok(out.join("\n"))
        }
        "disassemble" => {
            let count = args.get("count").and_then(|v| v.as_u64()).unwrap_or(25) as usize;
            let (src, arch, default_addr) = active_source(state)?;
            let addr = args
                .get("address")
                .and_then(|v| v.as_str())
                .and_then(parse_hex)
                .unwrap_or(default_addr);
            let insns = disassemble_from(src.as_ref(), arch, addr, count * 15, count)
                .map_err(|e| e.to_string())?;
            Ok(insns
                .into_iter()
                .map(|i| format!("0x{:016x}: {}", i.address, i.text))
                .collect::<Vec<_>>()
                .join("\n"))
        }
        "decompile" => {
            let (src, arch, default_addr) = active_source(state)?;
            let addr = args
                .get("address")
                .and_then(|v| v.as_str())
                .and_then(parse_hex)
                .unwrap_or(default_addr);
            let fn_name = args
                .get("name")
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .or_else(|| {
                    let pe = state.pe.as_ref()?;
                    let modules = state
                        .session
                        .as_ref()
                        .map(|s| s.modules.as_slice())
                        .unwrap_or(&[]);
                    resolve_function_name(pe, modules, state.pe_path.as_deref(), addr)
                });
            let ghidra_target = match (state.pe.as_ref(), state.pe_path.as_deref()) {
                (Some(pe), Some(path)) => {
                    let modules = state
                        .session
                        .as_ref()
                        .map(|s| s.modules.as_slice())
                        .unwrap_or(&[]);
                    pe_static_address(pe, modules, Some(path), addr)
                        .map(|static_addr| (path, static_addr))
                }
                _ => None,
            };
            decompile_pseudocode(
                src.as_ref(),
                arch,
                addr,
                fn_name.as_deref(),
                ghidra_target,
            )
            .map_err(|e| e.to_string())
        }
        "cfg" => {
            let (src, arch, default_addr) = active_source(state)?;
            let addr = args
                .get("address")
                .and_then(|v| v.as_str())
                .and_then(parse_hex)
                .unwrap_or(default_addr);
            let cfg = build_cfg(src.as_ref(), arch, addr, 2048).map_err(|e| e.to_string())?;
            let blocks: Vec<Value> = cfg
                .blocks
                .values()
                .map(|b| {
                    json!({
                        "start": format!("0x{:x}", b.start),
                        "end": format!("0x{:x}", b.end),
                        "insns": b.instructions.iter().map(|i| i.text.clone()).collect::<Vec<_>>(),
                        "edges": b.edges.iter().map(|e| format!("{e:?}")).collect::<Vec<_>>(),
                    })
                })
                .collect();
            Ok(serde_json::to_string_pretty(&blocks).unwrap_or_default())
        }
        "search" => {
            let mode = req_str(args, "mode")?;
            let query = args.get("query").and_then(|v| v.as_str()).unwrap_or("");
            let (src, arch, _) = active_source(state)?;
            let hits: Vec<String> = match mode {
                "ascii" => search_ascii(src.as_ref(), query, false)
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .take(100)
                    .map(|h| format!("0x{:x}: {}", h.address, h.detail))
                    .collect(),
                "wide" => search_wide(src.as_ref(), query, false)
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .take(100)
                    .map(|h| format!("0x{:x}: {}", h.address, h.detail))
                    .collect(),
                "hex" => search_hex(src.as_ref(), query)
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .take(100)
                    .map(|h| format!("0x{:x}: {}", h.address, h.detail))
                    .collect(),
                "asm" => search_assembly(src.as_ref(), arch, query)
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .take(100)
                    .map(|h| format!("0x{:x}: {}", h.address, h.detail))
                    .collect(),
                "rop" => search_rop_gadgets(src.as_ref(), arch, 3)
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .take(100)
                    .map(|g| format!("0x{:x}: {}", g.address, g.instructions.join(" ; ")))
                    .collect(),
                "value" => {
                    let v = parse_hex(query).ok_or("invalid hex value")?;
                    search_value(src.as_ref(), v, 8)
                        .map_err(|e| e.to_string())?
                        .into_iter()
                        .take(100)
                        .map(|h| format!("0x{:x}: {}", h.address, h.detail))
                        .collect()
                }
                "magic" => search_magic(src.as_ref())
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .take(100)
                    .map(|h| format!("0x{:x}: {}", h.address, h.detail))
                    .collect(),
                "coderefs" => {
                    let target = parse_hex(query).ok_or("invalid hex address")?;
                    search_code_refs_in_source(src.as_ref(), arch, target)
                        .map_err(|e| e.to_string())?
                        .into_iter()
                        .take(100)
                        .map(|x| format!("0x{:x} -> 0x{:x} ({:?})", x.from, x.to, x.kind))
                        .collect()
                }
                _ => return Err(format!("unknown search mode: {mode}")),
            };
            Ok(hits.join("\n"))
        }
        "patch_apply_1337" => {
            let pe_path = req_str(args, "pe_path")?;
            let patch_path = req_str(args, "patch_path")?;
            let out_path = req_str(args, "out_path")?;
            let bytes = fs::read(pe_path).map_err(|e| e.to_string())?;
            let pe = PeImage::parse(bytes).map_err(|e| e.to_string())?;
            let patch_text = fs::read_to_string(patch_path).map_err(|e| e.to_string())?;
            let records = parse_1337(&patch_text).map_err(|e| e.to_string())?;
            let mod_name = Path::new(pe_path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("target.exe");
            let mut hex = StaticHexBuffer::from_pe(&pe, mod_name);
            let count = hex.apply_1337(&pe, &records).map_err(|e| e.to_string())?;
            fs::write(out_path, hex.bytes()).map_err(|e| e.to_string())?;
            Ok(format!("Applied {count} byte patches -> {out_path}"))
        }
        "debug_launch" => {
            let exe = req_str(args, "exe_path")?;
            let cmd_args = args.get("args").and_then(|v| v.as_str()).unwrap_or("");
            let tls = args
                .get("tls_keylog")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let env_block = tls.then(|| build_sslkeylogfile_env(Path::new("sslkeylog_session.log")));
            let sess = DebugSession::launch(exe, cmd_args, env_block.as_deref())
                .map_err(|e| e.to_string())?;
            let pid = sess.pid;
            let tid = sess.active_tid;
            state.session = Some(sess);
            let _ = load_pe(state, exe);
            Ok(format!("Launched PID={pid} TID={tid}"))
        }
        "debug_attach" => {
            let pid = args
                .get("pid")
                .and_then(|v| v.as_u64())
                .ok_or("missing pid")? as u32;
            let sess = DebugSession::attach(pid).map_err(|e| e.to_string())?;
            let tid = sess.active_tid;
            state.session = Some(sess);
            Ok(format!("Attached PID={pid} TID={tid}"))
        }
        "debug_control" => {
            let action = req_str(args, "action")?;
            let sess = state.session.as_mut().ok_or("no active debug session")?;
            let mut process_exited = false;
            let mut stop_outcome = |reason: rdbg_core::StopReason| {
                if matches!(&reason, rdbg_core::StopReason::ProcessExit(_)) {
                    process_exited = true;
                }
                format!("{reason:?}")
            };
            let res = match action {
                "continue" => stop_outcome(sess.continue_run().map_err(|e| e.to_string())?),
                "step_into" => stop_outcome(sess.step_into().map_err(|e| e.to_string())?),
                "step_over" => stop_outcome(sess.step_over().map_err(|e| e.to_string())?),
                "step_out" => stop_outcome(sess.step_out().map_err(|e| e.to_string())?),
                "step_back" => format!("{:?}", sess.step_back().map_err(|e| e.to_string())?),
                "until_return" => stop_outcome(sess.until_return().map_err(|e| e.to_string())?),
                "until_syscall" => stop_outcome(sess.until_syscall().map_err(|e| e.to_string())?),
                "run_to_user_code" => {
                    stop_outcome(sess.run_to_user_code().map_err(|e| e.to_string())?)
                }
                "run_to_cursor" => {
                    let addr = args
                        .get("address")
                        .and_then(|v| v.as_str())
                        .and_then(parse_hex)
                        .ok_or("missing hex address")?;
                    stop_outcome(sess.run_to_cursor(addr).map_err(|e| e.to_string())?)
                }
                "refresh" => {
                    sess.refresh_state().map_err(|e| e.to_string())?;
                    "refreshed".into()
                }
                "restart" => {
                    sess.restart().map_err(|e| e.to_string())?;
                    "restarted".into()
                }
                "detach" => {
                    if let Some(s) = state.session.take() {
                        s.detach().map_err(|e| e.to_string())?;
                    }
                    "detached".into()
                }
                "stop" => {
                    if let Some(s) = state.session.take() {
                        s.stop().map_err(|e| e.to_string())?;
                    }
                    "stopped".into()
                }
                _ => return Err(format!("unknown action: {action}")),
            };
            if process_exited {
                state.session = None;
            }
            Ok(res)
        }
        "debug_state" => {
            let view = req_str(args, "view")?;
            let sess = state.session.as_ref().ok_or("no active debug session")?;
            match view {
                "registers" => {
                    let r = sess.registers().map_err(|e| e.to_string())?;
                    Ok(json!({
                        "rip": format!("0x{:x}", r.rip),
                        "rsp": format!("0x{:x}", r.rsp),
                        "rbp": format!("0x{:x}", r.rbp),
                        "rax": format!("0x{:x}", r.rax),
                        "rbx": format!("0x{:x}", r.rbx),
                        "rcx": format!("0x{:x}", r.rcx),
                        "rdx": format!("0x{:x}", r.rdx),
                        "rsi": format!("0x{:x}", r.rsi),
                        "rdi": format!("0x{:x}", r.rdi),
                        "r8": format!("0x{:x}", r.r8),
                        "r9": format!("0x{:x}", r.r9),
                        "rflags": format!("0x{:x}", r.rflags),
                    })
                    .to_string())
                }
                "callstack" => {
                    let frames = sess.callstack(20).map_err(|e| e.to_string())?;
                    Ok(frames
                        .into_iter()
                        .map(|f| format!("#{} 0x{:x} sp 0x{:x} {}", f.index, f.address, f.sp, f.symbol))
                        .collect::<Vec<_>>()
                        .join("\n"))
                }
                "stack" => {
                    let rows = sess.read_stack(16).map_err(|e| e.to_string())?;
                    Ok(rows
                        .into_iter()
                        .map(|(sp, val)| format!("0x{sp:016x}: 0x{val:016x}"))
                        .collect::<Vec<_>>()
                        .join("\n"))
                }
                "modules" => Ok(sess
                    .modules
                    .iter()
                    .map(|m| format!("0x{:x}..0x{:x} {} ({})", m.base, m.base + m.size, m.name, m.path))
                    .collect::<Vec<_>>()
                    .join("\n")),
                "threads" => Ok(sess
                    .threads
                    .iter()
                    .map(|t| format!("tid={} ip=0x{:x} current={}", t.tid, t.instruction_pointer, t.tid == sess.active_tid))
                    .collect::<Vec<_>>()
                    .join("\n")),
                "maps" => Ok(sess
                    .regions
                    .iter()
                    .map(|r| format!("0x{:x} size=0x{:x} R={} W={} X={} priv={}", r.base, r.size, r.protection.read, r.protection.write, r.protection.execute, r.is_private))
                    .collect::<Vec<_>>()
                    .join("\n")),
                "breakpoints" => Ok(sess
                    .breakpoints
                    .list()
                    .into_iter()
                    .map(|bp| format!("#{} 0x{:x} {:?} enabled={} hits={}", bp.id, bp.address, bp.kind, bp.enabled, bp.hit_count))
                    .collect::<Vec<_>>()
                    .join("\n")),
                _ => Err(format!("unknown view: {view}")),
            }
        }
        "debug_bp_add" => {
            let addr = req_str(args, "address")
                .and_then(|s| parse_hex(s).ok_or_else(|| "invalid hex address".to_string()))?;
            let kind = args.get("kind").and_then(|v| v.as_str()).unwrap_or("software");
            let sess = state.session.as_mut().ok_or("no active debug session")?;
            let (id, label) = match kind.to_ascii_lowercase().as_str() {
                "software" | "sw" => {
                    let id = sess
                        .breakpoints
                        .add_software(sess.process_handle(), addr)
                        .map_err(|e| e.to_string())?;
                    (id, "software")
                }
                "hardware" | "hw" => {
                    let slot = args.get("slot").and_then(|v| v.as_u64()).unwrap_or(0) as u8;
                    let size = args.get("size").and_then(|v| v.as_u64()).unwrap_or(1) as u8;
                    let id = sess
                        .breakpoints
                        .add_hardware(sess.active_tid, addr, slot, size)
                        .map_err(|e| e.to_string())?;
                    (id, "hardware")
                }
                "memory" | "mem" => {
                    let size = args.get("size").and_then(|v| v.as_u64()).unwrap_or(0x1000);
                    let id = sess
                        .breakpoints
                        .add_memory(sess.process_handle(), addr, size)
                        .map_err(|e| e.to_string())?;
                    (id, "memory")
                }
                other => return Err(format!("unknown breakpoint kind: {other}")),
            };
            if let Some(cond) = args.get("condition").and_then(|v| v.as_str()) {
                sess.set_breakpoint_condition(id, Some(cond.to_string()))
                    .map_err(|e| e.to_string())?;
            }
            Ok(format!("Breakpoint #{id} ({label}) set at 0x{addr:x}"))
        }
        "debug_bp_list" => {
            let sess = state.session.as_ref().ok_or("no active debug session")?;
            Ok(sess
                .breakpoints
                .list()
                .into_iter()
                .map(|bp| {
                    let cond = bp
                        .condition
                        .as_deref()
                        .map(|c| format!(" if {c}"))
                        .unwrap_or_default();
                    format!(
                        "#{} 0x{:x} {:?} enabled={} hits={}{}",
                        bp.id, bp.address, bp.kind, bp.enabled, bp.hit_count, cond
                    )
                })
                .collect::<Vec<_>>()
                .join("\n"))
        }
        "debug_bp_remove" => {
            let sess = state.session.as_mut().ok_or("no active debug session")?;
            let ids = resolve_breakpoint_ids(sess, args)?;
            for &id in &ids {
                sess.remove_breakpoint(id).map_err(|e| e.to_string())?;
            }
            Ok(format!("Removed breakpoint(s): {}", ids.iter().map(|id| format!("#{id}")).collect::<Vec<_>>().join(", ")))
        }
        "debug_bp_toggle" => {
            let sess = state.session.as_mut().ok_or("no active debug session")?;
            let ids = resolve_breakpoint_ids(sess, args)?;
            let requested = args.get("enabled").and_then(|v| v.as_bool());
            let requested_cond = args.get("condition").and_then(|v| v.as_str());
            let mut lines = Vec::new();
            for id in ids {
                if let Some(cond) = requested_cond {
                    sess.set_breakpoint_condition(id, Some(cond.to_string()))
                        .map_err(|e| e.to_string())?;
                }
                if requested.is_some() || requested_cond.is_none() {
                    let current = sess
                        .breakpoints
                        .find_by_id(id)
                        .map(|bp| bp.enabled)
                        .ok_or_else(|| format!("breakpoint #{id} not found"))?;
                    let target = requested.unwrap_or(!current);
                    sess.set_breakpoint_enabled(id, target)
                        .map_err(|e| e.to_string())?;
                    lines.push(format!(
                        "#{id} {}",
                        if target { "enabled" } else { "disabled" }
                    ));
                } else {
                    lines.push(format!("#{id} condition updated"));
                }
            }
            Ok(lines.join("\n"))
        }
        "debug_eval" => {
            let expr = req_str(args, "expr")?;
            let sess = state.session.as_ref().ok_or("no active debug session")?;
            let val = sess.eval(expr).map_err(|e| e.to_string())?;
            Ok(format!("0x{val:x} ({val})"))
        }
        "debug_security" => {
            let action = req_str(args, "action")?;
            match action {
                "anti_bsod" => {
                    let (report, guards) = {
                        let sess = state.session.as_ref().ok_or("no active debug session")?;
                        apply_anti_bsod_guards(sess.process_handle(), sess.pid, &sess.modules)
                    };
                    state.applied_guards.extend(guards);
                    Ok(format_guard_report_lines(&report).join("\n"))
                }
                "revert_anti_bsod" => {
                    let reverted = {
                        let sess = state.session.as_ref().ok_or("no active debug session")?;
                        revert_anti_bsod_guards(sess.process_handle(), &state.applied_guards)
                            .map_err(|e| e.to_string())?
                    };
                    state.applied_guards.clear();
                    Ok(format!("Reverted {reverted} anti-BSOD guards"))
                }
                "live_injection" => {
                    let sess = state.session.as_ref().ok_or("no active debug session")?;
                    let findings = scan_live_injection(&sess.regions, &sess.threads, &sess.modules);
                    Ok(findings
                        .into_iter()
                        .map(|f| format!("[{}] 0x{:x} {}", f.kind, f.address, f.detail))
                        .collect::<Vec<_>>()
                        .join("\n"))
                }
                "memory_threats" => {
                    let sess = state.session.as_ref().ok_or("no active debug session")?;
                    let mem = sess.memory();
                    let candidates = scan_memory_threats(&mem, &sess.regions);
                    Ok(candidates
                        .into_iter()
                        .map(|c| format!("0x{:x} size=0x{:x} rwx={} {}", c.address, c.size, c.rwx, c.reason))
                        .collect::<Vec<_>>()
                        .join("\n"))
                }
                "threats_list" => Ok(state
                    .threat_patches
                    .iter()
                    .enumerate()
                    .map(|(i, p)| {
                        format!(
                            "#{} 0x{:x} len={} {} -> {}",
                            i,
                            p.address,
                            p.patched.len(),
                            p.original.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                            p.patched.iter().map(|b| format!("{b:02x}")).collect::<String>()
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")),
                "threats_apply" => {
                    let addr = req_str(args, "address")
                        .and_then(|s| parse_hex(s).ok_or_else(|| "invalid hex address".to_string()))?;
                    let data = parse_hex_bytes(req_str(args, "data")?)?;
                    let patch = {
                        let sess = state.session.as_ref().ok_or("no active debug session")?;
                        apply_reversible_threat_patch(sess.process_handle(), addr, &data)
                            .map_err(|e| e.to_string())?
                    };
                    let len = patch.patched.len();
                    state.threat_patches.push(patch);
                    Ok(format!("Applied reversible threat patch at 0x{addr:x} ({len} bytes)"))
                }
                "threats_revert" => {
                    if let Some(index) = args.get("index").and_then(|v| v.as_u64()) {
                        let index = index as usize;
                        let patch = state
                            .threat_patches
                            .get(index)
                            .cloned()
                            .ok_or_else(|| format!("threat patch index out of range: {index}"))?;
                        {
                            let sess = state.session.as_ref().ok_or("no active debug session")?;
                            revert_threat_patch(sess.process_handle(), &patch)
                                .map_err(|e| e.to_string())?;
                        }
                        state.threat_patches.remove(index);
                        return Ok(format!("Reverted threat patch #{index} at 0x{:x}", patch.address));
                    }
                    let mut reverted = 0usize;
                    while let Some(patch) = state.threat_patches.last().cloned() {
                        {
                            let sess = state.session.as_ref().ok_or("no active debug session")?;
                            revert_threat_patch(sess.process_handle(), &patch)
                                .map_err(|e| e.to_string())?;
                        }
                        state.threat_patches.pop();
                        reverted += 1;
                    }
                    Ok(format!("Reverted {reverted} threat patches"))
                }
                "input_tracer" => {
                    let sess = state.session.as_ref().ok_or("no active debug session")?;
                    let s = inspect_input_state(sess.pid, sess.active_tid);
                    Ok(format!(
                        "pid={} fg_target={} title='{}' focus=0x{:x} active=0x{:x} (no keystrokes recorded)",
                        s.target_pid, s.foreground_belongs_to_target, s.foreground_title, s.focus_hwnd, s.active_hwnd
                    ))
                }
                _ => Err(format!("unknown security action: {action}")),
            }
        }
        "debug_minidump" => {
            let out_path = req_str(args, "out_path")?;
            let full = args
                .get("full_memory")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let sess = state.session.as_ref().ok_or("no active debug session")?;
            sess.save_minidump(Path::new(out_path), full)
                .map_err(|e| e.to_string())?;
            Ok(format!("Saved minidump -> {out_path}"))
        }
        "functions" => {
            ensure_pe_from_args(state, args)?;
            let translation = state_address_translation(state);
            let pe = state.pe.as_ref().ok_or("no PE loaded")?;
            let functions = discover_pe_functions(pe);
            Ok(functions
                .into_iter()
                .map(|f| {
                    let addr = apply_address_translation(translation, f.address);
                    format!(
                        "0x{:016x} {:<40} {:<8} size=0x{:x}",
                        addr, f.name, f.kind, f.size
                    )
                })
                .collect::<Vec<_>>()
                .join("\n"))
        }
        "callgraph" => {
            let (src, arch, default_addr) = active_source(state)?;
            let addr = args
                .get("address")
                .and_then(|v| v.as_str())
                .and_then(parse_hex)
                .unwrap_or(default_addr);
            let insns = disassemble_from(src.as_ref(), arch, addr, 4096, 256)
                .map_err(|e| e.to_string())?;
            let graph = build_call_graph(&insns, &[(addr, format!("sub_{addr:x}"))]);
            Ok(graph
                .nodes
                .values()
                .map(|n| {
                    format!(
                        "0x{:x} {} callers=[{}] callees=[{}]",
                        n.address,
                        n.name,
                        n.callers.iter().map(|a| format!("0x{a:x}")).collect::<Vec<_>>().join(","),
                        n.callees.iter().map(|a| format!("0x{a:x}")).collect::<Vec<_>>().join(",")
                    )
                })
                .collect::<Vec<_>>()
                .join("\n"))
        }
        "references" => {
            let (src, arch, default_addr) = active_source(state)?;
            let addr = args
                .get("address")
                .and_then(|v| v.as_str())
                .and_then(parse_hex)
                .unwrap_or(default_addr);
            let count = args
                .get("count")
                .and_then(|v| v.as_u64())
                .unwrap_or(400)
                .min(4000) as usize;
            let insns = disassemble_from(src.as_ref(), arch, addr, 4096, count)
                .map_err(|e| e.to_string())?;
            Ok(collect_xrefs(&insns)
                .into_iter()
                .map(|x| format!("{:?} 0x{:x} -> 0x{:x}", x.kind, x.from, x.to))
                .collect::<Vec<_>>()
                .join("\n"))
        }
        "seh" => {
            let sess = state.session.as_ref().ok_or("no active debug session")?;
            let rsp = sess.registers().map_err(|e| e.to_string())?.rsp;
            let stack = sess
                .memory()
                .read_exact(rsp, 0x1000)
                .map_err(|e| e.to_string())?;
            let mut found: BTreeMap<Address, (Address, String)> = BTreeMap::new();
            for (i, chunk) in stack.chunks_exact(8).enumerate() {
                let val = u64::from_le_bytes([
                    chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6],
                    chunk[7],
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
                    found
                        .entry(val)
                        .or_insert((rsp + (i * 8) as u64, String::from("<exec region>")));
                }
            }
            Ok(found
                .into_iter()
                .map(|(handler, (slot, module))| {
                    format!("slot=0x{slot:x} handler=0x{handler:x} {module}")
                })
                .collect::<Vec<_>>()
                .join("\n"))
        }
        "symbols" => {
            ensure_pe_from_args(state, args)?;
            let translation = state_address_translation(state);
            let mut lines: Vec<String> = Vec::new();
            if let Some(pe) = &state.pe {
                let base = pe.info.image_base;
                for e in &pe.exports {
                    let name = e.name.as_deref().unwrap_or("<ordinal>");
                    let addr = apply_address_translation(translation, base + e.rva as u64);
                    lines.push(format!("export 0x{addr:x} {name}"));
                }
                for imp in &pe.imports {
                    for f in &imp.functions {
                        let name = f
                            .name
                            .clone()
                            .unwrap_or_else(|| format!("#{}", f.ordinal.unwrap_or(0)));
                        let addr = apply_address_translation(translation, base + f.iat_rva as u64);
                        lines.push(format!("import 0x{addr:x} {}!{name}", imp.dll_name));
                    }
                }
            }
            if let Some(sess) = &state.session {
                for m in &sess.modules {
                    lines.push(format!(
                        "module 0x{:x} {} entry=0x{:x}",
                        m.base, m.name, m.entry_point
                    ));
                }
            }
            Ok(lines.join("\n"))
        }
        "memory_read" => {
            let (src, _, _) = active_source(state)?;
            let addr = req_str(args, "address")
                .and_then(|s| parse_hex(s).ok_or_else(|| "invalid hex address".to_string()))?;
            let size = args
                .get("size")
                .and_then(|v| v.as_u64())
                .unwrap_or(256)
                .min(4096) as usize;
            let bytes = src.read_exact(addr, size).map_err(|e| e.to_string())?;
            Ok(bytes
                .chunks(16)
                .enumerate()
                .map(|(row, chunk)| {
                    let row_addr = addr + (row * 16) as u64;
                    let hex: String = chunk.iter().map(|b| format!("{b:02x} ")).collect();
                    let ascii: String = chunk
                        .iter()
                        .map(|&b| if (0x20..=0x7E).contains(&b) { b as char } else { '.' })
                        .collect();
                    format!("0x{row_addr:016x}  {hex:<48} |{ascii}|")
                })
                .collect::<Vec<_>>()
                .join("\n"))
        }
        "memory_write" => {
            let addr = req_str(args, "address")
                .and_then(|s| parse_hex(s).ok_or_else(|| "invalid hex address".to_string()))?;
            let data = parse_hex_bytes(req_str(args, "data")?)?;
            let sess = state.session.as_mut().ok_or("no active debug session")?;
            let written = sess
                .write_memory_patch(addr, &data)
                .map_err(|e| e.to_string())?;
            Ok(format!("Wrote {written} bytes at 0x{addr:x}"))
        }
        "debug_watch" => {
            let action = req_str(args, "action")?;
            let sess = state.session.as_mut().ok_or("no active debug session")?;
            match action {
                "list" => Ok(sess
                    .evaluate_watches()
                    .into_iter()
                    .map(|w| match w.value {
                        Ok(v) => format!("{} = 0x{v:x}", w.expression),
                        Err(e) => format!("{} = error: {e}", w.expression),
                    })
                    .collect::<Vec<_>>()
                    .join("\n")),
                "add" => {
                    let expr = req_str(args, "expr")?.to_string();
                    sess.watches.push(expr.clone());
                    Ok(format!("Watch added: {expr}"))
                }
                "remove" => {
                    let index = args
                        .get("index")
                        .and_then(|v| v.as_u64())
                        .ok_or("missing index")? as usize;
                    if index >= sess.watches.len() {
                        return Err(format!("watch index out of range: {index}"));
                    }
                    let removed = sess.watches.remove(index);
                    Ok(format!("Watch removed: {removed}"))
                }
                "clear" => {
                    sess.watches.clear();
                    Ok("Watches cleared".into())
                }
                _ => Err(format!("unknown watch action: {action}")),
            }
        }
        "debug_coverage" => {
            let action = req_str(args, "action")?;
            let sess = state.session.as_mut().ok_or("no active debug session")?;
            match parse_coverage_action(Some(action)) {
                Some(CoverageAction::Start) => {
                    sess.coverage.recording = true;
                    Ok("Coverage recording started".into())
                }
                Some(CoverageAction::Stop) => {
                    sess.coverage.recording = false;
                    Ok("Coverage recording stopped".into())
                }
                Some(CoverageAction::Clear) => {
                    sess.coverage.clear();
                    Ok("Coverage cleared".into())
                }
                Some(CoverageAction::List) => Ok(sess
                    .coverage
                    .hits()
                    .iter()
                    .map(|(addr, count)| format!("0x{addr:x}: {count} hits"))
                    .collect::<Vec<_>>()
                    .join("\n")),
                None => Err(format!("unknown coverage action: {action}")),
            }
        }
        "debug_trace" => {
            let action = req_str(args, "action")?;
            let sess = state.session.as_mut().ok_or("no active debug session")?;
            match parse_trace_action(Some(action)) {
                Some(TraceAction::Enable) => {
                    sess.trace.enabled = true;
                    Ok("Trace enabled".into())
                }
                Some(TraceAction::Disable) => {
                    sess.trace.enabled = false;
                    Ok("Trace disabled".into())
                }
                Some(TraceAction::Clear) => {
                    sess.trace.clear();
                    Ok("Trace cleared".into())
                }
                Some(TraceAction::List) => Ok(sess
                    .trace
                    .entries()
                    .iter()
                    .map(|e| format!("[{}] 0x{:x} {}", e.index, e.address, e.instruction))
                    .collect::<Vec<_>>()
                    .join("\n")),
                None => Err(format!("unknown trace action: {action}")),
            }
        }
        "debug_patch" => {
            let action = req_str(args, "action")?;
            match parse_patch_action(Some(action)) {
                Some(PatchAction::List) => {
                    let sess = state.session.as_ref().ok_or("no active debug session")?;
                    Ok(sess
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
                        .collect::<Vec<_>>()
                        .join("\n"))
                }
                Some(PatchAction::Import) => {
                    let path = req_str(args, "path")?;
                    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
                    let records = parse_1337(&text).map_err(|e| e.to_string())?;
                    let sess = state.session.as_mut().ok_or("no active debug session")?;
                    let applied = sess.import_1337(&records).map_err(|e| e.to_string())?;
                    Ok(format!("Applied {applied} byte patches from {path}"))
                }
                Some(PatchAction::Export) => {
                    let out_path = req_str(args, "out_path")?;
                    let (text, count) = {
                        let sess = state.session.as_ref().ok_or("no active debug session")?;
                        let records = sess.export_1337();
                        (export_1337(&records), records.len())
                    };
                    fs::write(out_path, text).map_err(|e| e.to_string())?;
                    Ok(format!("Exported {count} patch records -> {out_path}"))
                }
                Some(PatchAction::Revert) => {
                    let sess = state.session.as_mut().ok_or("no active debug session")?;
                    if let Some(index) = args.get("index").and_then(|v| v.as_u64()) {
                        let (addr, len) = sess
                            .revert_patch(index as usize)
                            .map_err(|e| e.to_string())?;
                        Ok(format!("Reverted patch #{index}: {len} bytes at 0x{addr:x}"))
                    } else {
                        let len = sess.revert_all_patches().map_err(|e| e.to_string())?;
                        Ok(format!("Reverted all live patches ({len} bytes)"))
                    }
                }
                None => Err(format!("unknown patch action: {action}")),
            }
        }
        _ => Err(format!("unknown tool: {name}")),
    }
}

fn load_pe(state: &mut McpEngineState, path: &str) -> std::result::Result<(), String> {
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    let pe = PeImage::parse(bytes).map_err(|e| e.to_string())?;
    state.pe = Some(pe);
    state.pe_path = Some(path.to_string());
    rdbg_decompiler::ghidra::prewarm_ghidra(path);
    Ok(())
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
        return Ok((Box::new(sess.memory()), Arch::X64, rip));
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

fn parse_hex(s: &str) -> Option<u64> {
    u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok()
}

fn resolve_breakpoint_ids(
    sess: &DebugSession,
    args: &Value,
) -> std::result::Result<Vec<u32>, String> {
    if let Some(id) = args.get("id").and_then(|v| v.as_u64()) {
        return Ok(vec![id as u32]);
    }
    if let Some(addr) = args.get("address").and_then(|v| v.as_str()).and_then(parse_hex) {
        let ids = sess.breakpoints.ids_for_address(addr);
        if ids.is_empty() {
            return Err(format!("no breakpoint at 0x{addr:x}"));
        }
        return Ok(ids);
    }
    Err("missing id or address".into())
}

fn parse_hex_bytes(s: &str) -> std::result::Result<Vec<u8>, String> {
    let clean: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ',')
        .collect();
    if clean.len() % 2 != 0 {
        return Err("odd number of hex digits".into());
    }
    (0..clean.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&clean[i..i + 2], 16).map_err(|e| format!("invalid hex byte: {e}"))
        })
        .collect()
}

fn tool(name: &'static str, description: &'static str, input_schema: Value) -> McpToolDef {
    McpToolDef {
        name,
        description,
        input_schema,
    }
}
