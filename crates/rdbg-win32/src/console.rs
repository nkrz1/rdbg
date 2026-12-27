use std::fs;

use rdbg_core::{
    format_snapshot_diff, format_snapshot_summary, Address, Breakpoint, MemorySource, ModuleInfo,
    ThreadInfo,
};
use rdbg_pe::{export_1337, parse_1337, PeImage};

use crate::commands::{parse_coverage_action, parse_trace_action};
use crate::guards::{
    apply_anti_bsod_guards, format_guard_report_lines, revert_anti_bsod_guards, AppliedGuard,
};
use crate::session::{
    ApiHook, CallstackFrame, DebugSession, ProcessNode, TlsCallbackInfo, WatchEntry,
};
use crate::trace::ReverseHistory;
pub use crate::api_trace::{
    api_calls_to_csv, api_calls_to_json, filter_api_call_indices, format_api_call_detail,
    format_api_call_line, format_api_calls, format_filtered_api_calls, parse_export_format,
    ApiArgument, ApiCall, ApiExportFormat,
};
pub use crate::memory_map::{
    format_memory_map, format_memory_map_header, format_memory_map_row, format_memory_map_summary,
};

pub fn format_callstack(frames: &[CallstackFrame]) -> Vec<String> {
    frames
        .iter()
        .map(|f| format!("#{}  0x{:x}  sp=0x{:x}  {}", f.index, f.address, f.sp, f.symbol))
        .collect()
}

pub fn format_stack_rows(rows: &[(Address, u64)]) -> Vec<String> {
    rows.iter()
        .map(|(sp, val)| format!("0x{sp:x}: 0x{val:x}"))
        .collect()
}

pub fn format_modules(modules: &[ModuleInfo]) -> Vec<String> {
    modules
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
        .collect()
}

pub fn format_threads(threads: &[ThreadInfo], active_tid: u32) -> Vec<String> {
    threads
        .iter()
        .map(|t| {
            format!(
                "tid={} current={} ip=0x{:x} start=0x{:x} teb=0x{:x} suspended={}",
                t.tid,
                t.tid == active_tid,
                t.instruction_pointer,
                t.start_address,
                t.teb_address,
                t.suspended
            )
        })
        .collect()
}

pub fn format_breakpoints(breakpoints: &[&Breakpoint]) -> Vec<String> {
    breakpoints
        .iter()
        .map(|b| {
            let cond = b
                .condition
                .as_deref()
                .map(|c| format!("  if {c}"))
                .unwrap_or_default();
            let skip = if b.skip_count > 0 {
                format!("  skip={}", b.skip_count)
            } else {
                String::new()
            };
            format!(
                "#{}  0x{:x}  {:?}  enabled={}  hits={}{}{}",
                b.id, b.address, b.kind, b.enabled, b.hit_count, skip, cond
            )
        })
        .collect()
}

pub fn format_live_patches(patches: &[(Address, Vec<u8>, Vec<u8>, String, u64)]) -> Vec<String> {
    patches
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
        .collect()
}

pub fn format_watches(entries: &[WatchEntry]) -> Vec<String> {
    entries
        .iter()
        .map(|w| match &w.value {
            Ok(v) => format!("{} = 0x{v:x}", w.expression),
            Err(e) => format!("{} = error: {e}", w.expression),
        })
        .collect()
}

fn symbol_module_matches(module_name: &str, requested: &str) -> bool {
    if module_name.eq_ignore_ascii_case(requested) {
        return true;
    }
    let with_dll = format!("{requested}.dll");
    let with_exe = format!("{requested}.exe");
    module_name.eq_ignore_ascii_case(&with_dll) || module_name.eq_ignore_ascii_case(&with_exe)
}

fn parse_symbol_spec(spec: &str) -> Option<(&str, &str)> {
    let (module, export) = spec.split_once('!')?;
    let module = module.trim();
    let export = export.trim();
    if module.is_empty() || export.is_empty() {
        return None;
    }
    Some((module, export))
}

fn resolve_symbol_in_module(
    modules: &[ModuleInfo],
    module_name: &str,
    export_name: &str,
    depth: u8,
) -> Option<Address> {
    if depth > 8 {
        return None;
    }
    let module = modules
        .iter()
        .find(|m| symbol_module_matches(&m.name, module_name))?;
    let bytes = fs::read(&module.path).ok()?;
    let pe = PeImage::parse(bytes).ok()?;
    let exp = pe
        .exports
        .iter()
        .find(|e| e.name.as_deref() == Some(export_name))
        .or_else(|| {
            pe.exports.iter().find(|e| {
                e.name
                    .as_deref()
                    .map(|name| name.eq_ignore_ascii_case(export_name))
                    .unwrap_or(false)
            })
        })?;
    if let Some(forwarder) = &exp.forwarder {
        let (dll, name) = forwarder.rsplit_once('.')?;
        return resolve_symbol_in_module(modules, dll, name, depth + 1);
    }
    Some(module.base + exp.rva as u64)
}

pub fn resolve_symbol_address(modules: &[ModuleInfo], spec: &str) -> Option<Address> {
    if let Some((module, export)) = parse_symbol_spec(spec) {
        return resolve_symbol_in_module(modules, module, export, 0);
    }
    let export = spec.trim();
    if export.is_empty() {
        return None;
    }
    modules
        .iter()
        .find_map(|m| resolve_symbol_in_module(modules, &m.name, export, 0))
}

pub fn resolve_address_token(
    modules: &[ModuleInfo],
    token: &str,
) -> std::result::Result<Address, String> {
    let token = token.trim();
    if token.is_empty() {
        return Err(String::from("missing address or module!api symbol"));
    }
    if let Some(addr) = rdbg_core::parse_hex_u64(token) {
        return Ok(addr);
    }
    resolve_symbol_address(modules, token)
        .ok_or_else(|| format!("cannot resolve address or symbol: {token}"))
}

pub fn resolve_breakpoint_ids(
    sess: &DebugSession,
    token: Option<&str>,
) -> std::result::Result<Vec<u32>, String> {
    let Some(token) = token else {
        return Err("usage: <breakpoint id|address>".into());
    };
    if let Ok(ids) = sess.breakpoints.ids_from_token(token) {
        return Ok(ids);
    }
    let addr = resolve_address_token(&sess.modules, token)?;
    let ids = sess.breakpoints.ids_for_address(addr);
    if ids.is_empty() {
        Err(format!("no breakpoint at 0x{addr:x}"))
    } else {
        Ok(ids)
    }
}

pub fn add_software_breakpoint(sess: &mut DebugSession, addr: Address) -> std::result::Result<u32, String> {
    let process = sess.process_handle();
    let id = sess
        .breakpoints
        .add_software(process, addr)
        .map_err(|e| e.to_string())?;
    sess.events.record(
        sess.pid,
        sess.active_tid,
        crate::events::DiagnosticKind::BreakpointAdded,
        Some(addr),
        None,
        format!("breakpoint #{id} (software) added"),
    );
    Ok(id)
}

pub fn add_hardware_breakpoint(
    sess: &mut DebugSession,
    addr: Address,
    slot: u8,
    size: u8,
) -> std::result::Result<u32, String> {
    let id = sess
        .breakpoints
        .add_hardware(sess.active_tid, addr, slot, size)
        .map_err(|e| e.to_string())?;
    sess.events.record(
        sess.pid,
        sess.active_tid,
        crate::events::DiagnosticKind::BreakpointAdded,
        Some(addr),
        None,
        format!("breakpoint #{id} (hardware slot {slot} size {size}) added"),
    );
    Ok(id)
}

pub fn add_memory_breakpoint(
    sess: &mut DebugSession,
    addr: Address,
    size: u64,
) -> std::result::Result<u32, String> {
    let process = sess.process_handle();
    let id = sess
        .breakpoints
        .add_memory(process, addr, size)
        .map_err(|e| e.to_string())?;
    sess.events.record(
        sess.pid,
        sess.active_tid,
        crate::events::DiagnosticKind::BreakpointAdded,
        Some(addr),
        None,
        format!("breakpoint #{id} (memory size 0x{size:x}) added"),
    );
    Ok(id)
}

pub fn set_breakpoints_condition(
    sess: &mut DebugSession,
    ids: &[u32],
    condition: Option<String>,
) -> Vec<String> {
    ids.iter()
        .map(|&id| match sess.set_breakpoint_condition(id, condition.clone()) {
            Ok(()) => format!("breakpoint #{id} condition updated"),
            Err(e) => format!("bpc #{id} failed: {e}"),
        })
        .collect()
}

pub fn remove_breakpoints(sess: &mut DebugSession, ids: &[u32]) -> Vec<String> {
    ids.iter()
        .map(|&id| match sess.remove_breakpoint(id) {
            Ok(()) => format!("breakpoint #{id} removed"),
            Err(e) => format!("bc #{id} failed: {e}"),
        })
        .collect()
}

pub fn set_breakpoints_enabled(sess: &mut DebugSession, ids: &[u32], enable: bool) -> Vec<String> {
    ids.iter()
        .map(|&id| match sess.set_breakpoint_enabled(id, enable) {
            Ok(()) => format!(
                "breakpoint #{id} {}",
                if enable { "enabled" } else { "disabled" }
            ),
            Err(e) => format!("{} #{id} failed: {e}", if enable { "be" } else { "bd" }),
        })
        .collect()
}

pub fn watch_action(
    sess: &mut DebugSession,
    action: Option<&str>,
    expr: &str,
    index: Option<usize>,
) -> std::result::Result<Vec<String>, String> {
    match action.unwrap_or("list") {
        "add" => {
            if expr.is_empty() {
                return Err("usage: watch add <expr>".into());
            }
            sess.watches.push(expr.to_string());
            Ok(vec![format!("watch added: {expr}")])
        }
        "remove" => {
            let Some(index) = index.filter(|&i| i < sess.watches.len()) else {
                return Err("usage: watch remove <index>".into());
            };
            let removed = sess.watches.remove(index);
            Ok(vec![format!("watch removed: {removed}")])
        }
        "clear" => {
            sess.watches.clear();
            Ok(vec!["watches cleared".into()])
        }
        "list" => {
            let lines = format_watches(&sess.evaluate_watches());
            if lines.is_empty() {
                Ok(vec!["(no watches)".into()])
            } else {
                Ok(lines)
            }
        }
        other => Err(format!("unknown watch action: {other}")),
    }
}

/// Classify APIs that change state outside the debuggee (files, registry,
/// processes, network). Reverse debugging and step_back cannot undo them.
pub fn api_side_effect(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    let base = lower.rsplit('!').next().unwrap_or(&lower);
    match base {
        "writefile" | "writefileex" | "setfilepointer" | "setfilepointerex" | "flushfilebuffers"
        | "setendoffile" | "setfileattributesw" | "setfileattributesa" | "setfiletime"
        | "removefilew" | "removefilea" => Some("file write"),
        "createfilew" | "createfilea" | "createfile2" | "openfile" => Some("file open/create"),
        "deletefilew" | "deletefilea" | "deletefile2w" | "movefilew" | "movefilea"
        | "movefileexw" | "copyfilew" | "copyfilea" | "copyfile2" => Some("file delete/move"),
        "regsetvalueexw" | "regsetvalueexa" | "regsetvaluew" | "regsetvaluea"
        | "regcreatekeyexw" | "regcreatekeyexa" | "regdeletevaluew" | "regdeletevaluea"
        | "regdeletekeyexw" | "regdeletekeyexa" => Some("registry write"),
        "createprocessw" | "createprocessa" | "createprocessasusera" | "winexec"
        | "shellexecutew" | "shellexecutea" | "shellexecuteexw" | "shellexecuteexa" => {
            Some("process launch")
        }
        "urldownloadtofilew" | "urldownloadtofilea" | "internetopenw" | "internetopena"
        | "internetopenurlw" | "internetopenurla" | "winhttpopen" | "wsastartup" | "send"
        | "sendto" => Some("network"),
        "ntshutdownsystem" | "ntsetsystempowerstate" | "exitwindowsex" | "initiateshutdownexw"
        | "initiateshutdownw" | "ntraiseharderror" => Some("system shutdown/error"),
        _ => None,
    }
}

pub fn format_hooks(hooks: &[ApiHook]) -> Vec<String> {
    if hooks.is_empty() {
        return vec![String::from("(no hooks)")];
    }
    hooks
        .iter()
        .map(|hook| {
            format!(
                "0x{:x} {} ({})",
                hook.address,
                hook.name,
                if hook.auto { "api-trace" } else { "hook" }
            )
        })
        .collect()
}

fn is_hook_action(token: &str) -> bool {
    matches!(
        token,
        "add" | "remove" | "rm" | "del" | "delete" | "list" | "clear" | "resolve" | "addr"
    )
}

pub fn parse_hook_args(parts: &[&str]) -> (String, Option<String>, Option<String>) {
    let Some(first) = parts.first().copied().filter(|part| !part.is_empty()) else {
        return (String::from("list"), None, None);
    };
    if is_hook_action(first) {
        let name = (parts.len() > 2).then(|| parts[2..].join(" "));
        (
            first.to_string(),
            parts.get(1).copied().map(String::from),
            name,
        )
    } else {
        let name = (parts.len() > 1).then(|| parts[1..].join(" "));
        (String::from("add"), Some(first.to_string()), name)
    }
}

pub fn resolve_address_lines(
    sess: &DebugSession,
    target: Option<&str>,
) -> std::result::Result<Vec<String>, String> {
    let Some(target) = target.map(str::trim).filter(|value| !value.is_empty()) else {
        return Err(String::from("usage: addr <addr|module!api>"));
    };
    let addr = resolve_address_token(&sess.modules, target)?;
    Ok(vec![format!("{target} = 0x{addr:x}")])
}

fn resolve_hook_address(sess: &DebugSession, target: &str) -> std::result::Result<Address, String> {
    if let Ok(addr) = resolve_address_token(&sess.modules, target) {
        return Ok(addr);
    }
    sess.hooks()
        .iter()
        .find(|hook| hook.name.eq_ignore_ascii_case(target))
        .map(|hook| hook.address)
        .ok_or_else(|| format!("no hook or address: {target}"))
}

pub fn hook_action(
    sess: &mut DebugSession,
    action: Option<&str>,
    target: Option<&str>,
    name: Option<&str>,
) -> std::result::Result<Vec<String>, String> {
    let action = action.map(str::trim).filter(|value| !value.is_empty());
    let target = target.map(str::trim).filter(|value| !value.is_empty());
    let (action, target) = match (action, target) {
        (Some(act), Some(tgt)) if is_hook_action(act) => (act, Some(tgt)),
        (Some(act), Some(_)) => return Err(format!("unknown hook action: {act}")),
        (Some(act), None) if is_hook_action(act) => (act, None),
        (Some(value), None) => ("add", Some(value)),
        (None, tgt) => (if tgt.is_some() { "add" } else { "list" }, tgt),
    };
    match action {
        "list" => Ok(format_hooks(sess.hooks())),
        "clear" => {
            let removed = sess.clear_hooks();
            Ok(vec![format!("{removed} hooks removed")])
        }
        "resolve" | "addr" => resolve_address_lines(sess, target),
        "add" => {
            let Some(target) = target else {
                return Err(String::from("usage: hook <addr|module!api> [name]"));
            };
            let addr = resolve_address_token(&sess.modules, target)?;
            let label = name
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(String::from)
                .unwrap_or_else(|| target.to_string());
            sess.add_hook(addr, label.clone()).map_err(|e| e.to_string())?;
            Ok(vec![format!("hook {label} at 0x{addr:x}")])
        }
        "remove" | "rm" | "del" | "delete" => {
            let Some(target) = target else {
                return Err(String::from("usage: hook remove <addr|module!api|name>"));
            };
            let addr = resolve_hook_address(sess, target)?;
            let removed = sess.remove_hook(addr).map_err(|e| e.to_string())?;
            Ok(vec![format!("hook {removed} at 0x{addr:x} removed")])
        }
        other => Err(format!("unknown hook action: {other}")),
    }
}

pub fn hook_parts(
    sess: &mut DebugSession,
    parts: &[&str],
) -> std::result::Result<Vec<String>, String> {
    let (action, target, name) = parse_hook_args(parts);
    hook_action(sess, Some(&action), target.as_deref(), name.as_deref())
}

pub fn api_trace_action(
    sess: &mut DebugSession,
    action: Option<&str>,
) -> std::result::Result<Vec<String>, String> {
    let raw = action.unwrap_or("list").trim();
    let mut parts = raw.split_whitespace();
    let verb = parts.next().unwrap_or("list").to_ascii_lowercase();
    match verb.as_str() {
        "on" | "start" => {
            let hooked = sess.start_api_trace().map_err(|e| e.to_string())?;
            Ok(vec![format!("api trace on ({hooked} imports hooked)")])
        }
        "off" | "stop" => {
            let removed = sess.stop_api_trace();
            Ok(vec![format!("api trace off ({removed} hooks removed)")])
        }
        "clear" => {
            sess.clear_api_calls();
            Ok(vec![String::from("api calls cleared")])
        }
        "list" | "filter" => {
            let query = parts.collect::<Vec<_>>().join(" ");
            Ok(format_filtered_api_calls(&sess.api_calls, &query))
        }
        "detail" => {
            let token = parts.next().ok_or("usage: apitrace detail <id|index>")?;
            let wanted: u64 = token
                .parse()
                .map_err(|_| format!("invalid api call id: {token}"))?;
            let position = sess
                .api_calls
                .iter()
                .position(|call| call.id == wanted)
                .or_else(|| {
                    (wanted >= 1 && (wanted as usize) <= sess.api_calls.len())
                        .then_some(wanted as usize - 1)
                })
                .ok_or_else(|| format!("api call not found: {wanted}"))?;
            Ok(format_api_call_detail(position + 1, &sess.api_calls[position]))
        }
        "export" | "json" | "csv" => {
            let (format_token, rest): (&str, Vec<&str>) = if verb == "export" {
                let token = parts.next().unwrap_or("json");
                (token, parts.collect())
            } else {
                (verb.as_str(), parts.collect())
            };
            let format = parse_export_format(format_token)
                .ok_or_else(|| format!("unknown export format: {format_token} (use json or csv)"))?;
            let path = rest.join(" ");
            let content = match format {
                ApiExportFormat::Json => api_calls_to_json(&sess.api_calls),
                ApiExportFormat::Csv => api_calls_to_csv(&sess.api_calls),
            };
            if path.is_empty() {
                return Ok(content.lines().map(String::from).collect());
            }
            fs::write(&path, content).map_err(|e| e.to_string())?;
            let label = match format {
                ApiExportFormat::Json => "json",
                ApiExportFormat::Csv => "csv",
            };
            Ok(vec![format!(
                "exported {} api calls to {path} ({label})",
                sess.api_calls.len()
            )])
        }
        other => Err(format!("unknown api trace action: {other}")),
    }
}

pub fn unpack_action(
    sess: &mut DebugSession,
    action: Option<&str>,
) -> std::result::Result<Vec<String>, String> {
    let raw = action.unwrap_or("scan").trim();
    let mut parts = raw.split_whitespace();
    let verb = parts.next().unwrap_or("scan").to_ascii_lowercase();
    let parse_base = |token: Option<&str>| -> std::result::Result<Address, String> {
        let token = token.ok_or("usage: unpack <dump|imports|rebuild> <base> [path]")?;
        let hex = token
            .strip_prefix("0x")
            .or_else(|| token.strip_prefix("0X"))
            .unwrap_or(token);
        u64::from_str_radix(hex, 16).map_err(|_| format!("invalid base address: {token}"))
    };
    match verb.as_str() {
        "scan" | "observe" | "run" => {
            sess.unpack_observe();
            Ok(crate::unpack::format_unpack_report(&sess.unpack))
        }
        "report" | "list" | "events" => {
            Ok(crate::unpack::format_unpack_report(&sess.unpack))
        }
        "clear" => {
            sess.unpack.clear();
            Ok(vec![String::from("unpack assistant cleared")])
        }
        "images" => {
            let mut lines = vec![format!("{} manual PE image(s)", sess.unpack.images().len())];
            for image in sess.unpack.images() {
                lines.push(format!(
                    "0x{:x} size=0x{:x} sections={} entry_rva=0x{:x}",
                    image.base,
                    image.pe.info.size_of_image,
                    image.pe.sections.len(),
                    image.pe.info.entry_point_rva
                ));
            }
            if sess.unpack.images().is_empty() {
                lines.push(String::from("(no manual PE image detected; run 'unpack scan')"));
            }
            Ok(lines)
        }
        "oep" => {
            let mut lines: Vec<String> = sess
                .unpack
                .oep_candidates()
                .iter()
                .map(|oep| {
                    format!(
                        "OEP 0x{:x} image=0x{:x} rva=0x{:x} section={} confidence={} reason={}",
                        oep.address, oep.image_base, oep.rva, oep.section, oep.confidence, oep.reason
                    )
                })
                .collect();
            if lines.is_empty() {
                lines.push(String::from("(no OEP candidate; run 'unpack scan')"));
            }
            Ok(lines)
        }
        "dump" | "imports" | "rebuild" => {
            let base = parse_base(parts.next())?;
            if sess.unpack.image_at(base).is_none() {
                sess.unpack_observe();
            }
            let image = {
                let memory = sess.memory();
                sess.unpack
                    .resolve_image(base, &sess.modules, &memory)
                    .ok_or_else(|| format!("no detected PE image at 0x{base:x} (run 'unpack scan')"))?
            };
            if verb == "dump" {
                let path = parts.collect::<Vec<_>>().join(" ");
                let path = path.trim_matches('"');
                if path.is_empty() {
                    return Err(String::from("usage: unpack dump <base> <path>"));
                }
                let memory = sess.memory();
                let bytes = sess
                    .unpack
                    .dump_image(&image, &memory)
                    .map_err(|e| e.to_string())?;
                crate::unpack::write_dump(std::path::Path::new(path), &bytes)?;
                return Ok(vec![format!(
                    "dumped 0x{base:x} image ({} bytes) to {path}",
                    bytes.len()
                )]);
            }
            let memory = sess.memory();
            let rebuilt = sess
                .unpack
                .rebuild_image(&image, &memory, &sess.modules)
                .map_err(|e| e.to_string())?;
            let mut lines = crate::unpack::format_rebuilt_image(&rebuilt);
            if verb == "rebuild" {
                let path = parts.collect::<Vec<_>>().join(" ");
                let path = path.trim_matches('"');
                if path.is_empty() {
                    return Err(String::from("usage: unpack rebuild <base> <path>"));
                }
                let (bytes, kind) = match &rebuilt.rebuilt {
                    Some(bytes) => (bytes.as_slice(), "rebuilt PE"),
                    None => (rebuilt.dump.as_slice(), "memory dump"),
                };
                crate::unpack::write_dump(std::path::Path::new(path), bytes)?;
                lines.push(format!(
                    "wrote {kind} ({} bytes) to {path}",
                    bytes.len()
                ));
            }
            Ok(lines)
        }
        other => Err(format!("unknown unpack action: {other}")),
    }
}

pub fn snapshot_action(
    sess: &mut DebugSession,
    action: Option<&str>,
    name: &str,
    addr: Option<Address>,
    size: usize,
) -> std::result::Result<Vec<String>, String> {
    match action.unwrap_or("list") {
        "save" => {
            if name.trim().is_empty() {
                return Err(String::from("usage: snap save <name> [address] [size]"));
            }
            let base = addr.ok_or_else(|| String::from("snapshot address is required"))?;
            if size == 0 || size > 0x10_0000 {
                return Err(String::from("snapshot size must be 1..=1048576 bytes"));
            }
            sess.save_memory_snapshot(name, base, size)
                .map_err(|e| e.to_string())?;
            let snapshot = sess
                .snapshots
                .iter()
                .find(|s| s.name == name)
                .ok_or_else(|| String::from("snapshot was not stored"))?;
            Ok(vec![format!("saved {}", format_snapshot_summary(snapshot))])
        }
        "list" => {
            if sess.snapshots.is_empty() {
                return Ok(vec![String::from("(no snapshots)")]);
            }
            Ok(sess
                .snapshots
                .iter()
                .map(format_snapshot_summary)
                .collect())
        }
        "diff" => {
            let snapshot = sess
                .snapshots
                .iter()
                .find(|s| s.name == name)
                .cloned()
                .ok_or_else(|| format!("unknown snapshot '{name}'"))?;
            let diffs = sess
                .diff_memory_snapshot(name)
                .map_err(|e| e.to_string())?;
            Ok(format_snapshot_diff(&snapshot, &diffs))
        }
        "remove" => {
            let before = sess.snapshots.len();
            sess.snapshots.retain(|s| s.name != name);
            if sess.snapshots.len() == before {
                return Err(format!("unknown snapshot '{name}'"));
            }
            Ok(vec![format!("snapshot removed: {name}")])
        }
        "clear" => {
            sess.snapshots.clear();
            Ok(vec![String::from("snapshots cleared")])
        }
        other => Err(format!("unknown snapshot action: {other}")),
    }
}

pub fn coverage_action(
    sess: &mut DebugSession,
    action: Option<&str>,
) -> std::result::Result<Vec<String>, String> {
    match parse_coverage_action(action) {
        Some(crate::commands::CoverageAction::Start) => {
            sess.coverage.recording = true;
            Ok(vec!["coverage recording started".into()])
        }
        Some(crate::commands::CoverageAction::Stop) => {
            sess.coverage.recording = false;
            Ok(vec!["coverage recording stopped".into()])
        }
        Some(crate::commands::CoverageAction::Clear) => {
            sess.coverage.clear();
            Ok(vec!["coverage cleared".into()])
        }
        Some(crate::commands::CoverageAction::List) => {
            let hits = sess.coverage.hits();
            let mut lines: Vec<String> = hits
                .iter()
                .map(|(addr, count)| format!("0x{addr:x}: {count} hits"))
                .collect();
            lines.push(format!("{} coverage addresses", hits.len()));
            Ok(lines)
        }
        None => Err("usage: coverage [start|stop|clear|list]".into()),
    }
}

pub fn trace_action(
    sess: &mut DebugSession,
    action: Option<&str>,
) -> std::result::Result<Vec<String>, String> {
    match parse_trace_action(action) {
        Some(crate::commands::TraceAction::Enable) => {
            sess.trace.enabled = true;
            Ok(vec!["trace enabled".into()])
        }
        Some(crate::commands::TraceAction::Disable) => {
            sess.trace.enabled = false;
            Ok(vec!["trace disabled".into()])
        }
        Some(crate::commands::TraceAction::Clear) => {
            sess.trace.clear();
            Ok(vec!["trace cleared".into()])
        }
        Some(crate::commands::TraceAction::List) => {
            let entries = sess.trace.entries();
            let mut lines: Vec<String> = entries
                .iter()
                .map(|e| format!("[{}] 0x{:x} {}", e.index, e.address, e.instruction))
                .collect();
            lines.push(format!("{} trace entries", entries.len()));
            Ok(lines)
        }
        None => Err("usage: trace [on|off|clear|list]".into()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SehCandidate {
    pub kind: String,
    pub function: Option<Address>,
    pub slot: Option<Address>,
    pub handler: Address,
    pub module: String,
    pub scope_begin: Option<Address>,
    pub scope_end: Option<Address>,
    pub jump_target: Option<Address>,
}

pub fn seh_entries(sess: &DebugSession) -> Vec<SehCandidate> {
    let mut out = Vec::new();
    for handler in sess.seh_handlers() {
        let module = sess
            .modules
            .iter()
            .find(|m| {
                handler.handler >= m.base
                    && handler.handler < m.base.saturating_add(m.size)
            })
            .map(|m| format!("{}+0x{:x}", m.name, handler.handler - m.base))
            .unwrap_or_else(|| format!("0x{:x}", handler.handler));
        out.push(SehCandidate {
            kind: String::from("native"),
            function: Some(handler.function),
            slot: None,
            handler: handler.handler,
            module,
            scope_begin: handler.scope_begin,
            scope_end: handler.scope_end,
            jump_target: handler.jump_target,
        });
    }
    if out.is_empty() && sess.arch() == rdbg_core::Arch::X86 {
        if let Some(teb) = sess
            .threads
            .iter()
            .find(|t| t.tid == sess.active_tid)
            .map(|t| t.teb_address)
            .filter(|&t| t != 0)
        {
            let mem = sess.memory();
            let teb32 = teb.saturating_add(0x2000);
            if let Ok(head) = mem.read_exact(teb32, 4) {
                let mut node = u32::from_le_bytes([head[0], head[1], head[2], head[3]]) as u64;
                for _ in 0..32 {
                    if node == 0 || node == 0xFFFF_FFFF {
                        break;
                    }
                    let Ok(rec) = mem.read_exact(node, 8) else {
                        break;
                    };
                    let next = u32::from_le_bytes([rec[0], rec[1], rec[2], rec[3]]) as u64;
                    let handler = u32::from_le_bytes([rec[4], rec[5], rec[6], rec[7]]) as u64;
                    let module = sess
                        .modules
                        .iter()
                        .find(|m| handler >= m.base && handler < m.base.saturating_add(m.size))
                        .map(|m| format!("{}+0x{:x}", m.name, handler - m.base))
                        .unwrap_or_else(|| format!("0x{handler:x}"));
                    out.push(SehCandidate {
                        kind: String::from("fs:[0]"),
                        function: None,
                        slot: Some(node),
                        handler,
                        module,
                        scope_begin: None,
                        scope_end: None,
                        jump_target: None,
                    });
                    if next <= node {
                        break;
                    }
                    node = next;
                }
            }
        }
    }
    if out.is_empty() {
        for (slot, handler, module) in sess.stack_scan_candidates().into_iter().take(32) {
            out.push(SehCandidate {
                kind: String::from("stack"),
                function: None,
                slot: Some(slot),
                handler,
                module,
                scope_begin: None,
                scope_end: None,
                jump_target: None,
            });
        }
    }
    out
}

pub fn format_seh_candidates(entries: &[SehCandidate]) -> Vec<String> {
    entries
        .iter()
        .map(|entry| {
            let mut line = if entry.kind == "native" {
                let function = entry
                    .function
                    .map(|f| format!("func=0x{f:x} "))
                    .unwrap_or_default();
                let scope = match (entry.scope_begin, entry.scope_end) {
                    (Some(begin), Some(end)) => format!("scope=0x{begin:x}..0x{end:x} "),
                    _ => String::new(),
                };
                format!("native {function}{scope}handler=0x{:x} {}", entry.handler, entry.module)
            } else {
                format!(
                    "slot=0x{:x} handler=0x{:x} {}",
                    entry.slot.unwrap_or(0),
                    entry.handler,
                    entry.module
                )
            };
            if let Some(jump) = entry.jump_target {
                line.push_str(&format!(" jump=0x{jump:x}"));
            }
            line
        })
        .collect()
}

pub fn seh_candidates(sess: &DebugSession) -> std::result::Result<Vec<String>, String> {
    Ok(format_seh_candidates(&seh_entries(sess)))
}

pub fn format_tls_callbacks(callbacks: &[TlsCallbackInfo]) -> Vec<String> {
    if callbacks.is_empty() {
        return vec![String::from("(no tls callbacks)")];
    }
    callbacks
        .iter()
        .map(|callback| {
            format!(
                "#{} 0x{:x} {}+0x{:x} callback[{}] hits={}",
                callback.order + 1,
                callback.address,
                callback.module,
                callback.rva,
                callback.index,
                callback.hit_count
            )
        })
        .collect()
}

pub fn tls_action(
    sess: &mut DebugSession,
    parts: &[&str],
) -> std::result::Result<Vec<String>, String> {
    let action = parts.first().copied().unwrap_or("list").trim().to_ascii_lowercase();
    let arg = parts.get(1).copied().unwrap_or("").trim().to_ascii_lowercase();
    match action.as_str() {
        "" | "list" | "callbacks" => {
            let callbacks = sess.tls_callbacks();
            let mut lines = format_tls_callbacks(&callbacks);
            lines.push(format!(
                "{} tls callbacks, auto-break={}",
                callbacks.len(),
                if sess.break_on_tls_callbacks { "on" } else { "off" }
            ));
            Ok(lines)
        }
        "install" | "bp" | "breakpoints" => {
            let added = sess.install_tls_breakpoints().map_err(|e| e.to_string())?;
            Ok(vec![format!("{added} tls callback breakpoints installed")])
        }
        "break" | "breakpoints-auto" | "auto" | "on" | "off" | "status" => {
            let mode = match action.as_str() {
                "on" | "off" | "status" => action.as_str(),
                "break" | "breakpoints-auto" | "auto" => match arg.as_str() {
                    "" | "status" => "status",
                    "on" | "off" => arg.as_str(),
                    other => return Err(format!("unknown tls break action: {other}")),
                },
                _ => unreachable!(),
            };
            match mode {
                "on" => {
                    let added = sess
                        .set_break_on_tls_callbacks(true)
                        .map_err(|e| e.to_string())?;
                    Ok(vec![format!(
                        "tls auto-break on ({added} breakpoints installed)"
                    )])
                }
                "off" => {
                    sess.set_break_on_tls_callbacks(false)
                        .map_err(|e| e.to_string())?;
                    Ok(vec![String::from("tls auto-break off")])
                }
                _ => Ok(vec![format!(
                    "tls auto-break {}",
                    if sess.break_on_tls_callbacks { "on" } else { "off" }
                )]),
            }
        }
        other => Err(format!(
            "unknown tls action: {other} (usage: tls [list|break on|off|status|bp])"
        )),
    }
}

pub fn format_process_tree(nodes: &[ProcessNode]) -> Vec<String> {
    if nodes.is_empty() {
        return vec![String::from("(no processes)")];
    }
    nodes
        .iter()
        .map(|node| {
            let mut depth = 0usize;
            let mut parent = node.parent_pid;
            while parent != node.pid {
                let Some(index) = nodes.iter().position(|n| n.pid == parent) else {
                    break;
                };
                depth += 1;
                let next = nodes[index].parent_pid;
                if next == parent || depth > nodes.len() {
                    break;
                }
                parent = next;
            }
            let role = if node.is_target {
                String::from("target")
            } else if let Some(code) = node.exited {
                format!("followed, exited {code}")
            } else if node.attached {
                String::from("followed")
            } else {
                String::from("child, not followed")
            };
            format!(
                "{}- pid={} ppid={} {} [{role}]",
                "  ".repeat(depth),
                node.pid,
                node.parent_pid,
                node.name
            )
        })
        .collect()
}

pub fn process_action(
    sess: &mut DebugSession,
    parts: &[&str],
) -> std::result::Result<Vec<String>, String> {
    let action = parts.first().copied().unwrap_or("tree").trim().to_ascii_lowercase();
    let arg = parts.get(1).copied().unwrap_or("").trim().to_ascii_lowercase();
    match action.as_str() {
        "" | "tree" | "list" | "children" => {
            let mut lines = format_process_tree(&sess.process_tree());
            lines.push(format!(
                "follow-children={} followed={}",
                if sess.follow_children { "on" } else { "off" },
                sess.followed_processes().len()
            ));
            Ok(lines)
        }
        "follow" => match arg.as_str() {
            "on" => {
                let added = sess
                    .set_follow_children(true)
                    .map_err(|e| e.to_string())?;
                Ok(vec![format!(
                    "follow child processes on ({added} attached now)"
                )])
            }
            "off" => {
                sess.set_follow_children(false).map_err(|e| e.to_string())?;
                Ok(vec![String::from("follow child processes off")])
            }
            _ => Ok(vec![format!(
                "follow child processes {}",
                if sess.follow_children { "on" } else { "off" }
            )]),
        },
        "attach" => {
            let pid: u32 = arg
                .parse()
                .map_err(|_| String::from("usage: process attach <pid>"))?;
            sess.attach_child(pid).map_err(|e| e.to_string())?;
            Ok(vec![format!("child process {pid} followed (attached)")])
        }
        "detach" => {
            let pid: u32 = arg
                .parse()
                .map_err(|_| String::from("usage: process detach <pid>"))?;
            sess.detach_child(pid).map_err(|e| e.to_string())?;
            Ok(vec![format!("child process {pid} detached")])
        }
        other => Err(format!(
            "unknown process action: {other} (usage: process [tree|follow on|off|attach <pid>|detach <pid>])"
        )),
    }
}

pub fn format_history(history: &ReverseHistory) -> Vec<String> {
    let cursor = history.cursor();
    let mut lines: Vec<String> = history
        .entries()
        .iter()
        .map(|entry| {
            let marker = if Some(entry.index) == cursor { '*' } else { ' ' };
            let memory = if entry.memory.is_empty() {
                String::new()
            } else {
                format!("  mem_changes={}", entry.memory.len())
            };
            format!(
                "{marker}[{}] tid={} 0x{:x} {}{memory}",
                entry.index, entry.tid, entry.address, entry.instruction
            )
        })
        .collect();
    lines.push(format!(
        "{} history entries, cursor={}",
        history.len(),
        cursor.map(|c| c.to_string()).unwrap_or_else(|| String::from("-"))
    ));
    lines
}

pub fn history_action(
    sess: &mut DebugSession,
    arg: Option<&str>,
) -> std::result::Result<Vec<String>, String> {
    let token = arg.unwrap_or("").trim();
    if token.is_empty() || token.eq_ignore_ascii_case("list") {
        return Ok(format_history(&sess.history));
    }
    if token.eq_ignore_ascii_case("clear") {
        sess.history.clear();
        return Ok(vec![String::from("reverse history cleared")]);
    }
    let lower = token.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("goto ") {
        let index: usize = rest
            .trim()
            .parse()
            .map_err(|_| String::from("usage: history [list|clear|goto <index>]"))?;
        let regs = sess.history_goto(index).map_err(|e| e.to_string())?;
        return Ok(vec![format!(
            "history goto #{index} rip=0x{:x} rsp=0x{:x}",
            regs.rip, regs.rsp
        )]);
    }
    Err(String::from("usage: history [list|clear|goto <index>]"))
}

pub fn checkpoint_action(
    sess: &mut DebugSession,
    parts: &[&str],
) -> std::result::Result<Vec<String>, String> {
    let action = parts
        .first()
        .copied()
        .unwrap_or("list")
        .trim()
        .to_ascii_lowercase();
    match action.as_str() {
        "" | "list" => {
            let mut lines: Vec<String> = sess
                .checkpoints
                .iter()
                .map(|c| {
                    format!(
                        "checkpoint '{}' rip=0x{:x} rsp=0x{:x} regions={}",
                        c.name,
                        c.registers.rip,
                        c.registers.rsp,
                        c.memory.len()
                    )
                })
                .collect();
            lines.push(format!("{} checkpoints", sess.checkpoints.len()));
            Ok(lines)
        }
        "clear" => {
            sess.clear_checkpoints();
            Ok(vec![String::from("checkpoints cleared")])
        }
        "save" | "add" | "restore" => {
            let name = parts.get(1).copied().unwrap_or("").trim();
            if name.is_empty() {
                return Err(format!("usage: checkpoint {action} <name>"));
            }
            if action == "restore" {
                sess.restore_checkpoint(name).map_err(|e| e.to_string())?;
                Ok(vec![format!("restored checkpoint '{name}'")])
            } else {
                let bytes = sess.save_checkpoint(name).map_err(|e| e.to_string())?;
                Ok(vec![format!("checkpoint '{name}' saved ({bytes} bytes)")])
            }
        }
        _ => Err(String::from(
            "usage: checkpoint [save <name>|list|restore <name>|clear]",
        )),
    }
}

pub fn anti_debug_action(sess: &mut DebugSession, arg: Option<&str>) -> Result<String, String> {
    let token = arg.unwrap_or("status").trim().to_ascii_lowercase();
    let requested = match token.as_str() {
        "on" | "enable" | "1" | "true" => Some(true),
        "off" | "disable" | "0" | "false" => Some(false),
        "status" | "" => None,
        _ => return Err(String::from("usage: antidebug [on|off|status]")),
    };
    if let Some(enabled) = requested {
        sess.set_anti_debug_guards(enabled)
            .map_err(|e| e.to_string())?;
    }
    Ok(format!(
        "anti-anti-debug guards: {}",
        if sess.anti_debug_guards_enabled() {
            "enabled"
        } else {
            "disabled"
        }
    ))
}

pub fn apply_guards(sess: &DebugSession) -> (Vec<String>, Vec<AppliedGuard>) {
    let (report, guards) = apply_anti_bsod_guards(sess.process_handle(), sess.pid, &sess.modules);
    (format_guard_report_lines(&report), guards)
}

pub fn revert_guards(
    sess: &DebugSession,
    guards: &[AppliedGuard],
) -> std::result::Result<usize, String> {
    revert_anti_bsod_guards(sess.process_handle(), guards).map_err(|e| e.to_string())
}

pub fn import_live_patch_file(sess: &mut DebugSession, path: &str) -> std::result::Result<String, String> {
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let records = parse_1337(&text).map_err(|e| e.to_string())?;
    let applied = sess.import_1337(&records).map_err(|e| e.to_string())?;
    Ok(format!("imported {applied} byte patches from {path}"))
}

pub fn export_live_patch_file(sess: &DebugSession, path: &str) -> std::result::Result<String, String> {
    let records = sess.export_1337();
    let count = records.len();
    fs::write(path, export_1337(&records)).map_err(|e| e.to_string())?;
    Ok(format!("exported {count} patch records -> {path}"))
}

pub fn redo_live_patches(sess: &mut DebugSession, index: Option<usize>) -> std::result::Result<String, String> {
    match index {
        Some(i) => {
            let (addr, len) = sess.redo_patch(i).map_err(|e| e.to_string())?;
            Ok(format!("redid patch #{i}: {len} bytes at 0x{addr:x}"))
        }
        None => {
            let len = sess.redo_all_patches().map_err(|e| e.to_string())?;
            Ok(format!("redid all live patches ({len} bytes)"))
        }
    }
}

pub fn revert_live_patches(sess: &mut DebugSession, index: Option<usize>) -> std::result::Result<String, String> {
    match index {
        Some(i) => {
            let (addr, len) = sess.revert_patch(i).map_err(|e| e.to_string())?;
            Ok(format!("reverted patch #{i}: {len} bytes at 0x{addr:x}"))
        }
        None => {
            let len = sess.revert_all_patches().map_err(|e| e.to_string())?;
            Ok(format!("reverted all live patches ({len} bytes)"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rdbg_core::{BreakpointKind, MemoryProtection};

    fn frame(index: usize) -> CallstackFrame {
        CallstackFrame {
            index,
            address: 0x1000,
            sp: 0x2000,
            symbol: "mod+0x10".into(),
            via: "unwind".into(),
        }
    }

    #[test]
    fn formats_tls_callbacks_in_execution_order() {
        let callbacks = vec![
            TlsCallbackInfo {
                order: 0,
                module: "app.exe".into(),
                index: 0,
                address: 0x1400_1000,
                rva: 0x1000,
                hit_count: 1,
            },
            TlsCallbackInfo {
                order: 1,
                module: "app.exe".into(),
                index: 1,
                address: 0x1400_1050,
                rva: 0x1050,
                hit_count: 0,
            },
        ];
        let lines = format_tls_callbacks(&callbacks);
        assert_eq!(lines[0], "#1 0x14001000 app.exe+0x1000 callback[0] hits=1");
        assert_eq!(lines[1], "#2 0x14001050 app.exe+0x1050 callback[1] hits=0");
        assert_eq!(format_tls_callbacks(&[]), vec!["(no tls callbacks)"]);
    }

    #[test]
    fn formats_process_tree_with_parent_child_indentation() {
        let nodes = vec![
            ProcessNode {
                pid: 100,
                parent_pid: 10,
                name: "app.exe".into(),
                is_target: true,
                attached: true,
                exited: None,
            },
            ProcessNode {
                pid: 200,
                parent_pid: 100,
                name: "worker.exe".into(),
                is_target: false,
                attached: true,
                exited: None,
            },
            ProcessNode {
                pid: 300,
                parent_pid: 200,
                name: "helper.exe".into(),
                is_target: false,
                attached: false,
                exited: None,
            },
        ];
        let lines = format_process_tree(&nodes);
        assert!(lines[0].starts_with("- pid=100"));
        assert!(lines[0].contains("[target]"));
        assert!(lines[1].starts_with("  - pid=200"));
        assert!(lines[1].contains("[followed]"));
        assert!(lines[2].starts_with("    - pid=300"));
        assert!(lines[2].contains("[child, not followed]"));
    }

    #[test]
    fn classifies_irreversible_api_side_effects() {
        assert_eq!(api_side_effect("WriteFile"), Some("file write"));
        assert_eq!(api_side_effect("kernel32.dll!WriteFile"), Some("file write"));
        assert_eq!(api_side_effect("RegSetValueExW"), Some("registry write"));
        assert_eq!(api_side_effect("CreateProcessW"), Some("process launch"));
        assert_eq!(api_side_effect("NtShutdownSystem"), Some("system shutdown/error"));
        assert_eq!(api_side_effect("GetTickCount64"), None);
        let calls = vec![ApiCall {
            id: 1,
            tid: 7,
            name: "WriteFile".into(),
            module: "KERNELBASE.dll".into(),
            address: 0x1000,
            caller: 0x2000,
            args: vec![1, 2, 3, 4],
            decoded_args: Vec::new(),
            return_value: Some(0),
            status: "SUCCESS".into(),
            duration_us: Some(420),
            callstack: Vec::new(),
            side_effect: Some("file write"),
            completed: true,
        }];
        let line = &format_api_calls(&calls)[0];
        assert!(line.contains("WriteFile"), "{line}");
        assert!(line.contains("[non-reversible: file write]"), "{line}");
    }

    #[test]
    fn formats_native_and_stack_seh_candidates() {
        let entries = vec![
            SehCandidate {
                kind: "native".into(),
                function: Some(0x1000),
                slot: None,
                handler: 0x2000,
                module: "a.exe+0x1000".into(),
                scope_begin: Some(0x1000),
                scope_end: Some(0x1050),
                jump_target: Some(0x1060),
            },
            SehCandidate {
                kind: "stack".into(),
                function: None,
                slot: Some(0x3000),
                handler: 0x4000,
                module: "b.dll+0x10".into(),
                scope_begin: None,
                scope_end: None,
                jump_target: None,
            },
        ];
        let lines = format_seh_candidates(&entries);
        assert_eq!(
            lines[0],
            "native func=0x1000 scope=0x1000..0x1050 handler=0x2000 a.exe+0x1000 jump=0x1060"
        );
        assert_eq!(lines[1], "slot=0x3000 handler=0x4000 b.dll+0x10");
    }

    #[test]
    fn format_history_marks_cursor_and_memory_changes() {
        let mut history = ReverseHistory::default();
        history.record(1, 0x1000, "nop".into(), Default::default(), vec![]);
        history.record(
            1,
            0x1001,
            "push rbp".into(),
            Default::default(),
            vec![crate::trace::MemoryChange {
                address: 0x2000,
                old: vec![0],
                new: vec![1],
            }],
        );
        let lines = format_history(&history);
        assert_eq!(lines[0], " [0] tid=1 0x1000 nop");
        assert_eq!(lines[1], "*[1] tid=1 0x1001 push rbp  mem_changes=1");
        assert_eq!(lines[2], "2 history entries, cursor=1");
    }

    #[test]
    fn symbol_spec_and_module_matching_accept_short_dll_names() {
        assert_eq!(parse_symbol_spec("KERNEL32!CreateFileW"), Some(("KERNEL32", "CreateFileW")));
        assert_eq!(parse_symbol_spec("kernel32.dll!CreateFileW"), Some(("kernel32.dll", "CreateFileW")));
        assert_eq!(parse_symbol_spec("CreateFileW"), None);
        assert_eq!(parse_symbol_spec("KERNEL32!"), None);
        assert_eq!(parse_symbol_spec("!CreateFileW"), None);
        assert!(symbol_module_matches("KERNEL32.DLL", "kernel32"));
        assert!(symbol_module_matches("kernel32.dll", "KERNEL32.DLL"));
        assert!(symbol_module_matches("app.exe", "app"));
        assert!(!symbol_module_matches("kernelbase.dll", "kernel32"));
    }

    #[test]
    fn resolve_address_token_parses_hex_and_rejects_unknown_symbols() {
        assert_eq!(resolve_address_token(&[], "0x401000"), Ok(0x401000));
        assert_eq!(resolve_address_token(&[], "401000"), Ok(0x401000));
        assert!(resolve_address_token(&[], "missing.dll!Nope").is_err());
        assert!(resolve_address_token(&[], "").is_err());
    }

    #[test]
    fn formats_callstack_and_stack_rows() {
        assert_eq!(format_callstack(&[frame(0)]), vec!["#0  0x1000  sp=0x2000  mod+0x10"]);
        assert_eq!(format_stack_rows(&[(0x100, 0xab)]), vec!["0x100: 0xab"]);
    }

    #[test]
    fn formats_modules_threads_and_maps() {
        let modules = vec![ModuleInfo {
            base: 0x1000,
            size: 0x2000,
            name: "a.exe".into(),
            path: "C:\\a.exe".into(),
            entry_point: 0x1100,
        }];
        assert!(format_modules(&modules)[0].contains("a.exe"));
        let threads = vec![ThreadInfo {
            tid: 7,
            start_address: 0,
            teb_address: 0,
            instruction_pointer: 0x1100,
            suspended: false,
        }];
        assert!(format_threads(&threads, 7)[0].contains("current=true"));
        let protection = MemoryProtection {
            read: true,
            write: false,
            execute: true,
            guard: false,
        };
        let row = crate::memory_map::MemoryMapRow {
            base: 0x1000,
            size: 0x1000,
            party: crate::memory_map::MemoryParty::Private,
            info: "Private".into(),
            protection,
            allocation_protection: protection,
            flags: Vec::new(),
        };
        let lines = crate::memory_map::format_memory_map(&[row]);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("0x0000000000001000"));
        assert!(lines[0].contains("PRV"));
        assert!(lines[0].contains("Private"));
        assert!(lines[0].contains("R-X"));
        assert!(lines[0].contains("MEM_PRIVATE"));
    }

    #[test]
    fn formats_breakpoints_patches_and_watches() {
        let bps = vec![Breakpoint {
            id: 1,
            address: 0x1000,
            kind: BreakpointKind::Software,
            enabled: true,
            hit_count: 2,
            skip_count: 0,
            condition: Some("rax == 0".into()),
            original_byte: None,
        }];
        let refs: Vec<&Breakpoint> = bps.iter().collect();
        assert_eq!(
            format_breakpoints(&refs),
            vec!["#1  0x1000  Software  enabled=true  hits=2  if rax == 0"]
        );
        let patches = vec![(0x1000, vec![0x90], vec![0xcc], "m".into(), 0x10)];
        assert_eq!(format_live_patches(&patches), vec!["#0 0x1000 m+0x10 len=1 90 -> cc"]);
        let watches = vec![
            WatchEntry {
                expression: "rax".into(),
                value: Ok(5),
            },
            WatchEntry {
                expression: "bad".into(),
                value: Err("nope".into()),
            },
        ];
        assert_eq!(format_watches(&watches), vec!["rax = 0x5", "bad = error: nope"]);
    }
}
