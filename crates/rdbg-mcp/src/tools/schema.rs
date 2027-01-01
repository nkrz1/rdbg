use super::*;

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
        tool("pe_bindiff", "Compare two PE files and list added, removed and modified functions", json!({
            "type": "object",
            "properties": {
                "path_a": { "type": "string" },
                "path_b": { "type": "string" },
                "limit": { "type": "integer" }
            },
            "required": ["path_a", "path_b"]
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
        tool("calc", "Evaluate numeric expression and convert hex/decimal/binary/octal (0x10+4, 255, (0xFF & 0x0F) << 2)", json!({
            "type": "object",
            "properties": { "expr": { "type": "string" } },
            "required": ["expr"]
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
        tool("debug_control", "Control execution: continue, pass_exception, swallow_exception, ignore_exception, ignore_first_chance, break_now, step_into, step_over, step_out, step_back, step_forward, goto_history (with index), until_return, until_syscall, trace_into, trace_over (with condition, max_steps), run_to_user_code, run_to_cursor, set_rip, refresh, restart, detach, stop", json!({
            "type": "object",
            "properties": { "action": { "type": "string" }, "address": { "type": "string" }, "index": { "type": "integer" }, "condition": { "type": "string" }, "max_steps": { "type": "integer" } },
            "required": ["action"]
        })),
        tool("debug_history", "Reverse-debug history with memory journal: list, clear, goto (index)", json!({
            "type": "object",
            "properties": { "action": { "type": "string" }, "index": { "type": "integer" } },
            "required": ["action"]
        })),
        tool("debug_checkpoint", "Save, list, restore or clear reverse-debug checkpoints (registers plus writable memory)", json!({
            "type": "object",
            "properties": { "action": { "type": "string" }, "name": { "type": "string" } },
            "required": ["action"]
        })),
        tool("debug_tls", "TLS callbacks of loaded modules in execution order: list, break_on, break_off, break_status, install (auto breakpoints). Each line shows address, module+rva and hit count for disassembly navigation", json!({
            "type": "object",
            "properties": { "action": { "type": "string" } },
            "required": ["action"]
        })),
        tool("debug_process", "Multi-process debugging: tree/list (parent/child), follow_on, follow_off, follow_status, attach (pid), detach (pid), switch (pid)", json!({
            "type": "object",
            "properties": { "action": { "type": "string" }, "pid": { "type": "integer" } },
            "required": ["action"]
        })),
        tool("debug_state", "Inspect live registers (optional frame index from the callstack), callstack, stack, modules, threads, maps, breakpoints, history, seh, tls, processes, peb or teb", json!({
            "type": "object",
            "properties": { "view": { "type": "string" }, "frame": { "type": "integer" } },
            "required": ["view"]
        })),
        tool("debug_bp_add", "Set a breakpoint at hex address or module!export symbol like KERNEL32!CreateFileW (kind: software, hardware, memory, optional condition and skip count of ignored first hits)", json!({
            "type": "object",
            "properties": {
                "address": { "type": "string" },
                "kind": { "type": "string" },
                "slot": { "type": "integer" },
                "size": { "type": "integer" },
                "condition": { "type": "string" },
                "skip": { "type": "integer" }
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
        tool("debug_bp_toggle", "Enable, disable, toggle, set condition or skip count (first hits to ignore) on a breakpoint by id or hex address", json!({
            "type": "object",
            "properties": {
                "id": { "type": "integer" },
                "address": { "type": "string" },
                "enabled": { "type": "boolean" },
                "condition": { "type": "string" },
                "skip": { "type": "integer" }
            }
        })),
        tool("debug_eval", "Evaluate expression (rax, [rsp+8], 0x401000) in live target", json!({
            "type": "object",
            "properties": { "expr": { "type": "string" } },
            "required": ["expr"]
        })),
        tool("debug_security", "Run guards/monitors: anti_bsod, revert_anti_bsod, anti_debug_on, anti_debug_off, anti_debug_status, live_injection, memory_threats, threats_list, threats_apply, threats_revert, input_tracer", json!({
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
        tool("debug_events", "List or clear diagnostic process events (created, modules, threads, breakpoints, pauses, resumptions, exceptions, debug strings, patches): list, clear", json!({
            "type": "object",
            "properties": {
                "action": { "type": "string" },
                "kind": { "type": "string" },
                "query": { "type": "string" },
                "limit": { "type": "integer" }
            }
        })),
        tool("debug_notify", "Push, list or clear GUI notifications (level: info, success, warn, error): push, list, clear", json!({
            "type": "object",
            "properties": {
                "action": { "type": "string" },
                "message": { "type": "string" },
                "level": { "type": "string" }
            }
        })),
        tool("debug_project", "Save, load/import, export, compare, inspect, list history or configure autosave for .rdbgproj project files (metadata, hash, arch, symbols, types, annotations, bookmarks, breakpoints, patches, analysis, snapshots, history): save, export, load, import, summary, compare, history, autosave on|off|status", json!({
            "type": "object",
            "properties": {
                "action": { "type": "string" },
                "path": { "type": "string" },
                "other": { "type": "string" },
                "mode": { "type": "string" },
                "autosave": { "type": "boolean" }
            }
        })),
        tool("debug_snapshot", "Save, list, diff or remove memory snapshots: save, list, diff, remove, clear", json!({
            "type": "object",
            "properties": {
                "action": { "type": "string" },
                "name": { "type": "string" },
                "address": { "type": "string" },
                "size": { "type": "integer" }
            }
        })),
        tool("debug_api", "Trace Win32 API calls with decoded arguments, origin DLL, thread, call address, return value/status, duration, call stack and history: on, off, list [filter], detail <id>, clear, export json|csv [path], json, csv", json!({
            "type": "object",
            "properties": {
                "action": { "type": "string" },
                "filter": { "type": "string" },
                "id": { "type": "number" },
                "format": { "type": "string" },
                "path": { "type": "string" }
            }
        })),
        tool("debug_hook", "Hook any address or module!api API with a traced software breakpoint that logs call arguments and auto-continues, or resolve an API address: add, remove, list, clear, resolve (target: hex address or module!export, optional name)", json!({
            "type": "object",
            "properties": {
                "action": { "type": "string" },
                "target": { "type": "string" },
                "name": { "type": "string" }
            }
        })),
        tool("debug_unpack", "Unpacking assistant: scan, report, events, images, oep, dump, imports, rebuild, clear. Detects new executable regions, protection changes, writes followed by execution, control transfers to new code, in-memory PE images, OEP and imports", json!({
            "type": "object",
            "properties": {
                "action": { "type": "string" },
                "base": { "type": "string" },
                "path": { "type": "string" }
            }
        })),
        tool("debug_fonts", "Get or set GUI font settings (ui_family, mono_family, ui_size 8-32, mono_size 8-32): get, set", json!({
            "type": "object",
            "properties": {
                "action": { "type": "string" },
                "ui_family": { "type": "string" },
                "mono_family": { "type": "string" },
                "ui_size": { "type": "number" },
                "mono_size": { "type": "number" }
            }
        })),
        tool("debug_shortcuts", "Get or set configurable keyboard shortcuts: get, set (shortcut id + keys like 'Ctrl+Shift+P'), reset", json!({
            "type": "object",
            "properties": {
                "action": { "type": "string" },
                "shortcut": { "type": "string" },
                "keys": { "type": "string" }
            }
        })),
        tool("debug_patch", "Inspect, import, export, revert or redo live patches: list, import, export, revert, redo", json!({
            "type": "object",
            "properties": {
                "action": { "type": "string" },
                "path": { "type": "string" },
                "out_path": { "type": "string" },
                "index": { "type": "integer" }
            },
            "required": ["action"]
        })),
        tool("debug_annotation", "List, set or remove persistent labels and comments: list, set_label, remove_label, set_comment, remove_comment", json!({
            "type": "object",
            "properties": {
                "action": { "type": "string" },
                "address": { "type": "string" },
                "text": { "type": "string" }
            },
            "required": ["action"]
        })),
        tool("debug_bookmark", "List, set or remove persistent colored bookmarks per target: list, set, remove, clear", json!({
            "type": "object",
            "properties": {
                "action": { "type": "string" },
                "address": { "type": "string" },
                "text": { "type": "string" },
                "color": { "type": "string" }
            },
            "required": ["action"]
        })),
        tool("debug_thread", "List or control target threads: list, select, suspend, resume, kill", json!({
            "type": "object",
            "properties": {
                "action": { "type": "string" },
                "tid": { "type": "integer" }
            },
            "required": ["action"]
        })),
        tool("debug_module", "List, load or unload modules in the target process: list, load, unload", json!({
            "type": "object",
            "properties": {
                "action": { "type": "string" },
                "path": { "type": "string" },
                "module": { "type": "string" }
            },
            "required": ["action"]
        })),
        tool("debug_pdb", "Download (Microsoft symbol server) and load the PDB for the current PE: download, load", json!({
            "type": "object",
            "properties": { "action": { "type": "string" }, "path": { "type": "string" }, "pdb_path": { "type": "string" } }
        })),
        tool("debug_emulate", "Emulate an x64 code region with the local x64emu engine on static PE or live memory: action run (default), step (one instruction, keeps state and overlay), set (registers object like {\"rax\":\"0x10\"} before the next step) or reset; returns instruction trace, registers, flags and local memory writes (writes stay in an overlay, imports and Windows APIs are not emulated)", json!({
            "type": "object",
            "properties": {
                "action": { "type": "string" },
                "registers": { "type": "object" },
                "start": { "type": "string" },
                "stop": { "type": "string" },
                "max_instructions": { "type": "integer" },
                "trace": { "type": "boolean" },
                "trace_limit": { "type": "integer" }
            }
        })),
    ]
}


pub(crate) fn tool(name: &'static str, description: &'static str, input_schema: Value) -> McpToolDef {
    McpToolDef {
        name,
        description,
        input_schema,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    const EXPECTED_TOOLS: &[&str] = &[
        "pe_open",
        "pe_info",
        "pe_imports",
        "pe_exports",
        "pe_strings",
        "pe_iocs",
        "pe_bindiff",
        "disassemble",
        "decompile",
        "cfg",
        "search",
        "calc",
        "patch_apply_1337",
        "debug_launch",
        "debug_attach",
        "debug_control",
        "debug_history",
        "debug_checkpoint",
        "debug_tls",
        "debug_process",
        "debug_state",
        "debug_bp_add",
        "debug_bp_list",
        "debug_bp_remove",
        "debug_bp_toggle",
        "debug_eval",
        "debug_security",
        "debug_minidump",
        "functions",
        "callgraph",
        "references",
        "seh",
        "symbols",
        "memory_read",
        "memory_write",
        "debug_watch",
        "debug_coverage",
        "debug_trace",
        "debug_events",
        "debug_notify",
        "debug_project",
        "debug_snapshot",
        "debug_api",
        "debug_hook",
        "debug_unpack",
        "debug_fonts",
        "debug_shortcuts",
        "debug_patch",
        "debug_annotation",
        "debug_bookmark",
        "debug_thread",
        "debug_module",
        "debug_pdb",
        "debug_emulate",
    ];

    #[test]
    fn list_tools_exposes_expected_tool_names_in_order() {
        let names: Vec<&str> = list_tools().iter().map(|t| t.name).collect();
        assert_eq!(names, EXPECTED_TOOLS);
    }

    #[test]
    fn list_tools_has_unique_names() {
        let tools = list_tools();
        let unique: BTreeSet<&str> = tools.iter().map(|t| t.name).collect();
        assert_eq!(unique.len(), tools.len());
    }

    #[test]
    fn every_tool_has_non_empty_description() {
        for tool in list_tools() {
            assert!(!tool.description.trim().is_empty(), "empty description for {}", tool.name);
        }
    }

    #[test]
    fn every_tool_schema_is_object() {
        for tool in list_tools() {
            assert_eq!(
                tool.input_schema.get("type").and_then(|v| v.as_str()),
                Some("object"),
                "bad schema type for {}",
                tool.name
            );
            assert!(
                tool.input_schema.get("properties").is_some(),
                "missing properties for {}",
                tool.name
            );
        }
    }

    #[test]
    fn required_fields_are_declared_in_properties() {
        for tool in list_tools() {
            let Some(required) = tool.input_schema.get("required").and_then(|v| v.as_array()) else {
                continue;
            };
            let props = tool.input_schema["properties"].as_object().unwrap();
            for key in required {
                let name = key.as_str().unwrap();
                assert!(props.contains_key(name), "{} misses property {name}", tool.name);
            }
        }
    }

    #[test]
    fn key_tools_mark_required_arguments() {
        let tools = list_tools();
        let required = |name: &str| -> Vec<String> {
            let tool = tools.iter().find(|t| t.name == name).unwrap();
            tool.input_schema["required"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect()
        };
        assert_eq!(required("pe_open"), vec!["path"]);
        assert_eq!(required("search"), vec!["mode"]);
        assert_eq!(required("debug_patch"), vec!["action"]);
    }

    #[test]
    fn tool_helper_builds_definition() {
        let def = tool("sample", "Sample tool", json!({"type":"object"}));
        assert_eq!(def.name, "sample");
        assert_eq!(def.description, "Sample tool");
        assert_eq!(def.input_schema["type"], "object");
    }
}
