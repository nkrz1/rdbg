use std::fs;
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::process;
use std::sync::{Arc, Mutex};

use rdbg_core::{format_hex_dump, parse_hex_bytes, parse_hex_u64, Arch, MemorySource};
use rdbg_decompiler::decompile_pseudocode_with_symbols;
use rdbg_disasm::{
    build_call_graph, build_cfg, collect_xrefs, disassemble_from, search_ascii,
    search_assembly, search_code_refs_in_source, search_hex, search_magic,
    search_rop_gadgets, search_value, search_wide,
};
use rdbg_mcp::{
    address_translation, apply_address_translation, default_mcp_addr, discover_pe_functions,
    resolve_function_name, run_stdio_server, spawn_auto_mcp, spawn_tcp_server,
    McpEngineState,
};

mod script;
use rdbg_pe::{
    extract_iocs, extract_strings, parse_1337, PeImage, StaticHexBuffer, StringEncoding,
};
use rdbg_win32::console::{
    add_hardware_breakpoint, add_memory_breakpoint, add_software_breakpoint, anti_debug_action,
    api_trace_action,
    checkpoint_action, coverage_action, history_action, hook_parts, process_action,
    resolve_address_lines, resolve_address_token, seh_candidates, snapshot_action, tls_action,
    export_live_patch_file,
    format_breakpoints, format_callstack,
    format_live_patches, format_memory_map, format_memory_map_header, format_memory_map_summary,
    format_modules, format_stack_rows, format_threads,
    import_live_patch_file,
    redo_live_patches, remove_breakpoints, resolve_breakpoint_ids, revert_live_patches,
    set_breakpoints_condition,
    set_breakpoints_enabled, trace_action, unpack_action, watch_action,
};
use rdbg_win32::{
    apply_anti_bsod_guards, apply_reversible_threat_patch, build_sslkeylogfile_env,
    format_guard_report_lines, inspect_input_state, install_messagebox_tracer,
    parse_patch_action, revert_anti_bsod_guards, revert_threat_patch, scan_live_injection,
    scan_live_iocs, scan_memory_threats, AppliedGuard, AppliedThreatPatch, DebugSession,
    PatchAction,
};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        print_usage();
        process::exit(1);
    }

    let cmd = args[1].as_str();
    if cmd == "mcp" || cmd == "--headless" {
        let state = Arc::new(Mutex::new(McpEngineState::default()));
        if let Err(e) = run_stdio_server(state) {
            eprintln!("mcp stdio error: {e}");
            process::exit(1);
        }
        return;
    }
    if cmd == "mcp-tcp" {
        let addr = args.get(2).cloned().unwrap_or_else(default_mcp_addr);
        let state = Arc::new(Mutex::new(McpEngineState::default()));
        match spawn_tcp_server(state, &addr) {
            Ok(bound) => {
                println!("rdbg-mcp headless TCP listening on {bound}");
                loop {
                    std::thread::park();
                }
            }
            Err(e) => {
                eprintln!("mcp tcp error: {e}");
                process::exit(1);
            }
        }
    }
    if cmd == "script" {
        script::run_script_cli(&args[2..]);
        return;
    }
    if args.len() < 3 {
        print_usage();
        process::exit(1);
    }
    if cmd == "debug" {
        run_live_console(&args[2], false);
        return;
    }
    if cmd == "debug-tls" {
        run_live_console(&args[2], true);
        return;
    }
    if cmd == "bindiff" {
        let (Some(path_a), Some(path_b)) = (args.get(2), args.get(3)) else {
            eprintln!("usage: rdbg bindiff <old_pe> <new_pe>");
            process::exit(1);
        };
        match rdbg_mcp::diff_pe_files(path_a, path_b) {
            Ok(diff) => {
                for line in rdbg_mcp::format_bin_diff(&diff, 500) {
                    println!("{line}");
                }
            }
            Err(e) => {
                eprintln!("bindiff error: {e}");
                process::exit(1);
            }
        }
        return;
    }

    let path = Path::new(&args[2]);
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error reading '{}': {e}", path.display());
            process::exit(1);
        }
    };

    let pe = match PeImage::parse(bytes) {
        Ok(pe) => pe,
        Err(e) => {
            eprintln!("error parsing PE '{}': {e}", path.display());
            process::exit(1);
        }
    };

    match cmd {
        "info" => cmd_info(&pe),
        "flags" => cmd_flags(&pe),
        "sections" => cmd_sections(&pe),
        "imports" => cmd_imports(&pe),
        "exports" => cmd_exports(&pe),
        "strings" => {
            let min_len = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(5);
            cmd_strings(&pe, min_len);
        }
        "iocs" => cmd_iocs(&pe),
        "hex" => {
            let offset = args
                .get(3)
                .and_then(|s| usize::from_str_radix(s.trim_start_matches("0x"), 16).ok())
                .unwrap_or(0);
            let len = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(256);
            print_hex_dump(offset as u64, &pe.raw_bytes()[offset.min(pe.raw_bytes().len())..offset.saturating_add(len).min(pe.raw_bytes().len())]);
        }
        "disasm" => {
            let va = parse_va_arg(&pe, args.get(3));
            let count = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(20);
            cmd_disasm(&pe, va, count);
        }
        "decompile" => {
            let va = parse_va_arg(&pe, args.get(3));
            cmd_decompile(&pe, va);
        }
        "emulate" => cmd_emulate(&pe, &args[3..]),
        "rop" => {
            let max_insns = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(3);
            cmd_rop(&pe, max_insns);
        }
        "magic" => cmd_magic(&pe),
        "patch-apply" => {
            let (Some(patch_path), Some(out_path)) = (args.get(3), args.get(4)) else {
                eprintln!("usage: rdbg patch-apply <pe_file> <patch.1337> <out_file>");
                process::exit(1);
            };
            cmd_patch_apply(&pe, path, Path::new(patch_path), Path::new(out_path));
        }
        _ => {
            eprintln!("unknown command: {cmd}");
            print_usage();
            process::exit(1);
        }
    }
}

fn print_usage() {
    eprintln!("rdbg v{} - Static & Live Windows Debugger", env!("CARGO_PKG_VERSION"));
    eprintln!("Static:");
    eprintln!("  rdbg info|flags|sections|imports|exports|strings|iocs|hex|disasm|decompile|rop|magic <file>");
    eprintln!("  rdbg emulate <file> [start] [stop] [max_instructions]   (x64emu instruction emulation)");
    eprintln!("  rdbg bindiff <old_pe> <new_pe>");
    eprintln!("  rdbg patch-apply <file> <patch.1337> <out_file>");
    eprintln!("Live & MCP:");
    eprintln!("  rdbg debug <exe_file>         (auto-starts MCP TCP server)");
    eprintln!("  rdbg debug-tls <exe_file>     (auto-starts MCP TCP + SSLKEYLOGFILE)");
    eprintln!("  rdbg mcp | --headless         (headless MCP stdio JSON-RPC server)");
    eprintln!("  rdbg mcp-tcp [addr]           (headless MCP TCP server, default 127.0.0.1:7777)");
    eprintln!("Scripts (headless, no GUI):");
    eprintln!("  rdbg script <file.rdbg> [action]   (run default script or @action from scripts/*.rdbg)");
    eprintln!("  rdbg script list <file.rdbg>       (list script metadata and actions)");
}

fn run_live_console(exe_path: &str, enable_tls: bool) {
    let mcp_state = Arc::new(Mutex::new(McpEngineState::default()));
    if let Some(bound) = spawn_auto_mcp(Arc::clone(&mcp_state)) {
        println!("MCP server listening on {bound}");
    }
    let env_block = enable_tls.then(|| build_sslkeylogfile_env(Path::new("sslkeylog_session.log")));
    let mut session = match DebugSession::launch(exe_path, "", env_block.as_deref()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("launch error: {e}");
            process::exit(1);
        }
    };
    let mut pe_static = load_pe_path(exe_path).ok();
    let mut exe_path = exe_path.to_string();
    let mut applied_guards: Vec<AppliedGuard> = Vec::new();
    let mut threat_patches: Vec<AppliedThreatPatch> = Vec::new();
    let mut cursor: Option<u64> = None;
    println!("rdbg live console attached PID={} TID={} (type 'help')", session.pid, session.active_tid);

    let stdin = io::stdin();
    let mut stdout = io::stdout();
    let mut pending: Vec<String> = Vec::new();
    loop {
        let line = if let Some(next) = pending.pop() {
            next
        } else {
            print!("rdbg> ");
            let _ = stdout.flush();
            let mut input = String::new();
            if stdin.lock().read_line(&mut input).unwrap_or(0) == 0 {
                break;
            }
            input
        };
        let trimmed = line.trim();
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }
        let head = parts[0];
        let rest = trimmed[head.len()..].trim();
        match head {
            "help" | "?" => print_console_help(),
            "calc" => {
                if rest.is_empty() {
                    println!("usage: calc <expression> (e.g. 0x10+4, 255)");
                } else {
                    match rdbg_core::format_calculator(rest) {
                        Ok(lines) => lines.iter().for_each(|line| println!("{line}")),
                        Err(e) => println!("calc failed: {e}"),
                    }
                }
            }
            "clear" | "cls" => println!("[headless] console cleared"),
            "cmd" => {
                if rest.is_empty() {
                    println!("usage: cmd <command>");
                } else {
                    pending.push(rest.to_string());
                }
            }
            "log" => println!("{rest}"),
            "sleep" => match rest.parse::<u64>() {
                Ok(ms) => std::thread::sleep(std::time::Duration::from_millis(ms.min(60_000))),
                Err(_) => println!("usage: sleep <ms>"),
            },
            "tab" => println!("[headless] tab ignored: {rest}"),
            "bottom" => println!("[headless] bottom ignored: {rest}"),
            "goto" => match parse_hex_u64(rest) {
                Some(addr) => {
                    cursor = Some(addr);
                    println!("cursor -> 0x{addr:x}");
                }
                None => println!("usage: goto 0xADDR"),
            },
            "open" => {
                let path = rest.trim_matches('"');
                if path.is_empty() {
                    println!("usage: open <path>");
                } else {
                    match load_pe_path(path) {
                        Ok(pe) => {
                            let target_path = session.executable_path().unwrap_or(path);
                            let translation =
                                address_translation(&pe, &session.modules, Some(target_path));
                            let entry = apply_address_translation(
                                translation,
                                pe.info.image_base + pe.info.entry_point_rva as u64,
                            );
                            cursor = Some(entry);
                            pe_static = Some(pe);
                            println!("Loaded PE: {path} entry=0x{entry:x}");
                        }
                        Err(e) => println!("open failed: {e}"),
                    }
                }
            }
            "launch" => {
                let (exe, args) = script::split_quoted_arg(rest);
                if exe.is_empty() {
                    println!("usage: launch <exe> [args...]");
                } else {
                    let _ = session.stop();
                    match DebugSession::launch(&exe, &args, None) {
                        Ok(new_session) => {
                            pe_static = load_pe_path(&exe).ok();
                            exe_path = exe;
                            cursor = None;
                            applied_guards.clear();
                            threat_patches.clear();
                            session = new_session;
                            println!(
                                "rdbg live console attached PID={} TID={} (type 'help')",
                                session.pid, session.active_tid
                            );
                        }
                        Err(e) => {
                            println!("launch failed: {e}");
                            break;
                        }
                    }
                }
            }
            "attach" => match rest.parse::<u32>() {
                Ok(pid) => {
                    let _ = session.detach();
                    match DebugSession::attach(pid) {
                        Ok(new_session) => {
                            let path = new_session.executable_path().map(str::to_string);
                            pe_static = path.as_deref().and_then(|p| load_pe_path(p).ok());
                            exe_path = path.unwrap_or_default();
                            cursor = None;
                            applied_guards.clear();
                            threat_patches.clear();
                            session = new_session;
                            println!(
                                "rdbg live console attached PID={} TID={} (type 'help')",
                                session.pid, session.active_tid
                            );
                        }
                        Err(e) => {
                            println!("attach failed: {e}");
                            break;
                        }
                    }
                }
                Err(_) => println!("usage: attach <pid>"),
            },
            "plugin" | "script" => match script::resolve_rdbg_body(head, rest) {
                Ok((name, body)) => {
                    println!("[{head}] {name}");
                    for raw in body.lines().rev() {
                        let cmd = raw.trim();
                        if !cmd.is_empty() && !cmd.starts_with('#') && !cmd.starts_with("//") {
                            pending.push(cmd.to_string());
                        }
                    }
                }
                Err(e) => println!("{e}"),
            },
            "mcp" => {
                let (tool, args_text) = rest
                    .split_once(char::is_whitespace)
                    .unwrap_or((rest, "{}"));
                let tool = tool.trim();
                if tool.is_empty() {
                    println!("usage: mcp <tool> [json args]");
                    continue;
                }
                let args: serde_json::Value = if args_text.trim().is_empty() {
                    serde_json::json!({})
                } else {
                    match serde_json::from_str(args_text.trim()) {
                        Ok(value) => value,
                        Err(e) => {
                            println!("bad mcp args: {e}");
                            continue;
                        }
                    }
                };
                let mut guard = mcp_state.lock().unwrap_or_else(|p| p.into_inner());
                guard.session = Some(session);
                let value = rdbg_mcp::call_tool(&mut guard, tool, &args);
                session = match guard.session.take() {
                    Some(s) => s,
                    None => {
                        print_mcp_value(&value, "mcp error");
                        println!("(session closed)");
                        break;
                    }
                };
                let is_error = value["isError"].as_bool().unwrap_or(false);
                let text = value["content"][0]["text"].as_str().unwrap_or("");
                for output_line in text.lines().take(120) {
                    println!("{output_line}");
                }
                println!("mcp {tool}: {}", if is_error { "error" } else { "ok" });
            }
            "settings" => match rest.trim().to_ascii_lowercase().as_str() {
                "fonts" => {
                    let (_, text) = call_mcp_simple(
                        mcp_state.as_ref(),
                        "debug_fonts",
                        serde_json::json!({ "action": "get" }),
                    );
                    println!("{text}");
                }
                "shortcuts" => {
                    let (_, text) = call_mcp_simple(
                        mcp_state.as_ref(),
                        "debug_shortcuts",
                        serde_json::json!({ "action": "get" }),
                    );
                    println!("{text}");
                }
                other => println!(
                    "[headless] settings: '{other}' is GUI-only; edit settings.json or use 'font'/'shortcut'"
                ),
            },
            "minidump" => {
                let out = parts.get(1).copied().unwrap_or("rdbg_dump.dmp");
                println!("{:?}", session.save_minidump(Path::new(out), false));
            }
            "info" => match pe_static.as_ref() {
                Some(pe) => cmd_info(pe),
                None => println!("no PE loaded"),
            },
            "sections" => match pe_static.as_ref() {
                Some(pe) => cmd_sections(pe),
                None => println!("no PE loaded"),
            },
            "imports" => match pe_static.as_ref() {
                Some(pe) => cmd_imports(pe),
                None => println!("no PE loaded"),
            },
            "exports" => match pe_static.as_ref() {
                Some(pe) => cmd_exports(pe),
                None => println!("no PE loaded"),
            },
            "strings" => {
                let min_len = parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(5);
                match pe_static.as_ref() {
                    Some(pe) => cmd_strings(pe, min_len),
                    None => println!("no PE loaded"),
                }
            },
            "iocs" => match pe_static.as_ref() {
                Some(pe) => cmd_iocs(pe),
                None => {
                    let mem = session.memory();
                    for i in scan_live_iocs(&mem, &session.regions, 262_144) {
                        println!("[{:?}] {}", i.kind, i.value);
                    }
                }
            },
            "functions" => match pe_static.as_ref() {
                Some(pe) => {
                    let target_path = session.executable_path().unwrap_or(exe_path.as_str());
                    let translation =
                        address_translation(pe, &session.modules, Some(target_path));
                    let functions = discover_pe_functions(pe);
                    for f in &functions {
                        let addr = apply_address_translation(translation, f.address);
                        println!(
                            "0x{addr:016x} {:<40} {:<8} size=0x{:x}",
                            f.name, f.kind, f.size
                        );
                    }
                    println!("{} functions listed", functions.len());
                }
                None => println!("no PE loaded"),
            },
            "seh" => match seh_candidates(&session) {
                Ok(lines) => lines.iter().for_each(|line| println!("{line}")),
                Err(e) => println!("SEH scan failed: {e}"),
            },
            "cfg" => {
                let addr = parts
                    .get(1)
                    .and_then(|s| parse_hex_u64(s))
                    .or(cursor)
                    .or_else(|| session.registers().ok().map(|r| r.rip))
                    .unwrap_or(0);
                let mem = session.memory();
                match build_cfg(&mem, live_arch(pe_static.as_ref()), addr, 2048) {
                    Ok(cfg) => {
                        let edges: usize = cfg.blocks.values().map(|b| b.edges.len()).sum();
                        println!("CFG at 0x{addr:x}: {} blocks, {edges} edges", cfg.blocks.len());
                    }
                    Err(e) => println!("CFG at 0x{addr:x} failed: {e}"),
                }
            },
            "callgraph" => {
                let addr = parts
                    .get(1)
                    .and_then(|s| parse_hex_u64(s))
                    .or(cursor)
                    .or_else(|| session.registers().ok().map(|r| r.rip))
                    .unwrap_or(0);
                let mem = session.memory();
                match disassemble_from(&mem, live_arch(pe_static.as_ref()), addr, 4096, 256) {
                    Ok(insns) => {
                        let graph = build_call_graph(&insns, &[(addr, format!("sub_{addr:x}"))]);
                        for n in graph.nodes.values() {
                            println!(
                                "0x{:x} {} callers=[{}] callees=[{}]",
                                n.address,
                                n.name,
                                n.callers
                                    .iter()
                                    .map(|a| format!("0x{a:x}"))
                                    .collect::<Vec<_>>()
                                    .join(","),
                                n.callees
                                    .iter()
                                    .map(|a| format!("0x{a:x}"))
                                    .collect::<Vec<_>>()
                                    .join(",")
                            );
                        }
                    }
                    Err(e) => println!("callgraph at 0x{addr:x} failed: {e}"),
                }
            },
            "refs" | "references" => {
                let addr = parts
                    .get(1)
                    .and_then(|s| parse_hex_u64(s))
                    .or(cursor)
                    .or_else(|| session.registers().ok().map(|r| r.rip))
                    .unwrap_or(0);
                let mem = session.memory();
                match disassemble_from(&mem, live_arch(pe_static.as_ref()), addr, 4096, 400)
                    .map(|insns| collect_xrefs(&insns))
                {
                    Ok(xrefs) => {
                        for x in &xrefs {
                            println!("{:?} 0x{:x} -> 0x{:x}", x.kind, x.from, x.to);
                        }
                        println!("{} references collected at 0x{addr:x}", xrefs.len());
                    }
                    Err(e) => println!("refs at 0x{addr:x} failed: {e}"),
                }
            },
            "write" => match (cursor, parse_hex_bytes(rest)) {
                (Some(addr), Ok(bytes)) => match session.write_memory_patch(addr, &bytes) {
                    Ok(n) => println!("wrote {n} bytes at 0x{addr:x}"),
                    Err(e) => println!("write failed: {e}"),
                },
                (None, _) => println!("write needs a cursor (use goto first)"),
                (_, Err(_)) => println!("usage: write <hex bytes>"),
            },
            "patch1337" => {
                if parts.len() < 4 {
                    println!("usage: patch1337 <pe_path> <patch.1337> <out_path>");
                    continue;
                }
                let args = serde_json::json!({
                    "pe_path": parts[1],
                    "patch_path": parts[2],
                    "out_path": parts[3],
                });
                let (is_error, text) = call_mcp_simple(
                    mcp_state.as_ref(),
                    "patch_apply_1337",
                    args,
                );
                if is_error {
                    println!("patch1337 failed: {text}");
                } else {
                    for output_line in text.lines().take(40) {
                        println!("{output_line}");
                    }
                }
            }
            "c" | "continue" => println!("{:?}", session.continue_run()),
            "breaknow" | "break" => println!("{:?}", session.break_now()),
            "si" | "step-into" => println!("{:?}", session.step_into()),
            "so" | "step-over" => println!("{:?}", session.step_over()),
            "sout" | "step-out" => println!("{:?}", session.step_out()),
            "sb" | "step-back" => println!("{:?}", session.step_back()),
            "sf" | "step-forward" => println!("{:?}", session.step_forward()),
            "history" => match history_action(&mut session, parts.get(1..).map(|p| p.join(" ")).as_deref()) {
                Ok(lines) => lines.iter().for_each(|line| println!("{line}")),
                Err(e) => println!("{e}"),
            },
            "checkpoint" | "checkpoints" => match checkpoint_action(&mut session, &parts[1..]) {
                Ok(lines) => lines.iter().for_each(|line| println!("{line}")),
                Err(e) => println!("{e}"),
            },
            "restore" => match checkpoint_action(&mut session, &parts) {
                Ok(lines) => lines.iter().for_each(|line| println!("{line}")),
                Err(e) => println!("{e}"),
            },
            "tls" => match tls_action(&mut session, &parts[1..]) {
                Ok(lines) => lines.iter().for_each(|line| println!("{line}")),
                Err(e) => println!("{e}"),
            },
            "process" | "processes" | "children" => match process_action(&mut session, &parts[1..]) {
                Ok(lines) => lines.iter().for_each(|line| println!("{line}")),
                Err(e) => println!("{e}"),
            },
            "u" | "until-ret" => println!("{:?}", session.until_return()),
            "usys" | "until-syscall" => println!("{:?}", session.until_syscall()),
            "user" | "run-user" => println!("{:?}", session.run_to_user_code()),
            "rc" | "run-to" => {
                if let Some(addr) = parts.get(1).and_then(|s| parse_hex_u64(s)) {
                    println!("{:?}", session.run_to_cursor(addr));
                }
            }
            "setrip" | "set_rip" => match parts.get(1).and_then(|s| parse_hex_u64(s)) {
                Some(addr) => match session.set_rip(addr) {
                    Ok(()) => println!("RIP set to 0x{addr:x}"),
                    Err(e) => println!("setrip failed: {e}"),
                },
                None => println!("usage: setrip 0xADDR"),
            },
            "antidebug" => match anti_debug_action(&mut session, parts.get(1).copied()) {
                Ok(line) => println!("{line}"),
                Err(e) => println!("{e}"),
            },
            "refresh" => println!("{:?}", session.refresh_state()),
            "restart" => println!("{:?}", session.restart()),
            "detach" => {
                let _ = session.detach();
                break;
            }
            "stop" | "q" | "quit" => {
                let _ = session.stop();
                break;
            }
            "regs" => {
                let frame_index = parts.get(1).and_then(|s| s.parse::<usize>().ok()).unwrap_or(0);
                let regs = if frame_index == 0 {
                    session.registers()
                } else {
                    let frames = session.callstack(64).unwrap_or_default();
                    match frames.get(frame_index) {
                        Some(frame) => session.frame_registers(frame),
                        None => {
                            println!("regs failed: frame index out of range: {frame_index}");
                            continue;
                        }
                    }
                };
                if let Ok(r) = regs {
                    if frame_index > 0 {
                        println!("frame #{frame_index}");
                    }
                    println!("RIP=0x{:016x} RSP=0x{:016x} RBP=0x{:016x} RFLAGS=0x{:x}", r.rip, r.rsp, r.rbp, r.rflags);
                    println!("RAX=0x{:016x} RBX=0x{:016x} RCX=0x{:016x} RDX=0x{:016x}", r.rax, r.rbx, r.rcx, r.rdx);
                    println!("RSI=0x{:016x} RDI=0x{:016x} R8 =0x{:016x} R9 =0x{:016x}", r.rsi, r.rdi, r.r8, r.r9);
                }
            }
            "stack" => {
                for line in format_stack_rows(&session.read_stack(16).unwrap_or_default()) {
                    println!("{line}");
                }
            }
            "callstack" | "bt" => {
                for line in format_callstack(&session.callstack(16).unwrap_or_default()) {
                    println!("{line}");
                }
            }
            "modules" => {
                for line in format_modules(&session.modules) {
                    println!("{line}");
                }
            }
            "threads" => {
                for line in format_threads(&session.threads, session.active_tid) {
                    println!("{line}");
                }
            }
            "select" | "thread" | "suspend" | "resume" | "kill" => {
                let Some(tid) = parts.get(1).and_then(|s| s.parse::<u32>().ok()) else {
                    println!("usage: {} <tid>", parts[0]);
                    continue;
                };
                match parts[0] {
                    "select" | "thread" => println!("{:?}", session.select_thread(tid)),
                    "suspend" => println!("{:?}", session.suspend_thread(tid)),
                    "resume" => println!("{:?}", session.resume_thread(tid)),
                    _ => println!("{:?}", session.terminate_thread(tid)),
                }
            }
            "loadlib" => {
                let path = parts.get(1..).map(|s| s.join(" ")).unwrap_or_default();
                if path.is_empty() {
                    println!("usage: loadlib <dll_path>");
                } else {
                    println!("{:?}", session.load_memory_module(&path));
                }
            }
            "freelib" => {
                let module = parts.get(1).copied().unwrap_or("");
                if module.is_empty() {
                    println!("usage: freelib <module>");
                } else {
                    println!("{:?}", session.unload_memory_module(module));
                }
            }
            "symbols" => {
                for line in live_symbol_lines(&session).into_iter().take(5000) {
                    println!("{line}");
                }
            }
            "pdb" => {
                let target = parts.get(1).copied().unwrap_or("auto");
                let Some(pe) = pe_static.as_ref() else {
                    println!("pdb failed: no PE loaded");
                    continue;
                };
                let section_rvas: Vec<u32> = pe.sections.iter().map(|s| s.virtual_address).collect();
                let pdb_path = if target.eq_ignore_ascii_case("auto") {
                    match pe.info.pdb_path.as_ref() {
                        Some(declared) => {
                            let display = Path::new(declared)
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or(declared)
                                .to_string();
                            let local = Path::new(&exe_path)
                                .parent()
                                .map(|dir| dir.join(&display))
                                .filter(|path| path.is_file());
                            match local {
                                Some(path) => Some(path.to_string_lossy().to_string()),
                                None => match (pe.info.pdb_guid.as_ref(), pe.info.pdb_age) {
                                    (Some(guid), Some(age)) => {
                                        match rdbg_win32::symbol_server::download_pdb(&display, guid, age) {
                                            Ok(path) => Some(path.to_string_lossy().to_string()),
                                            Err(e) => {
                                                println!("pdb download failed: {e}");
                                                None
                                            }
                                        }
                                    }
                                    _ => None,
                                },
                            }
                        }
                        None => None,
                    }
                } else {
                    Some(target.trim_matches('"').to_string())
                };
                match pdb_path {
                    Some(pdb) => match rdbg_decompiler::pdb::load_pdb_info(
                        &pdb,
                        pe.info.image_base,
                        &section_rvas,
                    ) {
                        Ok(info) => println!(
                            "PDB loaded: {} names, {} types from {pdb}",
                            info.symbols.len(),
                            info.types.len()
                        ),
                        Err(e) => println!("pdb failed: {e}"),
                    },
                    None => println!("pdb failed: no PDB available"),
                }
            }
            "maps" => {
                let rows = session.memory_map();
                println!("{}", format_memory_map_summary(&rows));
                println!("{}", format_memory_map_header());
                for line in format_memory_map(&rows) {
                    println!("{line}");
                }
            }
            "bp" => match parts.get(1) {
                Some(token) => match resolve_address_token(&session.modules, token) {
                    Ok(addr) => match add_software_breakpoint(&mut session, addr) {
                        Ok(id) => println!("Breakpoint #{id} (software) set at 0x{addr:x}"),
                        Err(e) => println!("bp failed: {e}"),
                    },
                    Err(e) => println!("bp failed: {e}"),
                },
                None => println!("usage: bp <addr|module!api>"),
            },
            "bph" => match parts.get(1) {
                Some(token) => match resolve_address_token(&session.modules, token) {
                    Ok(addr) => {
                        let slot = parts.get(2).and_then(|s| s.parse::<u8>().ok()).unwrap_or(0);
                        let size = parts.get(3).and_then(|s| s.parse::<u8>().ok()).unwrap_or(1);
                        match add_hardware_breakpoint(&mut session, addr, slot, size) {
                            Ok(id) => println!("Breakpoint #{id} (hardware slot {slot} size {size}) set at 0x{addr:x}"),
                            Err(e) => println!("bph failed: {e}"),
                        }
                    }
                    Err(e) => println!("bph failed: {e}"),
                },
                None => println!("usage: bph <addr|module!api> [slot] [size]"),
            },
            "bpm" => match parts.get(1) {
                Some(token) => match resolve_address_token(&session.modules, token) {
                    Ok(addr) => {
                        let size = parts
                            .get(2)
                            .and_then(|s| s.parse::<u64>().ok().or_else(|| parse_hex_u64(s)))
                            .unwrap_or(0x1000);
                        match add_memory_breakpoint(&mut session, addr, size) {
                            Ok(id) => println!("Breakpoint #{id} (memory size 0x{size:x}) set at 0x{addr:x}"),
                            Err(e) => println!("bpm failed: {e}"),
                        }
                    }
                    Err(e) => println!("bpm failed: {e}"),
                },
                None => println!("usage: bpm <addr|module!api> [size]"),
            },
            "bl" => {
                for line in format_breakpoints(&session.breakpoints.list()) {
                    println!("{line}");
                }
            }
            "bpc" => {
                if let Some(target) = parts.get(1) {
                    let cond = if parts.len() > 2 {
                        Some(parts[2..].join(" "))
                    } else {
                        None
                    };
                    match resolve_breakpoint_ids(&session, Some(target)) {
                        Ok(ids) => {
                            for line in set_breakpoints_condition(&mut session, &ids, cond) {
                                println!("{line}");
                            }
                        }
                        Err(e) => println!("{e}"),
                    }
                } else {
                    println!("usage: bpc <id|addr> [expr]");
                }
            }
            "bpskip" => {
                let count = parts.get(2).and_then(|s| s.parse::<u32>().ok());
                match (parts.get(1), count) {
                    (Some(target), Some(count)) => match resolve_breakpoint_ids(&session, Some(target)) {
                        Ok(ids) => {
                            for id in ids {
                                match session.set_breakpoint_skip(id, count) {
                                    Ok(()) => println!("breakpoint #{id} ignores first {count} hits"),
                                    Err(e) => println!("bpskip #{id} failed: {e}"),
                                }
                            }
                        }
                        Err(e) => println!("{e}"),
                    },
                    _ => println!("usage: bpskip <id|addr> <count>"),
                }
            }
            "bc" => {
                let ids: Vec<u32> = if parts.len() > 1 {
                    match resolve_breakpoint_ids(&session, Some(parts[1])) {
                        Ok(ids) => ids,
                        Err(e) => {
                            println!("{e}");
                            Vec::new()
                        }
                    }
                } else {
                    session.breakpoints.list().iter().map(|b| b.id).collect()
                };
                for line in remove_breakpoints(&mut session, &ids) {
                    println!("{line}");
                }
            }
            "bd" | "be" => {
                let enable = parts[0] == "be";
                match resolve_breakpoint_ids(&session, parts.get(1).copied()) {
                    Ok(ids) => {
                        for line in set_breakpoints_enabled(&mut session, &ids, enable) {
                            println!("{line}");
                        }
                    }
                    Err(e) => println!("{e}"),
                }
            }
            "label" | "comment" => run_live_annotation(&session, parts[0], &parts[1..]),
            "bookmark" | "bookmarks" | "bm" => run_live_bookmark(&session, &parts[1..]),
            "shortcut" | "shortcuts" => {
                let args = build_shortcut_args(&parts[1..]);
                let mut guard = mcp_state.lock().unwrap_or_else(|p| p.into_inner());
                let value = rdbg_mcp::call_tool(&mut guard, "debug_shortcuts", &args);
                let text = value["content"][0]["text"].as_str().unwrap_or("");
                println!("{text}");
            }
            "patch" => {
                match parse_patch_action(parts.get(1).copied()) {
                    Some(PatchAction::List) => {
                        for line in format_live_patches(&session.live_patches) {
                            println!("{line}");
                        }
                    }
                    Some(PatchAction::Import) => match parts.get(2) {
                        Some(path) => match import_live_patch_file(&mut session, path) {
                            Ok(line) => println!("{line}"),
                            Err(e) => println!("patch import failed: {e}"),
                        },
                        None => println!("usage: patch import <file.1337>"),
                    },
                    Some(PatchAction::Export) => match parts.get(2) {
                        Some(path) => match export_live_patch_file(&session, path) {
                            Ok(line) => println!("{line}"),
                            Err(e) => println!("patch export failed: {e}"),
                        },
                        None => println!("usage: patch export <file.1337>"),
                    },
                    Some(PatchAction::Revert) => {
                        let index = parts.get(2).and_then(|s| s.parse::<usize>().ok());
                        match revert_live_patches(&mut session, index) {
                            Ok(line) => println!("{line}"),
                            Err(e) => println!("patch revert failed: {e}"),
                        }
                    },
                    Some(PatchAction::Redo) => {
                        let index = parts.get(2).and_then(|s| s.parse::<usize>().ok());
                        match redo_live_patches(&mut session, index) {
                            Ok(line) => println!("{line}"),
                            Err(e) => println!("patch redo failed: {e}"),
                        }
                    },
                    None => println!("usage: patch [list|import <file>|export <file>|revert [index]|redo [index]]"),
                }
            }
            "hex" | "mem" => {
                let addr = match parts.get(1).copied() {
                    Some(expr) => session.eval(expr).ok(),
                    None => cursor.or_else(|| session.eval("rip").ok()),
                };
                let len = parts
                    .get(2)
                    .and_then(|s| s.parse::<usize>().ok().or_else(|| parse_hex_u64(s).map(|v| v as usize)))
                    .unwrap_or(128)
                    .clamp(16, 4096);
                if let Some(addr) = addr {
                    if let Ok(data) = session.memory().read_exact(addr, len) {
                        print_hex_dump(addr, &data);
                    }
                }
            }
            "disasm" => {
                let addr = parts
                    .get(1)
                    .and_then(|s| session.eval(s).ok())
                    .or(cursor)
                    .or_else(|| session.registers().ok().map(|r| r.rip))
                    .unwrap_or(0);
                let mem = session.memory();
                if let Ok(insns) = disassemble_from(&mem, session.arch(), addr, 128, 16) {
                    for i in insns {
                        println!("0x{:016x}: {}", i.address, i.text);
                    }
                }
            }
            "decompile" => {
                let addr = parts
                    .get(1)
                    .and_then(|s| session.eval(s).ok())
                    .or(cursor)
                    .or_else(|| session.registers().ok().map(|r| r.rip))
                    .unwrap_or(0);
                let mem = session.memory();
                let target_path = session.executable_path().unwrap_or(exe_path.as_str());
                let name = pe_static.as_ref().and_then(|pe| {
                    resolve_function_name(pe, &session.modules, Some(target_path), addr)
                });
                let arch = live_arch(pe_static.as_ref());
                let symbols = pe_static
                    .as_ref()
                    .map(|pe| known_pe_symbols(pe, &session.modules, Some(target_path)))
                    .unwrap_or_default();
                match decompile_pseudocode_with_symbols(
                    &mem,
                    arch,
                    addr,
                    name.as_deref(),
                    &symbols,
                ) {
                    Ok(code) => println!("{code}"),
                    Err(e) => println!("decompile failed: {e}"),
                }
            }
            "watch" => {
                let action = parts.get(1).copied();
                let known = matches!(action, Some("add" | "remove" | "clear" | "list") | None);
                if !known {
                    if let Some(expr) = parts.get(1) {
                        match watch_action(&mut session, Some("add"), expr, None) {
                            Ok(lines) => lines.iter().for_each(|line| println!("{line}")),
                            Err(e) => println!("{e}"),
                        }
                    }
                    match watch_action(&mut session, Some("list"), "", None) {
                        Ok(lines) => lines.iter().for_each(|line| println!("{line}")),
                        Err(e) => println!("{e}"),
                    }
                } else {
                    let expr = if action == Some("add") {
                        parts.get(2..).map(|s| s.join(" ")).unwrap_or_default()
                    } else {
                        String::new()
                    };
                    let index = parts.get(2).and_then(|s| s.parse::<usize>().ok());
                    match watch_action(&mut session, action, &expr, index) {
                        Ok(lines) => lines.iter().for_each(|line| println!("{line}")),
                        Err(e) => println!("{e}"),
                    }
                }
            }
            "trace" => match trace_action(&mut session, parts.get(1).copied()) {
                Ok(lines) => lines.iter().for_each(|line| println!("{line}")),
                Err(e) => println!("{e}"),
            },
            "cov" | "coverage" => match coverage_action(&mut session, parts.get(1).copied()) {
                Ok(lines) => lines.iter().for_each(|line| println!("{line}")),
                Err(e) => println!("{e}"),
            },
            "snapshot" | "snap" => {
                let action = parts.get(1).copied().unwrap_or("list");
                let result = match action {
                    "save" => {
                        let name = parts.get(2).copied().unwrap_or("");
                        let addr = parts
                            .get(3)
                            .and_then(|s| parse_hex_u64(s).or_else(|| session.eval(s).ok()))
                            .or_else(|| session.registers().ok().map(|r| r.rip));
                        let size = parts
                            .get(4)
                            .and_then(|s| s.parse::<usize>().ok())
                            .unwrap_or(256);
                        snapshot_action(&mut session, Some("save"), name, addr, size)
                    }
                    "diff" | "remove" => snapshot_action(
                        &mut session,
                        Some(action),
                        parts.get(2).copied().unwrap_or(""),
                        None,
                        0,
                    ),
                    "list" | "clear" => snapshot_action(&mut session, Some(action), "", None, 0),
                    other => Err(format!("unknown snapshot action: {other}")),
                };
                match result {
                    Ok(lines) => lines.iter().for_each(|line| println!("{line}")),
                    Err(e) => println!("{e}"),
                }
            }
            "apitrace" | "api" => {
                let raw = parts[1..].join(" ");
                let action = (!raw.is_empty()).then_some(raw.as_str());
                match api_trace_action(&mut session, action) {
                    Ok(lines) => lines.iter().for_each(|line| println!("{line}")),
                    Err(e) => println!("{e}"),
                }
            }
            "unpack" => {
                let raw = parts[1..].join(" ");
                let action = (!raw.is_empty()).then_some(raw.as_str());
                match unpack_action(&mut session, action) {
                    Ok(lines) => lines.iter().for_each(|line| println!("{line}")),
                    Err(e) => println!("{e}"),
                }
            }
            "project" | "proj" => {
                let verb = parts.get(1).copied().unwrap_or("summary").to_ascii_lowercase();
                let mut payload = serde_json::json!({ "action": verb });
                let tail = parts.get(2..).map(|p| p.join(" ")).unwrap_or_default();
                match verb.as_str() {
                    "save" | "export" | "load" | "import" | "history" => {
                        if !tail.is_empty() {
                            payload["path"] = serde_json::json!(tail);
                        }
                    }
                    "compare" | "diff" => {
                        if let Some(a) = parts.get(2) {
                            payload["path"] = serde_json::json!(a);
                        }
                        if parts.len() > 3 {
                            payload["other"] = serde_json::json!(parts[3..].join(" "));
                        }
                    }
                    "autosave" => {
                        if let Some(mode) = parts.get(2) {
                            payload["mode"] = serde_json::json!(mode);
                        }
                    }
                    _ => {}
                }
                let mut guard = mcp_state.lock().unwrap_or_else(|p| p.into_inner());
                guard.session = Some(session);
                let value = rdbg_mcp::call_tool(&mut guard, "debug_project", &payload);
                session = match guard.session.take() {
                    Some(s) => s,
                    None => {
                        println!("(session closed)");
                        break;
                    }
                };
                let is_error = value["isError"].as_bool().unwrap_or(false);
                let text = value["content"][0]["text"].as_str().unwrap_or("");
                for line in text.lines().take(120) {
                    println!("{line}");
                }
                if is_error {
                    println!("project {verb}: error");
                }
            }
            "hook" => match hook_parts(&mut session, &parts[1..]) {
                Ok(lines) => lines.iter().for_each(|line| println!("{line}")),
                Err(e) => println!("{e}"),
            },
            "addr" | "resolve" => match resolve_address_lines(&session, parts.get(1).copied()) {
                Ok(lines) => lines.iter().for_each(|line| println!("{line}")),
                Err(e) => println!("{e}"),
            },
            "bindiff" => match (parts.get(1), parts.get(2)) {
                (Some(path_a), Some(path_b)) => match rdbg_mcp::diff_pe_files(path_a, path_b) {
                    Ok(diff) => {
                        for line in rdbg_mcp::format_bin_diff(&diff, 500) {
                            println!("{line}");
                        }
                    }
                    Err(e) => println!("bindiff error: {e}"),
                },
                _ => println!("usage: bindiff <old_pe> <new_pe>"),
            },
            "notify" => match parts.get(1).copied() {
                Some("list") => println!("(no persistent notifications in CLI)"),
                Some("clear") => println!("notifications cleared"),
                Some("push") => {
                    let level = parts.get(2).copied().unwrap_or("info");
                    let message = parts.get(3..).map(|p| p.join(" ")).unwrap_or_default();
                    println!("[notify:{level}] {message}");
                }
                _ => {
                    let message = parts.get(1..).map(|p| p.join(" ")).unwrap_or_default();
                    if message.is_empty() {
                        println!("usage: notify <text> | notify push <level> <text> | notify list | notify clear");
                    } else {
                        println!("[notify] {message}");
                    }
                }
            },
            "font" => {
                let mut args = serde_json::json!({ "action": "get" });
                if let Some(first) = parts.get(1) {
                    let Some(ui_size) = first.parse::<f64>().ok() else {
                        println!("usage: font [ui_size mono_size [ui_family mono_family]]");
                        continue;
                    };
                    args = serde_json::json!({ "action": "set", "ui_size": ui_size });
                    if let Some(mono_size) = parts.get(2).and_then(|s| s.parse::<f64>().ok()) {
                        args["mono_size"] = serde_json::json!(mono_size);
                    }
                    if let Some(family) = parts.get(3) {
                        args["ui_family"] = serde_json::json!(family);
                    }
                    if let Some(family) = parts.get(4) {
                        args["mono_family"] = serde_json::json!(family);
                    }
                }
                let mut guard = mcp_state.lock().unwrap_or_else(|p| p.into_inner());
                let value = rdbg_mcp::call_tool(&mut guard, "debug_fonts", &args);
                let text = value["content"][0]["text"].as_str().unwrap_or("");
                println!("{text}");
            }
            "events" | "diagnostics" => {
                use rdbg_win32::events::{filter_events, format_event_lines, DiagnosticKind};
                match parts.get(1).copied() {
                    Some("clear") => {
                        session.events.clear();
                        println!("diagnostic events cleared");
                    }
                    kind_token => {
                        let query = parts.get(2..).map(|p| p.join(" ")).unwrap_or_default();
                        let parsed = kind_token
                            .map(|token| {
                                DiagnosticKind::parse(token)
                                    .ok_or_else(|| format!("unknown event kind: {token}"))
                            })
                            .transpose();
                        match parsed {
                            Ok(kind) => {
                                let filtered = filter_events(session.events.events(), kind, &query);
                                if filtered.is_empty() {
                                    println!("(no diagnostic events)");
                                }
                                let owned: Vec<_> = filtered.into_iter().cloned().collect();
                                for line in format_event_lines(&owned) {
                                    println!("{line}");
                                }
                            }
                            Err(e) => println!("{e}"),
                        }
                    }
                }
            }
            "guards" => {
                let (report, guards) =
                    apply_anti_bsod_guards(session.process_handle(), session.pid, &session.modules);
                applied_guards.extend(guards);
                for line in format_guard_report_lines(&report) {
                    println!("{line}");
                }
            }
            "guards-revert" => {
                println!("Reverted: {:?}", revert_anti_bsod_guards(session.process_handle(), &applied_guards));
                applied_guards.clear();
            }
            "inj" => {
                for f in scan_live_injection(&session.regions, &session.threads, &session.modules) {
                    println!("[{}] 0x{:016x} {}", f.kind, f.address, f.detail);
                }
            }
            "threats" => match parts.get(1).copied().unwrap_or("list") {
                "apply" => {
                    let addr = parts.get(2).copied().and_then(|s| {
                        if s == "cursor" {
                            cursor
                        } else {
                            parse_hex_u64(s).or_else(|| session.eval(s).ok())
                        }
                    });
                    let data = parts.get(3..).map(|p| p.join(" ")).unwrap_or_default();
                    match (addr, parse_hex_bytes(&data)) {
                        (Some(addr), Ok(bytes)) => {
                            match apply_reversible_threat_patch(
                                session.process_handle(),
                                addr,
                                &bytes,
                            ) {
                                Ok(patch) => {
                                    let len = patch.patched.len();
                                    threat_patches.push(patch);
                                    println!(
                                        "Applied reversible threat patch at 0x{addr:x} ({len} bytes)"
                                    );
                                }
                                Err(e) => println!("threats apply failed: {e}"),
                            }
                        }
                        _ => println!("usage: threats apply <addr> <hex>"),
                    }
                }
                "revert" => match parts.get(2).and_then(|s| s.parse::<usize>().ok()) {
                    Some(index) => match threat_patches.get(index).cloned() {
                        Some(patch) => match revert_threat_patch(session.process_handle(), &patch) {
                            Ok(()) => {
                                threat_patches.remove(index);
                                println!(
                                    "Reverted threat patch #{index} at 0x{:x}",
                                    patch.address
                                );
                            }
                            Err(e) => println!("threats revert failed: {e}"),
                        },
                        None => println!("threat patch index out of range: {index}"),
                    },
                    None => {
                        let mut reverted = 0usize;
                        while let Some(patch) = threat_patches.pop() {
                            match revert_threat_patch(session.process_handle(), &patch) {
                                Ok(()) => reverted += 1,
                                Err(e) => {
                                    threat_patches.push(patch);
                                    println!("threats revert failed: {e}");
                                    break;
                                }
                            }
                        }
                        println!("Reverted {reverted} threat patches");
                    }
                },
                _ => {
                    let mem = session.memory();
                    for c in scan_memory_threats(&mem, &session.regions) {
                        println!("0x{:016x} size=0x{:x} rwx={} {}", c.address, c.size, c.rwx, c.reason);
                    }
                }
            }
            "iocs-live" => {
                let mem = session.memory();
                for i in scan_live_iocs(&mem, &session.regions, 262_144) {
                    println!("[{:?}] {}", i.kind, i.value);
                }
            }
            "msgbox" => {
                println!(
                    "{:?}",
                    install_messagebox_tracer(
                        session.process_handle(),
                        &session.modules,
                        &mut session.breakpoints
                    )
                );
            }
            "input" => {
                println!("{:?}", inspect_input_state(session.pid, session.active_tid));
            }
            "dump" => {
                let out = parts.get(1).copied().unwrap_or("rdbg_dump.dmp");
                println!("{:?}", session.save_minidump(Path::new(out), false));
            }
            "search" => {
                run_live_search(&session, &parts[1..], cursor);
            }
            "e" | "eval" => match parts.get(1).copied() {
                Some("dbg.trace=true") => session.trace.enabled = true,
                Some("dbg.trace=false") => session.trace.enabled = false,
                Some("dbg.cov=true") => session.coverage.recording = true,
                Some("dbg.cov=false") => session.coverage.recording = false,
                Some("dbg.dll=true") => session.break_on_dll_load = true,
                Some("dbg.dll=false") => session.break_on_dll_load = false,
                Some(_) => match session.eval(rest) {
                    Ok(value) => println!("0x{value:x} ({value})"),
                    Err(e) => println!("eval failed: {e}"),
                },
                None => println!("usage: eval <expr>"),
            },
            other => println!("unknown command: {other}"),
        }
    }
}

fn run_live_search(session: &DebugSession, args: &[&str], cursor: Option<u64>) {
    let mem = session.memory();
    let Some(mode) = args.first().copied() else {
        println!("usage: search <ascii|wide|hex|asm|rop|val|coderefs|magic> <query>");
        return;
    };
    let query = args.get(1..).map(|s| s.join(" ")).unwrap_or_default();
    match mode {
        "ascii" => {
            if let Ok(hits) = search_ascii(&mem, &query, false) {
                for h in hits.iter().take(25) {
                    println!("0x{:016x}: {}", h.address, h.detail);
                }
            }
        }
        "wide" => {
            if let Ok(hits) = search_wide(&mem, &query, false) {
                for h in hits.iter().take(25) {
                    println!("0x{:016x}: {}", h.address, h.detail);
                }
            }
        }
        "hex" => {
            if let Ok(hits) = search_hex(&mem, &query) {
                for h in hits.iter().take(25) {
                    println!("0x{:016x}: {}", h.address, h.detail);
                }
            }
        }
        "asm" => {
            if let Ok(hits) = search_assembly(&mem, Arch::X64, &query) {
                for h in hits.iter().take(25) {
                    println!("0x{:016x}: {}", h.address, h.detail);
                }
            }
        }
        "rop" => {
            if let Ok(gadgets) = search_rop_gadgets(&mem, Arch::X64, 3) {
                for g in gadgets.iter().take(25) {
                    println!("0x{:016x}: {}", g.address, g.instructions.join(" ; "));
                }
            }
        }
        "val" => {
            if let Some(v) = parse_hex_u64(&query) {
                if let Ok(hits) = search_value(&mem, v, 8) {
                    for h in hits.iter().take(25) {
                        println!("0x{:016x}: {}", h.address, h.detail);
                    }
                }
            }
        }
        "magic" => {
            if let Ok(hits) = search_magic(&mem) {
                for h in hits.iter().take(25) {
                    println!("0x{:016x}: {}", h.address, h.detail);
                }
            }
        }
        "coderefs" | "refs" => {
            let target = parse_hex_u64(&query).or(cursor);
            match target {
                Some(target) => match search_code_refs_in_source(&mem, Arch::X64, target) {
                    Ok(hits) => {
                        for h in hits.iter().take(25) {
                            println!("0x{:x} -> 0x{:x} ({:?})", h.from, h.to, h.kind);
                        }
                    }
                    Err(e) => println!("coderefs failed: {e}"),
                },
                None => println!("usage: search coderefs <addr> (or use goto first)"),
            }
        }
        _ => println!("unknown search mode: {mode}"),
    }
}

fn live_symbol_lines(session: &DebugSession) -> Vec<String> {
    let mut lines = Vec::new();
    for module in &session.modules {
        let Ok(bytes) = fs::read(&module.path) else {
            continue;
        };
        let Ok(pe) = PeImage::parse(bytes) else {
            continue;
        };
        for export in &pe.exports {
            let name = export
                .name
                .clone()
                .unwrap_or_else(|| format!("ord_{}", export.ordinal));
            lines.push(format!(
                "0x{:x} {}!{name}",
                module.base.wrapping_add(export.rva as u64),
                module.name
            ));
        }
    }
    lines
}

fn run_live_annotation(session: &DebugSession, head: &str, args: &[&str]) {
    let kind = if head.starts_with("label") {
        rdbg_core::AnnotationKind::Label
    } else {
        rdbg_core::AnnotationKind::Comment
    };
    let Some(target) = session.executable_path().map(str::to_string) else {
        println!("annotations: no executable path for this session");
        return;
    };
    let mut annotations = rdbg_core::TargetAnnotations::load(&target);
    if args.is_empty() {
        let lines = annotations.list_lines();
        if lines.is_empty() {
            println!("(no annotations)");
        } else {
            for line in lines {
                println!("{line}");
            }
        }
        return;
    }
    let Some(addr) = parse_hex_u64(args[0]) else {
        println!("usage: {} <addr> [text]", kind.noun());
        return;
    };
    let text = args.get(1..).map(|s| s.join(" ")).unwrap_or_default();
    if text.is_empty() {
        annotations.remove(kind, addr);
        println!("removed {} at 0x{addr:x}", kind.noun());
    } else {
        annotations.set(kind, addr, &text);
        println!("set {} at 0x{addr:x}: {text}", kind.noun());
    }
    if let Err(e) = annotations.save(&target) {
        println!("annotations save failed: {e}");
    }
}

fn build_shortcut_args(parts: &[&str]) -> serde_json::Value {
    match parts.first().copied().unwrap_or("list").to_ascii_lowercase().as_str() {
        "list" | "get" => serde_json::json!({ "action": "get" }),
        "reset" => serde_json::json!({ "action": "reset" }),
        "set" => serde_json::json!({
            "action": "set",
            "shortcut": parts.get(1).copied().unwrap_or(""),
            "keys": parts.get(2..).map(|p| p.join(" ")).unwrap_or_default()
        }),
        other => serde_json::json!({
            "action": "set",
            "shortcut": other,
            "keys": parts.get(1..).map(|p| p.join(" ")).unwrap_or_default()
        }),
    }
}

fn run_live_bookmark(session: &DebugSession, args: &[&str]) {
    let Some(target) = session.executable_path().map(str::to_string) else {
        println!("bookmarks: no executable path for this session");
        return;
    };
    let mut bookmarks = rdbg_core::Bookmarks::load(&target);
    let token = args.first().copied().unwrap_or("list");
    let (action, addr, text, color) = match token.to_ascii_lowercase().as_str() {
        "list" => ("list", None, String::new(), None),
        "clear" => ("clear", None, String::new(), None),
        "remove" | "delete" => {
            let Some(addr) = args.get(1).and_then(|s| parse_hex_u64(s)) else {
                println!("usage: bookmark remove <addr>");
                return;
            };
            ("remove", Some(addr), String::new(), None)
        }
        _ => {
            let Some(addr) = parse_hex_u64(token) else {
                println!("usage: bookmark [list | <addr> [color] [text] | remove <addr> | clear]");
                return;
            };
            let next = args.get(1).copied();
            let (color, text_start) = match next {
                Some(c) if rdbg_core::normalize_bookmark_color(c).is_some() => (Some(c), 2),
                Some(_) => (None, 1),
                None => (None, 1),
            };
            let text = args
                .get(text_start..)
                .map(|parts| parts.join(" "))
                .unwrap_or_default();
            ("set", Some(addr), text, color)
        }
    };
    match rdbg_core::bookmark_action(&mut bookmarks, Some(action), addr, &text, color) {
        Ok(lines) => {
            for line in &lines {
                println!("{line}");
            }
            if action != "list" {
                if let Err(e) = bookmarks.save(&target) {
                    println!("bookmarks save failed: {e}");
                }
            }
        }
        Err(e) => println!("{e}"),
    }
}

fn live_arch(pe: Option<&PeImage>) -> Arch {
    pe.map(|p| p.info.arch).unwrap_or(Arch::X64)
}

fn load_pe_path(path: &str) -> std::result::Result<PeImage, String> {
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    PeImage::parse(bytes).map_err(|e| e.to_string())
}

fn call_mcp_simple(
    state: &Mutex<McpEngineState>,
    tool: &str,
    args: serde_json::Value,
) -> (bool, String) {
    let mut guard = state.lock().unwrap_or_else(|p| p.into_inner());
    let value = rdbg_mcp::call_tool(&mut guard, tool, &args);
    let is_error = value["isError"].as_bool().unwrap_or(false);
    let text = value["content"][0]["text"].as_str().unwrap_or("").to_string();
    (is_error, text)
}

fn print_mcp_value(value: &serde_json::Value, error_prefix: &str) {
    let is_error = value["isError"].as_bool().unwrap_or(false);
    let text = value["content"][0]["text"].as_str().unwrap_or("");
    if is_error {
        println!("{error_prefix}: {text}");
    } else {
        println!("{text}");
    }
}

fn console_help_lines() -> Vec<&'static str> {
    vec![
        "Execution: c, breaknow, si, so, sout, sb, sf, u, usys, user, rc <addr>, refresh, restart, detach, stop",
        "Reverse:   history [list|clear|goto <index>], stepforward|sf, checkpoint [save <name>|list|restore <name>|clear], restore <name>",
        "TLS:       tls [list|break on|off|status|bp]  (callbacks in execution order, auto breakpoints)",
        "Process:   process [tree|follow on|off|status|attach <pid>|detach <pid>]  (parent/child, follow children)",
        "Views:     regs [frame], stack, callstack, modules, threads, maps, hex [addr] [len], disasm [addr] [count], decompile [addr], symbols, pdb [auto|file], functions, seh, cfg, callgraph, refs, eval <expr>",
        "Static:    open <path>, info, sections, imports, exports, strings [len], iocs, patch1337 <pe> <patch.1337> <out>",
        "Session:   launch <exe> [args], attach <pid>, goto 0xADDR, tab <name>, bottom <panel>, clear, cmd <command>, mcp <tool> [json], plugin <name> [action], script <name> [action], settings [fonts|shortcuts]",
        "Threads:   select <tid>, suspend <tid>, resume <tid>, kill <tid>",
        "Modules:   loadlib <dll_path>, freelib <module>",
        "Breakpoints: bp <addr|module!api>, bph <addr|module!api> [slot] [size], bpm <addr|module!api> [size], bl, bc [id|addr], bd <id|addr>, be <id|addr>",
        "Hooks:     hook <addr|module!api> [name] | hook list | hook remove <addr|module!api|name> | hook clear, addr <addr|module!api>",
        "Unpack:    unpack [scan|report|events|images|oep|dump <base> <path>|imports <base>|rebuild <base> <path>|clear]",
        "Project:   project [save [path]|export [path]|load <path>|import <path>|summary|compare <a> [b]|history [path]|autosave on|off|status]",
        "Patches:   patch [list|import <file>|export <file>|revert [index]|redo [index]]",
        "Notes:     label [addr [text]] | comment [addr [text]] | bookmark [list|<addr> [color] [text]|remove <addr>|clear] | setrip 0xADDR",
        "Shortcuts: shortcut [list | set <action> <keys> | reset] | font [ui mono [ui_family mono_family]]",
        "Analysis:  watch [expr], trace, cov, search <ascii|wide|hex|asm|rop|val|coderefs|magic> <q>, write <hex bytes>, calc <expr>",
        "Security:  guards, guards-revert, antidebug [on|off|status], inj, threats [list|apply <addr> <hex>|revert [i]], iocs-live, msgbox, input, dump|minidump [file]",
        "Config:    e dbg.trace=true|false, e dbg.cov=true|false, e dbg.dll=true|false, eval <expr>",
    ]
}

fn print_console_help() {
    for line in console_help_lines() {
        println!("{line}");
    }
}

fn cmd_info(pe: &PeImage) {
    let i = &pe.info;
    println!("Arch:         {:?} (machine=0x{:04x})", i.arch, i.machine);
    println!("ImageBase:    0x{:016x}", i.image_base);
    println!("EntryPoint:   0x{:08x} (VA 0x{:016x})", i.entry_point_rva, i.image_base + i.entry_point_rva as u64);
    println!("SizeOfImage:  0x{:x}", i.size_of_image);
    println!("Subsystem:    {}", i.subsystem);
    println!("Timestamp:    0x{:08x}", i.timestamp);
    println!("Rich Header:  {}", i.has_rich_header);
    if let Some(pdb) = &i.pdb_path {
        println!("PDB:          {pdb}");
    }
}

fn cmd_flags(pe: &PeImage) {
    println!("File Characteristics (0x{:04x}):", pe.info.characteristics);
    for f in &pe.info.characteristics_flags {
        println!("  - {f}");
    }
    println!("DLL Characteristics (0x{:04x}):", pe.info.dll_characteristics);
    for f in &pe.info.dll_characteristics_flags {
        println!("  - {f}");
    }
}

fn cmd_sections(pe: &PeImage) {
    println!("{:<10} {:<10} {:<10} {:<10} {:<10} {:<8} {}", "Name", "VAddr", "VSize", "RawAddr", "RawSize", "Entropy", "Perms");
    for s in &pe.sections {
        let perms = format!(
            "{}{}{}",
            if s.protection.read { 'R' } else { '-' },
            if s.protection.write { 'W' } else { '-' },
            if s.protection.execute { 'X' } else { '-' }
        );
        println!(
            "{:<10} 0x{:08x} 0x{:08x} 0x{:08x} 0x{:08x} {:<8.2} {}",
            s.name, s.virtual_address, s.virtual_size, s.raw_address, s.raw_size, s.entropy, perms
        );
    }
}

fn cmd_imports(pe: &PeImage) {
    for m in &pe.imports {
        println!("{} ({} imports)", m.dll_name, m.functions.len());
        for f in &m.functions {
            match (&f.name, f.ordinal) {
                (Some(name), _) => println!("  0x{:08x}  {name}", f.iat_rva),
                (None, Some(ord)) => println!("  0x{:08x}  #{ord}", f.iat_rva),
                (None, None) => println!("  0x{:08x}  <unknown>", f.iat_rva),
            }
        }
    }
}

fn cmd_exports(pe: &PeImage) {
    for e in &pe.exports {
        let name = e.name.as_deref().unwrap_or("<ordinal-only>");
        match &e.forwarder {
            Some(fwd) => println!("  #{:<5} 0x{:08x}  {name} -> {fwd}", e.ordinal, e.rva),
            None => println!("  #{:<5} 0x{:08x}  {name}", e.ordinal, e.rva),
        }
    }
}

fn cmd_strings(pe: &PeImage, min_len: usize) {
    for s in extract_strings(pe, min_len) {
        let enc = match s.encoding {
            StringEncoding::Ascii => "A",
            StringEncoding::Utf16Le => "W",
        };
        let sec = s.section.as_deref().unwrap_or("-");
        println!("[{enc}] 0x{:08x} ({sec}): {}", s.offset, s.value);
    }
}

fn cmd_iocs(pe: &PeImage) {
    let strings = extract_strings(pe, 4);
    for ioc in extract_iocs(&strings) {
        let sec = ioc.section.as_deref().unwrap_or("-");
        println!("[{:?}] ({sec}) {}", ioc.kind, ioc.value);
    }
}

fn print_hex_dump(base: u64, data: &[u8]) {
    for line in format_hex_dump(base, data) {
        println!("{line}");
    }
}

fn cmd_patch_apply(pe: &PeImage, pe_path: &Path, patch_path: &Path, out_path: &Path) {
    let patch_text = fs::read_to_string(patch_path).unwrap_or_else(|e| {
        eprintln!("error reading '{}': {e}", patch_path.display());
        process::exit(1);
    });
    let records = parse_1337(&patch_text).unwrap_or_else(|e| {
        eprintln!("error parsing .1337: {e}");
        process::exit(1);
    });
    let mod_name = pe_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("target.exe");
    let mut hex = StaticHexBuffer::from_pe(pe, mod_name);
    match hex.apply_1337(pe, &records) {
        Ok(count) => {
            fs::write(out_path, hex.bytes()).unwrap_or_else(|e| {
                eprintln!("error writing '{}': {e}", out_path.display());
                process::exit(1);
            });
            println!("Applied {count} byte patches -> {}", out_path.display());
        }
        Err(e) => {
            eprintln!("failed to apply .1337 patch: {e}");
            process::exit(1);
        }
    }
}

fn parse_va_arg(pe: &PeImage, arg: Option<&String>) -> u64 {
    arg.and_then(|s| parse_hex_u64(s))
        .unwrap_or(pe.info.image_base + pe.info.entry_point_rva as u64)
}

fn cmd_disasm(pe: &PeImage, va: u64, count: usize) {
    if let Ok(insns) = disassemble_from(pe, pe.info.arch, va, count * 15, count) {
        for insn in insns {
            let hex: String = insn.bytes.iter().map(|b| format!("{b:02x}")).collect();
            println!("0x{:016x}  {:<20}  {}", insn.address, hex, insn.text);
        }
    }
}

fn known_pe_symbols(
    pe: &PeImage,
    modules: &[rdbg_core::ModuleInfo],
    path: Option<&str>,
) -> Vec<(u64, String)> {
    let translation = address_translation(pe, modules, path);
    discover_pe_functions(pe)
        .into_iter()
        .filter(|f| f.kind != "entry" && !f.name.starts_with("sub_"))
        .map(|f| {
            (
                apply_address_translation(translation, f.address),
                f.name,
            )
        })
        .collect()
}

fn cmd_emulate(pe: &PeImage, args: &[String]) {
    let mut state = McpEngineState::default();
    state.pe = Some(pe.clone());
    let mut payload = serde_json::Map::new();
    let mut rest = args;
    let mut action = "run";
    if let Some(first) = args.first() {
        match first.to_ascii_lowercase().as_str() {
            "step" => {
                action = "step";
                rest = &args[1..];
            }
            "reset" => {
                action = "reset";
                rest = &args[1..];
            }
            _ => {}
        }
    }
    payload.insert("action".into(), serde_json::json!(action));
    if let Some(start) = rest.first() {
        payload.insert("start".into(), serde_json::json!(start));
    }
    if let Some(stop) = rest.get(1) {
        payload.insert("stop".into(), serde_json::json!(stop));
    }
    if let Some(max) = rest.get(2).and_then(|s| s.parse::<u64>().ok()) {
        payload.insert("max_instructions".into(), serde_json::json!(max));
    }
    let value = rdbg_mcp::call_tool(
        &mut state,
        "debug_emulate",
        &serde_json::Value::Object(payload),
    );
    let is_error = value["isError"].as_bool().unwrap_or(false);
    let text = value["content"][0]["text"].as_str().unwrap_or("");
    if is_error {
        eprintln!("emulate error: {text}");
        process::exit(1);
    }
    println!("{text}");
}

fn cmd_decompile(pe: &PeImage, va: u64) {
    let name = resolve_function_name(pe, &[], None, va);
    let symbols = known_pe_symbols(pe, &[], None);
    match decompile_pseudocode_with_symbols(pe, pe.info.arch, va, name.as_deref(), &symbols) {
        Ok(code) => println!("{code}"),
        Err(e) => eprintln!("decompile failed: {e}"),
    }
    rdbg_decompiler::native::shutdown_native();
}

fn cmd_rop(pe: &PeImage, max_insns: usize) {
    if let Ok(gadgets) = search_rop_gadgets(pe, pe.info.arch, max_insns) {
        for g in gadgets.iter().take(25) {
            println!("0x{:016x}: {}", g.address, g.instructions.join(" ; "));
        }
        println!("Total gadgets found: {}", gadgets.len());
    }
}

fn cmd_magic(pe: &PeImage) {
    if let Ok(hits) = search_magic(pe) {
        for h in hits {
            println!("0x{:016x}: {}", h.address, h.detail);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_minimal_pe64() -> Vec<u8> {
        let mut buf = vec![0u8; 0x400];
        buf[0..2].copy_from_slice(b"MZ");
        buf[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        buf[0x80..0x84].copy_from_slice(b"PE\0\0");
        buf[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        buf[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        buf[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes());
        buf[0x96..0x98].copy_from_slice(&0x0022u16.to_le_bytes());
        let opt = 0x98;
        buf[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
        buf[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[opt + 24..opt + 32].copy_from_slice(&0x14000_0000u64.to_le_bytes());
        buf[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes());
        buf[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
        buf[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes());
        buf[opt + 70..opt + 72].copy_from_slice(&0x0140u16.to_le_bytes());
        buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        let sec = opt + 0xF0;
        buf[sec..sec + 5].copy_from_slice(b".text");
        buf[sec + 8..sec + 12].copy_from_slice(&0x100u32.to_le_bytes());
        buf[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes());
        buf[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
        buf[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
        buf[0x200..0x204].copy_from_slice(&[0x90, 0x90, 0xC3, 0x00]);
        buf[0x210..0x218].copy_from_slice(b"rdbg_str");
        buf
    }

    fn sample_pe() -> PeImage {
        PeImage::parse(build_minimal_pe64()).expect("valid minimal PE64")
    }

    #[test]
    fn parse_va_arg_defaults_to_entry_point() {
        let pe = sample_pe();
        assert_eq!(parse_va_arg(&pe, None), 0x1_4000_1000);
    }

    #[test]
    fn parse_va_arg_accepts_hex_with_and_without_prefix() {
        let pe = sample_pe();
        let with_prefix = String::from("0x140001234");
        let without_prefix = String::from("140001234");
        assert_eq!(parse_va_arg(&pe, Some(&with_prefix)), 0x1_4000_1234);
        assert_eq!(parse_va_arg(&pe, Some(&without_prefix)), 0x1_4000_1234);
    }

    #[test]
    fn parse_va_arg_rejects_invalid_value() {
        let pe = sample_pe();
        let invalid = String::from("not_hex");
        assert_eq!(parse_va_arg(&pe, Some(&invalid)), 0x1_4000_1000);
    }

    #[test]
    fn static_inspection_commands_do_not_panic_on_minimal_pe() {
        let pe = sample_pe();
        cmd_info(&pe);
        cmd_flags(&pe);
        cmd_sections(&pe);
        cmd_imports(&pe);
        cmd_exports(&pe);
        cmd_strings(&pe, 4);
        cmd_iocs(&pe);
        cmd_magic(&pe);
    }

    #[test]
    fn disasm_and_rop_commands_do_not_panic_on_minimal_pe() {
        let pe = sample_pe();
        cmd_disasm(&pe, pe.info.image_base + pe.info.entry_point_rva as u64, 4);
        cmd_disasm(&pe, pe.info.image_base + pe.info.entry_point_rva as u64, 0);
        cmd_rop(&pe, 3);
    }

    #[test]
    fn console_help_lists_console_parity_commands() {
        let help = console_help_lines().join("\n");
        for cmd in [
            "open",
            "launch",
            "attach",
            "goto",
            "tab",
            "bottom",
            "clear",
            "cmd",
            "mcp",
            "plugin",
            "script",
            "settings",
            "info",
            "sections",
            "imports",
            "exports",
            "strings",
            "iocs",
            "functions",
            "seh",
            "cfg",
            "callgraph",
            "refs",
            "write",
            "eval",
            "coderefs",
            "calc",
            "threats",
            "antidebug",
            "patch1337",
        ] {
            assert!(help.contains(cmd), "missing help entry: {cmd}");
        }
    }

    #[test]
    fn load_pe_path_reads_file_and_reports_missing() {
        let dir = std::env::temp_dir().join(format!("rdbg_cli_pe_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("mini.exe");
        fs::write(&path, build_minimal_pe64()).expect("write pe");
        let pe = load_pe_path(&path.to_string_lossy()).expect("parse pe");
        assert_eq!(pe.info.entry_point_rva, 0x1000);
        let missing = dir.join("missing.exe");
        assert!(load_pe_path(&missing.to_string_lossy()).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn print_hex_dump_handles_empty_and_partial_chunks() {
        print_hex_dump(0x1000, &[]);
        print_hex_dump(0x1000, &[0x41]);
        print_hex_dump(0x1000, &[0x41, 0x42, 0x43, 0x7e, 0x7f, 0x00, 0xff]);
        let full: Vec<u8> = (0..=255u8).collect();
        print_hex_dump(0, &full);
    }
}
