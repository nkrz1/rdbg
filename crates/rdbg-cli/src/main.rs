use std::fs;
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::process;
use std::sync::{Arc, Mutex};

use rdbg_core::{format_hex_dump, parse_hex_u64, Arch, MemorySource};
use rdbg_decompiler::decompile_pseudocode_with_symbols;
use rdbg_disasm::{
    disassemble_from, search_ascii, search_assembly, search_hex, search_magic,
    search_rop_gadgets, search_value, search_wide,
};
use rdbg_mcp::{
    address_translation, apply_address_translation, default_mcp_addr, discover_pe_functions,
    resolve_function_name, run_stdio_server, spawn_auto_mcp, spawn_tcp_server, McpEngineState,
};

mod script;
use rdbg_pe::{
    extract_iocs, extract_strings, parse_1337, PeImage, StaticHexBuffer, StringEncoding,
};
use rdbg_win32::console::{
    add_hardware_breakpoint, add_memory_breakpoint, add_software_breakpoint, api_trace_action,
    coverage_action, hook_parts, resolve_address_lines, resolve_address_token, snapshot_action,
    export_live_patch_file, format_breakpoints, format_callstack, format_live_patches,
    format_maps, format_modules, format_stack_rows, format_threads, import_live_patch_file,
    redo_live_patches, remove_breakpoints, resolve_breakpoint_ids, revert_live_patches,
    set_breakpoints_condition,
    set_breakpoints_enabled, trace_action, watch_action,
};
use rdbg_win32::{
    apply_anti_bsod_guards, build_sslkeylogfile_env, format_guard_report_lines,
    inspect_input_state, install_messagebox_tracer, parse_patch_action,
    revert_anti_bsod_guards, scan_live_injection, scan_live_iocs,
    scan_memory_threats, AppliedGuard, DebugSession, PatchAction,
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
    let pe_static = fs::read(exe_path)
        .ok()
        .and_then(|bytes| PeImage::parse(bytes).ok());
    let mut applied_guards: Vec<AppliedGuard> = Vec::new();
    println!("rdbg live console attached PID={} TID={} (type 'help')", session.pid, session.active_tid);

    let stdin = io::stdin();
    let mut stdout = io::stdout();
    loop {
        print!("rdbg> ");
        let _ = stdout.flush();
        let mut line = String::new();
        if stdin.lock().read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }
        match parts[0] {
            "help" | "?" => print_console_help(),
            "c" | "continue" => println!("{:?}", session.continue_run()),
            "breaknow" | "break" => println!("{:?}", session.break_now()),
            "si" | "step-into" => println!("{:?}", session.step_into()),
            "so" | "step-over" => println!("{:?}", session.step_over()),
            "sout" | "step-out" => println!("{:?}", session.step_out()),
            "sb" | "step-back" => println!("{:?}", session.step_back()),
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
                            let local = Path::new(exe_path)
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
                for line in format_maps(&session.regions) {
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
            "hex" => {
                let expr = parts.get(1).copied().unwrap_or("rip");
                if let Ok(addr) = session.eval(expr) {
                    if let Ok(data) = session.memory().read_exact(addr, 128) {
                        print_hex_dump(addr, &data);
                    }
                }
            }
            "disasm" => {
                let addr = parts
                    .get(1)
                    .and_then(|s| session.eval(s).ok())
                    .or_else(|| session.registers().ok().map(|r| r.rip))
                    .unwrap_or(0);
                let mem = session.memory();
                if let Ok(insns) = disassemble_from(&mem, Arch::X64, addr, 128, 16) {
                    for i in insns {
                        println!("0x{:016x}: {}", i.address, i.text);
                    }
                }
            }
            "decompile" => {
                let addr = parts
                    .get(1)
                    .and_then(|s| session.eval(s).ok())
                    .or_else(|| session.registers().ok().map(|r| r.rip))
                    .unwrap_or(0);
                let mem = session.memory();
                let name = pe_static.as_ref().and_then(|pe| {
                    resolve_function_name(pe, &session.modules, Some(exe_path), addr)
                });
                let arch = pe_static.as_ref().map(|pe| pe.info.arch).unwrap_or(Arch::X64);
                let symbols = pe_static
                    .as_ref()
                    .map(|pe| known_pe_symbols(pe, &session.modules, Some(exe_path)))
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
                match api_trace_action(&mut session, parts.get(1).copied()) {
                    Ok(lines) => lines.iter().for_each(|line| println!("{line}")),
                    Err(e) => println!("{e}"),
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
            "threats" => {
                let mem = session.memory();
                for c in scan_memory_threats(&mem, &session.regions) {
                    println!("0x{:016x} size=0x{:x} rwx={} {}", c.address, c.size, c.rwx, c.reason);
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
                run_live_search(&session, &parts[1..]);
            }
            "e" => {
                if let Some(arg) = parts.get(1) {
                    match *arg {
                        "dbg.trace=true" => session.trace.enabled = true,
                        "dbg.trace=false" => session.trace.enabled = false,
                        "dbg.cov=true" => session.coverage.recording = true,
                        "dbg.cov=false" => session.coverage.recording = false,
                        "dbg.dll=true" => session.break_on_dll_load = true,
                        "dbg.dll=false" => session.break_on_dll_load = false,
                        _ => println!("unknown config: {arg}"),
                    }
                }
            }
            other => println!("unknown command: {other}"),
        }
    }
}

fn run_live_search(session: &DebugSession, args: &[&str]) {
    let mem = session.memory();
    let Some(mode) = args.first().copied() else {
        println!("usage: search <ascii|wide|hex|asm|rop|val|magic> <query>");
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

fn print_console_help() {
    println!("Execution: c, breaknow, si, so, sout, sb, u, usys, user, rc <addr>, refresh, restart, detach, stop");
    println!("Views:     regs [frame], stack, callstack, modules, threads, maps, hex [expr], disasm [expr], decompile [expr], symbols, pdb [auto|file]");
    println!("Threads:   select <tid>, suspend <tid>, resume <tid>, kill <tid>");
    println!("Modules:   loadlib <dll_path>, freelib <module>");
    println!("Breakpoints: bp <addr|module!api>, bph <addr|module!api> [slot] [size], bpm <addr|module!api> [size], bl, bc [id|addr], bd <id|addr>, be <id|addr>");
    println!("Hooks:     hook <addr|module!api> [name] | hook list | hook remove <addr|module!api|name> | hook clear, addr <addr|module!api>");
    println!("Patches:   patch [list|import <file>|export <file>|revert [index]|redo [index]]");
    println!("Notes:     label [addr [text]] | comment [addr [text]] | bookmark [list|<addr> [color] [text]|remove <addr>|clear] | setrip 0xADDR");
    println!("Shortcuts: shortcut [list | set <action> <keys> | reset]");
    println!("Analysis:  watch [expr], trace, cov, search <ascii|wide|hex|asm|rop|val|magic> <q>");
    println!("Security:  guards, guards-revert, inj, threats, iocs-live, msgbox, input, dump [file]");
    println!("Config:    e dbg.trace=true|false, e dbg.cov=true|false, e dbg.dll=true|false");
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
    fn print_hex_dump_handles_empty_and_partial_chunks() {
        print_hex_dump(0x1000, &[]);
        print_hex_dump(0x1000, &[0x41]);
        print_hex_dump(0x1000, &[0x41, 0x42, 0x43, 0x7e, 0x7f, 0x00, 0xff]);
        let full: Vec<u8> = (0..=255u8).collect();
        print_hex_dump(0, &full);
    }
}
