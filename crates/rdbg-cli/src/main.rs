use std::fs;
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::process;
use std::sync::{Arc, Mutex};

use rdbg_core::{parse_hex_u64, Arch, MemorySource};
use rdbg_decompiler::decompile_pseudocode;
use rdbg_disasm::{
    disassemble_from, search_ascii, search_assembly, search_hex, search_magic,
    search_rop_gadgets, search_value, search_wide,
};
use rdbg_mcp::{
    default_mcp_addr, resolve_function_name, run_stdio_server, spawn_auto_mcp, spawn_tcp_server,
    McpEngineState,
};
use rdbg_pe::{
    export_1337, extract_iocs, extract_strings, parse_1337, PeImage, StaticHexBuffer,
    StringEncoding,
};
use rdbg_win32::{
    apply_anti_bsod_guards, build_sslkeylogfile_env, format_guard_report_lines,
    inspect_input_state, install_messagebox_tracer, parse_coverage_action, parse_patch_action,
    parse_trace_action, revert_anti_bsod_guards, scan_live_injection, scan_live_iocs,
    scan_memory_threats, AppliedGuard, CoverageAction, DebugSession, PatchAction, TraceAction,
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
    eprintln!("  rdbg patch-apply <file> <patch.1337> <out_file>");
    eprintln!("Live & MCP:");
    eprintln!("  rdbg debug <exe_file>         (auto-starts MCP TCP server)");
    eprintln!("  rdbg debug-tls <exe_file>     (auto-starts MCP TCP + SSLKEYLOGFILE)");
    eprintln!("  rdbg mcp | --headless         (headless MCP stdio JSON-RPC server)");
    eprintln!("  rdbg mcp-tcp [addr]           (headless MCP TCP server, default 127.0.0.1:7777)");
}

fn run_live_console(exe_path: &str, enable_tls: bool) {
    let mcp_state = Arc::new(Mutex::new(McpEngineState::default()));
    if let Some(bound) = spawn_auto_mcp(mcp_state) {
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
                if let Ok(r) = session.registers() {
                    println!("RIP=0x{:016x} RSP=0x{:016x} RBP=0x{:016x} RFLAGS=0x{:x}", r.rip, r.rsp, r.rbp, r.rflags);
                    println!("RAX=0x{:016x} RBX=0x{:016x} RCX=0x{:016x} RDX=0x{:016x}", r.rax, r.rbx, r.rcx, r.rdx);
                    println!("RSI=0x{:016x} RDI=0x{:016x} R8 =0x{:016x} R9 =0x{:016x}", r.rsi, r.rdi, r.r8, r.r9);
                }
            }
            "stack" => {
                if let Ok(rows) = session.read_stack(16) {
                    for (sp, val) in rows {
                        println!("0x{sp:016x}: 0x{val:016x}");
                    }
                }
            }
            "callstack" | "bt" => {
                if let Ok(frames) = session.callstack(16) {
                    for f in frames {
                        println!("#{} 0x{:016x} sp 0x{:x} {}", f.index, f.address, f.sp, f.symbol);
                    }
                }
            }
            "modules" => {
                for m in &session.modules {
                    println!("0x{:016x}..0x{:016x}  {:<20}  {}", m.base, m.base + m.size, m.name, m.path);
                }
            }
            "threads" => {
                for t in &session.threads {
                    println!("tid={} ip=0x{:016x} current={}", t.tid, t.instruction_pointer, t.tid == session.active_tid);
                }
            }
            "maps" => {
                for r in &session.regions {
                    println!(
                        "0x{:016x} size=0x{:x} {}{}{} priv={}",
                        r.base,
                        r.size,
                        if r.protection.read { 'R' } else { '-' },
                        if r.protection.write { 'W' } else { '-' },
                        if r.protection.execute { 'X' } else { '-' },
                        r.is_private
                    );
                }
            }
            "bp" => {
                if let Some(addr) = parts.get(1).and_then(|s| parse_hex_u64(s)) {
                    match session.breakpoints.add_software(session.process_handle(), addr) {
                        Ok(id) => println!("Breakpoint #{id} (software) set at 0x{addr:x}"),
                        Err(e) => println!("bp failed: {e}"),
                    }
                } else {
                    println!("usage: bp 0xADDR");
                }
            }
            "bph" => {
                if let Some(addr) = parts.get(1).and_then(|s| parse_hex_u64(s)) {
                    let slot = parts.get(2).and_then(|s| s.parse::<u8>().ok()).unwrap_or(0);
                    let size = parts.get(3).and_then(|s| s.parse::<u8>().ok()).unwrap_or(1);
                    match session.breakpoints.add_hardware(session.active_tid, addr, slot, size) {
                        Ok(id) => println!("Breakpoint #{id} (hardware slot {slot} size {size}) set at 0x{addr:x}"),
                        Err(e) => println!("bph failed: {e}"),
                    }
                } else {
                    println!("usage: bph 0xADDR [slot] [size]");
                }
            }
            "bpm" => {
                if let Some(addr) = parts.get(1).and_then(|s| parse_hex_u64(s)) {
                    let size = parts
                        .get(2)
                        .and_then(|s| s.parse::<u64>().ok().or_else(|| parse_hex_u64(s)))
                        .unwrap_or(0x1000);
                    match session.breakpoints.add_memory(session.process_handle(), addr, size) {
                        Ok(id) => println!("Breakpoint #{id} (memory size 0x{size:x}) set at 0x{addr:x}"),
                        Err(e) => println!("bpm failed: {e}"),
                    }
                } else {
                    println!("usage: bpm 0xADDR [size]");
                }
            }
            "bl" => {
                for bp in session.breakpoints.list() {
                    let cond = bp
                        .condition
                        .as_deref()
                        .map(|c| format!(" if {c}"))
                        .unwrap_or_default();
                    println!(
                        "#{} 0x{:016x} {:?} enabled={} hits={}{}",
                        bp.id, bp.address, bp.kind, bp.enabled, bp.hit_count, cond
                    );
                }
            }
            "bpc" => {
                if let Some(target) = parts.get(1) {
                    let cond = if parts.len() > 2 {
                        Some(parts[2..].join(" "))
                    } else {
                        None
                    };
                    match resolve_live_bp_ids(&session, target) {
                        Ok(ids) => {
                            for id in ids {
                                match session.set_breakpoint_condition(id, cond.clone()) {
                                    Ok(()) => println!("breakpoint #{id} condition updated"),
                                    Err(e) => println!("bpc #{id} failed: {e}"),
                                }
                            }
                        }
                        Err(e) => println!("{e}"),
                    }
                } else {
                    println!("usage: bpc <id|addr> [expr]");
                }
            }
            "bc" => {
                let ids: Vec<u32> = if parts.len() > 1 {
                    match resolve_live_bp_ids(&session, parts[1]) {
                        Ok(ids) => ids,
                        Err(e) => {
                            println!("{e}");
                            Vec::new()
                        }
                    }
                } else {
                    session.breakpoints.list().iter().map(|b| b.id).collect()
                };
                for id in ids {
                    match session.remove_breakpoint(id) {
                        Ok(()) => println!("breakpoint #{id} removed"),
                        Err(e) => println!("bc #{id} failed: {e}"),
                    }
                }
            }
            "bd" | "be" => {
                let enable = parts[0] == "be";
                match parts.get(1).ok_or_else(|| "usage: bd|be <id|addr>".to_string())
                    .and_then(|token| resolve_live_bp_ids(&session, token))
                {
                    Ok(ids) => {
                        for id in ids {
                            match session.set_breakpoint_enabled(id, enable) {
                                Ok(()) => println!("breakpoint #{id} {}", if enable { "enabled" } else { "disabled" }),
                                Err(e) => println!("{}{id} failed: {e}", if enable { "be #" } else { "bd #" }),
                            }
                        }
                    }
                    Err(e) => println!("{e}"),
                }
            }
            "patch" => {
                match parse_patch_action(parts.get(1).copied()) {
                    Some(PatchAction::List) => {
                        for (i, (addr, orig, patched, module, rva)) in session.live_patches.iter().enumerate() {
                            println!(
                                "#{} 0x{:x} {}+0x{:x} len={} {} -> {}",
                                i,
                                addr,
                                module,
                                rva,
                                patched.len(),
                                orig.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                                patched.iter().map(|b| format!("{b:02x}")).collect::<String>()
                            );
                        }
                    }
                    Some(PatchAction::Import) => match parts.get(2) {
                        Some(path) => match fs::read_to_string(path) {
                            Ok(text) => match parse_1337(&text) {
                                Ok(records) => match session.import_1337(&records) {
                                    Ok(n) => println!("Applied {n} byte patches from {path}"),
                                    Err(e) => println!("patch import failed: {e}"),
                                },
                                Err(e) => println!("patch import failed: {e}"),
                            },
                            Err(e) => println!("patch import failed: {e}"),
                        },
                        None => println!("usage: patch import <file.1337>"),
                    },
                    Some(PatchAction::Export) => match parts.get(2) {
                        Some(path) => {
                            let records = session.export_1337();
                            let text = export_1337(&records);
                            match fs::write(path, text) {
                                Ok(()) => println!("Exported {} patch records -> {path}", records.len()),
                                Err(e) => println!("patch export failed: {e}"),
                            }
                        }
                        None => println!("usage: patch export <file.1337>"),
                    },
                    Some(PatchAction::Revert) => match parts.get(2).and_then(|s| s.parse::<usize>().ok()) {
                        Some(index) => match session.revert_patch(index) {
                            Ok((addr, len)) => println!("Reverted patch #{index}: {len} bytes at 0x{addr:x}"),
                            Err(e) => println!("patch revert failed: {e}"),
                        },
                        None => match session.revert_all_patches() {
                            Ok(len) => println!("Reverted all live patches ({len} bytes)"),
                            Err(e) => println!("patch revert failed: {e}"),
                        },
                    },
                    None => println!("usage: patch [list|import <file>|export <file>|revert [index]]"),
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
                match decompile_pseudocode(&mem, arch, addr, name.as_deref()) {
                    Ok(code) => println!("{code}"),
                    Err(e) => println!("decompile failed: {e}"),
                }
            }
            "watch" => {
                if let Some(expr) = parts.get(1) {
                    session.watches.push((*expr).to_string());
                }
                for w in session.evaluate_watches() {
                    println!("{} = {:?}", w.expression, w.value);
                }
            }
            "trace" => match parse_trace_action(parts.get(1).copied()) {
                Some(TraceAction::Enable) => {
                    session.trace.enabled = true;
                    println!("Trace enabled");
                }
                Some(TraceAction::Disable) => {
                    session.trace.enabled = false;
                    println!("Trace disabled");
                }
                Some(TraceAction::Clear) => {
                    session.trace.clear();
                    println!("Trace cleared");
                }
                Some(TraceAction::List) => {
                    for e in session.trace.entries() {
                        println!("[{}] 0x{:016x}: {}", e.index, e.address, e.instruction);
                    }
                    println!("{} trace entries", session.trace.entries().len());
                }
                None => println!("usage: trace [on|off|clear|list]"),
            },
            "cov" | "coverage" => match parse_coverage_action(parts.get(1).copied()) {
                Some(CoverageAction::Start) => {
                    session.coverage.recording = true;
                    println!("Coverage recording started");
                }
                Some(CoverageAction::Stop) => {
                    session.coverage.recording = false;
                    println!("Coverage recording stopped");
                }
                Some(CoverageAction::Clear) => {
                    session.coverage.clear();
                    println!("Coverage cleared");
                }
                Some(CoverageAction::List) => {
                    for (addr, count) in session.coverage.hits() {
                        println!("0x{addr:016x}: {count} hits");
                    }
                    println!("Coverage hits: {}", session.coverage.hits().len());
                }
                None => println!("usage: coverage [start|stop|clear|list]"),
            },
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

fn print_console_help() {
    println!("Execution: c, si, so, sout, sb, u, usys, user, rc <addr>, refresh, restart, detach, stop");
    println!("Views:     regs, stack, callstack, modules, threads, maps, hex [expr], disasm [expr], decompile [expr]");
    println!("Breakpoints: bp <addr>, bph <addr> [slot] [size], bpm <addr> [size], bl, bc [id|addr], bd <id|addr>, be <id|addr>");
    println!("Patches:   patch [list|import <file>|export <file>|revert [index]]");
    println!("Analysis:  watch [expr], trace, cov, search <ascii|wide|hex|asm|rop|val|magic> <q>");
    println!("Security:  guards, guards-revert, inj, threats, iocs-live, msgbox, input, dump [file]");
    println!("Config:    e dbg.trace=true|false, e dbg.cov=true|false, e dbg.dll=true|false");
}

fn resolve_live_bp_ids(session: &DebugSession, token: &str) -> std::result::Result<Vec<u32>, String> {
    session
        .breakpoints
        .ids_from_token(token)
        .map_err(|e| e.to_string())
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
    for (row_idx, chunk) in data.chunks(16).enumerate() {
        let addr = base + (row_idx * 16) as u64;
        print!("{addr:016x}  ");
        for (i, b) in chunk.iter().enumerate() {
            if i == 8 {
                print!(" ");
            }
            print!("{b:02x} ");
        }
        for i in chunk.len()..16 {
            if i == 8 {
                print!(" ");
            }
            print!("   ");
        }
        print!(" |");
        for &b in chunk {
            let ch = if (0x20..=0x7E).contains(&b) { b as char } else { '.' };
            print!("{ch}");
        }
        println!("|");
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

fn cmd_decompile(pe: &PeImage, va: u64) {
    let name = resolve_function_name(pe, &[], None, va);
    match decompile_pseudocode(pe, pe.info.arch, va, name.as_deref()) {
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
