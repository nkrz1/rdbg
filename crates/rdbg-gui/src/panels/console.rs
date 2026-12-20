use super::*;

pub(crate) fn execute_console_cmd(state: &mut GuiState, cmd: &str) {
    push_log(state, format!("> {cmd}"));
    let trimmed = cmd.trim();
    let (head, rest) = match trimmed.split_once(char::is_whitespace) {
        Some((h, t)) => (h, t.trim()),
        None => (trimmed, ""),
    };
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if state.mode == GuiMode::Static && is_runtime_console_cmd(head) {
        push_log(state, format!("{head}: runtime only"));
        return;
    }
    if execute_console_static(state, head, rest, &parts) {
        return;
    }
    let mcp = mcp_arc(state);
    let mut guard = lock_mcp(&mcp);
    let Some(sess) = guard.session.as_mut() else {
        let known = matches!(
            head,
            "c" | "continue"
                | "si"
                | "so"
                | "sout"
                | "stepback"
                | "sb"
                | "untilret"
                | "until_return"
                | "untilsyscall"
                | "until_syscall"
                | "runtouser"
                | "run_to_user_code"
                | "runtocursor"
                | "run_to_cursor"
                | "restart"
                | "regs"
                | "bt"
                | "stack"
                | "bp"
                | "bph"
                | "bpm"
                | "bl"
                | "bpc"
                | "bc"
                | "bd"
                | "be"
                | "e"
                | "refresh"
                | "detach"
                | "stop"
        );
        push_log(
            state,
            if known {
                "(no active debug session)".into()
            } else {
                "(unknown command; type help)".into()
            },
        );
        return;
    };
    let mut process_exited = false;
    match head {
        "c" | "continue" => {
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
            let mut final_result = None;
            loop {
                match sess.continue_poll(10) {
                    Ok(Some(reason)) => {
                        final_result = Some(Ok(reason));
                        break;
                    }
                    Ok(None) if std::time::Instant::now() >= deadline => {
                        push_log(state, "(running)".into());
                        break;
                    }
                    Ok(None) => {}
                    Err(e) => {
                        final_result = Some(Err(e));
                        break;
                    }
                }
            }
            if let Some(result) = final_result {
                process_exited = log_stop_result(state, result);
            }
        }
        "si" => {
            process_exited = log_stop_result(state, sess.step_into());
        }
        "so" => {
            process_exited = log_stop_result(state, sess.step_over());
        }
        "sout" => {
            process_exited = log_stop_result(state, sess.step_out());
        }
        "stepback" | "sb" => push_log(state, format!("{:?}", sess.step_back())),
        "untilret" | "until_return" => {
            process_exited = log_stop_result(state, sess.until_return());
        }
        "untilsyscall" | "until_syscall" => {
            process_exited = log_stop_result(state, sess.until_syscall());
        }
        "runtouser" | "run_to_user_code" => {
            process_exited = log_stop_result(state, sess.run_to_user_code());
        }
        "runtocursor" | "run_to_cursor" => match parts.get(1).and_then(|s| parse_hex(s)) {
            Some(addr) => {
                process_exited = log_stop_result(state, sess.run_to_cursor(addr));
            }
            None => push_log(state, "usage: runtocursor 0xADDR".into()),
        },
        "restart" => match sess.restart() {
            Ok(()) => push_log(state, "restarted".into()),
            Err(e) => push_log(state, format!("restart failed: {e}")),
        },
        "regs" => {
            if let Ok(r) = sess.registers() {
                push_log(
                    state,
                    format!(
                        "RIP=0x{:x} RSP=0x{:x} RAX=0x{:x} RFLAGS=0x{:x}",
                        r.rip, r.rsp, r.rax, r.rflags
                    ),
                );
            }
        }
        "bt" => {
            for f in sess.callstack(16).unwrap_or_default() {
                push_log(
                    state,
                    format!(
                        "#{}  0x{:x}  sp=0x{:x}  {}",
                        f.index, f.address, f.sp, f.symbol
                    ),
                );
            }
        }
        "stack" => {
            for (sp, val) in sess.read_stack(8).unwrap_or_default() {
                push_log(state, format!("0x{sp:x}: 0x{val:x}"));
            }
        }
        "bp" => match parts.get(1).and_then(|s| parse_hex(s)) {
            Some(addr) => {
                let process = sess.process_handle();
                match sess.breakpoints.add_software(process, addr) {
                    Ok(id) => push_log(state, format!("Breakpoint #{id} (software) set at 0x{addr:x}")),
                    Err(e) => push_log(state, format!("bp at 0x{addr:x} failed: {e}")),
                }
            }
            None => push_log(state, "usage: bp 0xADDR".into()),
        },
        "bph" => match parts.get(1).and_then(|s| parse_hex(s)) {
            Some(addr) => {
                let slot = parts
                    .get(2)
                    .and_then(|s| s.parse::<u8>().ok())
                    .unwrap_or(0);
                let size = parts
                    .get(3)
                    .and_then(|s| s.parse::<u8>().ok())
                    .unwrap_or(1);
                match sess.breakpoints.add_hardware(sess.active_tid, addr, slot, size) {
                    Ok(id) => push_log(
                        state,
                        format!("Breakpoint #{id} (hardware slot {slot} size {size}) set at 0x{addr:x}"),
                    ),
                    Err(e) => push_log(state, format!("bph at 0x{addr:x} failed: {e}")),
                }
            }
            None => push_log(state, "usage: bph 0xADDR [slot] [size]".into()),
        },
        "bpm" => match parts.get(1).and_then(|s| parse_hex(s)) {
            Some(addr) => {
                let size = parts
                    .get(2)
                    .and_then(|s| s.parse::<u64>().ok().or_else(|| parse_hex(s)))
                    .unwrap_or(0x1000);
                let process = sess.process_handle();
                match sess.breakpoints.add_memory(process, addr, size) {
                    Ok(id) => push_log(
                        state,
                        format!("Breakpoint #{id} (memory size 0x{size:x}) set at 0x{addr:x}"),
                    ),
                    Err(e) => push_log(state, format!("bpm at 0x{addr:x} failed: {e}")),
                }
            }
            None => push_log(state, "usage: bpm 0xADDR [size]".into()),
        },
        "bl" => {
            let lines: Vec<String> = sess
                .breakpoints
                .list()
                .into_iter()
                .map(|b| {
                    let cond = b
                        .condition
                        .as_deref()
                        .map(|c| format!("  if {c}"))
                        .unwrap_or_default();
                    format!(
                        "#{}  0x{:x}  {:?}  enabled={}  hits={}{}",
                        b.id, b.address, b.kind, b.enabled, b.hit_count, cond
                    )
                })
                .collect();
            if lines.is_empty() {
                push_log(state, "(no breakpoints)".into());
            }
            for line in lines {
                push_log(state, line);
            }
        }
        "bpc" => {
            if let Some(target) = parts.get(1) {
                let cond = if parts.len() > 2 {
                    Some(parts[2..].join(" "))
                } else {
                    None
                };
                match resolve_console_bp_ids(sess, Some(target)) {
                    Ok(ids) => {
                        for id in ids {
                            match sess.set_breakpoint_condition(id, cond.clone()) {
                                Ok(()) => push_log(
                                    state,
                                    format!("breakpoint #{id} condition updated"),
                                ),
                                Err(e) => push_log(state, format!("bpc #{id} failed: {e}")),
                            }
                        }
                    }
                    Err(e) => push_log(state, e),
                }
            } else {
                push_log(state, "usage: bpc <id|addr> [expr]".into());
            }
        }
        "bc" => {
            let ids: Vec<u32> = if parts.len() > 1 {
                match resolve_console_bp_ids(sess, Some(parts[1])) {
                    Ok(ids) => ids,
                    Err(e) => {
                        push_log(state, e);
                        Vec::new()
                    }
                }
            } else {
                sess.breakpoints.list().iter().map(|b| b.id).collect()
            };
            if ids.is_empty() && parts.len() <= 1 {
                push_log(state, "(no breakpoints)".into());
            }
            for id in ids {
                match sess.remove_breakpoint(id) {
                    Ok(()) => push_log(state, format!("breakpoint #{id} removed")),
                    Err(e) => push_log(state, format!("bc #{id} failed: {e}")),
                }
            }
        }
        "bd" | "be" => {
            let enable = head == "be";
            match resolve_console_bp_ids(sess, parts.get(1).copied()) {
                Ok(ids) => {
                    for id in ids {
                        match sess.set_breakpoint_enabled(id, enable) {
                            Ok(()) => push_log(
                                state,
                                format!("breakpoint #{id} {}", if enable { "enabled" } else { "disabled" }),
                            ),
                            Err(e) => push_log(state, format!("{head} #{id} failed: {e}")),
                        }
                    }
                }
                Err(e) => push_log(state, e),
            }
        }
        "e" if parts.get(1) == Some(&"dbg.trace=true") => {
            sess.trace.enabled = true;
            push_log(state, "(trace enabled)".into());
        }
        "e" if parts.get(1) == Some(&"dbg.trace=false") => {
            sess.trace.enabled = false;
            push_log(state, "(trace disabled)".into());
        }
        "refresh" => {
            let started = std::time::Instant::now();
            let _ = sess.refresh_state();
            push_log(
                state,
                format!("state refreshed in {:.3} ms", started.elapsed().as_secs_f64() * 1000.0),
            );
        }
        "detach" => {
            drop(guard);
            if let Some(sess) = take_session_from_state(state) {
                let _ = sess.detach();
            }
            reset_view_after_live_session(state);
            push_log(state, "detached".into());
            return;
        }
        "stop" => {
            drop(guard);
            if let Some(sess) = take_session_from_state(state) {
                let _ = sess.stop();
            }
            reset_view_after_live_session(state);
            push_log(state, "stopped".into());
            return;
        }
        _ => push_log(state, "(unknown command; type help)".into()),
    }
    if process_exited {
        drop(guard);
        if let Some(sess) = take_session_from_state(state) {
            drop(sess);
        }
        reset_view_after_live_session(state);
        push_log(state, "(process exited)".into());
    }
}

pub(crate) fn log_stop_result(state: &mut GuiState, result: rdbg_core::Result<rdbg_core::StopReason>) -> bool {
    let exited = matches!(&result, Ok(rdbg_core::StopReason::ProcessExit(_)));
    push_log(state, format!("{result:?}"));
    exited
}

pub(crate) fn take_session_from_state(state: &GuiState) -> Option<rdbg_win32::DebugSession> {
    mcp_arc(state).lock().unwrap_or_else(|p| p.into_inner()).session.take()
}

pub(crate) fn reset_view_after_live_session(state: &mut GuiState) {
    state.last_live_rip = 0;
    state.disasm_lines.clear();
    state.disasm_key.clear();
    let entry = {
        let mcp = mcp_arc(state);
        let guard = lock_mcp(&mcp);
        guard
            .pe
            .as_ref()
            .map(|pe| pe.info.image_base + pe.info.entry_point_rva as u64)
    };
    if let Some(entry) = entry {
        state.cursor_addr = entry;
        state.cursor_input = format!("0x{entry:x}");
        state.scroll_to_cursor = true;
    }
}

pub(crate) fn push_log(state: &mut GuiState, message: String) {
    state.console_log.push(message);
    if state.console_log.len() > 1000 {
        let excess = state.console_log.len() - 1000;
        state.console_log.drain(0..excess);
    }
}

pub(crate) fn log_once(state: &mut GuiState, key: &'static str, sig: String, message: String) {
    if state.log_sigs.get(key).map(|s| s == &sig).unwrap_or(false) {
        return;
    }
    state.log_sigs.insert(key, sig);
    push_log(state, message);
}

pub(crate) fn resolve_console_bp_ids(
    sess: &rdbg_win32::DebugSession,
    token: Option<&str>,
) -> std::result::Result<Vec<u32>, String> {
    let Some(token) = token else {
        return Err("usage: <breakpoint id|address>".into());
    };
    sess.breakpoints
        .ids_from_token(token)
        .map_err(|e| e.to_string())
}

pub(crate) fn decode_hex_bytes(s: &str) -> Option<Vec<u8>> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.len() % 2 != 0 {
        return None;
    }
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).ok())
        .collect()
}

pub(crate) fn center_tab_key(tab: CenterTab) -> &'static str {
    match tab {
        CenterTab::Disassembly => "tab.disassembly",
        CenterTab::Functions => "tab.functions",
        CenterTab::Decompiler => "tab.decompiler",
        CenterTab::Cfg => "tab.cfg",
        CenterTab::CallGraph => "tab.callgraph",
        CenterTab::References => "tab.references",
        CenterTab::Seh => "tab.seh",
        CenterTab::Symbols => "tab.symbols",
        CenterTab::Script => "tab.script",
        CenterTab::Plugins => "tab.plugins",
        CenterTab::Searchers => "tab.searchers",
        CenterTab::Hex => "tab.hex",
        CenterTab::Strings => "tab.strings",
        CenterTab::Imports => "tab.imports",
        CenterTab::Exports => "tab.exports",
        CenterTab::Sections => "tab.sections",
        CenterTab::FileInfo => "tab.fileinfo",
        CenterTab::Iocs => "tab.iocs",
        CenterTab::Security => "tab.security",
    }
}

pub(crate) fn bottom_tab_key(tab: BottomTab) -> &'static str {
    match tab {
        BottomTab::Breakpoints => "btab.breakpoints",
        BottomTab::Watch => "btab.watch",
        BottomTab::Coverage => "btab.coverage",
        BottomTab::Trace => "btab.trace",
        BottomTab::Maps => "btab.maps",
        BottomTab::Modules => "btab.modules",
        BottomTab::Threads => "btab.threads",
        BottomTab::Console => "btab.console",
    }
}

pub(crate) fn extract_arg(args_text: &str, key: &str) -> String {
    let needle = format!("{key}=");
    let Some(pos) = args_text.find(&needle) else {
        return String::new();
    };
    args_text[pos + needle.len()..]
        .split(", ")
        .next()
        .unwrap_or("")
        .trim()
        .to_string()
}
