use super::*;

pub(crate) fn execute_console_cmd(state: &mut GuiState, cmd: &str) {
    push_log(state, format!("> {cmd}"));
    let trimmed = cmd.trim();
    let (head, rest) = match trimmed.split_once(char::is_whitespace) {
        Some((h, t)) => (h, t.trim()),
        None => (trimmed, ""),
    };
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if head == "pdb" {
        run_pdb_command(state, rest);
        return;
    }
    if matches!(head, "label" | "labels" | "comment" | "comments") {
        run_annotation_command(state, head, rest);
        return;
    }
    if matches!(head, "bookmark" | "bookmarks" | "bm") {
        run_bookmark_command(state, head, rest);
        return;
    }
    if matches!(head, "shortcut" | "shortcuts") {
        settings::run_shortcuts_command(state, head, rest);
        return;
    }
    if matches!(head, "project" | "proj") {
        run_project_command(state, rest);
        return;
    }
    if state.mode == GuiMode::Static && is_runtime_console_cmd(head) {
        push_log(state, format!("{head}: runtime only"));
        return;
    }
    if state.mode == GuiMode::Runtime && state.engine.is_some() {
        match head {
            "c" | "continue" => {
                crate::app::start_continue(state);
                return;
            }
            "breaknow" | "break" => {
                crate::app::break_running_session(state);
                return;
            }
            "stop" => {
                crate::app::stop_active_session(state);
                return;
            }
            "detach" => {
                crate::app::detach_active_session(state);
                return;
            }
            _ => {}
        }
    }
    if execute_console_static(state, head, rest, &parts) {
        return;
    }
    let mcp = mcp_arc(state);
    let mut guard = lock_mcp(&mcp);
    let Some(sess) = guard.session.as_mut() else {
        push_log(
            state,
            if is_runtime_console_cmd(head) {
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
        "pass" => {
            process_exited = log_stop_result(state, sess.continue_exception(false));
        }
        "swallow" => {
            process_exited = log_stop_result(state, sess.continue_exception(true));
        }
        "exc" => {
            let sub = parts.get(1).copied().unwrap_or("list").to_ascii_lowercase();
            match sub.as_str() {
                "ignore" => {
                    if let Some(code) = parts.get(2).and_then(|s| parse_hex(s)) {
                        sess.ignore_exception_code(code as u32);
                        push_log(state, format!("ignoring exception 0x{:08x}", code as u32));
                    } else {
                        push_log(state, "usage: exc ignore 0xCODE".into());
                    }
                }
                "first" => {
                    sess.ignore_first_chance = !sess.ignore_first_chance;
                    push_log(state, format!("ignore_first_chance={}", sess.ignore_first_chance));
                }
                "clear" => {
                    sess.exception_ignore_ranges.clear();
                    push_log(state, "cleared ignored exception ranges".into());
                }
                _ => {
                    push_log(
                        state,
                        format!(
                            "ignore_first_chance={} ignored_ranges={}",
                            sess.ignore_first_chance,
                            sess.exception_ignore_ranges.len()
                        ),
                    );
                }
            }
        }
        "breaknow" | "break" => {
            process_exited = log_stop_result(state, sess.break_now());
        }
        "hook" => match hook_parts(sess, &parts[1..]) {
            Ok(lines) => lines.into_iter().for_each(|line| push_log(state, line)),
            Err(e) => push_log(state, e),
        },
        "addr" | "resolve" => match resolve_address_lines(sess, parts.get(1).copied()) {
            Ok(lines) => lines.into_iter().for_each(|line| push_log(state, line)),
            Err(e) => push_log(state, e),
        },
        "antidebug" => match rdbg_win32::console::anti_debug_action(sess, parts.get(1).copied()) {
            Ok(line) => push_log(state, line),
            Err(e) => push_log(state, e),
        },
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
        "stepforward" | "step-forward" | "sf" => {
            push_log(state, format!("{:?}", sess.step_forward()))
        }
        "history" => match history_action(sess, (!rest.is_empty()).then_some(rest)) {
            Ok(lines) => lines.into_iter().for_each(|line| push_log(state, line)),
            Err(e) => push_log(state, e),
        },
        "checkpoint" | "checkpoints" => match checkpoint_action(sess, &parts[1..]) {
            Ok(lines) => lines.into_iter().for_each(|line| push_log(state, line)),
            Err(e) => push_log(state, e),
        },
        "restore" => match checkpoint_action(sess, &parts) {
            Ok(lines) => lines.into_iter().for_each(|line| push_log(state, line)),
            Err(e) => push_log(state, e),
        },
        "tls" => match tls_action(sess, &parts[1..]) {
            Ok(lines) => lines.into_iter().for_each(|line| push_log(state, line)),
            Err(e) => push_log(state, e),
        },
        "process" | "processes" | "children" => {
            if parts.get(1).copied() == Some("switch") {
                if let Some(pid) = parts.get(2).and_then(|s| s.parse::<u32>().ok()) {
                    let _ = sess.detach_child(pid);
                    match rdbg_win32::DebugSession::attach(pid) {
                        Ok(attached) => {
                            *sess = attached;
                            push_log(state, format!("switched active session to PID {pid}"));
                        }
                        Err(e) => push_log(state, format!("switch failed: {e}")),
                    }
                    return;
                }
                push_log(state, "usage: process switch <pid>".into());
            } else {
                match process_action(sess, &parts[1..]) {
                    Ok(lines) => lines.into_iter().for_each(|line| push_log(state, line)),
                    Err(e) => push_log(state, e),
                }
            }
        }
        "untilret" | "until_return" => {
            process_exited = log_stop_result(state, sess.until_return());
        }
        "untilsyscall" | "until_syscall" => {
            process_exited = log_stop_result(state, sess.until_syscall());
        }
        "traceinto" | "trace_into" | "traceover" | "trace_over" => {
            let cond = parts[1..].join(" ");
            if cond.trim().is_empty() {
                push_log(state, "usage: traceinto <condition> (e.g. traceinto rip == 0x140001000)".into());
            } else {
                let step_over = matches!(head, "traceover" | "trace_over");
                process_exited = log_stop_result(state, sess.trace_until(cond.trim(), step_over, 10_000));
            }
        }
        "peb" => {
            let mem = sess.memory();
            if let Ok(base) = rdbg_win32::ffi::query_peb(sess.process_handle()) {
                let bd = mem.read_exact(base + 0x02, 1).ok().map(|b| b[0]).unwrap_or(0);
                let ngf = mem
                    .read_exact(base + 0xBC, 4)
                    .ok()
                    .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                    .unwrap_or(0);
                push_log(state, format!("PEB64=0x{base:x} BeingDebugged={bd} NtGlobalFlag=0x{ngf:x}"));
            }
            if let Some(base) = rdbg_win32::ffi::query_wow64_peb(sess.process_handle()) {
                let bd = mem.read_exact(base + 0x02, 1).ok().map(|b| b[0]).unwrap_or(0);
                let ngf = mem
                    .read_exact(base + 0x68, 4)
                    .ok()
                    .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                    .unwrap_or(0);
                push_log(state, format!("PEB32=0x{base:x} BeingDebugged={bd} NtGlobalFlag=0x{ngf:x}"));
            }
        }
        "teb" => {
            let mem = sess.memory();
            if let Some(teb) = sess.threads.iter().find(|t| t.tid == sess.active_tid).map(|t| t.teb_address) {
                let sb = mem.read_exact(teb + 0x08, 8).ok().and_then(|b| b.try_into().ok()).map(u64::from_le_bytes).unwrap_or(0);
                let sl = mem.read_exact(teb + 0x10, 8).ok().and_then(|b| b.try_into().ok()).map(u64::from_le_bytes).unwrap_or(0);
                let err = mem.read_exact(teb + 0x68, 4).ok().map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])).unwrap_or(0);
                push_log(state, format!("TEB64=0x{teb:x} Stack=0x{sl:x}..0x{sb:x} LastError={err}"));
            } else {
                push_log(state, "active thread TEB unavailable".into());
            }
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
        "setrip" | "set_rip" => match parts.get(1).and_then(|s| parse_hex(s)) {
            Some(addr) => match sess.set_rip(addr) {
                Ok(()) => push_log(state, format!("RIP set to 0x{addr:x}")),
                Err(e) => push_log(state, format!("setrip failed: {e}")),
            },
            None => push_log(state, "usage: setrip 0xADDR".into()),
        },
        "restart" => match sess.restart() {
            Ok(()) => push_log(state, "restarted".into()),
            Err(e) => push_log(state, format!("restart failed: {e}")),
        },
        "regs" => {
            let frame_index = parts.get(1).and_then(|s| s.parse::<usize>().ok()).unwrap_or(0);
            let regs = if frame_index == 0 {
                sess.registers()
            } else {
                let frames = sess.callstack(64).unwrap_or_default();
                match frames.get(frame_index) {
                    Some(frame) => sess.frame_registers(frame),
                    None => Err(rdbg_core::RdbgError::Unsupported(format!(
                        "frame index out of range: {frame_index}"
                    ))),
                }
            };
            match regs {
                Ok(r) => {
                    let prefix = if frame_index == 0 {
                        String::new()
                    } else {
                        format!("frame #{frame_index} ")
                    };
                    push_log(
                        state,
                        format!(
                            "{prefix}RIP=0x{:x} RSP=0x{:x} RAX=0x{:x} RFLAGS=0x{:x}",
                            r.rip, r.rsp, r.rax, r.rflags
                        ),
                    );
                }
                Err(e) => push_log(state, format!("regs failed: {e}")),
            }
        }
        "bt" => {
            for line in format_callstack(&sess.callstack(16).unwrap_or_default()) {
                push_log(state, line);
            }
        }
        "stack" => {
            for line in format_stack_rows(&sess.read_stack(8).unwrap_or_default()) {
                push_log(state, line);
            }
        }
        "bp" => match parts.get(1) {
            Some(token) => match resolve_address_token(&sess.modules, token) {
                Ok(addr) => match add_software_breakpoint(sess, addr) {
                    Ok(id) => push_log(state, format!("Breakpoint #{id} (software) set at 0x{addr:x}")),
                    Err(e) => push_log(state, format!("bp at 0x{addr:x} failed: {e}")),
                },
                Err(e) => push_log(state, format!("bp {token} failed: {e}")),
            },
            None => push_log(state, "usage: bp <addr|module!api>".into()),
        },
        "bph" => match parts.get(1) {
            Some(token) => match resolve_address_token(&sess.modules, token) {
                Ok(addr) => {
                    let slot = parts
                        .get(2)
                        .and_then(|s| s.parse::<u8>().ok())
                        .unwrap_or(0);
                    let size = parts
                        .get(3)
                        .and_then(|s| s.parse::<u8>().ok())
                        .unwrap_or(1);
                    match add_hardware_breakpoint(sess, addr, slot, size) {
                        Ok(id) => push_log(
                            state,
                            format!("Breakpoint #{id} (hardware slot {slot} size {size}) set at 0x{addr:x}"),
                        ),
                        Err(e) => push_log(state, format!("bph at 0x{addr:x} failed: {e}")),
                    }
                }
                Err(e) => push_log(state, format!("bph {token} failed: {e}")),
            },
            None => push_log(state, "usage: bph <addr|module!api> [slot] [size]".into()),
        },
        "bpm" => match parts.get(1) {
            Some(token) => match resolve_address_token(&sess.modules, token) {
                Ok(addr) => {
                    let size = parts
                        .get(2)
                        .and_then(|s| s.parse::<u64>().ok().or_else(|| parse_hex(s)))
                        .unwrap_or(0x1000);
                    match add_memory_breakpoint(sess, addr, size) {
                        Ok(id) => push_log(
                            state,
                            format!("Breakpoint #{id} (memory size 0x{size:x}) set at 0x{addr:x}"),
                        ),
                        Err(e) => push_log(state, format!("bpm at 0x{addr:x} failed: {e}")),
                    }
                }
                Err(e) => push_log(state, format!("bpm {token} failed: {e}")),
            },
            None => push_log(state, "usage: bpm <addr|module!api> [size]".into()),
        },
        "bl" => {
            let lines = format_breakpoints(&sess.breakpoints.list());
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
                match resolve_breakpoint_ids(sess, Some(target)) {
                    Ok(ids) => {
                        for line in set_breakpoints_condition(sess, &ids, cond) {
                            push_log(state, line);
                        }
                    }
                    Err(e) => push_log(state, e),
                }
            } else {
                push_log(state, "usage: bpc <id|addr> [expr]".into());
            }
        }
        "bpskip" => {
            let count = parts.get(2).and_then(|s| s.parse::<u32>().ok());
            match (parts.get(1), count) {
                (Some(target), Some(count)) => match resolve_breakpoint_ids(sess, Some(target)) {
                    Ok(ids) => {
                        for id in ids {
                            match sess.set_breakpoint_skip(id, count) {
                                Ok(()) => push_log(
                                    state,
                                    format!("breakpoint #{id} ignores first {count} hits"),
                                ),
                                Err(e) => push_log(state, format!("bpskip #{id} failed: {e}")),
                            }
                        }
                    }
                    Err(e) => push_log(state, e),
                },
                _ => push_log(state, "usage: bpskip <id|addr> <count>".into()),
            }
        }
        "bc" => {
            let ids: Vec<u32> = if parts.len() > 1 {
                match resolve_breakpoint_ids(sess, Some(parts[1])) {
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
            for line in remove_breakpoints(sess, &ids) {
                push_log(state, line);
            }
        }
        "bd" | "be" => {
            let enable = head == "be";
            match resolve_breakpoint_ids(sess, parts.get(1).copied()) {
                Ok(ids) => {
                    for line in set_breakpoints_enabled(sess, &ids, enable) {
                        push_log(state, line);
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
        "select" | "thread" => match parts.get(1).and_then(|s| s.parse::<u32>().ok()) {
            Some(tid) => match sess.select_thread(tid) {
                Ok(()) => push_log(state, format!("thread {tid} selected")),
                Err(e) => push_log(state, format!("select {tid} failed: {e}")),
            },
            None => push_log(state, "usage: select <tid>".into()),
        },
        "suspend" => match parts.get(1).and_then(|s| s.parse::<u32>().ok()) {
            Some(tid) => match sess.suspend_thread(tid) {
                Ok(prev) => push_log(
                    state,
                    format!("thread {tid} suspended (count {})", prev.saturating_add(1)),
                ),
                Err(e) => push_log(state, format!("suspend {tid} failed: {e}")),
            },
            None => push_log(state, "usage: suspend <tid>".into()),
        },
        "resume" => match parts.get(1).and_then(|s| s.parse::<u32>().ok()) {
            Some(tid) => match sess.resume_thread(tid) {
                Ok(prev) => push_log(
                    state,
                    format!("thread {tid} resumed (count {})", prev.saturating_sub(1)),
                ),
                Err(e) => push_log(state, format!("resume {tid} failed: {e}")),
            },
            None => push_log(state, "usage: resume <tid>".into()),
        },
        "kill" => match parts.get(1).and_then(|s| s.parse::<u32>().ok()) {
            Some(tid) => match sess.terminate_thread(tid) {
                Ok(()) => push_log(state, format!("thread {tid} terminated")),
                Err(e) => push_log(state, format!("kill {tid} failed: {e}")),
            },
            None => push_log(state, "usage: kill <tid>".into()),
        },
        "loadlib" => {
            if rest.is_empty() {
                push_log(state, "usage: loadlib <dll_path>".into());
            } else {
                match sess.load_memory_module(rest.trim_matches('"')) {
                    Ok(module) => push_log(
                        state,
                        format!("loaded {} at 0x{:x}", module.name, module.base),
                    ),
                    Err(e) => push_log(state, format!("loadlib failed: {e}")),
                }
                invalidate_disasm_cache(state);
            }
        }
        "freelib" => {
            if rest.is_empty() {
                push_log(state, "usage: freelib <module>".into());
            } else {
                match sess.unload_memory_module(rest.trim()) {
                    Ok(name) => push_log(state, format!("unloaded {name}")),
                    Err(e) => push_log(state, format!("freelib failed: {e}")),
                }
                invalidate_disasm_cache(state);
            }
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

pub(crate) fn run_project_command(state: &mut GuiState, rest: &str) {
    let parts: Vec<&str> = rest.split_whitespace().collect();
    let verb = parts.first().copied().unwrap_or("summary").to_ascii_lowercase();
    let mut payload = serde_json::json!({ "action": verb });
    let tail = parts.get(1..).map(|p| p.join(" ")).unwrap_or_default();
    match verb.as_str() {
        "save" | "export" | "load" | "import" | "history" => {
            if !tail.is_empty() {
                payload["path"] = serde_json::json!(tail);
            }
        }
        "compare" | "diff" => {
            if let Some(a) = parts.get(1) {
                payload["path"] = serde_json::json!(a);
            }
            if parts.len() > 2 {
                payload["other"] = serde_json::json!(parts[2..].join(" "));
            }
        }
        "autosave" => {
            if let Some(mode) = parts.get(1) {
                payload["mode"] = serde_json::json!(mode);
            }
        }
        _ => {}
    }
    let (is_err, text) = run_mcp_call(state, "debug_project", &payload);
    for line in text.lines().take(120) {
        push_log(state, if is_err { format!("project: {line}") } else { line.to_string() });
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
    state.selected_frame = None;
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

pub(crate) fn decode_hex_bytes(s: &str) -> Option<Vec<u8>> {
    rdbg_core::parse_hex_bytes(s).ok()
}

pub(crate) fn center_tab_key(tab: CenterTab) -> &'static str {
    match tab {
        CenterTab::Disassembly => "tab.disassembly",
        CenterTab::Cpu => "tab.cpu",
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
        CenterTab::Imports => "tab.imports",
        CenterTab::Exports => "tab.exports",
        CenterTab::Sections => "tab.sections",
        CenterTab::FileInfo => "tab.fileinfo",
        CenterTab::Iocs => "tab.iocs",
        CenterTab::BinDiff => "tab.bindiff",
        CenterTab::Security => "tab.security",
    }
}

pub(crate) fn bottom_tab_key(tab: BottomTab) -> &'static str {
    match tab {
        BottomTab::Breakpoints => "btab.breakpoints",
        BottomTab::Patches => "btab.patches",
        BottomTab::Watch => "btab.watch",
        BottomTab::Bookmarks => "btab.bookmarks",
        BottomTab::ApiCalls => "btab.apicalls",
        BottomTab::Unpack => "btab.unpack",
        BottomTab::Coverage => "btab.coverage",
        BottomTab::Trace => "btab.trace",
        BottomTab::Maps => "btab.maps",
        BottomTab::Modules => "btab.modules",
        BottomTab::Symbols => "btab.symbols",
        BottomTab::Threads => "btab.threads",
        BottomTab::History => "btab.history",
        BottomTab::Diagnostics => "btab.diagnostics",
        BottomTab::Mcp => "btab.mcp",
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
