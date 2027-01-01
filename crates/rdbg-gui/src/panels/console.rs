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
    if head == "emulate" {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if tokens
            .first()
            .map(|token| matches!(token.to_ascii_lowercase().as_str(), "reg" | "setreg"))
            .unwrap_or(false)
        {
            let name = tokens.get(1).copied().unwrap_or("");
            let value = tokens.get(2).copied().unwrap_or("");
            if name.is_empty() || value.is_empty() {
                push_error_log(state, String::from("usage: emulate reg <name> <hex_value>"));
                return;
            }
            let payload = serde_json::json!({ "action": "set", "registers": { name: value } });
            submit_mcp_call(
                state,
                "debug_emulate",
                payload,
                apply_emulate_console_result,
            );
            return;
        }
        let mut args = serde_json::Map::new();
        let mut action = "run";
        for token in rest.split_whitespace() {
            match token.to_ascii_lowercase().as_str() {
                "step" => action = "step",
                "reset" => action = "reset",
                _ => {}
            }
        }
        args.insert("action".into(), serde_json::json!(action));
        let positional: Vec<&str> = rest
            .split_whitespace()
            .filter(|token| {
                !token.contains('=') && !matches!(token.to_ascii_lowercase().as_str(), "step" | "reset")
            })
            .collect();
        if let Some(value) = positional.first() {
            args.insert("start".into(), serde_json::json!(value));
        }
        if let Some(value) = positional.get(1) {
            args.insert("stop".into(), serde_json::json!(value));
        }
        if let Some(value) = positional.get(2).and_then(|v| v.parse::<u64>().ok()) {
            args.insert("max_instructions".into(), serde_json::json!(value));
        }
        for token in rest.split_whitespace() {
            if let Some(value) = token.strip_prefix("trace=") {
                let enabled = !matches!(value.to_ascii_lowercase().as_str(), "off" | "0" | "false");
                args.insert("trace".into(), serde_json::json!(enabled));
            } else if let Some(value) = token.strip_prefix("limit=") {
                if let Ok(value) = value.parse::<u64>() {
                    args.insert("trace_limit".into(), serde_json::json!(value));
                }
            }
        }
        submit_mcp_call(
            state,
            "debug_emulate",
            serde_json::Value::Object(args),
            apply_emulate_console_result,
        );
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
    if state.mode == GuiMode::Runtime {
        match head {
            "c" | "continue" if state.engine.is_some() => {
                crate::app::start_continue(state);
                return;
            }
            "breaknow" | "break" if state.engine.is_some() => {
                crate::app::break_running_session(state);
                return;
            }
            "stop" if state.engine.is_some() => {
                crate::app::stop_active_session(state);
                return;
            }
            "detach" if state.engine.is_some() => {
                crate::app::detach_active_session(state);
                return;
            }
            "stop" => {
                stop_session_sync(state);
                return;
            }
            "detach" => {
                detach_session_sync(state);
                return;
            }
            _ => {}
        }
    }
    if execute_console_static(state, head, rest, &parts) {
        return;
    }
    if state.mode == GuiMode::Runtime && state.engine.is_some() {
        let head_owned = head.to_string();
        let rest_owned = rest.to_string();
        let parts_owned: Vec<String> = parts.iter().map(|part| part.to_string()).collect();
        let label = format!("console {head}");
        let action: crate::engine::ConsoleAction = Box::new(move |session| {
            let part_refs: Vec<&str> = parts_owned.iter().map(String::as_str).collect();
            console_session_outcome(session, &head_owned, &rest_owned, &part_refs)
        });
        let submitted = state
            .engine
            .as_ref()
            .map(|engine| engine.submit_console(&label, action))
            .unwrap_or(false);
        if !submitted {
            push_log(state, format!("{head}: engine busy"));
        }
        return;
    }
    if state.mode == GuiMode::Runtime && matches!(head, "c" | "continue") {
        continue_console_sync(state);
        return;
    }
    let mcp = mcp_arc(state);
    let outcome = {
        let mut guard = lock_mcp(&mcp);
        console_session_outcome(&mut guard.session, head, rest, &parts)
    };
    apply_console_outcome(state, outcome);
}

fn console_session_outcome(
    session: &mut Option<rdbg_win32::DebugSession>,
    head: &str,
    rest: &str,
    parts: &[&str],
) -> crate::engine::ConsoleOutcome {
    let mut lines = Vec::new();
    let Some(sess) = session.as_mut() else {
        lines.push(if is_runtime_console_cmd(head) {
            "(no active debug session)".to_string()
        } else {
            "(unknown command; type help)".to_string()
        });
        return crate::engine::ConsoleOutcome {
            lines,
            process_exited: false,
            invalidate_cache: false,
        };
    };
    let (process_exited, invalidate_cache) =
        run_console_session_command(sess, head, rest, parts, &mut lines);
    crate::engine::ConsoleOutcome {
        lines,
        process_exited,
        invalidate_cache,
    }
}

pub(crate) fn apply_console_outcome(state: &mut GuiState, outcome: crate::engine::ConsoleOutcome) {
    for line in outcome.lines {
        push_log(state, line);
    }
    if outcome.process_exited {
        if let Some(sess) = take_session_from_state(state) {
            drop(sess);
        }
        reset_view_after_live_session(state);
        push_log(state, "(process exited)".into());
    }
    if outcome.invalidate_cache {
        invalidate_disasm_cache(state);
    }
}

fn run_console_session_command(
    sess: &mut rdbg_win32::DebugSession,
    head: &str,
    rest: &str,
    parts: &[&str],
    out: &mut Vec<String>,
) -> (bool, bool) {
    let mut process_exited = false;
    let mut invalidate_cache = false;
    match head {
            "pass" => {
            process_exited = log_stop_result_lines(out, sess.continue_exception(false));
        }
        "swallow" => {
            process_exited = log_stop_result_lines(out, sess.continue_exception(true));
        }
        "exc" => {
            let sub = parts.get(1).copied().unwrap_or("list").to_ascii_lowercase();
            match sub.as_str() {
                "ignore" => {
                    if let Some(code) = parts.get(2).and_then(|s| parse_hex(s)) {
                        sess.ignore_exception_code(code as u32);
                        out.push(format!("ignoring exception 0x{:08x}", code as u32));
                    } else {
                        out.push("usage: exc ignore 0xCODE".into());
                    }
                }
                "first" => {
                    sess.ignore_first_chance = !sess.ignore_first_chance;
                    out.push(format!("ignore_first_chance={}", sess.ignore_first_chance));
                }
                "clear" => {
                    sess.exception_ignore_ranges.clear();
                    out.push("cleared ignored exception ranges".into());
                }
                _ => {
                    out.push(format!(
                            "ignore_first_chance={} ignored_ranges={}",
                            sess.ignore_first_chance,
                            sess.exception_ignore_ranges.len()
                        ),
                    );
                }
            }
        }
        "breaknow" | "break" => {
            process_exited = log_stop_result_lines(out, sess.break_now());
        }
        "hook" => match hook_parts(sess, &parts[1..]) {
            Ok(lines) => lines.into_iter().for_each(|line| out.push(line)),
            Err(e) => out.push(e),
        },
        "addr" | "resolve" => match resolve_address_lines(sess, parts.get(1).copied()) {
            Ok(lines) => lines.into_iter().for_each(|line| out.push(line)),
            Err(e) => out.push(e),
        },
        "antidebug" => match rdbg_win32::console::anti_debug_action(sess, parts.get(1).copied()) {
            Ok(line) => out.push(line),
            Err(e) => out.push(e),
        },
        "si" => {
            process_exited = log_stop_result_lines(out, sess.step_into());
        }
        "so" => {
            process_exited = log_stop_result_lines(out, sess.step_over());
        }
        "sout" => {
            process_exited = log_stop_result_lines(out, sess.step_out());
        }
        "stepback" | "sb" => out.push(format!("{:?}", sess.step_back())),
        "stepforward" | "step-forward" | "sf" => {
            out.push(format!("{:?}", sess.step_forward()))
        }
        "history" => match history_action(sess, (!rest.is_empty()).then_some(rest)) {
            Ok(lines) => lines.into_iter().for_each(|line| out.push(line)),
            Err(e) => out.push(e),
        },
        "checkpoint" | "checkpoints" => match checkpoint_action(sess, &parts[1..]) {
            Ok(lines) => lines.into_iter().for_each(|line| out.push(line)),
            Err(e) => out.push(e),
        },
        "restore" => match checkpoint_action(sess, &parts) {
            Ok(lines) => lines.into_iter().for_each(|line| out.push(line)),
            Err(e) => out.push(e),
        },
        "tls" => match tls_action(sess, &parts[1..]) {
            Ok(lines) => lines.into_iter().for_each(|line| out.push(line)),
            Err(e) => out.push(e),
        },
        "process" | "processes" | "children" => {
            if parts.get(1).copied() == Some("switch") {
                if let Some(pid) = parts.get(2).and_then(|s| s.parse::<u32>().ok()) {
                    let _ = sess.detach_child(pid);
                    match rdbg_win32::DebugSession::attach(pid) {
                        Ok(attached) => {
                            *sess = attached;
                            out.push(format!("switched active session to PID {pid}"));
                        }
                        Err(e) => out.push(format!("switch failed: {e}")),
                    }
                    return (process_exited, invalidate_cache);
                }
                out.push("usage: process switch <pid>".into());
            } else {
                match process_action(sess, &parts[1..]) {
                    Ok(lines) => lines.into_iter().for_each(|line| out.push(line)),
                    Err(e) => out.push(e),
                }
            }
        }
        "untilret" | "until_return" => {
            process_exited = log_stop_result_lines(out, sess.until_return());
        }
        "untilsyscall" | "until_syscall" => {
            process_exited = log_stop_result_lines(out, sess.until_syscall());
        }
        "traceinto" | "trace_into" | "traceover" | "trace_over" => {
            let cond = parts[1..].join(" ");
            if cond.trim().is_empty() {
                out.push("usage: traceinto <condition> (e.g. traceinto rip == 0x140001000)".into());
            } else {
                let step_over = matches!(head, "traceover" | "trace_over");
                process_exited = log_stop_result_lines(out, sess.trace_until(cond.trim(), step_over, 10_000));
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
                out.push(format!("PEB64=0x{base:x} BeingDebugged={bd} NtGlobalFlag=0x{ngf:x}"));
            }
            if let Some(base) = rdbg_win32::ffi::query_wow64_peb(sess.process_handle()) {
                let bd = mem.read_exact(base + 0x02, 1).ok().map(|b| b[0]).unwrap_or(0);
                let ngf = mem
                    .read_exact(base + 0x68, 4)
                    .ok()
                    .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                    .unwrap_or(0);
                out.push(format!("PEB32=0x{base:x} BeingDebugged={bd} NtGlobalFlag=0x{ngf:x}"));
            }
        }
        "teb" => {
            let mem = sess.memory();
            if let Some(teb) = sess.threads.iter().find(|t| t.tid == sess.active_tid).map(|t| t.teb_address) {
                let sb = mem.read_exact(teb + 0x08, 8).ok().and_then(|b| b.try_into().ok()).map(u64::from_le_bytes).unwrap_or(0);
                let sl = mem.read_exact(teb + 0x10, 8).ok().and_then(|b| b.try_into().ok()).map(u64::from_le_bytes).unwrap_or(0);
                let err = mem.read_exact(teb + 0x68, 4).ok().map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])).unwrap_or(0);
                out.push(format!("TEB64=0x{teb:x} Stack=0x{sl:x}..0x{sb:x} LastError={err}"));
            } else {
                out.push("active thread TEB unavailable".into());
            }
        }
        "runtouser" | "run_to_user_code" => {
            process_exited = log_stop_result_lines(out, sess.run_to_user_code());
        }
        "runtocursor" | "run_to_cursor" => match parts.get(1).and_then(|s| parse_hex(s)) {
            Some(addr) => {
                process_exited = log_stop_result_lines(out, sess.run_to_cursor(addr));
            }
            None => out.push("usage: runtocursor 0xADDR".into()),
        },
        "setrip" | "set_rip" => match parts.get(1).and_then(|s| parse_hex(s)) {
            Some(addr) => match sess.set_rip(addr) {
                Ok(()) => out.push(format!("RIP set to 0x{addr:x}")),
                Err(e) => out.push(format!("setrip failed: {e}")),
            },
            None => out.push("usage: setrip 0xADDR".into()),
        },
        "restart" => match sess.restart() {
            Ok(()) => out.push("restarted".into()),
            Err(e) => out.push(format!("restart failed: {e}")),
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
                    out.push(format!(
                            "{prefix}RIP=0x{:x} RSP=0x{:x} RAX=0x{:x} RFLAGS=0x{:x}",
                            r.rip, r.rsp, r.rax, r.rflags
                        ),
                    );
                }
                Err(e) => out.push(format!("regs failed: {e}")),
            }
        }
        "bt" => {
            for line in format_callstack(&sess.callstack(16).unwrap_or_default()) {
                out.push(line);
            }
        }
        "stack" => {
            for line in format_stack_rows(&sess.read_stack(8).unwrap_or_default()) {
                out.push(line);
            }
        }
        "bp" => match parts.get(1) {
            Some(token) => match resolve_address_token(&sess.modules, token) {
                Ok(addr) => match add_software_breakpoint(sess, addr) {
                    Ok(id) => out.push(format!("Breakpoint #{id} (software) set at 0x{addr:x}")),
                    Err(e) => out.push(format!("bp at 0x{addr:x} failed: {e}")),
                },
                Err(e) => out.push(format!("bp {token} failed: {e}")),
            },
            None => out.push("usage: bp <addr|module!api>".into()),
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
                        Ok(id) => out.push(format!("Breakpoint #{id} (hardware slot {slot} size {size}) set at 0x{addr:x}"),
                        ),
                        Err(e) => out.push(format!("bph at 0x{addr:x} failed: {e}")),
                    }
                }
                Err(e) => out.push(format!("bph {token} failed: {e}")),
            },
            None => out.push("usage: bph <addr|module!api> [slot] [size]".into()),
        },
        "bpm" => match parts.get(1) {
            Some(token) => match resolve_address_token(&sess.modules, token) {
                Ok(addr) => {
                    let size = parts
                        .get(2)
                        .and_then(|s| s.parse::<u64>().ok().or_else(|| parse_hex(s)))
                        .unwrap_or(0x1000);
                    match add_memory_breakpoint(sess, addr, size) {
                        Ok(id) => out.push(format!("Breakpoint #{id} (memory size 0x{size:x}) set at 0x{addr:x}"),
                        ),
                        Err(e) => out.push(format!("bpm at 0x{addr:x} failed: {e}")),
                    }
                }
                Err(e) => out.push(format!("bpm {token} failed: {e}")),
            },
            None => out.push("usage: bpm <addr|module!api> [size]".into()),
        },
        "bl" => {
            let breakpoints = format_breakpoints(&sess.breakpoints.list());
            if breakpoints.is_empty() {
                out.push("(no breakpoints)".into());
            }
            for line in breakpoints {
                out.push(line);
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
                            out.push(line);
                        }
                    }
                    Err(e) => out.push(e),
                }
            } else {
                out.push("usage: bpc <id|addr> [expr]".into());
            }
        }
        "bpskip" => {
            let count = parts.get(2).and_then(|s| s.parse::<u32>().ok());
            match (parts.get(1), count) {
                (Some(target), Some(count)) => match resolve_breakpoint_ids(sess, Some(target)) {
                    Ok(ids) => {
                        for id in ids {
                            match sess.set_breakpoint_skip(id, count) {
                                Ok(()) => out.push(format!("breakpoint #{id} ignores first {count} hits"),
                                ),
                                Err(e) => out.push(format!("bpskip #{id} failed: {e}")),
                            }
                        }
                    }
                    Err(e) => out.push(e),
                },
                _ => out.push("usage: bpskip <id|addr> <count>".into()),
            }
        }
        "bc" => {
            let ids: Vec<u32> = if parts.len() > 1 {
                match resolve_breakpoint_ids(sess, Some(parts[1])) {
                    Ok(ids) => ids,
                    Err(e) => {
                        out.push(e);
                        Vec::new()
                    }
                }
            } else {
                sess.breakpoints.list().iter().map(|b| b.id).collect()
            };
            if ids.is_empty() && parts.len() <= 1 {
                out.push("(no breakpoints)".into());
            }
            for line in remove_breakpoints(sess, &ids) {
                out.push(line);
            }
        }
        "bd" | "be" => {
            let enable = head == "be";
            match resolve_breakpoint_ids(sess, parts.get(1).copied()) {
                Ok(ids) => {
                    for line in set_breakpoints_enabled(sess, &ids, enable) {
                        out.push(line);
                    }
                }
                Err(e) => out.push(e),
            }
        }
        "e" if parts.get(1) == Some(&"dbg.trace=true") => {
            sess.trace.enabled = true;
            out.push("(trace enabled)".into());
        }
        "e" if parts.get(1) == Some(&"dbg.trace=false") => {
            sess.trace.enabled = false;
            out.push("(trace disabled)".into());
        }
        "refresh" => {
            let started = std::time::Instant::now();
            let _ = sess.refresh_state();
            out.push(format!("state refreshed in {:.3} ms", started.elapsed().as_secs_f64() * 1000.0),
            );
        }
        "select" | "thread" => match parts.get(1).and_then(|s| s.parse::<u32>().ok()) {
            Some(tid) => match sess.select_thread(tid) {
                Ok(()) => out.push(format!("thread {tid} selected")),
                Err(e) => out.push(format!("select {tid} failed: {e}")),
            },
            None => out.push("usage: select <tid>".into()),
        },
        "suspend" => match parts.get(1).and_then(|s| s.parse::<u32>().ok()) {
            Some(tid) => match sess.suspend_thread(tid) {
                Ok(prev) => out.push(format!("thread {tid} suspended (count {})", prev.saturating_add(1)),
                ),
                Err(e) => out.push(format!("suspend {tid} failed: {e}")),
            },
            None => out.push("usage: suspend <tid>".into()),
        },
        "resume" => match parts.get(1).and_then(|s| s.parse::<u32>().ok()) {
            Some(tid) => match sess.resume_thread(tid) {
                Ok(prev) => out.push(format!("thread {tid} resumed (count {})", prev.saturating_sub(1)),
                ),
                Err(e) => out.push(format!("resume {tid} failed: {e}")),
            },
            None => out.push("usage: resume <tid>".into()),
        },
        "kill" => match parts.get(1).and_then(|s| s.parse::<u32>().ok()) {
            Some(tid) => match sess.terminate_thread(tid) {
                Ok(()) => out.push(format!("thread {tid} terminated")),
                Err(e) => out.push(format!("kill {tid} failed: {e}")),
            },
            None => out.push("usage: kill <tid>".into()),
        },
        "loadlib" => {
            if rest.is_empty() {
                out.push("usage: loadlib <dll_path>".into());
            } else {
                match sess.load_memory_module(rest.trim_matches('"')) {
                    Ok(module) => out.push(format!("loaded {} at 0x{:x}", module.name, module.base),
                    ),
                    Err(e) => out.push(format!("loadlib failed: {e}")),
                }
                invalidate_cache = true;
            }
        }
        "freelib" => {
            if rest.is_empty() {
                out.push("usage: freelib <module>".into());
            } else {
                match sess.unload_memory_module(rest.trim()) {
                    Ok(name) => out.push(format!("unloaded {name}")),
                    Err(e) => out.push(format!("freelib failed: {e}")),
                }
                invalidate_cache = true;
            }
        }
        _ => out.push("(unknown command; type help)".into()),
    }
    (process_exited, invalidate_cache)
}

fn log_stop_result_lines(
    out: &mut Vec<String>,
    result: rdbg_core::Result<rdbg_core::StopReason>,
) -> bool {
    let exited = matches!(&result, Ok(rdbg_core::StopReason::ProcessExit(_)));
    out.push(format!("{result:?}"));
    exited
}

fn continue_console_sync(state: &mut GuiState) {
    let mcp = mcp_arc(state);
    let mut final_result = None;
    {
        let mut guard = lock_mcp(&mcp);
        let Some(sess) = guard.session.as_mut() else {
            push_log(state, "(no active debug session)".into());
            return;
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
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
    }
    if let Some(result) = final_result {
        let process_exited = log_stop_result(state, result);
        if process_exited {
            if let Some(sess) = take_session_from_state(state) {
                drop(sess);
            }
            reset_view_after_live_session(state);
            push_log(state, "(process exited)".into());
        }
    }
}

fn stop_session_sync(state: &mut GuiState) {
    if let Some(sess) = take_session_from_state(state) {
        let _ = sess.stop();
    }
    reset_view_after_live_session(state);
    push_log(state, "stopped".into());
}

fn detach_session_sync(state: &mut GuiState) {
    if let Some(sess) = take_session_from_state(state) {
        let _ = sess.detach();
    }
    reset_view_after_live_session(state);
    push_log(state, "detached".into());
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
    submit_mcp_call(state, "debug_project", payload, |state, is_err, text| {
        for line in text.lines().take(120) {
            push_log(state, if is_err { format!("project: {line}") } else { line.to_string() });
        }
    });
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

pub(crate) const ERROR_LOG_PREFIX: &str = "\u{2716} ";

pub(crate) fn push_log(state: &mut GuiState, message: String) {
    state.console_log.push(message);
    if state.console_log.len() > 1000 {
        let excess = state.console_log.len() - 1000;
        state.console_log.drain(0..excess);
    }
}

pub(crate) fn push_error_log(state: &mut GuiState, message: String) {
    push_log(state, format!("{ERROR_LOG_PREFIX}{message}"));
}

fn apply_emulate_console_result(state: &mut GuiState, is_err: bool, text: &str) {
    state.center_tab = CenterTab::Emulate;
    state.main_open = true;
    state.emu_message = text.to_string();
    for line in text.lines().take(60) {
        push_log(
            state,
            if is_err {
                format!("emulate failed: {line}")
            } else {
                line.to_string()
            },
        );
    }
    if let Some(error) = emulation_error_text(text, is_err) {
        push_error_log(state, error);
    }
}

pub(crate) fn emulation_error_text(text: &str, is_err: bool) -> Option<String> {
    if is_err {
        let first = text.lines().next().unwrap_or("emulation failed").trim();
        return Some(format!("emulate failed: {first}"));
    }
    text.lines()
        .find(|line| line.starts_with("Emulation failed:"))
        .map(str::to_string)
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
        CenterTab::Emulate => "tab.emulate",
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
