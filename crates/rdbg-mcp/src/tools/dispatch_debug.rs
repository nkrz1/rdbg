use super::*;

pub(crate) fn dispatch_debug(
    state: &mut McpEngineState,
    name: &str,
    args: &Value,
) -> std::result::Result<String, String> {
    match name {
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
            let stop_outcome = |reason: rdbg_core::StopReason| format!("{reason:?}");
            let res = match action {
                "continue" => stop_outcome(sess.continue_run().map_err(|e| e.to_string())?),
                "pass_exception" => {
                    stop_outcome(sess.continue_exception(false).map_err(|e| e.to_string())?)
                }
                "swallow_exception" => {
                    stop_outcome(sess.continue_exception(true).map_err(|e| e.to_string())?)
                }
                "ignore_exception" => {
                    let code = args
                        .get("address")
                        .and_then(|v| v.as_str())
                        .and_then(parse_hex)
                        .ok_or("missing hex exception code in 'address'")?
                        as u32;
                    sess.ignore_exception_code(code);
                    format!("ignoring exception 0x{code:08x}")
                }
                "ignore_first_chance" => {
                    sess.ignore_first_chance = !sess.ignore_first_chance;
                    format!("ignore_first_chance={}", sess.ignore_first_chance)
                }
                "break_now" => stop_outcome(sess.break_now().map_err(|e| e.to_string())?),
                "step_into" => stop_outcome(sess.step_into().map_err(|e| e.to_string())?),
                "step_over" => stop_outcome(sess.step_over().map_err(|e| e.to_string())?),
                "step_out" => stop_outcome(sess.step_out().map_err(|e| e.to_string())?),
                "step_back" => {
                    let regs = sess.step_back().map_err(|e| e.to_string())?;
                    format!(
                        "step_back RIP=0x{:x} RSP=0x{:x} RAX=0x{:x} RBX=0x{:x} RCX=0x{:x} RDX=0x{:x}",
                        regs.rip, regs.rsp, regs.rax, regs.rbx, regs.rcx, regs.rdx
                    )
                }
                "step_forward" => {
                    let regs = sess.step_forward().map_err(|e| e.to_string())?;
                    format!(
                        "step_forward RIP=0x{:x} RSP=0x{:x} RAX=0x{:x} RBX=0x{:x} RCX=0x{:x} RDX=0x{:x}",
                        regs.rip, regs.rsp, regs.rax, regs.rbx, regs.rcx, regs.rdx
                    )
                }
                "goto_history" => {
                    let index = args
                        .get("index")
                        .and_then(|v| v.as_u64())
                        .ok_or("missing index")? as usize;
                    let regs = sess.history_goto(index).map_err(|e| e.to_string())?;
                    format!("history goto #{index} RIP=0x{:x} RSP=0x{:x}", regs.rip, regs.rsp)
                }
                "until_return" => stop_outcome(sess.until_return().map_err(|e| e.to_string())?),
                "until_syscall" => stop_outcome(sess.until_syscall().map_err(|e| e.to_string())?),
                "trace_into" | "trace_over" => {
                    let cond = args
                        .get("condition")
                        .and_then(|v| v.as_str())
                        .ok_or("missing condition")?;
                    let max_steps = args
                        .get("max_steps")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(10_000) as usize;
                    let step_over = action == "trace_over";
                    stop_outcome(
                        sess.trace_until(cond, step_over, max_steps)
                            .map_err(|e| e.to_string())?,
                    )
                }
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
                "set_rip" => {
                    let addr = args
                        .get("address")
                        .and_then(|v| v.as_str())
                        .and_then(parse_hex)
                        .ok_or("missing hex address")?;
                    sess.set_rip(addr).map_err(|e| e.to_string())?;
                    format!("RIP set to 0x{addr:x}")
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
            Ok(res)
        }
        "debug_thread" => {
            let action = req_str(args, "action")?;
            let sess = state.session.as_mut().ok_or("no active debug session")?;
            if action == "list" {
                return Ok(format_threads(&sess.threads, sess.active_tid).join("\n"));
            }
            let tid = req_tid(args)?;
            let result = match action {
                "select" => sess
                    .select_thread(tid)
                    .map(|_| format!("thread {tid} selected")),
                "suspend" => sess.suspend_thread(tid).map(|prev| {
                    format!("thread {tid} suspended (count {})", prev.saturating_add(1))
                }),
                "resume" => sess.resume_thread(tid).map(|prev| {
                    format!("thread {tid} resumed (count {})", prev.saturating_sub(1))
                }),
                "kill" => sess
                    .terminate_thread(tid)
                    .map(|_| format!("thread {tid} terminated")),
                _ => return Err(format!("unknown thread action: {action}")),
            };
            result.map_err(|e| e.to_string())
        }
        "debug_module" => {
            let action = req_str(args, "action")?;
            let sess = state.session.as_mut().ok_or("no active debug session")?;
            match action {
                "list" => Ok(format_modules(&sess.modules).join("\n")),
                "load" => {
                    let path = req_str(args, "path")?;
                    let module = sess.load_memory_module(path).map_err(|e| e.to_string())?;
                    Ok(format!("loaded {} at 0x{:x}", module.name, module.base))
                }
                "unload" => {
                    let module = req_str(args, "module")?;
                    let name = sess.unload_memory_module(module).map_err(|e| e.to_string())?;
                    Ok(format!("unloaded {name}"))
                }
                _ => Err(format!("unknown module action: {action}")),
            }
        }
        "debug_pdb" => {
            ensure_pe_from_args(state, args)?;
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("download");
            let (image_base, section_rvas) = {
                let pe = state.pe.as_ref().ok_or("no PE loaded")?;
                (
                    pe.info.image_base,
                    pe.sections.iter().map(|s| s.virtual_address).collect::<Vec<_>>(),
                )
            };
            let pdb_path = if action == "load" {
                req_str(args, "pdb_path")?.to_string()
            } else {
                let pe = state.pe.as_ref().ok_or("no PE loaded")?;
                let declared = pe.info.pdb_path.as_ref().ok_or("no PDB declared")?;
                let display = Path::new(declared)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(declared)
                    .to_string();
                let local = state
                    .pe_path
                    .as_deref()
                    .and_then(|p| Path::new(p).parent())
                    .map(|dir| dir.join(&display))
                    .filter(|path| path.is_file());
                match local {
                    Some(path) => path.to_string_lossy().to_string(),
                    None => {
                        let guid = pe.info.pdb_guid.as_ref().ok_or("no PDB GUID in PE")?;
                        let age = pe.info.pdb_age.ok_or("no PDB age in PE")?;
                        rdbg_win32::symbol_server::download_pdb(&display, guid, age)
                            .map_err(|e| e.to_string())?
                            .to_string_lossy()
                            .to_string()
                    }
                }
            };
            let info = rdbg_decompiler::pdb::load_pdb_info(&pdb_path, image_base, &section_rvas)
                .map_err(|e| e.to_string())?;
            let names = info.symbols.len();
            let types = info.types.len();
            state.pdb_symbols = info.symbols;
            state.pdb_loaded = Some(pdb_path.clone());
            Ok(format!(
                "PDB loaded: {names} names, {types} types from {pdb_path}"
            ))
        }
        "debug_history" => {
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("list");
            let sess = state.session.as_mut().ok_or("no active debug session")?;
            match action {
                "list" => Ok(format_history(&sess.history).join("\n")),
                "clear" => {
                    sess.history.clear();
                    Ok(String::from("reverse history cleared"))
                }
                "goto" => {
                    let index = args
                        .get("index")
                        .and_then(|v| v.as_u64())
                        .ok_or("missing index")? as usize;
                    let regs = sess.history_goto(index).map_err(|e| e.to_string())?;
                    Ok(format!(
                        "history goto #{index} rip=0x{:x} rsp=0x{:x}",
                        regs.rip, regs.rsp
                    ))
                }
                other => Err(format!("unknown action: {other}")),
            }
        }
        "debug_checkpoint" => {
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("list");
            let name = args.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let sess = state.session.as_mut().ok_or("no active debug session")?;
            let parts: Vec<&str> = if name.trim().is_empty() {
                vec![action]
            } else {
                vec![action, name.trim()]
            };
            Ok(checkpoint_action(sess, &parts)?.join("\n"))
        }
        "debug_tls" => {
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("list")
                .trim()
                .to_ascii_lowercase();
            let parts: Vec<&str> = match action.as_str() {
                "list" | "callbacks" | "" => vec!["list"],
                "break_on" | "on" => vec!["break", "on"],
                "break_off" | "off" => vec!["break", "off"],
                "break_status" | "status" => vec!["break", "status"],
                "install" | "bp" => vec!["bp"],
                other => return Err(format!("unknown action: {other}")),
            };
            let sess = state.session.as_mut().ok_or("no active debug session")?;
            Ok(tls_action(sess, &parts)?.join("\n"))
        }
        "debug_process" => {
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("tree")
                .trim()
                .to_ascii_lowercase();
            let pid = args.get("pid").and_then(|v| v.as_u64());
            let pid_text = pid.map(|value| value.to_string()).unwrap_or_default();
            let parts: Vec<&str> = match action.as_str() {
                "tree" | "list" | "children" | "" => vec!["tree"],
                "follow_on" | "on" => vec!["follow", "on"],
                "follow_off" | "off" => vec!["follow", "off"],
                "follow_status" | "status" => vec!["follow", "status"],
                "attach" => {
                    if pid_text.is_empty() {
                        return Err(String::from("missing pid"));
                    }
                    vec!["attach", pid_text.as_str()]
                }
                "detach" => {
                    if pid_text.is_empty() {
                        return Err(String::from("missing pid"));
                    }
                    vec!["detach", pid_text.as_str()]
                }
                other => return Err(format!("unknown action: {other}")),
            };
            if action == "switch" {
                let target_pid = pid.ok_or("missing pid")? as u32;
                if let Some(sess) = state.session.as_mut() {
                    let _ = sess.detach_child(target_pid);
                }
                if let Some(old) = state.session.take() {
                    let _ = old.detach();
                }
                let attached = DebugSession::attach(target_pid).map_err(|e| e.to_string())?;
                state.session = Some(attached);
                return Ok(format!("switched active session to PID {target_pid}"));
            }
            let sess = state.session.as_mut().ok_or("no active debug session")?;
            Ok(process_action(sess, &parts)?.join("\n"))
        }
        "debug_state" => {
            let view = req_str(args, "view")?;
            let sess = state.session.as_ref().ok_or("no active debug session")?;
            match view {
                "registers" => {
                    let frame_index = args
                        .get("frame")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0) as usize;
                    let r = if frame_index == 0 {
                        sess.registers().map_err(|e| e.to_string())?
                    } else {
                        let frames = sess.callstack(64).map_err(|e| e.to_string())?;
                        let frame = frames.get(frame_index).ok_or_else(|| {
                            format!("frame index out of range: {frame_index}")
                        })?;
                        sess.frame_registers(frame).map_err(|e| e.to_string())?
                    };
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
                "callstack" => Ok(format_callstack(
                    &sess.callstack(20).map_err(|e| e.to_string())?,
                )
                .join("\n")),
                "stack" => Ok(format_stack_rows(
                    &sess.read_stack(16).map_err(|e| e.to_string())?,
                )
                .join("\n")),
                "modules" => Ok(format_modules(&sess.modules).join("\n")),
                "threads" => Ok(format_threads(&sess.threads, sess.active_tid).join("\n")),
                "peb" => {
                    let mem = sess.memory();
                    let peb64 = rdbg_win32::ffi::query_peb(sess.process_handle()).ok();
                    let peb32 = rdbg_win32::ffi::query_wow64_peb(sess.process_handle());
                    let read_u32 = |addr: u64| -> Option<u32> {
                        let b = mem.read_exact(addr, 4).ok()?;
                        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                    };
                    let read_u64 = |addr: u64| -> Option<u64> {
                        let b = mem.read_exact(addr, 8).ok()?;
                        Some(u64::from_le_bytes(b.try_into().ok()?))
                    };
                    let mut out = json!({});
                    if let Some(base) = peb64 {
                        out["peb64"] = json!({
                            "address": format!("0x{base:x}"),
                            "BeingDebugged": mem.read_exact(base + 0x02, 1).ok().map(|b| b[0]),
                            "ImageBaseAddress": read_u64(base + 0x10).map(|v| format!("0x{v:x}")),
                            "Ldr": read_u64(base + 0x18).map(|v| format!("0x{v:x}")),
                            "ProcessHeap": read_u64(base + 0x30).map(|v| format!("0x{v:x}")),
                            "NtGlobalFlag": read_u32(base + 0xBC).map(|v| format!("0x{v:x}")),
                        });
                    }
                    if let Some(base) = peb32 {
                        out["peb32"] = json!({
                            "address": format!("0x{base:x}"),
                            "BeingDebugged": mem.read_exact(base + 0x02, 1).ok().map(|b| b[0]),
                            "ImageBaseAddress": read_u32(base + 0x08).map(|v| format!("0x{v:x}")),
                            "Ldr": read_u32(base + 0x0C).map(|v| format!("0x{v:x}")),
                            "ProcessHeap": read_u32(base + 0x18).map(|v| format!("0x{v:x}")),
                            "NtGlobalFlag": read_u32(base + 0x68).map(|v| format!("0x{v:x}")),
                        });
                    }
                    Ok(serde_json::to_string_pretty(&out).unwrap_or_default())
                }
                "teb" => {
                    let mem = sess.memory();
                    let teb = sess
                        .threads
                        .iter()
                        .find(|t| t.tid == sess.active_tid)
                        .map(|t| t.teb_address)
                        .unwrap_or(0);
                    if teb == 0 {
                        return Err(String::from("active thread TEB is unavailable"));
                    }
                    let read_u32 = |addr: u64| -> Option<u32> {
                        let b = mem.read_exact(addr, 4).ok()?;
                        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                    };
                    let read_u64 = |addr: u64| -> Option<u64> {
                        let b = mem.read_exact(addr, 8).ok()?;
                        Some(u64::from_le_bytes(b.try_into().ok()?))
                    };
                    let teb32 = teb.saturating_add(0x2000);
                    let out = json!({
                        "tid": sess.active_tid,
                        "teb64": format!("0x{teb:x}"),
                        "StackBase": read_u64(teb + 0x08).map(|v| format!("0x{v:x}")),
                        "StackLimit": read_u64(teb + 0x10).map(|v| format!("0x{v:x}")),
                        "Peb64": read_u64(teb + 0x60).map(|v| format!("0x{v:x}")),
                        "LastErrorValue": read_u32(teb + 0x68),
                        "teb32_ExceptionList": read_u32(teb32).map(|v| format!("0x{v:x}")),
                    });
                    Ok(serde_json::to_string_pretty(&out).unwrap_or_default())
                }
                "maps" => {
                    let rows = sess.memory_map();
                    let mut lines = vec![
                        format_memory_map_summary(&rows),
                        format_memory_map_header(),
                    ];
                    lines.extend(format_memory_map(&rows));
                    Ok(lines.join("\n"))
                }
                "breakpoints" => Ok(format_breakpoints(&sess.breakpoints.list()).join("\n")),
                "history" => Ok(format_history(&sess.history).join("\n")),
                "seh" => Ok(seh_candidates(sess)?.join("\n")),
                "tls" => Ok(format_tls_callbacks(&sess.tls_callbacks()).join("\n")),
                "processes" => Ok(format_process_tree(&sess.process_tree()).join("\n")),
                _ => Err(format!("unknown view: {view}")),
            }
        }
        "debug_bp_add" => {
            let addr_text = req_str(args, "address")?.to_string();
            let kind = args.get("kind").and_then(|v| v.as_str()).unwrap_or("software");
            let sess = state.session.as_mut().ok_or("no active debug session")?;
            let addr = resolve_address_token(&sess.modules, &addr_text)?;
            let (id, label) = match kind.to_ascii_lowercase().as_str() {
                "software" | "sw" => (add_software_breakpoint(sess, addr)?, "software"),
                "hardware" | "hw" => {
                    let slot = args.get("slot").and_then(|v| v.as_u64()).unwrap_or(0) as u8;
                    let size = args.get("size").and_then(|v| v.as_u64()).unwrap_or(1) as u8;
                    (add_hardware_breakpoint(sess, addr, slot, size)?, "hardware")
                }
                "memory" | "mem" => {
                    let size = args.get("size").and_then(|v| v.as_u64()).unwrap_or(0x1000);
                    (add_memory_breakpoint(sess, addr, size)?, "memory")
                }
                other => return Err(format!("unknown breakpoint kind: {other}")),
            };
            if let Some(cond) = args.get("condition").and_then(|v| v.as_str()) {
                sess.set_breakpoint_condition(id, Some(cond.to_string()))
                    .map_err(|e| e.to_string())?;
            }
            if let Some(skip) = args.get("skip").and_then(|v| v.as_u64()) {
                sess.set_breakpoint_skip(id, skip as u32)
                    .map_err(|e| e.to_string())?;
            }
            Ok(format!("Breakpoint #{id} ({label}) set at 0x{addr:x}"))
        }
        "debug_bp_list" => {
            let sess = state.session.as_ref().ok_or("no active debug session")?;
            Ok(format_breakpoints(&sess.breakpoints.list()).join("\n"))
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
            let requested_skip = args.get("skip").and_then(|v| v.as_u64());
            let mut lines = Vec::new();
            for id in ids {
                let mut touched_param = false;
                if let Some(cond) = requested_cond {
                    sess.set_breakpoint_condition(id, Some(cond.to_string()))
                        .map_err(|e| e.to_string())?;
                    touched_param = true;
                }
                if let Some(skip) = requested_skip {
                    sess.set_breakpoint_skip(id, skip as u32)
                        .map_err(|e| e.to_string())?;
                    touched_param = true;
                }
                if requested.is_some() || !touched_param {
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
                    lines.push(format!("#{id} updated"));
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
                "anti_debug_on" | "anti_debug_off" | "anti_debug_status" => {
                    let arg = match action {
                        "anti_debug_on" => Some("on"),
                        "anti_debug_off" => Some("off"),
                        _ => None,
                    };
                    let sess = state.session.as_mut().ok_or("no active debug session")?;
                    rdbg_win32::console::anti_debug_action(sess, arg)
                }
                "anti_bsod" => {
                    let (lines, guards) = {
                        let sess = state.session.as_ref().ok_or("no active debug session")?;
                        apply_guards(sess)
                    };
                    state.applied_guards.extend(guards);
                    Ok(lines.join("\n"))
                }
                "revert_anti_bsod" => {
                    let reverted = {
                        let sess = state.session.as_ref().ok_or("no active debug session")?;
                        revert_guards(sess, &state.applied_guards)?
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
        _ => Err(format!("unknown tool: {name}")),
    }
}
