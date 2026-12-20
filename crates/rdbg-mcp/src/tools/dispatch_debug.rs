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
        _ => Err(format!("unknown tool: {name}")),
    }
}
