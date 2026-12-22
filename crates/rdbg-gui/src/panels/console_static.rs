use super::*;

pub(crate) fn execute_console_static(state: &mut GuiState, head: &str, rest: &str, parts: &[&str]) -> bool {
    match head {
        "clear" | "cls" => {
            state.console_log.clear();
        }
        "calc" => {
            if rest.trim().is_empty() {
                push_log(state, "usage: calc <expression> (e.g. 0x10+4, 255)".into());
            } else {
                match rdbg_core::format_calculator(rest.trim()) {
                    Ok(lines) => lines.into_iter().for_each(|line| push_log(state, line)),
                    Err(e) => push_log(state, format!("calc failed: {e}")),
                }
            }
        }
        "mcp" => {
            let (tool, args_text) = rest
                .split_once(char::is_whitespace)
                .unwrap_or((rest.trim(), "{}"));
            let tool = tool.trim();
            if tool.is_empty() {
                push_log(state, "usage: mcp <tool> [json args]".into());
                return true;
            }
            let args: serde_json::Value = if args_text.trim().is_empty() {
                serde_json::json!({})
            } else {
                match serde_json::from_str(args_text.trim()) {
                    Ok(value) => value,
                    Err(e) => {
                        push_log(state, format!("bad mcp args: {e}"));
                        return true;
                    }
                }
            };
            let (is_err, text) = run_mcp_call(state, tool, &args);
            push_log(
                state,
                format!("mcp {tool}: {}", if is_err { "error" } else { "ok" }),
            );
            for line in text.lines().take(120) {
                push_log(state, line.to_string());
            }
            if !is_err && matches!(tool, "memory_write" | "debug_patch" | "debug_security") {
                invalidate_disasm_cache(state);
            }
            if tool == "pe_open" && !is_err {
                let entry = {
                    let mcp = mcp_arc(state);
                    let guard = lock_mcp(&mcp);
                    guard
                        .pe
                        .as_ref()
                        .map(|pe| pe.info.image_base + pe.info.entry_point_rva as u64)
                };
                if let Some(addr) = entry {
                    state.cursor_addr = addr;
                    state.cursor_input = format!("0x{addr:x}");
                }
                state.functions.clear();
                state.functions_loaded = false;
                state.search_items.clear();
                state.search_loaded_mode = None;
                state.search_saved.clear();
                state.disasm_lines.clear();
                state.disasm_key.clear();
                state.last_live_rip = 0;
            }
        }
        "open" => {
            let path = rest.trim().trim_matches('"');
            if path.is_empty() {
                push_log(state, "usage: open <path>".into());
            } else {
                state.target_path = path.to_string();
                crate::load_static_pe(state);
            }
        }
        "launch" => {
            let path = rest.trim().trim_matches('"');
            if path.is_empty() {
                push_log(state, "usage: launch <exe> [args...]".into());
            } else {
                state.target_path = path.to_string();
                crate::app::launch_debug(state);
            }
        }
        "attach" => match rest.trim().parse::<u32>() {
            Ok(pid) => {
                let (is_err, text) = run_mcp_call(state, "debug_attach", &serde_json::json!({ "pid": pid }));
                push_log(
                    state,
                    if is_err {
                        format!("attach failed: {text}")
                    } else {
                        text
                    },
                );
                if !is_err {
                    settings::apply_to_session(state);
                }
            }
            Err(_) => push_log(state, "usage: attach <pid>".into()),
        },
        "eval" | "e" => {
            let expr = rest.trim();
            if let Some(value) = expr.strip_prefix("dbg.trace=") {
                let action = if value.eq_ignore_ascii_case("true") { "enable" } else { "disable" };
                let (_, text) = run_mcp_call(state, "debug_trace", &serde_json::json!({ "action": action }));
                for line in text.lines().take(40) {
                    push_log(state, line.to_string());
                }
            } else {
                let (is_err, text) = run_mcp_call(state, "debug_eval", &serde_json::json!({ "expr": expr }));
                for line in text.lines().take(40) {
                    push_log(state, if is_err { format!("eval failed: {line}") } else { line.to_string() });
                }
            }
        }
        "callgraph" => {
            let Some((_, _, default_addr)) = active_source(state) else {
                push_log(state, "no PE or session loaded".into());
                return true;
            };
            let addr = parts
                .get(1)
                .and_then(|s| parse_hex(s))
                .unwrap_or(if state.cursor_addr != 0 { state.cursor_addr } else { default_addr });
            let (is_err, text) = run_mcp_call(state, "callgraph", &serde_json::json!({ "address": format!("0x{addr:x}") }));
            for line in text.lines().take(120) {
                push_log(state, if is_err { format!("callgraph failed: {line}") } else { line.to_string() });
            }
        }
        "iocs-live" => {
            let (_, text) = run_mcp_call(state, "debug_security", &serde_json::json!({ "action": "live_injection" }));
            for line in text.lines().take(80) {
                push_log(state, line.to_string());
            }
        }
        "threats" => {
            let sub = parts.get(1).copied().unwrap_or("list");
            let payload = match sub {
                "apply" => {
                    let addr = parts.get(2).copied().unwrap_or("");
                    let data = parts.get(3..).map(|s| s.join(" ")).unwrap_or_default();
                    serde_json::json!({ "action": "threats_apply", "address": addr, "data": data })
                }
                "revert" => {
                    let mut payload = serde_json::json!({ "action": "threats_revert" });
                    if let Some(index) = parts.get(2).and_then(|s| s.parse::<u64>().ok()) {
                        payload["index"] = serde_json::json!(index);
                    }
                    payload
                }
                _ => serde_json::json!({ "action": "threats_list" }),
            };
            let (_, text) = run_mcp_call(state, "debug_security", &payload);
            for line in text.lines().take(120) {
                push_log(state, line.to_string());
            }
        }
        "input" => {
            let (_, text) = run_mcp_call(state, "debug_security", &serde_json::json!({ "action": "input_tracer" }));
            for line in text.lines().take(120) {
                push_log(state, line.to_string());
            }
        }
        "patch1337" => {
            if parts.len() < 4 {
                push_log(state, "usage: patch1337 <pe_path> <patch.1337> <out_path>".into());
                return true;
            }
            let args = serde_json::json!({
                "pe_path": parts[1],
                "patch_path": parts[2],
                "out_path": parts[3],
            });
            let (is_err, text) = run_mcp_call(state, "patch_apply_1337", &args);
            for line in text.lines().take(40) {
                push_log(state, if is_err { format!("patch1337 failed: {line}") } else { line.to_string() });
            }
        }
        "dump" | "minidump" => {
            let out_path = parts.get(1..).map(|s| s.join(" ")).unwrap_or_default().trim_matches('"').to_string();
            if out_path.is_empty() {
                push_log(state, "usage: dump <out.dmp>".into());
                return true;
            }
            let (is_err, text) = run_mcp_call(
                state,
                "debug_minidump",
                &serde_json::json!({ "out_path": out_path, "full_memory": false }),
            );
            for line in text.lines().take(40) {
                push_log(state, if is_err { format!("dump failed: {line}") } else { line.to_string() });
            }
        }
        "goto" => match parse_hex(rest) {
            Some(addr) => {
                navigate_to(state, addr);
                state.center_tab = CenterTab::Disassembly;
                push_log(state, format!("goto 0x{addr:x}"));
            }
            None => push_log(state, "usage: goto 0xADDR".into()),
        },
        "tab" => match favorites::center_tab_from_key(rest) {
            Some(tab) => {
                state.center_tab = tab;
                state.main_open = true;
                push_log(state, format!("tab -> {rest}"));
            }
            None => push_log(state, format!("unknown tab: {rest}")),
        },
        "bottom" => match favorites::bottom_tab_from_key(rest) {
            Some(tab) => {
                state.bottom_tab = tab;
                push_log(state, format!("bottom -> {rest}"));
            }
            None => push_log(state, format!("unknown panel: {rest}")),
        },
        "disasm" => {
            let started = std::time::Instant::now();
            let Some((src, arch, default_addr)) = active_source(state) else {
                push_log(state, "no PE or session loaded".into());
                return true;
            };
            let addr = translate_address(
                state,
                parts
                    .get(1)
                    .and_then(|s| parse_hex(s))
                    .unwrap_or(if state.cursor_addr != 0 {
                        state.cursor_addr
                    } else {
                        default_addr
                    }),
            );
            let count = parts
                .get(2)
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(32)
                .clamp(1, 200);
            match disassemble_from(src.as_ref(), arch, addr, count * 15, count) {
                Ok(insns) => {
                    for insn in &insns {
                        push_log(state, format!("0x{:016x}: {}", insn.address, insn.text));
                    }
                    push_log(
                        state,
                        format!(
                            "{} instructions disassembled at 0x{addr:x} in {:.3} ms",
                            insns.len(),
                            started.elapsed().as_secs_f64() * 1000.0
                        ),
                    );
                }
                Err(e) => push_log(state, format!("disasm at 0x{addr:x} failed: {e}")),
            }
        }
        "functions" => {
            if !state.functions_loaded {
                discover_functions(state);
            }
            let lines: Vec<String> = state
                .functions
                .iter()
                .take(200)
                .map(|f| {
                    format!(
                        "0x{:016x} {:<40} {:<8} size=0x{:x}",
                        f.address, f.name, f.kind, f.size
                    )
                })
                .collect();
            if lines.is_empty() {
                push_log(state, "(no functions discovered)".into());
            }
            for line in lines {
                push_log(state, line);
            }
            push_log(state, format!("{} functions listed", state.functions.len()));
        }
        "decompile" => {
            let started = std::time::Instant::now();
            let Some((src, arch, default_addr)) = active_source(state) else {
                push_log(state, "no PE or session loaded".into());
                return true;
            };
            let addr = translate_address(
                state,
                parts
                    .get(1)
                    .and_then(|s| parse_hex(s))
                    .unwrap_or(if state.cursor_addr != 0 {
                        state.cursor_addr
                    } else {
                        default_addr
                    }),
            );
            match decompile_to_text(state, src.as_ref(), arch, addr) {
                Ok(code) => {
                    for line in code.lines().take(120) {
                        push_log(state, line.to_string());
                    }
                    open_decompiler_tab(state, addr, code.clone());
                    state.center_tab = CenterTab::Decompiler;
                    state.main_open = true;
                    push_log(
                        state,
                        format!(
                            "decompiled 0x{addr:x} ({} chars) in {:.3} ms",
                            code.len(),
                            started.elapsed().as_secs_f64() * 1000.0
                        ),
                    );
                }
                Err(e) => push_log(state, format!("decompile 0x{addr:x} failed: {e}")),
            }
        }
        "cfg" => {
            let started = std::time::Instant::now();
            let Some((src, arch, default_addr)) = active_source(state) else {
                push_log(state, "no PE or session loaded".into());
                return true;
            };
            let addr = translate_address(
                state,
                parts
                    .get(1)
                    .and_then(|s| parse_hex(s))
                    .unwrap_or(if state.cursor_addr != 0 {
                        state.cursor_addr
                    } else {
                        default_addr
                    }),
            );
            match build_cfg(src.as_ref(), arch, addr, 2048) {
                Ok(cfg) => {
                    let edges: usize = cfg.blocks.values().map(|b| b.edges.len()).sum();
                    state.cursor_addr = addr;
                    state.center_tab = CenterTab::Cfg;
                    push_log(
                        state,
                        format!(
                            "CFG at 0x{addr:x}: {} blocks, {edges} edges in {:.3} ms",
                            cfg.blocks.len(),
                            started.elapsed().as_secs_f64() * 1000.0
                        ),
                    );
                }
                Err(e) => push_log(state, format!("CFG at 0x{addr:x} failed: {e}")),
            }
        }
        "refs" => {
            let started = std::time::Instant::now();
            let Some((src, arch, default_addr)) = active_source(state) else {
                push_log(state, "no PE or session loaded".into());
                return true;
            };
            let addr = translate_address(
                state,
                parts
                    .get(1)
                    .and_then(|s| parse_hex(s))
                    .unwrap_or(if state.cursor_addr != 0 {
                        state.cursor_addr
                    } else {
                        default_addr
                    }),
            );
            match disassemble_from(src.as_ref(), arch, addr, 4096, 400)
                .map(|insns| collect_xrefs(&insns))
            {
                Ok(xrefs) => {
                    for x in xrefs.iter().take(200) {
                        push_log(
                            state,
                            format!("{:?} 0x{:x} -> 0x{:x}", x.kind, x.from, x.to),
                        );
                    }
                    push_log(
                        state,
                        format!(
                            "{} references collected at 0x{addr:x} in {:.3} ms",
                            xrefs.len(),
                            started.elapsed().as_secs_f64() * 1000.0
                        ),
                    );
                }
                Err(e) => push_log(state, format!("refs at 0x{addr:x} failed: {e}")),
            }
        }
        "search" => {
            let (mode_token, query) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
            let target = parse_search_mode(mode_token);
            switch_search_mode(state, target);
            state.search_query = query.trim().trim_matches('"').to_string();
            state.search_items.clear();
            state.search_loaded_mode = None;
            run_gui_search(state);
            state.center_tab = CenterTab::Searchers;
        }
        "hex" => {
            let started = std::time::Instant::now();
            let Some((src, _, default_addr)) = active_source(state) else {
                push_log(state, "no PE or session loaded".into());
                return true;
            };
            let addr = translate_address(
                state,
                parts
                    .get(1)
                    .and_then(|s| parse_hex(s))
                    .unwrap_or(if state.cursor_addr != 0 {
                        state.cursor_addr
                    } else {
                        default_addr
                    }),
            );
            let len = parts
                .get(2)
                .and_then(|s| s.parse::<usize>().ok().or_else(|| parse_hex(s).map(|v| v as usize)))
                .unwrap_or(0x100)
                .clamp(16, 4096);
            match src.read_exact(addr, len) {
                Ok(bytes) => {
                    for (row, chunk) in bytes.chunks(16).enumerate() {
                        let row_addr = addr + (row * 16) as u64;
                        let hex: String = chunk.iter().map(|b| format!("{b:02x} ")).collect();
                        let ascii: String = chunk
                            .iter()
                            .map(|&b| if (0x20..=0x7E).contains(&b) { b as char } else { '.' })
                            .collect();
                        push_log(
                            state,
                            format!("0x{row_addr:016x}  {hex:<48} |{ascii}|"),
                        );
                    }
                    push_log(
                        state,
                        format!(
                            "{} bytes read at 0x{addr:x} in {:.3} ms",
                            bytes.len(),
                            started.elapsed().as_secs_f64() * 1000.0
                        ),
                    );
                }
                Err(e) => push_log(state, format!("hex read at 0x{addr:x} failed: {e}")),
            }
        }
        "write" => match decode_hex_bytes(rest) {
            Some(bytes) => {
                let addr = translate_address(state, state.cursor_addr);
                let result = {
                    let mcp = mcp_arc(state);
                    let mut guard = lock_mcp(&mcp);
                    guard
                        .session
                        .as_mut()
                        .map(|sess| sess.write_memory_patch(addr, &bytes))
                };
                match result {
                    Some(Ok(n)) => {
                        push_log(state, format!("wrote {n} bytes at 0x{addr:x}"));
                        invalidate_disasm_cache(state);
                    }
                    Some(Err(e)) => push_log(state, format!("write failed: {e}")),
                    None => push_log(state, "(no active debug session)".into()),
                }
            }
            None => push_log(state, "usage: write <hex bytes>".into()),
        },
        "guards" => {
            let mcp = mcp_arc(state);
            let mut guard = lock_mcp(&mcp);
            let outcome = guard.session.as_ref().map(apply_guards);
            match outcome {
                Some((lines, guards)) => {
                    guard.applied_guards.extend(guards);
                    for line in lines {
                        push_log(state, line);
                    }
                }
                None => push_log(state, "(no active debug session)".into()),
            }
        }
        "guards-revert" | "revert-guards" => {
            let mcp = mcp_arc(state);
            let mut guard = lock_mcp(&mcp);
            let guards = std::mem::take(&mut guard.applied_guards);
            let outcome = guard
                .session
                .as_ref()
                .map(|sess| revert_guards(sess, &guards));
            match outcome {
                Some(Ok(n)) => {
                    push_log(state, format!("{n} anti-BSOD guards reverted"));
                }
                Some(Err(e)) => {
                    guard.applied_guards = guards;
                    push_log(state, format!("revert guards failed: {e}"));
                }
                None => {
                    guard.applied_guards = guards;
                    push_log(state, "(no active debug session)".into());
                }
            }
        }
        "patch" => {
            match parse_patch_action(parts.get(1).copied()) {
                Some(PatchAction::List) => {
                    let mcp = mcp_arc(state);
                    let guard = lock_mcp(&mcp);
                    let Some(sess) = guard.session.as_ref() else {
                        push_log(state, "(no active debug session)".into());
                        return true;
                    };
                    let lines = format_live_patches(&sess.live_patches);
                    if lines.is_empty() {
                        push_log(state, "(no live patches)".into());
                    }
                    for line in lines {
                        push_log(state, line);
                    }
                }
                Some(PatchAction::Import) => {
                    let path = parts[2..].join(" ");
                    if path.is_empty() {
                        push_log(state, "usage: patch import <file.1337>".into());
                        return true;
                    }
                    let mcp = mcp_arc(state);
                    let mut guard = lock_mcp(&mcp);
                    match guard.session.as_mut() {
                        Some(sess) => match import_live_patch_file(sess, &path) {
                            Ok(line) => push_log(state, line),
                            Err(e) => push_log(state, format!("patch import failed: {e}")),
                        },
                        None => push_log(state, "(no active debug session)".into()),
                    }
                }
                Some(PatchAction::Export) => {
                    let path = parts[2..].join(" ");
                    if path.is_empty() {
                        push_log(state, "usage: patch export <file.1337>".into());
                        return true;
                    }
                    let mcp = mcp_arc(state);
                    let guard = lock_mcp(&mcp);
                    let Some(sess) = guard.session.as_ref() else {
                        push_log(state, "(no active debug session)".into());
                        return true;
                    };
                    match export_live_patch_file(sess, &path) {
                        Ok(line) => push_log(state, line),
                        Err(e) => push_log(state, format!("patch export failed: {e}")),
                    }
                }
                Some(PatchAction::Revert) => {
                    let index = parts.get(2).and_then(|s| s.parse::<usize>().ok());
                    let mcp = mcp_arc(state);
                    let mut guard = lock_mcp(&mcp);
                    match guard.session.as_mut() {
                        Some(sess) => match revert_live_patches(sess, index) {
                            Ok(line) => push_log(state, line),
                            Err(e) => push_log(state, format!("patch revert failed: {e}")),
                        },
                        None => push_log(state, "(no active debug session)".into()),
                    }
                }
                Some(PatchAction::Redo) => {
                    let index = parts.get(2).and_then(|s| s.parse::<usize>().ok());
                    let mcp = mcp_arc(state);
                    let mut guard = lock_mcp(&mcp);
                    match guard.session.as_mut() {
                        Some(sess) => match redo_live_patches(sess, index) {
                            Ok(line) => push_log(state, line),
                            Err(e) => push_log(state, format!("patch redo failed: {e}")),
                        },
                        None => push_log(state, "(no active debug session)".into()),
                    }
                }
                None => push_log(
                    state,
                    "usage: patch [list|import <file.1337>|export <file.1337>|revert [index]|redo [index]]".into(),
                ),
            }
        },
        "info" => {
            let lines = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                match &guard.pe {
                    Some(pe) => {
                        let i = &pe.info;
                        let mut lines = vec![
                            format!(
                                "Arch: {:?} | ImageBase: 0x{:x} | EP RVA: 0x{:x}",
                                i.arch, i.image_base, i.entry_point_rva
                            ),
                            format!("Characteristics: {:?}", i.characteristics_flags),
                            format!("DLL Characteristics: {:?}", i.dll_characteristics_flags),
                        ];
                        if let Some(pdb) = &i.pdb_path {
                            lines.push(format!("PDB: {pdb}"));
                        }
                        lines
                    }
                    None => vec!["no PE loaded".to_string()],
                }
            };
            for line in lines {
                push_log(state, line);
            }
        }
        "sections" => {
            let lines = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                match &guard.pe {
                    Some(pe) => pe
                        .sections
                        .iter()
                        .map(|s| {
                            format!(
                                "{:<8} va=0x{:x} vsize=0x{:x} raw=0x{:x} entropy={:.2} {}{}{}",
                                s.name,
                                pe.info.image_base + s.virtual_address as u64,
                                s.virtual_size,
                                s.raw_size,
                                s.entropy,
                                if s.protection.read { 'R' } else { '-' },
                                if s.protection.write { 'W' } else { '-' },
                                if s.protection.execute { 'X' } else { '-' }
                            )
                        })
                        .collect(),
                    None => vec!["no PE loaded".to_string()],
                }
            };
            for line in lines {
                push_log(state, line);
            }
        }
        "imports" => {
            let lines = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                let mut lines = Vec::new();
                if let Some(pe) = &guard.pe {
                    for m in &pe.imports {
                        for f in &m.functions {
                            lines.push(format!(
                                "{}!{} iat=0x{:x}",
                                m.dll_name,
                                f.name.as_deref().unwrap_or("<ordinal>"),
                                pe.info.image_base + f.iat_rva as u64
                            ));
                        }
                    }
                    if lines.is_empty() {
                        lines.push("(no imports)".to_string());
                    }
                } else {
                    lines.push("no PE loaded".to_string());
                }
                lines
            };
            for line in lines {
                push_log(state, line);
            }
        }
        "exports" => {
            let lines = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                match &guard.pe {
                    Some(pe) => pe
                        .exports
                        .iter()
                        .map(|e| {
                            format!(
                                "#{} rva=0x{:x} {}",
                                e.ordinal,
                                e.rva,
                                e.name.as_deref().unwrap_or("<ordinal>")
                            )
                        })
                        .collect(),
                    None => vec!["no PE loaded".to_string()],
                }
            };
            if lines.is_empty() {
                push_log(state, "(no exports)".into());
            }
            for line in lines {
                push_log(state, line);
            }
        }
        "strings" => {
            let lines = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                guard
                    .pe
                    .as_ref()
                    .map(|pe| {
                        extract_strings(pe, 5)
                            .into_iter()
                            .take(200)
                            .map(|s| format!("0x{:08x}: {}", s.offset, s.value))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_else(|| vec!["no PE loaded".to_string()])
            };
            if lines.is_empty() {
                push_log(state, "(no strings)".into());
            }
            for line in lines {
                push_log(state, line);
            }
        }
        "iocs" => {
            let lines = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                if let Some(pe) = &guard.pe {
                    extract_iocs(&extract_strings(pe, 4))
                        .into_iter()
                        .map(|ioc| format!("[{:?}] {}", ioc.kind, ioc.value))
                        .collect::<Vec<_>>()
                } else if let Some(sess) = &guard.session {
                    let mem = sess.memory();
                    scan_live_iocs(&mem, &sess.regions, 262_144)
                        .into_iter()
                        .map(|ioc| format!("[{:?}] {}", ioc.kind, ioc.value))
                        .collect()
                } else {
                    vec!["no PE or session loaded".to_string()]
                }
            };
            if lines.is_empty() {
                push_log(state, "(no IOCs found)".into());
            }
            for line in lines {
                push_log(state, line);
            }
        }
        "symbols" => {
            let lines = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                let mut lines = Vec::new();
                if let Some(pe) = &guard.pe {
                    let base = pe.info.image_base;
                    for e in &pe.exports {
                        lines.push(format!(
                            "export 0x{:x} {}",
                            base + e.rva as u64,
                            e.name.as_deref().unwrap_or("<ordinal>")
                        ));
                    }
                    for imp in &pe.imports {
                        for f in &imp.functions {
                            lines.push(format!(
                                "import 0x{:x} {}!{}",
                                base + f.iat_rva as u64,
                                imp.dll_name,
                                f.name.as_deref().unwrap_or("<ordinal>")
                            ));
                        }
                    }
                }
                if let Some(sess) = &guard.session {
                    let exports = collect_module_exports(&sess.modules);
                    for m in &sess.modules {
                        lines.push(format!(
                            "module 0x{:x} {} entry=0x{:x}",
                            m.base, m.name, m.entry_point
                        ));
                    }
                    for entry in exports {
                        lines.push(format!(
                            "export 0x{:x} {}!{}",
                            entry.address, entry.module, entry.name
                        ));
                    }
                }
                if lines.is_empty() {
                    lines.push("no symbols available".to_string());
                }
                lines
            };
            let pdb_lines: Vec<String> = state
                .pdb_symbols
                .iter()
                .map(|symbol| format!("pdb 0x{:x} {}", symbol.address, symbol.name))
                .collect();
            let total = lines.len() + pdb_lines.len();
            for line in lines.into_iter().chain(pdb_lines).take(2000) {
                push_log(state, line);
            }
            if total > 2000 {
                push_log(
                    state,
                    format!("... {total} symbols total (use the bottom Symbols tab to filter)"),
                );
            }
        }
        "maps" => {
            let lines = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                match &guard.session {
                    Some(sess) => {
                        let rows = sess.memory_map();
                        let mut lines = vec![format_memory_map_summary(&rows)];
                        lines.push(format_memory_map_header());
                        lines.extend(format_memory_map(&rows));
                        lines
                    }
                    None => vec!["(no active debug session)".to_string()],
                }
            };
            for line in lines {
                push_log(state, line);
            }
        }
        "modules" => {
            let lines = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                match &guard.session {
                    Some(sess) => format_modules(&sess.modules),
                    None => vec!["(no active debug session)".to_string()],
                }
            };
            for line in lines {
                push_log(state, line);
            }
        }
        "threads" => {
            let lines = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                match &guard.session {
                    Some(sess) => format_threads(&sess.threads, sess.active_tid),
                    None => vec!["(no active debug session)".to_string()],
                }
            };
            for line in lines {
                push_log(state, line);
            }
        }
        "seh" => {
            let started = std::time::Instant::now();
            let lines = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                match &guard.session {
                    Some(sess) => seh_candidates(sess)
                        .unwrap_or_else(|e| vec![format!("SEH scan failed: {e}")]),
                    None => vec!["(no active debug session)".to_string()],
                }
            };
            for line in lines {
                push_log(state, line);
            }
            push_log(
                state,
                format!("SEH scan completed in {:.3} ms", started.elapsed().as_secs_f64() * 1000.0),
            );
        }
        "snapshot" | "snap" => {
            let mcp = mcp_arc(state);
            let mut guard = lock_mcp(&mcp);
            let Some(sess) = guard.session.as_mut() else {
                push_log(state, "(no active debug session)".into());
                return true;
            };
            let action = parts.get(1).copied().unwrap_or("list");
            let result = match action {
                "save" => {
                    let name = parts.get(2).copied().unwrap_or("");
                    let addr = parts
                        .get(3)
                        .and_then(|s| parse_hex(s).or_else(|| sess.eval(s).ok()))
                        .or_else(|| {
                            if state.cursor_addr != 0 {
                                Some(state.cursor_addr)
                            } else {
                                sess.registers().ok().map(|r| r.rip)
                            }
                        });
                    let size = parts
                        .get(4)
                        .and_then(|s| s.parse::<usize>().ok())
                        .unwrap_or(256);
                    snapshot_action(sess, Some("save"), name, addr, size)
                }
                "diff" | "remove" => snapshot_action(
                    sess,
                    Some(action),
                    parts.get(2).copied().unwrap_or(""),
                    None,
                    0,
                ),
                "list" | "clear" => snapshot_action(sess, Some(action), "", None, 0),
                other => Err(format!("unknown snapshot action: {other}")),
            };
            match result {
                Ok(lines) => lines.into_iter().for_each(|line| push_log(state, line)),
                Err(e) => push_log(state, e),
            }
        }
        "apitrace" | "api" => {
            let mcp = mcp_arc(state);
            let mut guard = lock_mcp(&mcp);
            let Some(sess) = guard.session.as_mut() else {
                push_log(state, "(no active debug session)".into());
                return true;
            };
            let raw = parts[1..].join(" ");
            let action = (!raw.is_empty()).then_some(raw.as_str());
            match api_trace_action(sess, action) {
                Ok(lines) => lines.into_iter().for_each(|line| push_log(state, line)),
                Err(e) => push_log(state, e),
            }
        }
        "unpack" => {
            let mcp = mcp_arc(state);
            let mut guard = lock_mcp(&mcp);
            let Some(sess) = guard.session.as_mut() else {
                push_log(state, "(no active debug session)".into());
                return true;
            };
            let raw = parts[1..].join(" ");
            let action = (!raw.is_empty()).then_some(raw.as_str());
            match unpack_action(sess, action) {
                Ok(lines) => lines.into_iter().for_each(|line| push_log(state, line)),
                Err(e) => push_log(state, e),
            }
        }
        "bindiff" => {
            let (path_a, path_b) = if parts.len() >= 3 {
                (parts[1].to_string(), parts[2].to_string())
            } else if let Some(other) = parts.get(1) {
                let current = {
                    let mcp = mcp_arc(state);
                    let guard = lock_mcp(&mcp);
                    guard
                        .pe_path
                        .clone()
                        .unwrap_or_else(|| state.target_path.clone())
                };
                (current, other.to_string())
            } else {
                push_log(state, "usage: bindiff <other_pe> | bindiff <old_pe> <new_pe>".into());
                return true;
            };
            match rdbg_mcp::diff_pe_files(&path_a, &path_b) {
                Ok(diff) => {
                    for line in rdbg_mcp::format_bin_diff(&diff, 200) {
                        push_log(state, line);
                    }
                }
                Err(e) => push_log(state, format!("bindiff: {e}")),
            }
        }
        "watch" => {
            let mcp = mcp_arc(state);
            let mut guard = lock_mcp(&mcp);
            let Some(sess) = guard.session.as_mut() else {
                push_log(state, "(no active debug session)".into());
                return true;
            };
            let action = parts.get(1).copied();
            let expr = if action == Some("add") {
                parts.get(2..).map(|s| s.join(" ")).unwrap_or_default()
            } else {
                String::new()
            };
            let index = parts.get(2).and_then(|s| s.parse::<usize>().ok());
            match watch_action(sess, action, &expr, index) {
                Ok(lines) => lines.into_iter().for_each(|line| push_log(state, line)),
                Err(e) => push_log(state, e),
            }
        }
        "coverage" | "cov" => {
            let mcp = mcp_arc(state);
            let mut guard = lock_mcp(&mcp);
            let Some(sess) = guard.session.as_mut() else {
                push_log(state, "(no active debug session)".into());
                return true;
            };
            match coverage_action(sess, parts.get(1).copied()) {
                Ok(lines) => lines.into_iter().for_each(|line| push_log(state, line)),
                Err(e) => push_log(state, e),
            }
        }
        "trace" => {
            let mcp = mcp_arc(state);
            let mut guard = lock_mcp(&mcp);
            let Some(sess) = guard.session.as_mut() else {
                push_log(state, "(no active debug session)".into());
                return true;
            };
            match trace_action(sess, parts.get(1).copied()) {
                Ok(lines) => lines.into_iter().for_each(|line| push_log(state, line)),
                Err(e) => push_log(state, e),
            }
        }
        "notify" => {
            let mcp = mcp_arc(state);
            let mut guard = lock_mcp(&mcp);
            match parts.get(1).copied() {
                Some("clear") => {
                    guard.clear_notifications();
                    push_log(state, "notifications cleared".into());
                }
                Some("list") => {
                    guard.expire_notifications();
                    if guard.notifications.is_empty() {
                        push_log(state, "(no notifications)".into());
                    }
                    for n in &guard.notifications {
                        let line = format!("#{} [{}] {}", n.id, n.level, n.message);
                        push_log(state, line);
                    }
                }
                Some("push") => {
                    let level = parts.get(2).copied().unwrap_or("info");
                    let message = parts.get(3..).map(|p| p.join(" ")).unwrap_or_default();
                    guard.push_notification(message.clone(), level);
                    push_log(state, format!("notification [{level}]: {message}"));
                }
                other => {
                    let message = other
                        .map(|first| {
                            let rest = parts.get(2..).map(|p| p.join(" ")).unwrap_or_default();
                            if rest.is_empty() {
                                first.to_string()
                            } else {
                                format!("{first} {rest}")
                            }
                        })
                        .unwrap_or_default();
                    if message.is_empty() {
                        push_log(state, "usage: notify <text> | notify push <level> <text> | notify list | notify clear".into());
                    } else {
                        guard.push_notification(message.clone(), "info");
                        push_log(state, format!("notification: {message}"));
                    }
                }
            }
        }
        "font" => {
            let mcp = mcp_arc(state);
            let mut guard = lock_mcp(&mcp);
            if parts.get(1).is_some() && parts.get(1).and_then(|s| s.parse::<f32>().ok()).is_none() {
                drop(guard);
                push_log(
                    state,
                    "usage: font [ui_size mono_size [ui_family mono_family]]".into(),
                );
                return true;
            }
            if parts.len() == 1 {
                let summary = guard.fonts.summary();
                drop(guard);
                push_log(state, summary);
                return true;
            }
            let ui_size = parts.get(1).and_then(|s| s.parse::<f32>().ok());
            let mono_size = parts.get(2).and_then(|s| s.parse::<f32>().ok());
            let before = guard.fonts.clone();
            let outcome = guard.fonts.set_from(
                parts.get(3).copied(),
                parts.get(4).copied(),
                ui_size,
                mono_size,
            );
            match outcome {
                Ok(()) => {
                    if guard.fonts != before {
                        guard.fonts_revision = guard.fonts_revision.wrapping_add(1);
                    }
                    let summary = guard.fonts.summary();
                    drop(guard);
                    push_log(state, summary);
                }
                Err(e) => {
                    drop(guard);
                    push_log(state, format!("font: {e}"));
                }
            }
        }
        "events" | "diagnostics" => {
            use rdbg_win32::events::{filter_events, format_event_lines, DiagnosticKind};
            let mcp = mcp_arc(state);
            let mut guard = lock_mcp(&mcp);
            let Some(sess) = guard.session.as_mut() else {
                push_log(state, "(no active debug session)".into());
                return true;
            };
            match parts.get(1).copied() {
                Some("clear") => {
                    sess.events.clear();
                    push_log(state, "diagnostic events cleared".into());
                }
                kind_token => {
                    let query = parts.get(2..).map(|p| p.join(" ")).unwrap_or_default();
                    let kind = kind_token
                        .map(|token| {
                            DiagnosticKind::parse(token).ok_or_else(|| format!("unknown event kind: {token}"))
                        })
                        .transpose();
                    match kind {
                        Ok(kind) => {
                            let events = sess.events.events();
                            let filtered = filter_events(events, kind, &query);
                            if filtered.is_empty() {
                                push_log(state, "(no diagnostic events)".into());
                            }
                            let owned: Vec<_> = filtered.into_iter().cloned().collect();
                            for line in format_event_lines(&owned) {
                                push_log(state, line);
                            }
                        }
                        Err(e) => push_log(state, e),
                    }
                }
            }
        }
        "help" => {
            let lines: &[&str] = if state.mode == GuiMode::Static {
                &[
                    "clear | cls | goto <addr> | tab <name> | bottom <panel>",
                    "disasm [addr] [count] | functions | decompile [addr] | cfg [addr] | refs [addr]",
                    "search <ascii|wide|hex|asm|rop|value|coderefs|magic> <query>",
                    "hex [addr] [len]",
                    "info | sections | imports | exports | strings | iocs | symbols",
                    "open <path> | launch <exe> | attach <pid> | mcp <tool> [json args]",
                    "callgraph [addr] | iocs-live | threats [list|apply <addr> <hex>|revert <i>] | input",
                    "label [addr [text]] | comment [addr [text]] | bookmark [list|<addr> [color] [text]|remove <addr>|clear]",
                    "shortcut [list | set <action> <keys> | reset] | bindiff <other_pe> | bindiff <old_pe> <new_pe>",
                    "calc <expr> (hex/dec/bin/oct) | patch1337 <pe_path> <patch.1337> <out_path>",
                ]
            } else {
                &[
                    "clear | cls | goto <addr> | tab <name> | bottom <panel>",
                    "disasm [addr] [count] | functions | decompile [addr] | cfg [addr] | refs [addr] | callgraph [addr]",
                    "search <ascii|wide|hex|asm|rop|value|coderefs|magic> <query>",
                    "hex [addr] [len] | write <hexbytes>",
                    "info | sections | imports | exports | strings | iocs | symbols",
                    "seh | maps | modules | threads | select <tid> | suspend <tid> | resume <tid> | kill <tid>",
                    "loadlib <dll_path> | freelib <module> | pdb [auto|file.pdb]",
                    "watch [list|add <expr>|remove <i>|clear] | coverage [start|stop|clear] | trace [on|off|clear]",
                    "events [list|clear|<kind>] [text] | diagnostics [same]",
                    "notify <text> | notify push <level> <text> | notify list | notify clear",
                    "snap [save <name> [addr] [size]|list|diff <name>|remove <name>|clear] | apitrace [on|off|list|clear] | unpack [scan|report|images|oep|dump <base> <path>|imports <base>|rebuild <base> <path>|clear] | hook <addr|module!api> [name]|list|remove|clear | addr <addr|module!api> | bindiff <other_pe>",
                    "font [ui_size mono_size [ui_family mono_family]] | settings [fonts|shortcuts|theme| ...]",
                    "shortcut [list | set <action> <keys> | reset] | bookmark [list|<addr> [color] [text]|remove <addr>|clear]",
                    "project [save [path]|export [path]|load <path>|import <path>|summary|compare <a> [b]|history [path]|autosave on|off|status]",
                    "calc <expr> (hex/dec/bin/oct)",
                    "patch [list|import <file>|export <file>|revert [index]|redo [index]] | guards | guards-revert",
                    "label [addr [text]] | comment [addr [text]]",
                    "c/si/so/sout/stepback/untilret/untilsyscall/runtouser/runtocursor <addr>/setrip <addr>",
                    "regs [frame] | bt | stack | bp <addr|module!api> | bph <addr|module!api> [slot] [size] | bpm <addr|module!api> [size] | bl",
                    "bc [id|addr] | bd <id|addr> | be <id|addr> | refresh | restart | detach | stop",
                    "e <expr> | eval <expr> | e dbg.trace=true|false",
                    "open <path> | launch <exe> | attach <pid> | dump <out.dmp> | minidump <out.dmp>",
                    "iocs-live | threats [list|apply <addr> <hex>|revert <i>] | input | mcp <tool> [json args]",
                    "antidebug [on|off|status] (anti-anti-debug guards: PEB cleanup + API guards)",
                    "patch1337 <pe_path> <patch.1337> <out_path>",
                ]
            };
            for line in lines {
                push_log(state, line.to_string());
            }
        }
        _ => return false,
    }
    true
}
