use super::*;

pub(crate) fn execute_console_static(state: &mut GuiState, head: &str, rest: &str, parts: &[&str]) -> bool {
    match head {
        "clear" | "cls" => {
            state.console_log.clear();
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
                    Some(Ok(n)) => push_log(state, format!("wrote {n} bytes at 0x{addr:x}")),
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
                None => push_log(
                    state,
                    "usage: patch [list|import <file.1337>|export <file.1337>|revert [index]]".into(),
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
                    for m in &sess.modules {
                        lines.push(format!(
                            "module 0x{:x} {} entry=0x{:x}",
                            m.base, m.name, m.entry_point
                        ));
                    }
                }
                if lines.is_empty() {
                    lines.push("no symbols available".to_string());
                }
                lines
            };
            for line in lines.into_iter().take(400) {
                push_log(state, line);
            }
        }
        "maps" => {
            let lines = {
                let mcp = mcp_arc(state);
                let guard = lock_mcp(&mcp);
                match &guard.session {
                    Some(sess) => format_maps(&sess.regions),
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
        "help" => {
            let lines: &[&str] = if state.mode == GuiMode::Static {
                &[
                    "clear | cls | goto <addr> | tab <name> | bottom <panel>",
                    "disasm [addr] [count] | functions | decompile [addr] | cfg [addr] | refs [addr]",
                    "search <ascii|wide|hex|asm|rop|value|coderefs|magic> <query>",
                    "hex [addr] [len]",
                    "info | sections | imports | exports | strings | iocs | symbols",
                ]
            } else {
                &[
                    "clear | cls | goto <addr> | tab <name> | bottom <panel>",
                    "disasm [addr] [count] | functions | decompile [addr] | cfg [addr] | refs [addr]",
                    "search <ascii|wide|hex|asm|rop|value|coderefs|magic> <query>",
                    "hex [addr] [len] | write <hexbytes>",
                    "info | sections | imports | exports | strings | iocs | symbols",
                    "seh | maps | modules | threads",
                    "watch [list|add <expr>|remove <i>|clear] | coverage [start|stop|clear] | trace [on|off|clear]",
                    "patch [list|import <file>|export <file>|revert [index]] | guards | guards-revert",
                    "c/si/so/sout/stepback/untilret/untilsyscall/runtouser/runtocursor <addr>",
                    "regs | bt | stack | bp <addr> | bph <addr> [slot] [size] | bpm <addr> [size] | bl",
                    "bc [id|addr] | bd <id|addr> | be <id|addr> | refresh | restart | detach | stop",
                    "e dbg.trace=true|false",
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
