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
                    state.decompiled_text = code.clone();
                    state.center_tab = CenterTab::Decompiler;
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
            state.search_mode = parse_search_mode(mode_token);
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
            let outcome = guard.session.as_ref().map(|sess| {
                let (report, guards) =
                    apply_anti_bsod_guards(sess.process_handle(), sess.pid, &sess.modules);
                (format_guard_report_lines(&report), guards)
            });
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
            let outcome = guard.session.as_ref().map(|sess| {
                revert_anti_bsod_guards(sess.process_handle(), &guards)
            });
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
                    let lines: Vec<String> = sess
                        .live_patches
                        .iter()
                        .enumerate()
                        .map(|(i, (addr, orig, patched, module, rva))| {
                            format!(
                                "#{} 0x{:x} {}+0x{:x} len={} {} -> {}",
                                i,
                                addr,
                                module,
                                rva,
                                patched.len(),
                                orig.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                                patched.iter().map(|b| format!("{b:02x}")).collect::<String>()
                            )
                        })
                        .collect();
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
                    let started = std::time::Instant::now();
                    let text = match fs::read_to_string(&path) {
                        Ok(t) => t,
                        Err(e) => {
                            push_log(state, format!("patch import failed: {e}"));
                            return true;
                        }
                    };
                    let records = match parse_1337(&text) {
                        Ok(r) => r,
                        Err(e) => {
                            push_log(state, format!("patch import failed: {e}"));
                            return true;
                        }
                    };
                    let mcp = mcp_arc(state);
                    let mut guard = lock_mcp(&mcp);
                    match guard.session.as_mut() {
                        Some(sess) => match sess.import_1337(&records) {
                            Ok(n) => push_log(
                                state,
                                format!(
                                    "imported {n} byte patches from {path} in {:.3} ms",
                                    started.elapsed().as_secs_f64() * 1000.0
                                ),
                            ),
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
                    let records = sess.export_1337();
                    let count = records.len();
                    let text = export_1337(&records);
                    match fs::write(&path, text) {
                        Ok(()) => push_log(state, format!("exported {count} patch records -> {path}")),
                        Err(e) => push_log(state, format!("patch export failed: {e}")),
                    }
                }
                Some(PatchAction::Revert) => {
                    let index = parts.get(2).and_then(|s| s.parse::<usize>().ok());
                    let mcp = mcp_arc(state);
                    let mut guard = lock_mcp(&mcp);
                    match guard.session.as_mut() {
                        Some(sess) => match index {
                            Some(i) => match sess.revert_patch(i) {
                                Ok((addr, len)) => push_log(
                                    state,
                                    format!("reverted patch #{i}: {len} bytes at 0x{addr:x}"),
                                ),
                                Err(e) => push_log(state, format!("patch revert failed: {e}")),
                            },
                            None => match sess.revert_all_patches() {
                                Ok(len) => push_log(
                                    state,
                                    format!("reverted all live patches ({len} bytes)"),
                                ),
                                Err(e) => push_log(state, format!("patch revert failed: {e}")),
                            },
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
                    Some(sess) => sess
                        .regions
                        .iter()
                        .map(|r| {
                            format!(
                                "0x{:016x} size=0x{:x} {}{}{} priv={}",
                                r.base,
                                r.size,
                                if r.protection.read { 'R' } else { '-' },
                                if r.protection.write { 'W' } else { '-' },
                                if r.protection.execute { 'X' } else { '-' },
                                r.is_private
                            )
                        })
                        .collect(),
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
                    Some(sess) => sess
                        .modules
                        .iter()
                        .map(|m| {
                            format!(
                                "0x{:x}..0x{:x} {:<24} {}",
                                m.base,
                                m.base + m.size,
                                m.name,
                                m.path
                            )
                        })
                        .collect(),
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
                    Some(sess) => sess
                        .threads
                        .iter()
                        .map(|t| {
                            format!(
                                "tid={} current={} ip=0x{:x} start=0x{:x} teb=0x{:x} suspended={}",
                                t.tid,
                                t.tid == sess.active_tid,
                                t.instruction_pointer,
                                t.start_address,
                                t.teb_address,
                                t.suspended
                            )
                        })
                        .collect(),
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
                    Some(sess) => {
                        let rsp = sess.registers().map(|r| r.rsp).unwrap_or(0);
                        let mut found: BTreeMap<Address, (Address, String)> = BTreeMap::new();
                        if rsp != 0 {
                            if let Ok(stack) = sess.memory().read_exact(rsp, 0x1000) {
                                for (i, chunk) in stack.chunks_exact(8).enumerate() {
                                    let val = u64::from_le_bytes([
                                        chunk[0], chunk[1], chunk[2], chunk[3], chunk[4],
                                        chunk[5], chunk[6], chunk[7],
                                    ]);
                                    if val < 0x10000 {
                                        continue;
                                    }
                                    if let Some(m) = sess
                                        .modules
                                        .iter()
                                        .find(|m| val >= m.base && val < m.base + m.size)
                                    {
                                        found.entry(val).or_insert((
                                            rsp + (i * 8) as u64,
                                            format!("{}+0x{:x}", m.name, val - m.base),
                                        ));
                                    } else if sess.regions.iter().any(|r| {
                                        r.protection.execute
                                            && val >= r.base
                                            && val < r.base + r.size
                                    }) {
                                        found.entry(val).or_insert((
                                            rsp + (i * 8) as u64,
                                            String::from("<exec region>"),
                                        ));
                                    }
                                }
                            }
                        }
                        found
                            .into_iter()
                            .map(|(handler, (slot, module))| {
                                format!("slot=0x{slot:x} handler=0x{handler:x} {module}")
                            })
                            .collect::<Vec<_>>()
                    }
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
            let action = parts.get(1).copied().unwrap_or("list");
            match action {
                "add" => {
                    let expr = parts[2..].join(" ");
                    if expr.is_empty() {
                        push_log(state, "usage: watch add <expr>".into());
                    } else {
                        sess.watches.push(expr.clone());
                        push_log(state, format!("watch added: {expr}"));
                    }
                }
                "remove" => match parts.get(2).and_then(|s| s.parse::<usize>().ok()) {
                    Some(i) if i < sess.watches.len() => {
                        let removed = sess.watches.remove(i);
                        push_log(state, format!("watch removed: {removed}"));
                    }
                    _ => push_log(state, "usage: watch remove <index>".into()),
                },
                "clear" => {
                    sess.watches.clear();
                    push_log(state, "watches cleared".into());
                }
                _ => {
                    let lines: Vec<String> = sess
                        .evaluate_watches()
                        .into_iter()
                        .map(|w| match w.value {
                            Ok(v) => format!("{} = 0x{v:x}", w.expression),
                            Err(e) => format!("{} = error: {e}", w.expression),
                        })
                        .collect();
                    if lines.is_empty() {
                        push_log(state, "(no watches)".into());
                    }
                    for line in lines {
                        push_log(state, line);
                    }
                }
            }
        }
        "coverage" => {
            let mcp = mcp_arc(state);
            let mut guard = lock_mcp(&mcp);
            let Some(sess) = guard.session.as_mut() else {
                push_log(state, "(no active debug session)".into());
                return true;
            };
            match parse_coverage_action(parts.get(1).copied()) {
                Some(CoverageAction::Start) => {
                    sess.coverage.recording = true;
                    push_log(state, "coverage recording started".into());
                }
                Some(CoverageAction::Stop) => {
                    sess.coverage.recording = false;
                    push_log(state, "coverage recording stopped".into());
                }
                Some(CoverageAction::Clear) => {
                    sess.coverage.clear();
                    push_log(state, "coverage cleared".into());
                }
                Some(CoverageAction::List) => {
                    for (addr, count) in sess.coverage.hits() {
                        push_log(state, format!("0x{addr:x}: {count} hits"));
                    }
                    push_log(state, format!("{} coverage addresses", sess.coverage.hits().len()));
                }
                None => push_log(state, "usage: coverage [start|stop|clear|list]".into()),
            }
        }
        "trace" => {
            let mcp = mcp_arc(state);
            let mut guard = lock_mcp(&mcp);
            let Some(sess) = guard.session.as_mut() else {
                push_log(state, "(no active debug session)".into());
                return true;
            };
            match parse_trace_action(parts.get(1).copied()) {
                Some(TraceAction::Enable) => {
                    sess.trace.enabled = true;
                    push_log(state, "trace enabled".into());
                }
                Some(TraceAction::Disable) => {
                    sess.trace.enabled = false;
                    push_log(state, "trace disabled".into());
                }
                Some(TraceAction::Clear) => {
                    sess.trace.clear();
                    push_log(state, "trace cleared".into());
                }
                Some(TraceAction::List) => {
                    for e in sess.trace.entries() {
                        push_log(
                            state,
                            format!("[{}] 0x{:x} {}", e.index, e.address, e.instruction),
                        );
                    }
                    push_log(
                        state,
                        format!("{} trace entries", sess.trace.entries().len()),
                    );
                }
                None => push_log(state, "usage: trace [on|off|clear|list]".into()),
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
