use super::*;

fn preview_ascii_or_wide(bytes: &[u8]) -> Option<String> {
    let ascii_len = bytes
        .iter()
        .take_while(|&&b| b.is_ascii_graphic() || b == b' ')
        .count();
    if ascii_len >= 4 && bytes.get(ascii_len) == Some(&0) {
        return Some(String::from_utf8_lossy(&bytes[..ascii_len]).into_owned());
    }
    let mut wide = Vec::new();
    for chunk in bytes.chunks_exact(2) {
        if chunk[1] == 0 && (chunk[0].is_ascii_graphic() || chunk[0] == b' ') {
            wide.push(chunk[0]);
        } else if chunk == [0, 0] && wide.len() >= 4 {
            return Some(String::from_utf8_lossy(&wide).into_owned());
        } else {
            break;
        }
    }
    None
}

pub(crate) fn dispatch_analysis(
    state: &mut McpEngineState,
    name: &str,
    args: &Value,
) -> std::result::Result<String, String> {
    state.sync_annotations();
    match name {
        "disassemble" => {
            let count = args.get("count").and_then(|v| v.as_u64()).unwrap_or(25) as usize;
            let (src, arch, default_addr) = active_source(state)?;
            let addr = args
                .get("address")
                .and_then(|v| v.as_str())
                .and_then(parse_hex)
                .unwrap_or(default_addr);
            let insns = disassemble_from(src.as_ref(), arch, addr, count * 15, count)
                .map_err(|e| e.to_string())?;
            let ptr_size = if arch == Arch::X86 { 4 } else { 8 };
            Ok(insns
                .into_iter()
                .map(|i| {
                    let mut line = format!("0x{:016x}: {}", i.address, i.text);
                    if let Some(&mem_addr) = i.memory_refs.first() {
                        if let Some(sess) = state.session.as_ref() {
                            if matches!(
                                i.flow,
                                InsnFlow::IndirectCall | InsnFlow::UnconditionalBranch | InsnFlow::Call
                            ) {
                                if let Ok(bytes) = src.read_exact(mem_addr, ptr_size) {
                                    let ptr = if ptr_size == 8 {
                                        u64::from_le_bytes(bytes.try_into().unwrap_or([0; 8]))
                                    } else {
                                        u32::from_le_bytes(bytes.try_into().unwrap_or([0; 4]))
                                            as u64
                                    };
                                    if ptr != 0 {
                                        let sym = sess.format_symbol(ptr);
                                        if !sym.starts_with("0x") {
                                            line.push_str(&format!(" ; -> {sym}"));
                                            return line;
                                        }
                                    }
                                }
                            }
                        }
                        if let Ok(preview) = src.read_exact(mem_addr, 48) {
                            if let Some(s) = preview_ascii_or_wide(&preview) {
                                line.push_str(&format!(" ; \"{s}\""));
                            }
                        }
                    }
                    line
                })
                .collect::<Vec<_>>()
                .join("\n"))
        }
        "decompile" => {
            let (src, arch, default_addr) = active_source(state)?;
            let addr = args
                .get("address")
                .and_then(|v| v.as_str())
                .and_then(parse_hex)
                .unwrap_or(default_addr);
            let fn_name = args
                .get("name")
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .or_else(|| {
                    let pe = state.pe.as_ref()?;
                    let modules = state
                        .session
                        .as_ref()
                        .map(|s| s.modules.as_slice())
                        .unwrap_or(&[]);
                    resolve_function_name(pe, modules, state.pe_path.as_deref(), addr)
                });
            let symbols: Vec<(Address, String)> = state
                .pe
                .as_ref()
                .map(|pe| {
                    let modules = state
                        .session
                        .as_ref()
                        .map(|s| s.modules.as_slice())
                        .unwrap_or(&[]);
                    let translation = address_translation(pe, modules, state.pe_path.as_deref());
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
                })
                .unwrap_or_default();
            decompile_pseudocode_with_symbols(
                src.as_ref(),
                arch,
                addr,
                fn_name.as_deref(),
                &symbols,
            )
            .map_err(|e| e.to_string())
        }
        "cfg" => {
            let (src, arch, default_addr) = active_source(state)?;
            let addr = args
                .get("address")
                .and_then(|v| v.as_str())
                .and_then(parse_hex)
                .unwrap_or(default_addr);
            let cfg = build_cfg(src.as_ref(), arch, addr, 2048).map_err(|e| e.to_string())?;
            let blocks: Vec<Value> = cfg
                .blocks
                .values()
                .map(|b| {
                    json!({
                        "start": format!("0x{:x}", b.start),
                        "end": format!("0x{:x}", b.end),
                        "insns": b.instructions.iter().map(|i| i.text.clone()).collect::<Vec<_>>(),
                        "edges": b.edges.iter().map(|e| match e {
                            rdbg_disasm::CfgEdge::Fallthrough(a) => format!("Fallthrough(0x{a:x})"),
                            rdbg_disasm::CfgEdge::Jump(a) => format!("Jump(0x{a:x})"),
                            rdbg_disasm::CfgEdge::TrueBranch(a) => format!("TrueBranch(0x{a:x})"),
                            rdbg_disasm::CfgEdge::FalseBranch(a) => format!("FalseBranch(0x{a:x})"),
                        }).collect::<Vec<_>>(),
                    })
                })
                .collect();
            Ok(serde_json::to_string_pretty(&blocks).unwrap_or_default())
        }
        "calc" => {
            let expr = req_str(args, "expr")?;
            rdbg_core::format_calculator(expr)
                .map(|lines| lines.join("\n"))
                .map_err(|e| e.to_string())
        }
        "search" => {
            let mode = req_str(args, "mode")?;
            let query = args.get("query").and_then(|v| v.as_str()).unwrap_or("");
            let (src, arch, _) = active_source(state)?;
            let hits: Vec<String> = match mode {
                "ascii" => search_ascii(src.as_ref(), query, false)
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .take(100)
                    .map(|h| format!("0x{:x}: {}", h.address, h.detail))
                    .collect(),
                "wide" => search_wide(src.as_ref(), query, false)
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .take(100)
                    .map(|h| format!("0x{:x}: {}", h.address, h.detail))
                    .collect(),
                "hex" => search_hex(src.as_ref(), query)
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .take(100)
                    .map(|h| format!("0x{:x}: {}", h.address, h.detail))
                    .collect(),
                "asm" => search_assembly(src.as_ref(), arch, query)
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .take(100)
                    .map(|h| format!("0x{:x}: {}", h.address, h.detail))
                    .collect(),
                "rop" => search_rop_gadgets(src.as_ref(), arch, 3)
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .take(100)
                    .map(|g| format!("0x{:x}: {}", g.address, g.instructions.join(" ; ")))
                    .collect(),
                "value" => {
                    let v = parse_hex(query).ok_or("invalid hex value")?;
                    search_value(src.as_ref(), v, 8)
                        .map_err(|e| e.to_string())?
                        .into_iter()
                        .take(100)
                        .map(|h| format!("0x{:x}: {}", h.address, h.detail))
                        .collect()
                }
                "magic" => search_magic(src.as_ref())
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .take(100)
                    .map(|h| format!("0x{:x}: {}", h.address, h.detail))
                    .collect(),
                "coderefs" => {
                    let target = parse_hex(query).ok_or("invalid hex address")?;
                    search_code_refs_in_source(src.as_ref(), arch, target)
                        .map_err(|e| e.to_string())?
                        .into_iter()
                        .take(100)
                        .map(|x| format!("0x{:x} -> 0x{:x} ({:?})", x.from, x.to, x.kind))
                        .collect()
                }
                _ => return Err(format!("unknown search mode: {mode}")),
            };
            Ok(hits.join("\n"))
        }

        "functions" => {
            ensure_pe_from_args(state, args)?;
            let translation = state_address_translation(state);
            let pe = state.pe.as_ref().ok_or("no PE loaded")?;
            let functions = discover_pe_functions(pe);
            Ok(functions
                .into_iter()
                .map(|f| {
                    let addr = apply_address_translation(translation, f.address);
                    format!(
                        "0x{:016x} {:<40} {:<8} size=0x{:x}",
                        addr, f.name, f.kind, f.size
                    )
                })
                .collect::<Vec<_>>()
                .join("\n"))
        }
        "callgraph" => {
            let (src, arch, default_addr) = active_source(state)?;
            let addr = args
                .get("address")
                .and_then(|v| v.as_str())
                .and_then(parse_hex)
                .unwrap_or(default_addr);
            let insns = disassemble_from(src.as_ref(), arch, addr, 4096, 256)
                .map_err(|e| e.to_string())?;
            let graph = build_call_graph(&insns, &[(addr, format!("sub_{addr:x}"))]);
            Ok(graph
                .nodes
                .values()
                .map(|n| {
                    format!(
                        "0x{:x} {} callers=[{}] callees=[{}]",
                        n.address,
                        n.name,
                        n.callers.iter().map(|a| format!("0x{a:x}")).collect::<Vec<_>>().join(","),
                        n.callees.iter().map(|a| format!("0x{a:x}")).collect::<Vec<_>>().join(",")
                    )
                })
                .collect::<Vec<_>>()
                .join("\n"))
        }
        "references" => {
            let (src, arch, default_addr) = active_source(state)?;
            let addr = args
                .get("address")
                .and_then(|v| v.as_str())
                .and_then(parse_hex)
                .unwrap_or(default_addr);
            let count = args
                .get("count")
                .and_then(|v| v.as_u64())
                .unwrap_or(400)
                .min(4000) as usize;
            let insns = disassemble_from(src.as_ref(), arch, addr, 4096, count)
                .map_err(|e| e.to_string())?;
            Ok(collect_xrefs(&insns)
                .into_iter()
                .map(|x| format!("{:?} 0x{:x} -> 0x{:x}", x.kind, x.from, x.to))
                .collect::<Vec<_>>()
                .join("\n"))
        }
        "seh" => {
            if let Some(sess) = state.session.as_ref() {
                return Ok(seh_candidates(sess)?.join("\n"));
            }
            let pe = state.pe.as_ref().ok_or("no PE or debug session loaded")?;
            let base = pe.info.image_base;
            let lines: Vec<String> = pe
                .runtime_functions
                .iter()
                .take(200)
                .map(|f| {
                    format!(
                        "pdata 0x{:x}..0x{:x} unwind=0x{:x}",
                        base.saturating_add(f.begin_rva as u64),
                        base.saturating_add(f.end_rva as u64),
                        base.saturating_add(f.unwind_rva as u64)
                    )
                })
                .collect();
            if lines.is_empty() {
                Ok(String::from("(no .pdata runtime functions in PE)"))
            } else {
                Ok(lines.join("\n"))
            }
        }
        "symbols" => {
            ensure_pe_from_args(state, args)?;
            let translation = state_address_translation(state);
            let mut lines: Vec<String> = Vec::new();
            if let Some(pe) = &state.pe {
                let base = pe.info.image_base;
                for e in &pe.exports {
                    let name = e.name.as_deref().unwrap_or("<ordinal>");
                    let addr = apply_address_translation(translation, base + e.rva as u64);
                    lines.push(format!("export 0x{addr:x} {name}"));
                }
                for imp in &pe.imports {
                    for f in &imp.functions {
                        let name = f
                            .name
                            .clone()
                            .unwrap_or_else(|| format!("#{}", f.ordinal.unwrap_or(0)));
                        let addr = apply_address_translation(translation, base + f.iat_rva as u64);
                        lines.push(format!("import 0x{addr:x} {}!{name}", imp.dll_name));
                    }
                }
            }
            if let Some(sess) = &state.session {
                for m in &sess.modules {
                    lines.push(format!(
                        "module 0x{:x} {} entry=0x{:x}",
                        m.base, m.name, m.entry_point
                    ));
                }
                for m in &sess.modules {
                    let Ok(bytes) = fs::read(&m.path) else {
                        continue;
                    };
                    let Ok(module_pe) = PeImage::parse(bytes) else {
                        continue;
                    };
                    for e in &module_pe.exports {
                        let name = e
                            .name
                            .clone()
                            .unwrap_or_else(|| format!("ord_{}", e.ordinal));
                        lines.push(format!(
                            "export 0x{:x} {}!{name}",
                            m.base.wrapping_add(e.rva as u64),
                            m.name
                        ));
                    }
                }
            }
            for symbol in &state.pdb_symbols {
                let addr = apply_address_translation(translation, symbol.address);
                lines.push(format!("pdb 0x{addr:x} {} {}", symbol.kind, symbol.name));
            }
            for (addr, text) in &state.annotations.labels {
                let addr = apply_address_translation(translation, *addr);
                lines.push(format!("label 0x{addr:x} {text}"));
            }
            for (addr, text) in &state.annotations.comments {
                let addr = apply_address_translation(translation, *addr);
                lines.push(format!("comment 0x{addr:x} {text}"));
            }
            Ok(lines.join("\n"))
        }
        _ => Err(format!("unknown tool: {name}")),
    }
}
