use super::*;

pub(crate) fn dispatch_analysis(
    state: &mut McpEngineState,
    name: &str,
    args: &Value,
) -> std::result::Result<String, String> {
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
            Ok(insns
                .into_iter()
                .map(|i| format!("0x{:016x}: {}", i.address, i.text))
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
            decompile_pseudocode(src.as_ref(), arch, addr, fn_name.as_deref())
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
                        "edges": b.edges.iter().map(|e| format!("{e:?}")).collect::<Vec<_>>(),
                    })
                })
                .collect();
            Ok(serde_json::to_string_pretty(&blocks).unwrap_or_default())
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
            let sess = state.session.as_ref().ok_or("no active debug session")?;
            let rsp = sess.registers().map_err(|e| e.to_string())?.rsp;
            let stack = sess
                .memory()
                .read_exact(rsp, 0x1000)
                .map_err(|e| e.to_string())?;
            let mut found: BTreeMap<Address, (Address, String)> = BTreeMap::new();
            for (i, chunk) in stack.chunks_exact(8).enumerate() {
                let val = u64::from_le_bytes([
                    chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6],
                    chunk[7],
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
                    r.protection.execute && val >= r.base && val < r.base + r.size
                }) {
                    found
                        .entry(val)
                        .or_insert((rsp + (i * 8) as u64, String::from("<exec region>")));
                }
            }
            Ok(found
                .into_iter()
                .map(|(handler, (slot, module))| {
                    format!("slot=0x{slot:x} handler=0x{handler:x} {module}")
                })
                .collect::<Vec<_>>()
                .join("\n"))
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
            }
            Ok(lines.join("\n"))
        }
        _ => Err(format!("unknown tool: {name}")),
    }
}
