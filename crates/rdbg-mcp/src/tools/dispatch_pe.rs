use super::*;

pub(crate) fn dispatch_pe(
    state: &mut McpEngineState,
    name: &str,
    args: &Value,
) -> std::result::Result<String, String> {
    match name {
        "pe_open" => {
            let path = req_str(args, "path")?;
            load_pe(state, path)?;
            Ok(format!("Loaded PE: {path}"))
        }
        "pe_info" => {
            ensure_pe_from_args(state, args)?;
            let pe = state.pe.as_ref().ok_or("no PE loaded")?;
            let i = &pe.info;
            let packed_suspected = pe.sections.iter().any(|s| s.entropy >= 6.8)
                || (pe.imports.is_empty() && pe.sections.len() <= 2);
            Ok(json!({
                "arch": format!("{:?}", i.arch),
                "image_base": format!("0x{:x}", i.image_base),
                "entry_point_rva": format!("0x{:x}", i.entry_point_rva),
                "characteristics": i.characteristics_flags,
                "dll_characteristics": i.dll_characteristics_flags,
                "pdb": i.pdb_path,
                "packed_suspected": packed_suspected,
                "sections": pe.sections.iter().map(|s| json!({
                    "name": s.name,
                    "va": format!("0x{:x}", s.virtual_address),
                    "vsize": s.virtual_size,
                    "raw_size": s.raw_size,
                    "characteristics": format!("0x{:08x}", s.characteristics),
                    "entropy": s.entropy,
                })).collect::<Vec<_>>()
            })
            .to_string())
        }
        "pe_imports" => {
            ensure_pe_from_args(state, args)?;
            let pe = state.pe.as_ref().ok_or("no PE loaded")?;
            let out: Vec<Value> = pe
                .imports
                .iter()
                .map(|m| {
                    json!({
                        "dll": m.dll_name,
                        "functions": m.functions.iter().map(|f| f.name.clone().unwrap_or_else(|| format!("#{}", f.ordinal.unwrap_or(0)))).collect::<Vec<_>>()
                    })
                })
                .collect();
            Ok(serde_json::to_string_pretty(&out).unwrap_or_default())
        }
        "pe_exports" => {
            ensure_pe_from_args(state, args)?;
            let pe = state.pe.as_ref().ok_or("no PE loaded")?;
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(200) as usize;
            let out: Vec<Value> = pe
                .exports
                .iter()
                .take(limit)
                .map(|e| json!({ "ordinal": e.ordinal, "rva": format!("0x{:x}", e.rva), "name": e.name, "forwarder": e.forwarder }))
                .collect();
            Ok(serde_json::to_string_pretty(&out).unwrap_or_default())
        }
        "pe_strings" => {
            ensure_pe_from_args(state, args)?;
            let pe = state.pe.as_ref().ok_or("no PE loaded")?;
            let min_len = args.get("min_len").and_then(|v| v.as_u64()).unwrap_or(5) as usize;
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(200) as usize;
            let out: Vec<String> = extract_strings(pe, min_len)
                .into_iter()
                .take(limit)
                .map(|s| format!("0x{:08x}: {}", s.offset, s.value))
                .collect();
            Ok(out.join("\n"))
        }
        "pe_iocs" => {
            ensure_pe_from_args(state, args)?;
            let pe = state.pe.as_ref().ok_or("no PE loaded")?;
            let strings = extract_strings(pe, 4);
            let out: Vec<String> = extract_iocs(&strings)
                .into_iter()
                .map(|i| format!("[{:?}] {}", i.kind, i.value))
                .collect();
            Ok(out.join("\n"))
        }
        "pe_bindiff" => {
            let old_path = req_str(args, "path_a")?;
            let new_path = req_str(args, "path_b")?;
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(200)
                .min(2000) as usize;
            let diff = diff_pe_files(old_path, new_path)?;
            Ok(format_bin_diff(&diff, limit).join("\n"))
        }
        _ => Err(format!("unknown tool: {name}")),
    }
}
