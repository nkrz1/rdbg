use super::*;

pub(crate) fn dispatch_patch(
    state: &mut McpEngineState,
    name: &str,
    args: &Value,
) -> std::result::Result<String, String> {
    match name {
        "patch_apply_1337" => {
            let pe_path = req_str(args, "pe_path")?;
            let patch_path = req_str(args, "patch_path")?;
            let out_path = req_str(args, "out_path")?;
            let bytes = fs::read(pe_path).map_err(|e| e.to_string())?;
            let pe = PeImage::parse(bytes).map_err(|e| e.to_string())?;
            let patch_text = fs::read_to_string(patch_path).map_err(|e| e.to_string())?;
            let records = parse_1337(&patch_text).map_err(|e| e.to_string())?;
            let mod_name = Path::new(pe_path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("target.exe");
            let mut hex = StaticHexBuffer::from_pe(&pe, mod_name);
            let count = hex.apply_1337(&pe, &records).map_err(|e| e.to_string())?;
            fs::write(out_path, hex.bytes()).map_err(|e| e.to_string())?;
            Ok(format!("Applied {count} byte patches -> {out_path}"))
        }

        "debug_patch" => {
            let action = req_str(args, "action")?;
            match parse_patch_action(Some(action)) {
                Some(PatchAction::List) => {
                    let sess = state.session.as_ref().ok_or("no active debug session")?;
                    Ok(sess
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
                        .collect::<Vec<_>>()
                        .join("\n"))
                }
                Some(PatchAction::Import) => {
                    let path = req_str(args, "path")?;
                    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
                    let records = parse_1337(&text).map_err(|e| e.to_string())?;
                    let sess = state.session.as_mut().ok_or("no active debug session")?;
                    let applied = sess.import_1337(&records).map_err(|e| e.to_string())?;
                    Ok(format!("Applied {applied} byte patches from {path}"))
                }
                Some(PatchAction::Export) => {
                    let out_path = req_str(args, "out_path")?;
                    let (text, count) = {
                        let sess = state.session.as_ref().ok_or("no active debug session")?;
                        let records = sess.export_1337();
                        (export_1337(&records), records.len())
                    };
                    fs::write(out_path, text).map_err(|e| e.to_string())?;
                    Ok(format!("Exported {count} patch records -> {out_path}"))
                }
                Some(PatchAction::Revert) => {
                    let sess = state.session.as_mut().ok_or("no active debug session")?;
                    if let Some(index) = args.get("index").and_then(|v| v.as_u64()) {
                        let (addr, len) = sess
                            .revert_patch(index as usize)
                            .map_err(|e| e.to_string())?;
                        Ok(format!("Reverted patch #{index}: {len} bytes at 0x{addr:x}"))
                    } else {
                        let len = sess.revert_all_patches().map_err(|e| e.to_string())?;
                        Ok(format!("Reverted all live patches ({len} bytes)"))
                    }
                }
                None => Err(format!("unknown patch action: {action}")),
            }
        }
        _ => Err(format!("unknown tool: {name}")),
    }
}
