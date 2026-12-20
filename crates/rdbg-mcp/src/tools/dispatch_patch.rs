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
                    Ok(format_live_patches(&sess.live_patches).join("\n"))
                }
                Some(PatchAction::Import) => {
                    let path = req_str(args, "path")?;
                    let sess = state.session.as_mut().ok_or("no active debug session")?;
                    import_live_patch_file(sess, path)
                }
                Some(PatchAction::Export) => {
                    let out_path = req_str(args, "out_path")?;
                    let sess = state.session.as_ref().ok_or("no active debug session")?;
                    export_live_patch_file(sess, out_path)
                }
                Some(PatchAction::Revert) => {
                    let sess = state.session.as_mut().ok_or("no active debug session")?;
                    let index = args.get("index").and_then(|v| v.as_u64()).map(|v| v as usize);
                    revert_live_patches(sess, index)
                }
                None => Err(format!("unknown patch action: {action}")),
            }
        }
        _ => Err(format!("unknown tool: {name}")),
    }
}
