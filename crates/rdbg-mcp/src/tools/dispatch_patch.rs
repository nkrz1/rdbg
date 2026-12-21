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
                Some(PatchAction::Redo) => {
                    let sess = state.session.as_mut().ok_or("no active debug session")?;
                    let index = args.get("index").and_then(|v| v.as_u64()).map(|v| v as usize);
                    redo_live_patches(sess, index)
                }
                None => Err(format!("unknown patch action: {action}")),
            }
        }
        "debug_annotation" => dispatch_annotation(state, args),
        "debug_bookmark" => dispatch_bookmark(state, args),
        _ => Err(format!("unknown tool: {name}")),
    }
}

pub(crate) fn dispatch_annotation(
    state: &mut McpEngineState,
    args: &Value,
) -> std::result::Result<String, String> {
    state.sync_annotations();
    let action = req_str(args, "action")?.trim().to_ascii_lowercase();
    match action.as_str() {
        "list" => {
            let lines = state.annotations.list_lines();
            if lines.is_empty() {
                Ok(String::from("(no annotations)"))
            } else {
                Ok(lines.join("\n"))
            }
        }
        "set_label" | "remove_label" | "set_comment" | "remove_comment" => {
            let addr_text = req_str(args, "address")?;
            let addr = parse_hex(addr_text.trim())
                .ok_or_else(|| format!("invalid address: {addr_text}"))?;
            let kind = if action.ends_with("label") {
                rdbg_core::AnnotationKind::Label
            } else {
                rdbg_core::AnnotationKind::Comment
            };
            let noun = kind.noun();
            let remove = action.starts_with("remove");
            let text = if remove {
                String::new()
            } else {
                req_str(args, "text")?.trim().to_string()
            };
            if remove || text.is_empty() {
                state.annotations.remove(kind, addr);
            } else {
                state.annotations.set(kind, addr, &text);
            }
            state.save_annotations()?;
            if remove || text.is_empty() {
                Ok(format!("removed {noun} at 0x{addr:x}"))
            } else {
                Ok(format!("set {noun} at 0x{addr:x}: {text}"))
            }
        }
        other => Err(format!("unknown annotation action: {other}")),
    }
}

pub(crate) fn dispatch_bookmark(
    state: &mut McpEngineState,
    args: &Value,
) -> std::result::Result<String, String> {
    state.sync_bookmarks();
    let action = args
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or("list")
        .trim()
        .to_ascii_lowercase();
    let addr = match args.get("address").and_then(|v| v.as_str()) {
        Some(text) => Some(
            parse_hex(text.trim()).ok_or_else(|| format!("invalid address: {text}"))?,
        ),
        None => None,
    };
    let text = args.get("text").and_then(|v| v.as_str()).unwrap_or("");
    let color = args.get("color").and_then(|v| v.as_str());
    let lines = rdbg_core::bookmark_action(&mut state.bookmarks, Some(&action), addr, text, color)?;
    if matches!(action.as_str(), "set" | "add" | "remove" | "delete" | "clear") {
        state.save_bookmarks()?;
    }
    Ok(lines.join("\n"))
}
