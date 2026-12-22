use super::*;

fn font_family_arg<'a>(
    args: &'a Value,
    key: &str,
) -> std::result::Result<Option<&'a str>, String> {
    let Some(value) = args.get(key) else {
        return Ok(None);
    };
    value
        .as_str()
        .map(Some)
        .ok_or_else(|| format!("{key} must be a string"))
}

fn font_size_arg(args: &Value, key: &str) -> std::result::Result<Option<f32>, String> {
    let Some(value) = args.get(key) else {
        return Ok(None);
    };
    value
        .as_f64()
        .map(|size| Some(size as f32))
        .ok_or_else(|| format!("{key} must be a number"))
}

fn update_fonts(fonts: &FontConfig, args: &Value) -> std::result::Result<FontConfig, String> {
    let mut next = fonts.clone();
    next.set_from(
        font_family_arg(args, "ui_family")?,
        font_family_arg(args, "mono_family")?,
        font_size_arg(args, "ui_size")?,
        font_size_arg(args, "mono_size")?,
    )?;
    Ok(next)
}

pub(crate) fn dispatch_runtime(
    state: &mut McpEngineState,
    name: &str,
    args: &Value,
) -> std::result::Result<String, String> {
    match name {
        "memory_read" => {
            let (src, _, _) = active_source(state)?;
            let addr = req_str(args, "address")
                .and_then(|s| parse_hex(s).ok_or_else(|| "invalid hex address".to_string()))?;
            let size = args
                .get("size")
                .and_then(|v| v.as_u64())
                .unwrap_or(256)
                .min(4096) as usize;
            let bytes = src.read_exact(addr, size).map_err(|e| e.to_string())?;
            Ok(format_hex_dump(addr, &bytes).join("\n"))
        }
        "memory_write" => {
            let addr = req_str(args, "address")
                .and_then(|s| parse_hex(s).ok_or_else(|| "invalid hex address".to_string()))?;
            let data = parse_hex_bytes(req_str(args, "data")?)?;
            let sess = state.session.as_mut().ok_or("no active debug session")?;
            let written = sess
                .write_memory_patch(addr, &data)
                .map_err(|e| e.to_string())?;
            Ok(format!("Wrote {written} bytes at 0x{addr:x}"))
        }
        "debug_watch" => {
            let action = req_str(args, "action")?;
            let sess = state.session.as_mut().ok_or("no active debug session")?;
            let expr = args.get("expr").and_then(|v| v.as_str()).unwrap_or("");
            let index = args.get("index").and_then(|v| v.as_u64()).map(|v| v as usize);
            watch_action(sess, Some(action), expr, index).map(|lines| lines.join("\n"))
        }
        "debug_coverage" => {
            let action = req_str(args, "action")?;
            let sess = state.session.as_mut().ok_or("no active debug session")?;
            coverage_action(sess, Some(action)).map(|lines| lines.join("\n"))
        }
        "debug_trace" => {
            let action = req_str(args, "action")?;
            let sess = state.session.as_mut().ok_or("no active debug session")?;
            trace_action(sess, Some(action)).map(|lines| lines.join("\n"))
        }
        "debug_shortcuts" => {
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("get");
            match action {
                "get" | "list" => Ok(state.shortcuts.summary()),
                "set" => {
                    let id = req_str(args, "shortcut")?;
                    let keys = req_str(args, "keys")?;
                    state.shortcuts.set_binding(id, keys)?;
                    state.shortcuts_revision = state.shortcuts_revision.wrapping_add(1);
                    Ok(state.shortcuts.summary())
                }
                "reset" => {
                    state.shortcuts.reset();
                    state.shortcuts_revision = state.shortcuts_revision.wrapping_add(1);
                    Ok(state.shortcuts.summary())
                }
                _ => Err(format!("unknown debug_shortcuts action: {action}")),
            }
        }
        "debug_fonts" => {
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("get");
            match action {
                "get" => Ok(state.fonts.summary()),
                "set" => {
                    let next = update_fonts(&state.fonts, args)?;
                    if next != state.fonts {
                        state.fonts = next;
                        state.fonts_revision = state.fonts_revision.wrapping_add(1);
                    }
                    Ok(state.fonts.summary())
                }
                _ => Err(format!("unknown debug_fonts action: {action}")),
            }
        }
        "debug_snapshot" => {
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("list");
            let name = args
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let size = args
                .get("size")
                .and_then(|v| v.as_u64())
                .unwrap_or(256)
                .min(0x10_0000) as usize;
            let addr = match args.get("address").and_then(|v| v.as_str()) {
                Some(text) if action == "save" => {
                    let parsed = parse_hex(text).or_else(|| {
                        state
                            .session
                            .as_ref()
                            .and_then(|sess| sess.eval(text).ok())
                    });
                    Some(parsed.ok_or_else(|| format!("invalid address: {text}"))?)
                }
                _ => None,
            };
            let sess = state.session.as_mut().ok_or("no active debug session")?;
            snapshot_action(sess, Some(action), name, addr, size).map(|lines| lines.join("\n"))
        }
        "debug_api" => {
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("list");
            let mut full = action.to_string();
            if let Some(filter) = args.get("filter").and_then(|v| v.as_str()) {
                if matches!(action, "list" | "filter") && !filter.trim().is_empty() {
                    full.push(' ');
                    full.push_str(filter.trim());
                }
            }
            if matches!(action, "export" | "json" | "csv") {
                if let Some(format) = args.get("format").and_then(|v| v.as_str()) {
                    if action == "export" {
                        full.push(' ');
                        full.push_str(format.trim());
                    }
                }
                if let Some(path) = args.get("path").and_then(|v| v.as_str()) {
                    if !path.trim().is_empty() {
                        full.push(' ');
                        full.push_str(path.trim());
                    }
                }
            }
            if let Some(id) = args.get("id").and_then(|v| v.as_u64()) {
                if action == "detail" {
                    full = format!("detail {id}");
                }
            }
            let sess = state.session.as_mut().ok_or("no active debug session")?;
            api_trace_action(sess, Some(full.as_str())).map(|lines| lines.join("\n"))
        }
        "debug_hook" => {
            let action = args.get("action").and_then(|v| v.as_str());
            let target = args.get("target").and_then(|v| v.as_str());
            let name = args.get("name").and_then(|v| v.as_str());
            let sess = state.session.as_mut().ok_or("no active debug session")?;
            hook_action(sess, action, target, name).map(|lines| lines.join("\n"))
        }
        "debug_unpack" => {
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("scan")
                .trim();
            let mut full = action.to_string();
            if let Some(base) = args.get("base").and_then(|v| v.as_str()) {
                if matches!(action, "dump" | "imports" | "rebuild") && !base.trim().is_empty() {
                    full.push(' ');
                    full.push_str(base.trim());
                }
            }
            if let Some(path) = args.get("path").and_then(|v| v.as_str()) {
                if matches!(action, "dump" | "rebuild") && !path.trim().is_empty() {
                    full.push(' ');
                    full.push_str(path.trim());
                }
            }
            let sess = state.session.as_mut().ok_or("no active debug session")?;
            unpack_action(sess, Some(full.as_str())).map(|lines| lines.join("\n"))
        }
        "debug_notify" => {
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("push");
            match action {
                "push" => {
                    let message = req_str(args, "message")?.to_string();
                    let level = args
                        .get("level")
                        .and_then(|v| v.as_str())
                        .unwrap_or("info");
                    state.push_notification(message.clone(), level);
                    Ok(format!("notification queued: {message}"))
                }
                "list" => {
                    state.expire_notifications();
                    if state.notifications.is_empty() {
                        return Ok(String::from("(no notifications)"));
                    }
                    let lines: Vec<String> = state
                        .notifications
                        .iter()
                        .map(|n| format!("#{} [{}] {}", n.id, n.level, n.message))
                        .collect();
                    Ok(lines.join("\n"))
                }
                "clear" => {
                    state.clear_notifications();
                    Ok(String::from("notifications cleared"))
                }
                _ => Err(format!("unknown action: {action}")),
            }
        }
        "debug_events" => {
            use rdbg_win32::events::{filter_events, format_event_lines, DiagnosticKind};
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("list");
            match action {
                "clear" => {
                    let sess = state.session.as_mut().ok_or("no active debug session")?;
                    sess.events.clear();
                    Ok(String::from("diagnostic events cleared"))
                }
                "list" => {
                    let sess = state.session.as_ref().ok_or("no active debug session")?;
                    let kind = match args.get("kind").and_then(|v| v.as_str()) {
                        Some(token) if !token.trim().is_empty() => Some(
                            DiagnosticKind::parse(token)
                                .ok_or_else(|| format!("unknown event kind: {token}"))?,
                        ),
                        _ => None,
                    };
                    let query = args.get("query").and_then(|v| v.as_str()).unwrap_or("");
                    let limit = args
                        .get("limit")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(500)
                        .clamp(1, 10000) as usize;
                    let filtered = filter_events(sess.events.events(), kind, query);
                    let start = filtered.len().saturating_sub(limit);
                    let lines = format_event_lines(
                        &filtered[start..]
                            .iter()
                            .map(|ev| (*ev).clone())
                            .collect::<Vec<_>>(),
                    );
                    if lines.is_empty() {
                        Ok(String::from("(no diagnostic events)"))
                    } else {
                        Ok(lines.join("\n"))
                    }
                }
                _ => Err(format!("unknown action: {action}")),
            }
        }
        _ => Err(format!("unknown tool: {name}")),
    }
}
