use super::*;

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
