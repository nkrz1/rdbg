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
        _ => Err(format!("unknown tool: {name}")),
    }
}
