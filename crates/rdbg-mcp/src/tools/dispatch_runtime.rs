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
            Ok(bytes
                .chunks(16)
                .enumerate()
                .map(|(row, chunk)| {
                    let row_addr = addr + (row * 16) as u64;
                    let hex: String = chunk.iter().map(|b| format!("{b:02x} ")).collect();
                    let ascii: String = chunk
                        .iter()
                        .map(|&b| if (0x20..=0x7E).contains(&b) { b as char } else { '.' })
                        .collect();
                    format!("0x{row_addr:016x}  {hex:<48} |{ascii}|")
                })
                .collect::<Vec<_>>()
                .join("\n"))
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
            match action {
                "list" => Ok(sess
                    .evaluate_watches()
                    .into_iter()
                    .map(|w| match w.value {
                        Ok(v) => format!("{} = 0x{v:x}", w.expression),
                        Err(e) => format!("{} = error: {e}", w.expression),
                    })
                    .collect::<Vec<_>>()
                    .join("\n")),
                "add" => {
                    let expr = req_str(args, "expr")?.to_string();
                    sess.watches.push(expr.clone());
                    Ok(format!("Watch added: {expr}"))
                }
                "remove" => {
                    let index = args
                        .get("index")
                        .and_then(|v| v.as_u64())
                        .ok_or("missing index")? as usize;
                    if index >= sess.watches.len() {
                        return Err(format!("watch index out of range: {index}"));
                    }
                    let removed = sess.watches.remove(index);
                    Ok(format!("Watch removed: {removed}"))
                }
                "clear" => {
                    sess.watches.clear();
                    Ok("Watches cleared".into())
                }
                _ => Err(format!("unknown watch action: {action}")),
            }
        }
        "debug_coverage" => {
            let action = req_str(args, "action")?;
            let sess = state.session.as_mut().ok_or("no active debug session")?;
            match parse_coverage_action(Some(action)) {
                Some(CoverageAction::Start) => {
                    sess.coverage.recording = true;
                    Ok("Coverage recording started".into())
                }
                Some(CoverageAction::Stop) => {
                    sess.coverage.recording = false;
                    Ok("Coverage recording stopped".into())
                }
                Some(CoverageAction::Clear) => {
                    sess.coverage.clear();
                    Ok("Coverage cleared".into())
                }
                Some(CoverageAction::List) => Ok(sess
                    .coverage
                    .hits()
                    .iter()
                    .map(|(addr, count)| format!("0x{addr:x}: {count} hits"))
                    .collect::<Vec<_>>()
                    .join("\n")),
                None => Err(format!("unknown coverage action: {action}")),
            }
        }
        "debug_trace" => {
            let action = req_str(args, "action")?;
            let sess = state.session.as_mut().ok_or("no active debug session")?;
            match parse_trace_action(Some(action)) {
                Some(TraceAction::Enable) => {
                    sess.trace.enabled = true;
                    Ok("Trace enabled".into())
                }
                Some(TraceAction::Disable) => {
                    sess.trace.enabled = false;
                    Ok("Trace disabled".into())
                }
                Some(TraceAction::Clear) => {
                    sess.trace.clear();
                    Ok("Trace cleared".into())
                }
                Some(TraceAction::List) => Ok(sess
                    .trace
                    .entries()
                    .iter()
                    .map(|e| format!("[{}] 0x{:x} {}", e.index, e.address, e.instruction))
                    .collect::<Vec<_>>()
                    .join("\n")),
                None => Err(format!("unknown trace action: {action}")),
            }
        }
        _ => Err(format!("unknown tool: {name}")),
    }
}
