use std::io::{self, BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use serde_json::{json, Value};

use crate::protocol::{JsonRpcRequest, JsonRpcResponse};
use crate::tools::{call_tool, list_tools, McpEngineState};

pub fn handle_json_line(state: &Arc<Mutex<McpEngineState>>, line: &str) -> Option<String> {
    let req: JsonRpcRequest = match serde_json::from_str(line) {
        Ok(r) => r,
        Err(e) => {
            let resp = JsonRpcResponse::err(None, -32700, format!("parse error: {e}"));
            return serde_json::to_string(&resp).ok();
        }
    };

    if req.method == "notifications/initialized"
        || req.id.is_none() && req.method.starts_with("notifications/")
    {
        return None;
    }

    let id = req.id.clone();
    let resp = match req.method.as_str() {
        "initialize" => JsonRpcResponse::ok(
            id,
            json!({
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "rdbg-mcp", "version": env!("CARGO_PKG_VERSION") }
            }),
        ),
        "ping" => JsonRpcResponse::ok(id, json!({})),
        "tools/list" => JsonRpcResponse::ok(id, json!({ "tools": list_tools() })),
        "tools/call" => {
            let name = req
                .params
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let args = req.params.get("arguments").cloned().unwrap_or(Value::Null);
            let result = if name == "debug_control"
                && args.get("action").and_then(|v| v.as_str()) == Some("continue")
            {
                debug_continue_without_holding_lock(state, &args)
            } else {
                let mut guard = state.lock().unwrap_or_else(|p| p.into_inner());
                call_tool(&mut guard, name, &args)
            };
            JsonRpcResponse::ok(id, result)
        }
        other => JsonRpcResponse::err(id, -32601, format!("method not found: {other}")),
    };

    serde_json::to_string(&resp).ok()
}

pub fn run_stdio_server(state: Arc<Mutex<McpEngineState>>) -> io::Result<()> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(proxied) = proxy_to_tcp(trimmed) {
            if let Some(resp) = proxied {
                writeln!(stdout, "{resp}")?;
                stdout.flush()?;
            }
            continue;
        }
        if let Some(resp) = handle_json_line(&state, trimmed) {
            writeln!(stdout, "{resp}")?;
            stdout.flush()?;
        }
    }
    Ok(())
}

fn parse_mcp_addr() -> Option<SocketAddr> {
    crate::default_mcp_addr().parse().ok()
}

fn proxy_to_tcp(line: &str) -> Option<Option<String>> {
    let Ok(value) = serde_json::from_str::<Value>(line) else {
        return None;
    };
    let addr = parse_mcp_addr()?;
    let stream = TcpStream::connect_timeout(&addr, Duration::from_millis(80)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(300)));
    let mut writer = stream.try_clone().ok()?;
    if writeln!(writer, "{line}").is_err() || writer.flush().is_err() {
        return None;
    }
    if value.get("id").is_none() {
        return Some(None);
    }
    let mut reader = BufReader::new(stream);
    let mut resp = String::new();
    if reader.read_line(&mut resp).ok()? == 0 {
        return None;
    }
    Some(Some(resp.trim_end().to_string()))
}

/// Runs `debug_control` `continue` without holding the shared engine lock
/// across waits, so the GUI thread can keep painting while the debuggee runs.
fn debug_continue_without_holding_lock(state: &Arc<Mutex<McpEngineState>>, args: &Value) -> Value {
    use crate::protocol::mcp_tool_result;
    use crate::summarize_text;
    use rdbg_core::StopReason;

    let sequence = {
        let guard = state.lock().unwrap_or_else(|p| p.into_inner());
        guard.activity.begin("debug_control", args)
    };
    let mut first_slice = true;
    let outcome: std::result::Result<String, String> = loop {
        let mut guard = state.lock().unwrap_or_else(|p| p.into_inner());
        let Some(sess) = guard.session.as_mut() else {
            break Err(String::from("no active debug session"));
        };
        if !first_slice && !sess.is_polling() {
            // Another thread paused or stopped the debuggee.
            break Ok(format!("{:?}", StopReason::UserPause));
        }
        match sess.continue_poll(0) {
            Ok(Some(reason)) => break Ok(format!("{reason:?}")),
            Ok(None) => {}
            Err(e) => break Err(e.to_string()),
        }
        first_slice = false;
        drop(guard);
        thread::sleep(Duration::from_millis(4));
    };
    let (is_error, summary) = match &outcome {
        Ok(text) => (false, summarize_text(text, 160)),
        Err(err) => (true, summarize_text(err, 160)),
    };
    {
        let guard = state.lock().unwrap_or_else(|p| p.into_inner());
        guard.activity.finish(sequence, is_error, summary);
    }
    match outcome {
        Ok(text) => mcp_tool_result(text, false),
        Err(err) => mcp_tool_result(err, true),
    }
}

pub fn spawn_tcp_server(state: Arc<Mutex<McpEngineState>>, addr: &str) -> io::Result<String> {
    let listener = TcpListener::bind(addr)?;
    let bound_addr = listener.local_addr()?.to_string();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let st = Arc::clone(&state);
            thread::spawn(move || {
                handle_tcp_client(st, stream);
            });
        }
    });
    Ok(bound_addr)
}

fn handle_tcp_client(state: Arc<Mutex<McpEngineState>>, mut stream: TcpStream) {
    let Ok(clone) = stream.try_clone() else {
        return;
    };
    let reader = BufReader::new(clone);
    for line in reader.lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(resp) = handle_json_line(&state, trimmed) {
            if writeln!(stream, "{resp}").is_err() || stream.flush().is_err() {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn test_state() -> Arc<Mutex<McpEngineState>> {
        Arc::new(Mutex::new(McpEngineState::default()))
    }

    fn parse(resp: Option<String>) -> Value {
        serde_json::from_str(&resp.unwrap()).unwrap()
    }

    #[test]
    fn initialize_returns_server_info_and_capabilities() {
        let state = test_state();
        let value = parse(handle_json_line(
            &state,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        ));
        assert_eq!(value["id"], 1);
        assert_eq!(value["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(value["result"]["serverInfo"]["name"], "rdbg-mcp");
        assert!(value["result"]["capabilities"]["tools"].is_object());
    }

    #[test]
    fn ping_returns_empty_result_and_keeps_id() {
        let state = test_state();
        let value = parse(handle_json_line(
            &state,
            r#"{"jsonrpc":"2.0","id":"p","method":"ping"}"#,
        ));
        assert_eq!(value["id"], "p");
        assert_eq!(value["result"], json!({}));
    }

    #[test]
    fn tools_list_returns_all_tools() {
        let state = test_state();
        let value = parse(handle_json_line(
            &state,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
        ));
        let tools = value["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), list_tools().len());
        assert!(tools.iter().any(|t| t["name"] == "pe_info"));
        assert!(tools.iter().any(|t| t["name"] == "decompile"));
        assert!(tools.iter().any(|t| t["name"] == "debug_security"));
    }

    #[test]
    fn initialized_notification_returns_no_response() {
        let state = test_state();
        let resp = handle_json_line(
            &state,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        );
        assert!(resp.is_none());
    }

    #[test]
    fn other_notification_without_id_returns_no_response() {
        let state = test_state();
        let resp = handle_json_line(
            &state,
            r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{}}"#,
        );
        assert!(resp.is_none());
    }

    #[test]
    fn invalid_json_returns_parse_error() {
        let state = test_state();
        let value = parse(handle_json_line(&state, "{not json"));
        assert_eq!(value["error"]["code"], -32700);
        assert!(value["error"]["message"]
            .as_str()
            .unwrap()
            .starts_with("parse error"));
        assert!(value.get("id").is_none());
    }

    #[test]
    fn unknown_method_returns_method_not_found() {
        let state = test_state();
        let value = parse(handle_json_line(
            &state,
            r#"{"jsonrpc":"2.0","id":5,"method":"resources/list"}"#,
        ));
        assert_eq!(value["error"]["code"], -32601);
        assert_eq!(value["error"]["message"], "method not found: resources/list");
        assert_eq!(value["id"], 5);
    }

    #[test]
    fn tools_call_unknown_tool_returns_tool_error_result() {
        let state = test_state();
        let value = parse(handle_json_line(
            &state,
            r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"no_such_tool","arguments":{}}}"#,
        ));
        assert_eq!(value["result"]["isError"], true);
        assert!(value["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("unknown tool: no_such_tool"));
    }

    #[test]
    fn tools_call_missing_name_reports_unknown_empty_tool() {
        let state = test_state();
        let value = parse(handle_json_line(
            &state,
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{}}"#,
        ));
        assert_eq!(value["result"]["isError"], true);
        assert!(value["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("unknown tool:"));
    }

    #[test]
    fn tools_call_pe_info_without_pe_returns_error() {
        let state = test_state();
        let value = parse(handle_json_line(
            &state,
            r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"pe_info","arguments":{}}}"#,
        ));
        assert_eq!(value["result"]["isError"], true);
        assert_eq!(value["result"]["content"][0]["text"], "no PE loaded");
    }

    #[test]
    fn tcp_server_accepts_ping_without_token() {
        let state = test_state();
        let addr = spawn_tcp_server(Arc::clone(&state), "127.0.0.1:0").unwrap();
        let mut stream = TcpStream::connect(&addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut writer = stream.try_clone().unwrap();
        writeln!(writer, r#"{{"jsonrpc":"2.0","id":2,"method":"ping"}}"#).unwrap();
        writer.flush().unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        let value: Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(value["id"], 2);
        assert_eq!(value["result"], json!({}));
    }
}
