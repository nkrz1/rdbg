use std::io::{self, BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use serde_json::{json, Value};

use crate::protocol::{mcp_tool_result, JsonRpcRequest, JsonRpcResponse};
use crate::security::{check_policy, request_token, token_matches, McpPolicy};
use crate::tools::{call_tool, list_tools, McpEngineState};

pub fn handle_json_line(state: &Arc<Mutex<McpEngineState>>, line: &str) -> Option<String> {
    handle_request_line(state, line, None)
}

pub fn handle_json_line_with_policy(
    state: &Arc<Mutex<McpEngineState>>,
    line: &str,
    policy: &McpPolicy,
) -> Option<String> {
    handle_request_line(state, line, Some(policy))
}

fn handle_request_line(
    state: &Arc<Mutex<McpEngineState>>,
    line: &str,
    policy: Option<&McpPolicy>,
) -> Option<String> {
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
            if let Some(policy) = policy {
                if let Err(err) = check_policy(policy, name, &args) {
                    return serde_json::to_string(&JsonRpcResponse::ok(
                        id,
                        mcp_tool_result(err, true),
                    ))
                    .ok();
                }
            }
            let mut guard = state.lock().unwrap_or_else(|p| p.into_inner());
            let result = call_tool(&mut guard, name, &args);
            JsonRpcResponse::ok(id, result)
        }
        other => JsonRpcResponse::err(id, -32601, format!("method not found: {other}")),
    };

    serde_json::to_string(&resp).ok()
}

pub fn run_stdio_server(state: Arc<Mutex<McpEngineState>>) -> io::Result<()> {
    let policy = McpPolicy::load();
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(proxied) = proxy_to_tcp(trimmed, &policy.token) {
            if let Some(resp) = proxied {
                writeln!(stdout, "{resp}")?;
                stdout.flush()?;
            }
            continue;
        }
        if let Some(resp) = handle_json_line_with_policy(&state, trimmed, &policy) {
            writeln!(stdout, "{resp}")?;
            stdout.flush()?;
        }
    }
    Ok(())
}

fn parse_mcp_addr() -> Option<SocketAddr> {
    crate::default_mcp_addr().parse().ok()
}

fn authorize_tcp_line(line: &str, expected_token: &str) -> Result<(), Option<String>> {
    let Ok(value) = serde_json::from_str::<Value>(line) else {
        return Ok(());
    };
    if token_matches(expected_token, request_token(&value)) {
        return Ok(());
    }
    let Some(id) = value.get("id").cloned() else {
        return Err(None);
    };
    let resp = JsonRpcResponse::err(Some(id), -32001, "unauthorized: missing or invalid MCP token");
    Err(serde_json::to_string(&resp).ok())
}

fn inject_token(line: &str, token: &str) -> String {
    let Ok(mut value) = serde_json::from_str::<Value>(line) else {
        return line.to_string();
    };
    if let Some(object) = value.as_object_mut() {
        if !object.contains_key("token") {
            object.insert(String::from("token"), json!(token));
        }
    }
    serde_json::to_string(&value).unwrap_or_else(|_| line.to_string())
}

fn proxy_to_tcp(line: &str, token: &str) -> Option<Option<String>> {
    let Ok(value) = serde_json::from_str::<Value>(line) else {
        return None;
    };
    let addr = parse_mcp_addr()?;
    let stream = TcpStream::connect_timeout(&addr, Duration::from_millis(80)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(300)));
    let mut writer = stream.try_clone().ok()?;
    let forwarded = inject_token(line, token);
    if writeln!(writer, "{forwarded}").is_err() || writer.flush().is_err() {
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

pub fn spawn_tcp_server(state: Arc<Mutex<McpEngineState>>, addr: &str) -> io::Result<String> {
    spawn_tcp_server_with_policy(state, addr, McpPolicy::load())
}

pub fn spawn_tcp_server_with_policy(
    state: Arc<Mutex<McpEngineState>>,
    addr: &str,
    policy: McpPolicy,
) -> io::Result<String> {
    let listener = TcpListener::bind(addr)?;
    let bound_addr = listener.local_addr()?.to_string();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let st = Arc::clone(&state);
            let policy = policy.clone();
            thread::spawn(move || {
                handle_tcp_client(st, stream, policy);
            });
        }
    });
    Ok(bound_addr)
}

fn handle_tcp_client(state: Arc<Mutex<McpEngineState>>, mut stream: TcpStream, policy: McpPolicy) {
    let Ok(clone) = stream.try_clone() else {
        return;
    };
    let reader = BufReader::new(clone);
    for line in reader.lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let response = match authorize_tcp_line(trimmed, &policy.token) {
            Ok(()) => handle_json_line_with_policy(&state, trimmed, &policy),
            Err(resp) => resp,
        };
        if let Some(resp) = response {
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

    fn policy(read_only: bool) -> McpPolicy {
        McpPolicy {
            token: String::from("secret-token"),
            read_only,
        }
    }

    fn tool_call(id: u32, name: &str, arguments: Value) -> String {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        })
        .to_string()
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
    fn policy_requires_confirm_for_dangerous_tools() {
        let state = test_state();
        let policy = policy(false);
        let denied = parse(handle_json_line_with_policy(
            &state,
            &tool_call(1, "memory_write", json!({ "address": "0x1000", "data": "90" })),
            &policy,
        ));
        assert_eq!(denied["result"]["isError"], true);
        assert!(denied["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("confirmation required"));
        let confirmed = parse(handle_json_line_with_policy(
            &state,
            &tool_call(
                2,
                "memory_write",
                json!({ "address": "0x1000", "data": "90", "confirm": true }),
            ),
            &policy,
        ));
        let text = confirmed["result"]["content"][0]["text"].as_str().unwrap();
        assert!(!text.contains("confirmation required"), "{text}");
    }

    #[test]
    fn policy_read_only_blocks_mutations_but_allows_reads() {
        let state = test_state();
        let policy = policy(true);
        let denied = parse(handle_json_line_with_policy(
            &state,
            &tool_call(1, "memory_write", json!({ "address": "0x1000", "data": "90", "confirm": true })),
            &policy,
        ));
        assert_eq!(denied["result"]["isError"], true);
        assert!(denied["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("read-only MCP mode"));
        let allowed = parse(handle_json_line_with_policy(
            &state,
            &tool_call(2, "calc", json!({ "expr": "1+1" })),
            &policy,
        ));
        assert_eq!(allowed["result"]["isError"], false);
    }

    #[test]
    fn tcp_line_requires_valid_token() {
        let missing = authorize_tcp_line(
            r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
            "secret-token",
        );
        let error = serde_json::from_str::<Value>(&missing.unwrap_err().unwrap()).unwrap();
        assert_eq!(error["error"]["code"], -32001);
        assert_eq!(error["id"], 1);

        let wrong = authorize_tcp_line(
            r#"{"jsonrpc":"2.0","id":2,"method":"ping","token":"nope"}"#,
            "secret-token",
        );
        assert!(wrong.is_err());
        let ok = authorize_tcp_line(
            r#"{"jsonrpc":"2.0","id":3,"method":"ping","token":"secret-token"}"#,
            "secret-token",
        );
        assert!(ok.is_ok());
        let nested = authorize_tcp_line(
            r#"{"jsonrpc":"2.0","id":4,"method":"ping","params":{"token":"secret-token"}}"#,
            "secret-token",
        );
        assert!(nested.is_ok());
    }

    #[test]
    fn tcp_server_rejects_request_without_token_and_accepts_with_token() {
        let state = test_state();
        let addr = spawn_tcp_server_with_policy(
            Arc::clone(&state),
            "127.0.0.1:0",
            policy(false),
        )
        .unwrap();
        let mut denied = TcpStream::connect(&addr).unwrap();
        denied
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut denied_writer = denied.try_clone().unwrap();
        writeln!(denied_writer, r#"{{"jsonrpc":"2.0","id":1,"method":"ping"}}"#).unwrap();
        denied_writer.flush().unwrap();
        let mut denied_line = String::new();
        BufReader::new(denied).read_line(&mut denied_line).unwrap();
        let denied_value: Value = serde_json::from_str(denied_line.trim()).unwrap();
        assert_eq!(denied_value["id"], 1);
        assert_eq!(denied_value["error"]["code"], -32001);
        assert!(denied_value["error"]["message"]
            .as_str()
            .unwrap()
            .contains("unauthorized"));

        let mut allowed = TcpStream::connect(&addr).unwrap();
        allowed
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut allowed_writer = allowed.try_clone().unwrap();
        writeln!(
            allowed_writer,
            r#"{{"jsonrpc":"2.0","id":2,"method":"ping","token":"secret-token"}}"#
        )
        .unwrap();
        allowed_writer.flush().unwrap();
        let mut allowed_line = String::new();
        BufReader::new(allowed).read_line(&mut allowed_line).unwrap();
        let allowed_value: Value = serde_json::from_str(allowed_line.trim()).unwrap();
        assert_eq!(allowed_value["id"], 2);
        assert_eq!(allowed_value["result"], json!({}));
    }

    #[test]
    fn inject_token_adds_missing_token_only() {
        let injected = inject_token(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#, "abc");
        let value: Value = serde_json::from_str(&injected).unwrap();
        assert_eq!(value["token"], "abc");
        let kept = inject_token(
            r#"{"jsonrpc":"2.0","id":1,"method":"ping","token":"xyz"}"#,
            "abc",
        );
        let value: Value = serde_json::from_str(&kept).unwrap();
        assert_eq!(value["token"], "xyz");
    }
}
