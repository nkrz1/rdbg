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

    if req.method == "notifications/initialized" || req.id.is_none() && req.method.starts_with("notifications/") {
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
            let mut guard = state.lock().unwrap_or_else(|p| p.into_inner());
            let result = call_tool(&mut guard, name, &args);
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

pub fn spawn_tcp_server(
    state: Arc<Mutex<McpEngineState>>,
    addr: &str,
) -> io::Result<String> {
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
