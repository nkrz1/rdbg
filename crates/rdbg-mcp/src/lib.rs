pub mod activity;
pub mod project;
pub mod protocol;
pub mod security;
pub mod server;
pub mod tools;

use std::sync::{Arc, Mutex};

pub use activity::{summarize_text, ActivityFeed, ActivityStatus, AiActivity};
pub use security::{mcp_token, McpPolicy, READ_ONLY_ENV, TOKEN_ENV};
pub use server::{
    handle_json_line, handle_json_line_with_policy, run_stdio_server, spawn_tcp_server,
    spawn_tcp_server_with_policy,
};
pub use project::project_action;
pub use tools::{
    address_translation, apply_address_translation, call_tool, discover_pe_functions, list_tools,
    pe_static_address, resolve_function_name, diff_pe_files, diff_pe_images, format_bin_diff,
    BinDiff, FontConfig, FunctionDiff, FunctionDiffKind, FunctionInfo, McpEngineState, Notification,
    ShortcutConfig,
};

pub fn default_mcp_addr() -> String {
    std::env::var("RDBG_MCP_ADDR").unwrap_or_else(|_| "127.0.0.1:7777".to_string())
}

pub fn spawn_auto_mcp(state: Arc<Mutex<McpEngineState>>) -> Option<String> {
    let primary = default_mcp_addr();
    if let Ok(addr) = spawn_tcp_server(Arc::clone(&state), &primary) {
        return Some(addr);
    }
    spawn_tcp_server(state, "127.0.0.1:0").ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_initialize_and_list_tools_work() {
        let state = Arc::new(Mutex::new(McpEngineState::default()));
        let init = handle_json_line(
            &state,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        )
        .unwrap();
        assert!(init.contains("rdbg-mcp"));

        let list = handle_json_line(
            &state,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
        )
        .unwrap();
        assert!(list.contains("pe_info"));
        assert!(list.contains("decompile"));
        assert!(list.contains("debug_security"));
    }
}
