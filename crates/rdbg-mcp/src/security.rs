use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

pub const TOKEN_ENV: &str = "RDBG_MCP_TOKEN";
pub const READ_ONLY_ENV: &str = "RDBG_MCP_READONLY";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpPolicy {
    pub token: String,
    pub read_only: bool,
}

impl McpPolicy {
    pub fn load() -> Self {
        Self {
            token: ensure_token(),
            read_only: read_only_enabled(),
        }
    }
}

pub fn mcp_token() -> String {
    ensure_token()
}

pub fn token_file_path() -> Option<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("TEMP").map(PathBuf::from))?;
    Some(base.join("rdbg").join("mcp_token.txt"))
}

pub fn read_only_enabled() -> bool {
    matches!(
        std::env::var(READ_ONLY_ENV)
            .ok()
            .as_deref()
            .map(str::trim),
        Some("1") | Some("true") | Some("TRUE") | Some("yes")
    )
}

pub fn request_token(value: &Value) -> Option<&str> {
    value
        .get("token")
        .and_then(Value::as_str)
        .or_else(|| value.pointer("/params/token").and_then(Value::as_str))
}

pub fn token_matches(expected: &str, provided: Option<&str>) -> bool {
    let Some(token) = provided else {
        return false;
    };
    let a = expected.as_bytes();
    let b = token.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn is_dangerous(tool: &str, args: &Value) -> bool {
    let action = action_of(args);
    match tool {
        "debug_launch" | "debug_attach" | "memory_write" | "patch_apply_1337" => true,
        "debug_control" => action != "refresh",
        "debug_history" => action == "goto",
        "debug_checkpoint" => action == "restore",
        "debug_process" => matches!(action.as_str(), "attach" | "detach" | "follow_on"),
        "debug_module" => matches!(action.as_str(), "load" | "unload"),
        "debug_security" => matches!(
            action.as_str(),
            "anti_bsod" | "revert_anti_bsod" | "threats_apply" | "threats_revert"
        ),
        "debug_patch" => matches!(action.as_str(), "import" | "revert" | "redo"),
        "debug_hook" => action.is_empty() || matches!(action.as_str(), "add" | "remove" | "clear"),
        _ => false,
    }
}

pub fn is_mutating(tool: &str, args: &Value) -> bool {
    let action = action_of(args);
    match tool {
        "memory_write" | "patch_apply_1337" | "debug_launch" | "debug_attach"
        | "debug_bp_add" | "debug_bp_remove" | "debug_bp_toggle" | "debug_minidump"
        | "debug_pdb" => true,
        "debug_control" => action != "refresh",
        "debug_history" => action != "list",
        "debug_checkpoint" => action != "list",
        "debug_tls" => action != "list",
        "debug_process" => !matches!(action.as_str(), "tree" | "list" | "children" | "follow_status" | "status" | ""),
        "debug_patch" => action != "list",
        "debug_annotation" | "debug_bookmark" => action != "list",
        "debug_security" => matches!(
            action.as_str(),
            "anti_bsod"
                | "revert_anti_bsod"
                | "threats_apply"
                | "threats_revert"
                | "anti_debug_on"
                | "anti_debug_off"
        ),
        "debug_module" => matches!(action.as_str(), "load" | "unload"),
        "debug_thread" => action != "list",
        "debug_fonts" | "debug_shortcuts" => matches!(action.as_str(), "set" | "reset"),
        "debug_notify" => matches!(action.as_str(), "push" | "clear"),
        "debug_events" => action == "clear",
        "debug_coverage" | "debug_trace" | "debug_api" => action != "list",
        "debug_watch" => action != "list",
        "debug_snapshot" => !matches!(action.as_str(), "list" | "diff"),
        "debug_hook" => action.is_empty() || matches!(action.as_str(), "add" | "remove" | "clear"),
        "debug_unpack" => matches!(action.as_str(), "dump" | "rebuild" | "clear"),
        "debug_project" => !matches!(
            action.as_str(),
            "summary" | "status" | "show" | "compare" | "diff" | "history" | ""
        ),
        _ => false,
    }
}

pub fn check_policy(policy: &McpPolicy, tool: &str, args: &Value) -> Result<(), String> {
    if policy.read_only && is_mutating(tool, args) {
        return Err(format!(
            "read-only MCP mode: '{tool}' is disabled (unset {READ_ONLY_ENV} to allow changes)"
        ));
    }
    if is_dangerous(tool, args) && args.get("confirm").and_then(Value::as_bool) != Some(true) {
        return Err(format!(
            "confirmation required: '{tool}' changes the target or local files; repeat the call with \"confirm\": true in arguments"
        ));
    }
    Ok(())
}

fn action_of(args: &Value) -> String {
    args.get("action")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

fn ensure_token() -> String {
    if let Ok(token) = std::env::var(TOKEN_ENV) {
        let trimmed = token.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    let Some(path) = token_file_path() else {
        return generate_token();
    };
    if let Ok(existing) = fs::read_to_string(&path) {
        let trimmed = existing.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    let token = generate_token();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(&path, &token);
    token
}

fn generate_token() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let pid = std::process::id() as u64;
    let mut state = nanos ^ (pid << 32) ^ 0x9E37_79B9_7F4A_7C15;
    let mut out = String::with_capacity(32);
    for _ in 0..4 {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        out.push_str(&format!("{z:016x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn policy(read_only: bool) -> McpPolicy {
        McpPolicy {
            token: String::from("secret-token"),
            read_only,
        }
    }

    #[test]
    fn token_extraction_reads_top_level_and_params() {
        let top = json!({ "token": "abc", "method": "ping" });
        let nested = json!({ "method": "tools/call", "params": { "token": "xyz" } });
        assert_eq!(request_token(&top), Some("abc"));
        assert_eq!(request_token(&nested), Some("xyz"));
        assert_eq!(request_token(&json!({})), None);
    }

    #[test]
    fn token_matches_requires_exact_value() {
        assert!(token_matches("secret-token", Some("secret-token")));
        assert!(!token_matches("secret-token", Some("secret-tokeN")));
        assert!(!token_matches("secret-token", Some("short")));
        assert!(!token_matches("secret-token", None));
    }

    #[test]
    fn dangerous_calls_require_explicit_confirm() {
        let read_write = policy(false);
        let launch = json!({ "exe_path": "a.exe" });
        assert!(is_dangerous("debug_launch", &launch));
        assert!(check_policy(&read_write, "debug_launch", &launch).is_err());
        let confirmed = json!({ "exe_path": "a.exe", "confirm": true });
        assert!(check_policy(&read_write, "debug_launch", &confirmed).is_ok());
        assert!(check_policy(&read_write, "debug_control", &json!({ "action": "continue" })).is_err());
        assert!(check_policy(&read_write, "debug_control", &json!({ "action": "refresh" })).is_ok());
        assert!(check_policy(&read_write, "memory_write", &json!({ "address": "0x1000", "data": "90" })).is_err());
        assert!(check_policy(&read_write, "debug_bp_add", &json!({ "address": "0x1000" })).is_ok());
        assert!(check_policy(&read_write, "pe_info", &json!({})).is_ok());
    }

    #[test]
    fn read_only_blocks_mutating_tools_and_allows_reads() {
        let read_only = policy(true);
        assert!(check_policy(&read_only, "memory_write", &json!({ "address": "0x1", "data": "90" })).is_err());
        assert!(check_policy(&read_only, "debug_launch", &json!({ "exe_path": "a.exe", "confirm": true })).is_err());
        assert!(check_policy(&read_only, "debug_patch", &json!({ "action": "list" })).is_ok());
        assert!(check_policy(&read_only, "debug_patch", &json!({ "action": "revert" })).is_err());
        assert!(check_policy(&read_only, "debug_security", &json!({ "action": "memory_threats" })).is_ok());
        assert!(check_policy(&read_only, "debug_security", &json!({ "action": "anti_bsod" })).is_err());
        assert!(check_policy(&read_only, "debug_security", &json!({ "action": "anti_debug_off" })).is_err());
        assert!(check_policy(&read_only, "debug_security", &json!({ "action": "anti_debug_status" })).is_ok());
        assert!(check_policy(&read_only, "debug_state", &json!({ "view": "registers" })).is_ok());
        assert!(check_policy(&read_only, "debug_fonts", &json!({ "action": "get" })).is_ok());
        assert!(check_policy(&read_only, "debug_fonts", &json!({ "action": "set", "ui_size": 15 })).is_err());
        assert!(check_policy(&read_only, "calc", &json!({ "expr": "1+1" })).is_ok());
    }

    #[test]
    fn generated_tokens_are_64_hex_chars() {
        let token = generate_token();
        assert_eq!(token.len(), 64);
        assert!(token.chars().all(|c| c.is_ascii_hexdigit()));
    }
}
