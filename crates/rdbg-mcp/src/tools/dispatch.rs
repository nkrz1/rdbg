use super::*;

pub fn call_tool(state: &mut McpEngineState, name: &str, args: &Value) -> Value {
    let sequence = state.activity.begin(name, args);
    let (is_error, value, summary) = run_tool(state, name, args);
    state.activity.finish(sequence, is_error, summary);
    value
}

/// Runs a tool for a GUI-originated action without recording AI activity.
pub fn call_tool_local(state: &mut McpEngineState, name: &str, args: &Value) -> Value {
    run_tool(state, name, args).1
}

fn run_tool(state: &mut McpEngineState, name: &str, args: &Value) -> (bool, Value, String) {
    let outcome = dispatch_tool(state, name, args);
    if outcome.is_ok() {
        crate::project::autosave_after_tool(state, name);
    }
    let (is_error, summary) = match &outcome {
        Ok(text) => (false, summarize_text(text, 160)),
        Err(err) => (true, summarize_text(err, 160)),
    };
    let value = match outcome {
        Ok(text) => mcp_tool_result(text, false),
        Err(err) => mcp_tool_result(err, true),
    };
    (is_error, value, summary)
}


pub(crate) fn dispatch_tool(
    state: &mut McpEngineState,
    name: &str,
    args: &Value,
) -> std::result::Result<String, String> {
    match name {
        "pe_open" | "pe_info" | "pe_imports" | "pe_exports" | "pe_strings" | "pe_iocs"
        | "pe_bindiff" => {
            dispatch_pe(state, name, args)
        }
        "disassemble" | "decompile" | "cfg" | "search" | "calc" | "functions" | "callgraph"
        | "references" | "seh" | "symbols" => dispatch_analysis(state, name, args),
        "patch_apply_1337" | "debug_patch" | "debug_annotation" | "debug_bookmark" => {
            dispatch_patch(state, name, args)
        }
        "debug_launch" | "debug_attach" | "debug_control" | "debug_state" | "debug_history"
        | "debug_checkpoint" | "debug_tls" | "debug_process" | "debug_bp_add" | "debug_bp_list" | "debug_bp_remove"
        | "debug_bp_toggle" | "debug_eval" | "debug_security" | "debug_minidump"
        | "debug_thread" | "debug_module" | "debug_pdb" => {
            dispatch_debug(state, name, args)
        }
        "memory_read" | "memory_write" | "debug_watch" | "debug_coverage" | "debug_trace"
        | "debug_events" | "debug_notify" | "debug_fonts" | "debug_shortcuts" | "debug_snapshot"
        | "debug_api" | "debug_hook" | "debug_unpack" => {
            dispatch_runtime(state, name, args)
        }
        "debug_emulate" => emulation_action(state, args),
        "debug_project" => crate::project::project_action(state, args),
        _ => Err(format!("unknown tool: {name}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn result_text(value: &Value) -> String {
        value["content"][0]["text"].as_str().unwrap().to_string()
    }

    #[test]
    fn call_tool_calc_converts_hex_and_decimal() {
        let mut state = McpEngineState::default();
        let result = call_tool(&mut state, "calc", &json!({"expr": "0x10+4"}));
        assert_eq!(result["isError"], false);
        let text = result_text(&result);
        assert!(text.contains("hex:    0x14"), "{text}");
        assert!(text.contains("dec:    20"), "{text}");
        let missing = call_tool(&mut state, "calc", &json!({}));
        assert_eq!(missing["isError"], true);
    }

    #[test]
    fn dispatch_tool_unknown_name_errors() {
        let mut state = McpEngineState::default();
        let err = dispatch_tool(&mut state, "missing_tool", &json!({})).unwrap_err();
        assert_eq!(err, "unknown tool: missing_tool");
    }

    #[test]
    fn call_tool_unknown_name_returns_error_and_records_activity() {
        let mut state = McpEngineState::default();
        let result = call_tool(&mut state, "missing_tool", &json!({"a": 1}));
        assert_eq!(result["isError"], true);
        assert!(result_text(&result).contains("unknown tool: missing_tool"));
        let entries = state.activity.entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].tool, "missing_tool");
        assert_eq!(entries[0].status, crate::activity::ActivityStatus::Error);
        assert!(entries[0].summary.contains("unknown tool: missing_tool"));
    }

    #[test]
    fn call_tool_pe_open_missing_path_returns_parameter_error() {
        let mut state = McpEngineState::default();
        let result = call_tool(&mut state, "pe_open", &json!({}));
        assert_eq!(result["isError"], true);
        assert_eq!(result_text(&result), "missing string parameter 'path'");
    }

    #[test]
    fn call_tool_pe_info_without_loaded_pe_returns_error() {
        let mut state = McpEngineState::default();
        let result = call_tool(&mut state, "pe_info", &json!({}));
        assert_eq!(result["isError"], true);
        assert_eq!(result_text(&result), "no PE loaded");
    }

    #[test]
    fn call_tool_disassemble_without_source_returns_error() {
        let mut state = McpEngineState::default();
        let result = call_tool(&mut state, "disassemble", &json!({}));
        assert_eq!(result["isError"], true);
        assert_eq!(result_text(&result), "no PE or debug session loaded");
    }

    #[test]
    fn call_tool_debug_state_without_session_returns_error() {
        let mut state = McpEngineState::default();
        let result = call_tool(&mut state, "debug_state", &json!({}));
        assert_eq!(result["isError"], true);
        assert!(!result_text(&result).is_empty());
    }

    #[test]
    fn call_tool_debug_fonts_get_and_set() {
        let mut state = McpEngineState::default();
        let get = call_tool(&mut state, "debug_fonts", &json!({ "action": "get" }));
        assert!(result_text(&get).contains("ui_size=14"));
        let set = call_tool(
            &mut state,
            "debug_fonts",
            &json!({
                "action": "set",
                "ui_family": "Consolas",
                "mono_family": "Consolas",
                "ui_size": 18,
                "mono_size": 16
            }),
        );
        let text = result_text(&set);
        assert!(text.contains("ui_family=Consolas"), "{text}");
        assert!(text.contains("ui_size=18"), "{text}");
        assert_eq!(state.fonts_revision, 1);
        let bad = call_tool(
            &mut state,
            "debug_fonts",
            &json!({ "action": "set", "ui_size": 40 }),
        );
        assert_eq!(bad["isError"], true);
        assert_eq!(state.fonts_revision, 1);
    }

    #[test]
    fn call_tool_local_does_not_record_activity() {
        let mut state = McpEngineState::default();
        let result = call_tool_local(&mut state, "missing_tool", &json!({}));
        assert_eq!(result["isError"], true);
        assert!(state.activity.entries().is_empty());
    }

    #[test]
    fn call_tool_routes_every_known_tool_name() {
        let mut state = McpEngineState::default();
        for tool in crate::tools::list_tools() {
            let result = call_tool(&mut state, tool.name, &json!({}));
            let text = result_text(&result);
            assert!(
                !text.starts_with("unknown tool:"),
                "tool {} was not routed: {text}",
                tool.name
            );
        }
    }
}
