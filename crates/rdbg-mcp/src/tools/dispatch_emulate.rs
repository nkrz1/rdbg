use super::*;

use rdbg_emu::{CpuState, EmulationResult, EmulationState};

const DEFAULT_MAX_INSTRUCTIONS: u64 = 100_000;
const DEFAULT_TRACE_LIMIT: usize = 2_000;
const DEFAULT_STACK_TOP: u64 = 0x7FFF_0000_0000;

fn parse_u64_arg(args: &Value, key: &str) -> std::result::Result<Option<u64>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => number
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("invalid integer parameter '{key}'")),
        Some(Value::String(text)) if text.trim().is_empty() => Ok(None),
        Some(Value::String(text)) => parse_hex(text.trim())
            .map(Some)
            .ok_or_else(|| format!("invalid hex parameter '{key}': {text}")),
        Some(_) => Err(format!("invalid parameter '{key}'")),
    }
}

fn parse_hex_or_number_arg(args: &Value, key: &str) -> std::result::Result<Option<u64>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => number
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("invalid integer parameter '{key}'")),
        Some(Value::String(text)) if text.trim().is_empty() => Ok(None),
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            parse_hex(trimmed)
                .or_else(|| trimmed.parse::<u64>().ok())
                .map(Some)
                .ok_or_else(|| format!("invalid address parameter '{key}': {text}"))
        }
        Some(_) => Err(format!("invalid parameter '{key}'")),
    }
}

fn build_state(
    engine: &McpEngineState,
    default_start: Address,
    requested_start: Option<u64>,
    requested_stop: Option<u64>,
    trace_enabled: bool,
    trace_limit: usize,
) -> EmulationState {
    let mut initial = CpuState::default();
    let fallback = if let Some(sess) = &engine.session {
        if let Ok(regs) = sess.registers() {
            initial = rdbg_emu::cpu_state_from_registers(&regs);
            regs.rip
        } else {
            default_start
        }
    } else {
        initial.gpr[4] = DEFAULT_STACK_TOP;
        initial.rflags = 0x202;
        default_start
    };
    let start = requested_start.unwrap_or(fallback);
    EmulationState::new(
        initial,
        start,
        requested_stop.unwrap_or(0),
        trace_enabled,
        trace_limit,
    )
}

fn parse_register_updates(args: &Value) -> std::result::Result<Vec<(String, u64)>, String> {
    let object = args
        .get("registers")
        .and_then(|v| v.as_object())
        .ok_or_else(|| String::from("missing 'registers' object"))?;
    if object.is_empty() {
        return Err(String::from("empty 'registers' object"));
    }
    let mut updates = Vec::with_capacity(object.len());
    for (name, raw) in object {
        let lower = name.trim().to_ascii_lowercase();
        let known = matches!(
            lower.as_str(),
            "rax" | "rcx" | "rdx" | "rbx" | "rsp" | "rbp" | "rsi" | "rdi" | "r8" | "r9"
                | "r10" | "r11" | "r12" | "r13" | "r14" | "r15" | "rip" | "rflags"
                | "eflags" | "fs_base" | "gs_base"
        );
        if !known {
            return Err(format!("unknown register: {name}"));
        }
        let value = match raw {
            Value::Number(number) => number
                .as_u64()
                .ok_or_else(|| format!("invalid value for register '{name}'")),
            Value::String(text) => {
                let trimmed = text.trim();
                parse_hex(trimmed)
                    .or_else(|| trimmed.parse::<u64>().ok())
                    .ok_or_else(|| format!("invalid value for register '{name}': {text}"))
            }
            _ => Err(format!("invalid value for register '{name}'")),
        }?;
        updates.push((name.clone(), value));
    }
    Ok(updates)
}

fn failure_line(result: &EmulationResult) -> Option<String> {
    if !result.stop_reason.is_failure() {
        return None;
    }
    let instruction_text = rdbg_disasm::disassemble_slice(
        Arch::X64,
        result.cpu.rip,
        &result.fault_bytes,
        1,
    )
    .into_iter()
    .next()
    .map(|insn| insn.text);
    rdbg_emu::format_emulation_failure(result, instruction_text.as_deref())
}

pub(crate) fn emulation_action(
    state: &mut McpEngineState,
    args: &Value,
) -> std::result::Result<String, String> {
    let action = args
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or("run")
        .trim()
        .to_ascii_lowercase();
    if !matches!(action.as_str(), "run" | "step" | "reset" | "set") {
        return Err(format!("unknown emulate action: {action}"));
    }
    if action == "reset" {
        state.emulation = None;
        state.emulation_error = None;
        state.emulation_state = None;
        return Ok(String::from("emulation reset"));
    }
    let requested_start = parse_hex_or_number_arg(args, "start")?;
    let requested_stop = parse_hex_or_number_arg(args, "stop")?;
    let max_instructions = parse_u64_arg(args, "max_instructions")?
        .unwrap_or(DEFAULT_MAX_INSTRUCTIONS)
        .min(rdbg_emu::MAX_INSTRUCTIONS_LIMIT);
    let trace_enabled = args.get("trace").and_then(|v| v.as_bool()).unwrap_or(true);
    let trace_limit = args
        .get("trace_limit")
        .and_then(|v| v.as_u64())
        .map(|v| v as usize)
        .unwrap_or(DEFAULT_TRACE_LIMIT)
        .min(rdbg_emu::MAX_TRACE_LIMIT);

    let register_updates = if action == "set" {
        parse_register_updates(args)?
    } else {
        Vec::new()
    };

    let existing = state.emulation_state.take();
    let outcome = (|| -> std::result::Result<(EmulationResult, Option<String>, EmulationState), String> {
        let reuse = action == "step" && requested_start.is_none() && requested_stop.is_none();
        let mut emu_state = match existing {
            Some(existing) if reuse || action == "set" => existing,
            _ => {
                let (source, arch, default_start) = active_source(state)?;
                if arch != Arch::X64 {
                    return Err(String::from("emulation supports x64 code only"));
                }
                let _ = source;
                build_state(
                    state,
                    default_start,
                    requested_start,
                    requested_stop,
                    trace_enabled,
                    trace_limit,
                )
            }
        };
        if action == "set" {
            for (name, value) in &register_updates {
                emu_state
                    .set_register(name, *value)
                    .map_err(|e| e.to_string())?;
            }
            let result = emu_state.snapshot(rdbg_emu::StopReason::Edited);
            return Ok((result, None, emu_state));
        }
        let (source, arch, _) = active_source(state)?;
        if arch != Arch::X64 {
            return Err(String::from("emulation supports x64 code only"));
        }
        let result = match action.as_str() {
            "step" => emu_state.step(source.as_ref()).map_err(|e| e.to_string())?,
            _ => emu_state
                .run(source.as_ref(), max_instructions)
                .map_err(|e| e.to_string())?,
        };
        let failure = failure_line(&result);
        Ok((result, failure, emu_state))
    })();

    let (result, failure, emu_state) = outcome?;
    let mut lines = rdbg_emu::format_emulation_report(&result, trace_limit.min(200));
    if let Some(failure) = &failure {
        lines.insert(1.min(lines.len()), failure.clone());
    }
    state.emulation_error = failure;
    state.emulation = Some(result);
    state.emulation_state = Some(emu_state);
    Ok(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_emulate_without_source_errors() {
        let mut state = McpEngineState::default();
        let result = call_tool(&mut state, "debug_emulate", &json!({}));
        assert_eq!(result["isError"], true);
        assert_eq!(
            result["content"][0]["text"].as_str().unwrap(),
            "no PE or debug session loaded"
        );
        assert!(state.emulation.is_none());
    }

    #[test]
    fn debug_emulate_rejects_invalid_start_parameter() {
        let mut state = McpEngineState::default();
        let result = call_tool(&mut state, "debug_emulate", &json!({"start": "zzz"}));
        assert_eq!(result["isError"], true);
        assert!(result["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("invalid address parameter 'start'"));
    }

    #[test]
    fn debug_emulate_rejects_unknown_action() {
        let mut state = McpEngineState::default();
        let result = call_tool(&mut state, "debug_emulate", &json!({"action": "jump"}));
        assert_eq!(result["isError"], true);
        assert_eq!(
            result["content"][0]["text"].as_str().unwrap(),
            "unknown emulate action: jump"
        );
    }

    #[test]
    fn debug_emulate_set_requires_registers() {
        let mut state = McpEngineState::default();
        let result = call_tool(&mut state, "debug_emulate", &json!({"action": "set"}));
        assert_eq!(result["isError"], true);
        assert_eq!(
            result["content"][0]["text"].as_str().unwrap(),
            "missing 'registers' object"
        );
        let empty = call_tool(
            &mut state,
            "debug_emulate",
            &json!({"action": "set", "registers": {}}),
        );
        assert_eq!(empty["isError"], true);
        assert_eq!(
            empty["content"][0]["text"].as_str().unwrap(),
            "empty 'registers' object"
        );
    }

    #[test]
    fn debug_emulate_reset_clears_state() {
        let mut state = McpEngineState::default();
        state.emulation_error = Some(String::from("boom"));
        let result = call_tool(&mut state, "debug_emulate", &json!({"action": "reset"}));
        assert_eq!(result["isError"], false);
        assert_eq!(result["content"][0]["text"].as_str().unwrap(), "emulation reset");
        assert!(state.emulation_error.is_none());
        assert!(state.emulation_state.is_none());
    }
}
