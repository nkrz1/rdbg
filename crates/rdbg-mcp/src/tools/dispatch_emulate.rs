use super::*;

use rdbg_emu::{CpuState, EmulationConfig};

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

pub(crate) fn emulation_action(
    state: &mut McpEngineState,
    args: &Value,
) -> std::result::Result<String, String> {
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

    let (result, effective_trace_limit, failure_line) = {
        let (source, arch, default_start) = active_source(state)?;
        if arch != Arch::X64 {
            return Err(String::from("emulation supports x64 code only"));
        }
        let mut initial = CpuState::default();
        let default_start = if let Some(sess) = &state.session {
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
        let start = requested_start.unwrap_or(default_start);
        let config = EmulationConfig {
            start,
            stop: requested_stop.unwrap_or(0),
            max_instructions,
            trace_enabled,
            trace_limit,
            initial,
        };
        let result = rdbg_emu::emulate(source.as_ref(), &config).map_err(|e| e.to_string())?;
        let failure_line = if result.stop_reason.is_failure() {
            let instruction_text = rdbg_disasm::disassemble_slice(
                Arch::X64,
                result.cpu.rip,
                &result.fault_bytes,
                1,
            )
            .into_iter()
            .next()
            .map(|insn| insn.text);
            rdbg_emu::format_emulation_failure(&result, instruction_text.as_deref())
        } else {
            None
        };
        (result, trace_limit, failure_line)
    };
    let mut lines = rdbg_emu::format_emulation_report(&result, effective_trace_limit.min(200));
    if let Some(failure) = &failure_line {
        lines.insert(1.min(lines.len()), failure.clone());
    }
    state.emulation_error = failure_line;
    state.emulation = Some(result);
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
}
