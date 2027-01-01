use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rdbg_core::{parse_hex_u64, parse_rdbg, RdbgScript};
use rdbg_mcp::{call_tool, McpEngineState};
use rdbg_win32::console::parse_hook_args;
use serde_json::{json, Value};

const SCRIPT_USAGE: &str = "rdbg script commands:\n  rdbg script <file.rdbg> [action]      run default script or a named @action headless\n  rdbg script list <file.rdbg>          list metadata and actions\n  rdbg script run <file.rdbg> [action]\n  rdbg script <name> [action]           find <name>.rdbg in scripts/ or plugins/";
const MAX_NEST_DEPTH: usize = 8;

pub fn run_script_cli(args: &[String]) {
    if args.is_empty() {
        eprintln!("{SCRIPT_USAGE}");
        std::process::exit(1);
    }
    if args[0] == "list" {
        list_script(args.get(1).map(String::as_str));
        return;
    }
    let (file_arg, action_args) = if args[0] == "run" {
        match args.get(1) {
            Some(file) => (file.as_str(), &args[2..]),
            None => {
                eprintln!("{SCRIPT_USAGE}");
                std::process::exit(1);
            }
        }
    } else {
        (args[0].as_str(), &args[1..])
    };
    let Some(path) = resolve_script_path(file_arg) else {
        eprintln!("script not found: {file_arg}");
        std::process::exit(1);
    };
    let script = match load_script(&path) {
        Ok(script) => script,
        Err(err) => {
            eprintln!("cannot read {}: {err}", path.display());
            std::process::exit(1);
        }
    };
    let action = action_args.join(" ");
    let body = match select_script_body(&script, &action) {
        Ok(body) => body,
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(1);
        }
    };
    let mut state = McpEngineState::default();
    let mut runner = HeadlessRunner::new(&mut state);
    runner.run_script(&body, 0);
    for line in runner.into_output() {
        println!("{line}");
    }
}

fn list_script(file_arg: Option<&str>) {
    let Some(file_arg) = file_arg else {
        eprintln!("usage: rdbg script list <file.rdbg>");
        std::process::exit(1);
    };
    let Some(path) = resolve_script_path(file_arg) else {
        eprintln!("script not found: {file_arg}");
        std::process::exit(1);
    };
    let script = match load_script(&path) {
        Ok(script) => script,
        Err(err) => {
            eprintln!("cannot read {}: {err}", path.display());
            std::process::exit(1);
        }
    };
    println!("name: {}", script.name);
    println!("version: {}", script.version);
    if !script.description.is_empty() {
        println!("description: {}", script.description);
    }
    println!("disabled: {}", script.disabled);
    println!("path: {}", script.path.display());
    if !script.default_script.is_empty() {
        println!("default script: yes");
    }
    for action in &script.actions {
        println!("action: {}", action.label);
    }
}

fn resolve_script_path(input: &str) -> Option<PathBuf> {
    let direct = PathBuf::from(input);
    if direct.is_file() {
        return Some(direct);
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    for dir in ["scripts", "plugins"] {
        let name = if input.ends_with(".rdbg") {
            input.to_string()
        } else {
            format!("{input}.rdbg")
        };
        candidates.push(PathBuf::from(dir).join(&name));
        if let Some(stem) = Path::new(input).file_stem().and_then(|s| s.to_str()) {
            candidates.push(PathBuf::from(dir).join(format!("{stem}.rdbg")));
        }
    }
    candidates.into_iter().find(|p| p.is_file())
}

fn load_script(path: &Path) -> std::io::Result<RdbgScript> {
    let source = fs::read_to_string(path)?;
    Ok(parse_rdbg(path.to_path_buf(), source))
}

pub(crate) fn resolve_rdbg_body(kind: &str, rest: &str) -> Result<(String, String), String> {
    let (name, action) = split_quoted_arg(rest);
    if name.is_empty() {
        return Err(format!("usage: {kind} <name> [action]"));
    }
    let dir = if kind == "plugin" { "plugins" } else { "scripts" };
    let path = resolve_in_dir(dir, &name).ok_or_else(|| format!("{kind} not found: {name}"))?;
    let script = load_script(&path).map_err(|err| err.to_string())?;
    if script.disabled {
        return Err(format!("disabled {kind}: {}", script.name));
    }
    let body = select_script_body(&script, &action)?;
    Ok((script.name, body))
}

fn select_script_body(script: &RdbgScript, action: &str) -> Result<String, String> {
    if action.trim().is_empty() {
        return Ok(script.default_script.clone());
    }
    let wanted = action.trim();
    if let Some(found) = script
        .actions
        .iter()
        .find(|a| a.label == wanted)
        .or_else(|| {
            script
                .actions
                .iter()
                .find(|a| a.label.eq_ignore_ascii_case(wanted))
        })
    {
        return Ok(found.script.clone());
    }
    let labels: Vec<&str> = script.actions.iter().map(|a| a.label.as_str()).collect();
    Err(format!(
        "action '{wanted}' not found in {}. Available actions: {}",
        script.name,
        if labels.is_empty() {
            "(none)".to_string()
        } else {
            labels.join(", ")
        }
    ))
}

struct HeadlessRunner<'a> {
    state: &'a mut McpEngineState,
    cursor: Option<u64>,
    output: Vec<String>,
}

impl<'a> HeadlessRunner<'a> {
    fn new(state: &'a mut McpEngineState) -> Self {
        Self {
            state,
            cursor: None,
            output: Vec::new(),
        }
    }

    fn into_output(self) -> Vec<String> {
        self.output
    }

    fn push(&mut self, line: impl Into<String>) {
        self.output.push(line.into());
    }

    fn call(&mut self, tool: &str, args: Value) -> Result<String, String> {
        let value = call_tool(self.state, tool, &args);
        let is_error = value["isError"].as_bool().unwrap_or(false);
        let text = value["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_string();
        if is_error {
            Err(text)
        } else {
            Ok(text)
        }
    }

    fn call_and_push(&mut self, tool: &str, args: Value) {
        match self.call(tool, args) {
            Ok(text) => {
                if !text.is_empty() {
                    self.push(text);
                }
            }
            Err(err) => self.push(format!("error: {err}")),
        }
    }

    fn run_script(&mut self, body: &str, depth: usize) {
        if depth > MAX_NEST_DEPTH {
            self.push("error: script nesting limit reached");
            return;
        }
        for raw in body.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
                continue;
            }
            let (head, rest) = split_head(line);
            self.exec_line(head, rest, depth);
        }
    }

    fn exec_line(&mut self, head: &str, rest: &str, depth: usize) {
        match head {
            "cmd" => {
                if rest.is_empty() {
                    self.push("error: usage: cmd <command>");
                } else {
                    let (sub_head, sub_rest) = split_head(rest);
                    self.exec_line(sub_head, sub_rest, depth);
                }
            }
            "log" => self.push(rest.to_string()),
            "help" | "?" => self.push(SCRIPT_USAGE),
            "sleep" => match rest.trim().parse::<u64>() {
                Ok(ms) => std::thread::sleep(Duration::from_millis(ms)),
                Err(_) => self.push(format!("error: invalid sleep duration: {rest}")),
            },
            "open" => self.opening(rest),
            "launch" => self.launching(rest),
            "attach" => match rest.trim().parse::<u32>() {
                Ok(pid) => self.call_and_push("debug_attach", json!({ "pid": pid })),
                Err(_) => self.push(format!("error: invalid pid: {rest}")),
            },
            "goto" => self.goto(rest),
            "clear" | "cls" => self.push("[headless] console cleared"),
            "tab" | "bottom" | "settings" | "reload" | "favorite" => {
                self.push(format!("[headless] ignored: {head} {rest}").trim().to_string());
            }
            "pdb" => {
                let target = trim_quotes(rest.trim());
                if target.is_empty() || target.eq_ignore_ascii_case("auto") {
                    self.call_and_push("debug_pdb", json!({ "action": "download" }));
                } else {
                    self.call_and_push(
                        "debug_pdb",
                        json!({ "action": "load", "pdb_path": target }),
                    );
                }
            }
            "plugin" | "script" => self.nested_script(head, rest, depth),
            "mcp" => self.raw_mcp(rest),
            "script-list" => {
                if let Some(path) = resolve_script_path(rest.trim()) {
                    match load_script(&path) {
                        Ok(script) => {
                            self.push(format!("name: {} version: {}", script.name, script.version));
                            for action in &script.actions {
                                self.push(format!("action: {}", action.label));
                            }
                        }
                        Err(err) => self.push(format!("error: {err}")),
                    }
                } else {
                    self.push(format!("error: script not found: {}", rest.trim()));
                }
            }
            other => self.console_command(other, rest),
        }
    }

    fn opening(&mut self, rest: &str) {
        let path = trim_quotes(rest);
        if path.is_empty() {
            self.push("error: usage: open <file>");
            return;
        }
        self.call_and_push("pe_open", json!({ "path": path }));
        self.update_cursor_from_pe();
    }

    fn update_cursor_from_pe(&mut self) {
        if let Ok(info) = self.call("pe_info", json!({})) {
            if let Ok(value) = serde_json::from_str::<Value>(&info) {
                let base = value["image_base"].as_str().and_then(parse_hex_u64);
                let entry = value["entry_point_rva"].as_str().and_then(parse_hex_u64);
                if let (Some(base), Some(rva)) = (base, entry) {
                    self.cursor = Some(base.wrapping_add(rva));
                }
            }
        }
    }

    fn launching(&mut self, rest: &str) {
        let (exe, args) = split_quoted_arg(rest);
        if exe.is_empty() {
            self.push("error: usage: launch <exe> [args...]");
            return;
        }
        let mut payload = json!({ "exe_path": exe });
        if !args.is_empty() {
            payload["args"] = json!(args);
        }
        self.call_and_push("debug_launch", payload);
    }

    fn goto(&mut self, rest: &str) {
        match parse_hex_u64(rest.trim()) {
            Some(addr) => {
                self.cursor = Some(addr);
                self.push(format!("cursor -> 0x{addr:x}"));
            }
            None => self.push(format!("error: invalid address: {rest}")),
        }
    }

    fn nested_script(&mut self, head: &str, rest: &str, depth: usize) {
        let (name, action) = split_quoted_arg(rest);
        if name.is_empty() {
            self.push(format!("error: usage: {head} <name> [action]"));
            return;
        }
        let dir = if head == "plugin" { "plugins" } else { "scripts" };
        let candidate = resolve_in_dir(dir, &name);
        let Some(path) = candidate else {
            self.push(format!("error: {head} not found: {name}"));
            return;
        };
        let script = match load_script(&path) {
            Ok(script) => script,
            Err(err) => {
                self.push(format!("error: {err}"));
                return;
            }
        };
        if script.disabled {
            self.push(format!("[headless] skipped disabled {}: {}", head, script.name));
            return;
        }
        match select_script_body(&script, &action) {
            Ok(body) => {
                if !script.default_script.is_empty() || !action.is_empty() {
                    self.run_script(&body, depth + 1);
                }
            }
            Err(err) => self.push(format!("error: {err}")),
        }
    }

    fn raw_mcp(&mut self, rest: &str) {
        let (tool, args_text) = split_head(rest.trim());
        if tool.is_empty() {
            self.push("error: usage: mcp <tool> [json]");
            return;
        }
        let args = if args_text.trim().is_empty() {
            json!({})
        } else {
            match serde_json::from_str::<Value>(args_text.trim()) {
                Ok(value) => value,
                Err(err) => {
                    self.push(format!("error: invalid json arguments: {err}"));
                    return;
                }
            }
        };
        self.call_and_push(tool, args);
    }

    fn console_command(&mut self, head: &str, rest: &str) {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        match head {
            "calc" => self.call_and_push("calc", json!({ "expr": rest })),
            "emulate" => {
                if let Some(first) = parts.first() {
                    if matches!(first.to_ascii_lowercase().as_str(), "reg" | "setreg") {
                        let name = parts.get(1).copied().unwrap_or("");
                        let value = parts.get(2).copied().unwrap_or("");
                        if name.is_empty() || value.is_empty() {
                            self.push(String::from(
                                "error: usage: emulate reg <name> <hex_value>",
                            ));
                        } else {
                            self.call_and_push(
                                "debug_emulate",
                                json!({ "action": "set", "registers": { name: value } }),
                            );
                        }
                        return;
                    }
                }
                let mut payload = json!({});
                let mut action = "run";
                for token in &parts {
                    match token.to_ascii_lowercase().as_str() {
                        "step" => action = "step",
                        "reset" => action = "reset",
                        _ => {}
                    }
                }
                payload["action"] = json!(action);
                let positional: Vec<&str> = parts
                    .iter()
                    .copied()
                    .filter(|token| {
                        !token.contains('=')
                            && !matches!(token.to_ascii_lowercase().as_str(), "step" | "reset")
                    })
                    .collect();
                if let Some(value) = positional.first() {
                    payload["start"] = json!(value);
                }
                if let Some(value) = positional.get(1) {
                    payload["stop"] = json!(value);
                }
                if let Some(value) = positional.get(2).and_then(|v| v.parse::<u64>().ok()) {
                    payload["max_instructions"] = json!(value);
                }
                for token in &parts {
                    if let Some(value) = token.strip_prefix("trace=") {
                        let enabled = !matches!(
                            value.to_ascii_lowercase().as_str(),
                            "off" | "0" | "false"
                        );
                        payload["trace"] = json!(enabled);
                    } else if let Some(value) = token.strip_prefix("limit=") {
                        if let Ok(value) = value.parse::<u64>() {
                            payload["trace_limit"] = json!(value);
                        }
                    }
                }
                self.call_and_push("debug_emulate", payload);
            }
            "info" | "flags" | "sections" => self.call_and_push("pe_info", json!({})),
            "imports" => self.call_and_push("pe_imports", json!({})),
            "exports" => self.call_and_push("pe_exports", json!({})),
            "strings" => self.call_and_push("pe_strings", json!({})),
            "iocs" => self.call_and_push("pe_iocs", json!({})),
            "symbols" => self.call_and_push("symbols", json!({})),
            "functions" => self.call_and_push("functions", json!({})),
            "seh" => self.call_and_push("seh", json!({})),
            "disasm" | "disassemble" => self.disasm_command(&parts),
            "decompile" => self.address_tool("decompile", &parts, json!({})),
            "cfg" => self.address_tool("cfg", &parts, json!({})),
            "callgraph" => self.address_tool("callgraph", &parts, json!({})),
            "refs" | "references" => self.address_tool("references", &parts, json!({})),
            "search" => self.search_command(rest),
            "hex" | "mem" => self.hex_command(&parts),
            "write" => self.write_command(rest),
            "patch" => self.patch_command(&parts),
            "label" | "comment" => self.annotation_command(head, &parts),
            "bookmark" | "bookmarks" | "bm" => self.bookmark_command(&parts),
            "shortcut" | "shortcuts" => self.shortcut_command(&parts),
            "guards" => self.call_and_push("debug_security", json!({ "action": "anti_bsod" })),
            "guards-revert" | "revert-guards" => {
                self.call_and_push("debug_security", json!({ "action": "revert_anti_bsod" }))
            }
            "antidebug" => {
                let action = match parts.first().copied().unwrap_or("status").to_ascii_lowercase().as_str() {
                    "on" | "enable" | "1" | "true" => "anti_debug_on",
                    "off" | "disable" | "0" | "false" => "anti_debug_off",
                    _ => "anti_debug_status",
                };
                self.call_and_push("debug_security", json!({ "action": action }));
            }
            "bp" => self.add_bp_command(&parts, "software"),
            "bph" => self.add_bp_command(&parts, "hardware"),
            "bpm" => self.add_bp_command(&parts, "memory"),
            "bl" => self.call_and_push("debug_bp_list", json!({})),
            "bc" => self.bp_target_tool("debug_bp_remove", &parts, None, None),
            "bpc" => self.bp_condition_command(&parts),
            "bpskip" => self.bp_skip_command(&parts),
            "bd" => self.bp_target_tool("debug_bp_toggle", &parts, Some(false), None),
            "be" => self.bp_target_tool("debug_bp_toggle", &parts, Some(true), None),
            "c" | "continue" => self.control("continue"),
            "breaknow" | "break" => self.control("break_now"),
            "si" | "step-into" => self.control("step_into"),
            "so" | "step-over" => self.control("step_over"),
            "sout" | "step-out" => self.control("step_out"),
            "sb" | "step-back" => self.control("step_back"),
            "sf" | "step-forward" => self.control("step_forward"),
            "history" => {
                let sub = parts.first().copied().unwrap_or("list");
                if sub.eq_ignore_ascii_case("goto") {
                    let index = parts.get(1).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                    self.call_and_push(
                        "debug_control",
                        json!({ "action": "goto_history", "index": index }),
                    );
                } else if sub.eq_ignore_ascii_case("clear") {
                    self.call_and_push("debug_history", json!({ "action": "clear" }));
                } else {
                    self.call_and_push("debug_history", json!({ "action": "list" }));
                }
            }
            "checkpoint" | "checkpoints" => {
                let action = parts.first().copied().unwrap_or("list");
                let name = parts.get(1).copied().unwrap_or("");
                let mut payload = json!({ "action": action });
                if !name.is_empty() {
                    payload["name"] = json!(name);
                }
                self.call_and_push("debug_checkpoint", payload);
            }
            "restore" => {
                let name = parts.first().copied().unwrap_or("");
                let mut payload = json!({ "action": "restore" });
                if !name.is_empty() {
                    payload["name"] = json!(name);
                }
                self.call_and_push("debug_checkpoint", payload);
            }
            "tls" => {
                let head = parts.first().copied().unwrap_or("list").to_ascii_lowercase();
                let arg = parts.get(1).copied().unwrap_or("").to_ascii_lowercase();
                let action = match head.as_str() {
                    "" | "list" | "callbacks" => "list",
                    "on" | "break_on" => "break_on",
                    "off" | "break_off" => "break_off",
                    "status" | "break_status" => "break_status",
                    "install" | "bp" => "install",
                    "break" | "auto" => match arg.as_str() {
                        "on" => "break_on",
                        "off" => "break_off",
                        _ => "break_status",
                    },
                    _ => {
                        self.push("error: usage: tls [list|break on|off|status|bp]");
                        return;
                    }
                };
                self.call_and_push("debug_tls", json!({ "action": action }));
            }
            "process" | "processes" | "children" => {
                let head = parts.first().copied().unwrap_or("tree").to_ascii_lowercase();
                let arg = parts.get(1).copied().unwrap_or("").to_ascii_lowercase();
                let (action, pid) = match head.as_str() {
                    "" | "tree" | "list" | "children" => ("tree", None),
                    "follow" => (
                        match arg.as_str() {
                            "on" => "follow_on",
                            "off" => "follow_off",
                            _ => "follow_status",
                        },
                        None,
                    ),
                    "on" | "follow_on" => ("follow_on", None),
                    "off" | "follow_off" => ("follow_off", None),
                    "status" | "follow_status" => ("follow_status", None),
                    "attach" | "detach" => match arg.parse::<u64>() {
                        Ok(pid) => (head.as_str(), Some(pid)),
                        Err(_) => {
                            self.push("error: usage: process attach|detach <pid>");
                            return;
                        }
                    },
                    _ => {
                        self.push("error: usage: process [tree|follow on|off|status|attach <pid>|detach <pid>]");
                        return;
                    }
                };
                let payload = match pid {
                    Some(pid) => json!({ "action": action, "pid": pid }),
                    None => json!({ "action": action }),
                };
                self.call_and_push("debug_process", payload);
            }
            "untilret" | "until-ret" | "u" => self.control("until_return"),
            "untilsyscall" | "until-syscall" | "usys" => self.control("until_syscall"),
            "runtouser" | "run-user" | "user" => self.control("run_to_user_code"),
            "runtocursor" | "run-to" | "rc" => self.run_to_cursor(&parts),
            "setrip" | "set_rip" => self.set_rip(&parts),
            "refresh" => self.control("refresh"),
            "restart" => self.control("restart"),
            "detach" => self.control("detach"),
            "stop" => self.control("stop"),
            "regs" => self.registers_command(&parts),
            "bt" | "callstack" => self.view("callstack"),
            "stack" => self.view("stack"),
            "maps" => self.view("maps"),
            "modules" => self.view("modules"),
            "threads" => self.view("threads"),
            "select" | "thread" => self.thread_command("select", &parts),
            "suspend" => self.thread_command("suspend", &parts),
            "resume" => self.thread_command("resume", &parts),
            "kill" => self.thread_command("kill", &parts),
            "loadlib" => {
                let path = trim_quotes(rest.trim());
                if path.is_empty() {
                    self.push("error: usage: loadlib <dll_path>");
                } else {
                    self.call_and_push("debug_module", json!({ "action": "load", "path": path }));
                }
            }
            "freelib" => {
                let module = rest.trim();
                if module.is_empty() {
                    self.push("error: usage: freelib <module>");
                } else {
                    self.call_and_push(
                        "debug_module",
                        json!({ "action": "unload", "module": module }),
                    );
                }
            }
            "e" | "eval" => self.eval_command(rest),
            "watch" => self.watch_command(&parts),
            "snapshot" | "snap" => self.snapshot_command(&parts),
            "apitrace" | "api" => {
                let verb = parts.first().copied().unwrap_or("list");
                let lower = verb.to_ascii_lowercase();
                let mut payload = json!({ "action": verb });
                match lower.as_str() {
                    "list" | "filter" => {
                        payload["action"] = json!("list");
                        payload["filter"] = json!(parts[1..].join(" "));
                    }
                    "detail" => {
                        if let Some(id) = parts.get(1).and_then(|p| p.parse::<u64>().ok()) {
                            payload["id"] = json!(id);
                        }
                    }
                    "export" => {
                        if let Some(format) = parts.get(1) {
                            payload["format"] = json!(format);
                        }
                        if parts.len() > 2 {
                            payload["path"] = json!(parts[2..].join(" "));
                        }
                    }
                    "json" | "csv" => {
                        if parts.len() > 1 {
                            payload["path"] = json!(parts[1..].join(" "));
                        }
                    }
                    _ => {}
                }
                self.call_and_push("debug_api", payload);
            }
            "project" | "proj" => {
                let verb = parts.first().copied().unwrap_or("summary");
                let lower = verb.to_ascii_lowercase();
                let mut payload = json!({ "action": lower });
                match lower.as_str() {
                    "save" | "export" | "load" | "import" | "history" => {
                        if parts.len() > 1 {
                            payload["path"] = json!(parts[1..].join(" "));
                        }
                    }
                    "compare" | "diff" => {
                        if let Some(a) = parts.get(1) {
                            payload["path"] = json!(a);
                        }
                        if parts.len() > 2 {
                            payload["other"] = json!(parts[2..].join(" "));
                        }
                    }
                    "autosave" => {
                        if let Some(mode) = parts.get(1) {
                            payload["mode"] = json!(mode);
                        }
                    }
                    _ => {}
                }
                self.call_and_push("debug_project", payload);
            }
            "unpack" => {
                let verb = parts.first().copied().unwrap_or("scan");
                let mut payload = json!({ "action": verb });
                if matches!(verb, "dump" | "imports" | "rebuild") {
                    if let Some(base) = parts.get(1) {
                        payload["base"] = json!(base);
                    }
                }
                if matches!(verb, "dump" | "rebuild") && parts.len() > 2 {
                    payload["path"] = json!(parts[2..].join(" "));
                }
                self.call_and_push("debug_unpack", payload);
            }
            "hook" => {
                let (action, target, name) = parse_hook_args(&parts);
                let mut payload = json!({ "action": action });
                if let Some(target) = target {
                    payload["target"] = json!(target);
                }
                if let Some(name) = name {
                    payload["name"] = json!(name);
                }
                self.call_and_push("debug_hook", payload);
            }
            "addr" | "resolve" => {
                if let Some(target) = parts.first() {
                    self.call_and_push(
                        "debug_hook",
                        json!({ "action": "resolve", "target": target }),
                    );
                } else {
                    self.push(String::from("error: usage: addr <addr|module!api>"));
                }
            }
            "bindiff" => self.bindiff_command(&parts),
            "coverage" | "cov" => self.session_action_command("debug_coverage", &parts),
            "trace" => self.session_action_command("debug_trace", &parts),
            "events" | "diagnostics" => self.events_command(&parts),
            "notify" => self.notify_command(&parts),
            "font" => self.font_command(&parts),
            "iocs-live" => {
                self.call_and_push("debug_security", json!({ "action": "live_injection" }))
            }
            "threats" => {
                let sub = parts.first().copied().unwrap_or("list");
                match sub {
                    "apply" => {
                        let addr = parts.get(1).copied().unwrap_or("");
                        let data = parts.get(2..).map(|s| s.join(" ")).unwrap_or_default();
                        self.call_and_push(
                            "debug_security",
                            json!({ "action": "threats_apply", "address": addr, "data": data }),
                        );
                    }
                    "revert" => {
                        let mut payload = json!({ "action": "threats_revert" });
                        if let Some(index) = parts.get(1).and_then(|s| s.parse::<u64>().ok()) {
                            payload["index"] = json!(index);
                        }
                        self.call_and_push("debug_security", payload);
                    }
                    _ => self.call_and_push("debug_security", json!({ "action": "threats_list" })),
                }
            }
            "input" => self.call_and_push("debug_security", json!({ "action": "input_tracer" })),
            "dump" => {
                let out_path = parts.get(1).copied().unwrap_or("");
                self.call_and_push(
                    "debug_minidump",
                    json!({ "out_path": out_path, "full_memory": false }),
                );
            }
            other => self.push(format!("error: unsupported script command: {other}")),
        }
    }

    fn thread_command(&mut self, action: &str, parts: &[&str]) {
        let Some(tid) = parts.first().and_then(|s| s.parse::<u32>().ok()) else {
            self.push(format!("error: usage: {action} <tid>"));
            return;
        };
        self.call_and_push(
            "debug_thread",
            json!({ "action": action, "tid": tid }),
        );
    }

    fn disasm_command(&mut self, parts: &[&str]) {
        let mut payload = json!({ "count": 25 });
        if let Some(addr) = parts.first().and_then(|s| parse_hex_u64(s)) {
            payload["address"] = json!(format!("0x{addr:x}"));
            if let Some(count) = parts.get(1).and_then(|s| s.parse::<u64>().ok()) {
                payload["count"] = json!(count);
            }
        } else if let Some(cursor) = self.cursor {
            payload["address"] = json!(format!("0x{cursor:x}"));
            if let Some(count) = parts.first().and_then(|s| s.parse::<u64>().ok()) {
                payload["count"] = json!(count);
            }
        }
        self.call_and_push("disassemble", payload);
    }

    fn address_tool(&mut self, tool: &str, parts: &[&str], mut payload: Value) {
        if let Some(addr) = parts.first().and_then(|s| parse_hex_u64(s)) {
            payload["address"] = json!(format!("0x{addr:x}"));
        } else if let Some(cursor) = self.cursor {
            payload["address"] = json!(format!("0x{cursor:x}"));
        }
        self.call_and_push(tool, payload);
    }

    fn search_command(&mut self, rest: &str) {
        let (mode, query) = split_head(rest);
        let mcp_mode = match mode.to_ascii_lowercase().as_str() {
            "string" | "ascii" => "ascii",
            "wide" => "wide",
            "hex" => "hex",
            "asm" | "assembly" => "asm",
            "rop" | "ropgadgets" | "ropgadget" => "rop",
            "value" | "val" => "value",
            "magic" => "magic",
            "coderefs" | "refs" => "coderefs",
            _ => {
                self.push(format!("error: unknown search mode: {mode}"));
                return;
            }
        };
        let query = trim_quotes(query);
        let query_value = if query.is_empty() && mcp_mode == "coderefs" {
            match self.cursor {
                Some(cursor) => format!("0x{cursor:x}"),
                None => {
                    self.push("error: coderefs needs an address (use goto first)");
                    return;
                }
            }
        } else {
            query.to_string()
        };
        self.call_and_push(
            "search",
            json!({ "mode": mcp_mode, "query": query_value }),
        );
    }

    fn hex_command(&mut self, parts: &[&str]) {
        let addr = parts
            .first()
            .and_then(|s| parse_hex_u64(s))
            .or(self.cursor);
        let Some(addr) = addr else {
            self.push("error: hex needs an address (use goto first)");
            return;
        };
        let size = parts
            .get(1)
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(256)
            .min(4096);
        self.call_and_push(
            "memory_read",
            json!({ "address": format!("0x{addr:x}"), "size": size }),
        );
    }

    fn write_command(&mut self, rest: &str) {
        let Some(cursor) = self.cursor else {
            self.push("error: write needs a cursor address (use goto first)");
            return;
        };
        let data = rest.split_whitespace().collect::<Vec<_>>().join(" ");
        self.call_and_push(
            "memory_write",
            json!({ "address": format!("0x{cursor:x}"), "data": data }),
        );
    }

    fn patch_command(&mut self, parts: &[&str]) {
        let action = parts.first().copied().unwrap_or("list");
        match action {
            "list" => self.call_and_push("debug_patch", json!({ "action": "list" })),
            "import" | "export" => {
                let path = parts.get(1..).map(|s| s.join(" ")).unwrap_or_default();
                let key = if action == "import" { "path" } else { "out_path" };
                let mut payload = json!({ "action": action });
                payload[key] = json!(path);
                self.call_and_push("debug_patch", payload);
            }
            "revert" | "redo" => {
                let mut payload = json!({ "action": action });
                if let Some(index) = parts.get(1).and_then(|s| s.parse::<u64>().ok()) {
                    payload["index"] = json!(index);
                }
                self.call_and_push("debug_patch", payload);
            }
            "redo-all" | "redo_all" => {
                self.call_and_push("debug_patch", json!({ "action": "redo" }))
            }
            other => self.push(format!("error: unknown patch action: {other}")),
        }
    }

    fn annotation_command(&mut self, head: &str, parts: &[&str]) {
        let kind = if head.starts_with("label") { "label" } else { "comment" };
        let Some(target) = parts.first() else {
            self.call_and_push("debug_annotation", json!({ "action": "list" }));
            return;
        };
        let addr = if target.eq_ignore_ascii_case("cursor") {
            self.cursor
        } else {
            parse_hex_u64(target)
        };
        let Some(addr) = addr else {
            self.push(format!("error: usage: {kind} [<addr> [<text>]]"));
            return;
        };
        let text = parts.get(1..).map(|s| s.join(" ")).unwrap_or_default();
        let action = if text.is_empty() {
            format!("remove_{kind}")
        } else {
            format!("set_{kind}")
        };
        let mut payload = json!({ "action": action, "address": format!("0x{addr:x}") });
        if !text.is_empty() {
            payload["text"] = json!(text);
        }
        self.call_and_push("debug_annotation", payload);
    }

    fn add_bp_command(&mut self, parts: &[&str], kind: &str) {
        let Some(addr) = parts.first() else {
            self.push(format!("error: usage: {} <address>", kind));
            return;
        };
        let mut payload = json!({ "address": addr, "kind": kind });
        match kind {
            "hardware" => {
                if let Some(slot) = parts.get(1).and_then(|s| s.parse::<u64>().ok()) {
                    payload["slot"] = json!(slot);
                }
                if let Some(size) = parts.get(2).and_then(|s| s.parse::<u64>().ok()) {
                    payload["size"] = json!(size);
                }
            }
            "memory" => {
                if let Some(size) = parts.get(1).and_then(|s| s.parse::<u64>().ok()) {
                    payload["size"] = json!(size);
                }
            }
            _ => {}
        }
        self.call_and_push("debug_bp_add", payload);
    }

    fn bp_target_tool(
        &mut self,
        tool: &str,
        parts: &[&str],
        enabled: Option<bool>,
        condition: Option<&str>,
    ) {
        let Some(target) = parts.first() else {
            self.push("error: missing breakpoint address or id");
            return;
        };
        let mut payload = json!({});
        if let Ok(id) = target.parse::<u64>() {
            payload["id"] = json!(id);
        } else {
            payload["address"] = json!(target);
        }
        if let Some(enabled) = enabled {
            payload["enabled"] = json!(enabled);
        }
        if let Some(cond) = condition {
            payload["condition"] = json!(cond);
        }
        self.call_and_push(tool, payload);
    }

    fn bp_condition_command(&mut self, parts: &[&str]) {
        let condition = parts.get(1..).map(|s| s.join(" ")).unwrap_or_default();
        self.bp_target_tool("debug_bp_toggle", parts, None, Some(&condition));
    }

    fn bp_skip_command(&mut self, parts: &[&str]) {
        let count = parts.get(1).and_then(|s| s.parse::<u64>().ok());
        let Some(target) = parts.first() else {
            self.push("error: usage: bpskip <id|addr> <count>");
            return;
        };
        let Some(count) = count else {
            self.push("error: usage: bpskip <id|addr> <count>");
            return;
        };
        let mut payload = json!({ "skip": count });
        if let Ok(id) = target.parse::<u64>() {
            payload["id"] = json!(id);
        } else {
            payload["address"] = json!(target);
        }
        self.call_and_push("debug_bp_toggle", payload);
    }

    fn control(&mut self, action: &str) {
        self.call_and_push("debug_control", json!({ "action": action }));
    }

    fn set_rip(&mut self, parts: &[&str]) {
        let addr = parts.first().and_then(|s| parse_hex_u64(s)).or(self.cursor);
        let Some(addr) = addr else {
            self.push("error: setrip needs an address");
            return;
        };
        self.call_and_push(
            "debug_control",
            json!({ "action": "set_rip", "address": format!("0x{addr:x}") }),
        );
    }

    fn run_to_cursor(&mut self, parts: &[&str]) {
        let addr = parts
            .first()
            .and_then(|s| parse_hex_u64(s))
            .or(self.cursor);
        let Some(addr) = addr else {
            self.push("error: runtocursor needs an address");
            return;
        };
        self.call_and_push(
            "debug_control",
            json!({ "action": "run_to_cursor", "address": format!("0x{addr:x}") }),
        );
    }

    fn view(&mut self, view: &str) {
        self.call_and_push("debug_state", json!({ "view": view }));
    }

    fn registers_command(&mut self, parts: &[&str]) {
        let mut args = json!({ "view": "registers" });
        if let Some(frame) = parts.first().and_then(|s| s.parse::<u64>().ok()) {
            args["frame"] = json!(frame);
        }
        self.call_and_push("debug_state", args);
    }

    fn bookmark_command(&mut self, parts: &[&str]) {
        let first = parts.first().copied().unwrap_or("list");
        let mut args = json!({});
        match first.to_ascii_lowercase().as_str() {
            "list" => args["action"] = json!("list"),
            "clear" => args["action"] = json!("clear"),
            "remove" | "delete" => {
                args["action"] = json!("remove");
                if let Some(addr) = parts.get(1) {
                    args["address"] = json!(addr);
                }
            }
            "set" | "add" => {
                args["action"] = json!("set");
                if let Some(addr) = parts.get(1) {
                    args["address"] = json!(addr);
                }
                let (color, text_start) = bookmark_color_split(parts.get(2).copied());
                if let Some(color) = color {
                    args["color"] = json!(color);
                }
                args["text"] = json!(parts.get(text_start..).map(|p| p.join(" ")).unwrap_or_default());
            }
            address => {
                args["action"] = json!("set");
                args["address"] = json!(address);
                let (color, text_start) = bookmark_color_split(parts.get(1).copied());
                if let Some(color) = color {
                    args["color"] = json!(color);
                }
                args["text"] = json!(parts.get(text_start..).map(|p| p.join(" ")).unwrap_or_default());
            }
        }
        self.call_and_push("debug_bookmark", args);
    }

    fn shortcut_command(&mut self, parts: &[&str]) {
        let mut args = json!({ "action": "get" });
        match parts.first().copied().unwrap_or("list").to_ascii_lowercase().as_str() {
            "list" | "get" => {}
            "reset" => args["action"] = json!("reset"),
            "set" => {
                args["action"] = json!("set");
                if let Some(id) = parts.get(1) {
                    args["shortcut"] = json!(id);
                }
                args["keys"] = json!(parts.get(2..).map(|p| p.join(" ")).unwrap_or_default());
            }
            other => {
                args["action"] = json!("set");
                args["shortcut"] = json!(other);
                args["keys"] = json!(parts.get(1..).map(|p| p.join(" ")).unwrap_or_default());
            }
        }
        self.call_and_push("debug_shortcuts", args);
    }

    fn eval_command(&mut self, rest: &str) {
        let trimmed = rest.trim();
        if let Some(value) = trimmed.strip_prefix("dbg.trace=") {
            let action = if value.eq_ignore_ascii_case("true") { "enable" } else { "disable" };
            self.call_and_push("debug_trace", json!({ "action": action }));
        } else if let Some(value) = trimmed.strip_prefix("dbg.cov=") {
            let action = if value.eq_ignore_ascii_case("true") { "start" } else { "stop" };
            self.call_and_push("debug_coverage", json!({ "action": action }));
        } else {
            self.call_and_push("debug_eval", json!({ "expr": trimmed }));
        }
    }

    fn watch_command(&mut self, parts: &[&str]) {
        let action = parts.first().copied().unwrap_or("list");
        match action {
            "add" => {
                let expr = parts.get(1..).map(|s| s.join(" ")).unwrap_or_default();
                self.call_and_push("debug_watch", json!({ "action": "add", "expr": expr }));
            }
            "remove" => {
                let index = parts.get(1).and_then(|s| s.parse::<u64>().ok());
                self.call_and_push(
                    "debug_watch",
                    json!({ "action": "remove", "index": index }),
                );
            }
            "clear" => self.call_and_push("debug_watch", json!({ "action": "clear" })),
            _ => self.call_and_push("debug_watch", json!({ "action": "list" })),
        }
    }

    fn snapshot_command(&mut self, parts: &[&str]) {
        let action = parts.first().copied().unwrap_or("list");
        let mut args = json!({ "action": action });
        match action {
            "save" => {
                if let Some(name) = parts.get(1) {
                    args["name"] = json!(name);
                }
                if let Some(addr) = parts.get(2) {
                    args["address"] = json!(addr);
                }
                if let Some(size) = parts.get(3).and_then(|s| s.parse::<u64>().ok()) {
                    args["size"] = json!(size);
                }
            }
            "diff" | "remove" => {
                if let Some(name) = parts.get(1) {
                    args["name"] = json!(name);
                }
            }
            _ => {}
        }
        self.call_and_push("debug_snapshot", args);
    }

    fn bindiff_command(&mut self, parts: &[&str]) {
        let (Some(path_a), Some(path_b)) = (parts.first(), parts.get(1)) else {
            self.push("error: usage: bindiff <old_pe> <new_pe>");
            return;
        };
        self.call_and_push(
            "pe_bindiff",
            json!({ "path_a": path_a, "path_b": path_b }),
        );
    }

    fn notify_command(&mut self, parts: &[&str]) {
        match parts.first().copied() {
            Some("clear") => self.call_and_push("debug_notify", json!({ "action": "clear" })),
            Some("list") => self.call_and_push("debug_notify", json!({ "action": "list" })),
            Some("push") => {
                let level = parts.get(1).copied().unwrap_or("info");
                let message = parts.get(2..).map(|p| p.join(" ")).unwrap_or_default();
                self.call_and_push(
                    "debug_notify",
                    json!({ "action": "push", "level": level, "message": message }),
                );
            }
            _ => {
                let message = parts.join(" ");
                self.call_and_push(
                    "debug_notify",
                    json!({ "action": "push", "level": "info", "message": message }),
                );
            }
        }
    }

    fn font_command(&mut self, parts: &[&str]) {
        if parts.is_empty() {
            self.call_and_push("debug_fonts", json!({ "action": "get" }));
            return;
        }
        let Some(ui_size) = parts.first().and_then(|s| s.parse::<f64>().ok()) else {
            self.push("error: usage: font [ui_size mono_size [ui_family mono_family]]");
            return;
        };
        let mut args = json!({ "action": "set", "ui_size": ui_size });
        if let Some(mono_size) = parts.get(1).and_then(|s| s.parse::<f64>().ok()) {
            args["mono_size"] = json!(mono_size);
        }
        if let Some(family) = parts.get(2) {
            args["ui_family"] = json!(family);
        }
        if let Some(family) = parts.get(3) {
            args["mono_family"] = json!(family);
        }
        self.call_and_push("debug_fonts", args);
    }

    fn events_command(&mut self, parts: &[&str]) {
        if parts.first().copied() == Some("clear") {
            self.call_and_push("debug_events", json!({ "action": "clear" }));
            return;
        }
        let mut args = json!({ "action": "list" });
        if let Some(kind) = parts.first() {
            args["kind"] = json!(kind);
        }
        if parts.len() > 1 {
            args["query"] = json!(parts[1..].join(" "));
        }
        self.call_and_push("debug_events", args);
    }

    fn session_action_command(&mut self, tool: &str, parts: &[&str]) {
        let action = parts.first().copied().unwrap_or("list");
        self.call_and_push(tool, json!({ "action": action }));
    }
}

fn bookmark_color_split(next: Option<&str>) -> (Option<&str>, usize) {
    match next {
        Some(token) if rdbg_core::normalize_bookmark_color(token).is_some() => (Some(token), 2),
        Some(_) => (None, 1),
        None => (None, 1),
    }
}

fn resolve_in_dir(dir: &str, name: &str) -> Option<PathBuf> {
    let flat = Path::new(name)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(name)
        .trim_end_matches(".rdbg");
    let entries = fs::read_dir(dir).ok()?;
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("rdbg"))
        .collect();
    paths.sort();
    paths.into_iter().find(|path| {
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        if stem == flat {
            return true;
        }
        fs::read_to_string(path)
            .ok()
            .map(|source| {
                parse_rdbg(path.clone(), source)
                    .name
                    .eq_ignore_ascii_case(flat)
            })
            .unwrap_or(false)
    })
}

fn split_head(line: &str) -> (&str, &str) {
    let trimmed = line.trim();
    match trimmed.find(char::is_whitespace) {
        Some(idx) => (&trimmed[..idx], trimmed[idx..].trim()),
        None => (trimmed, ""),
    }
}

fn trim_quotes(value: &str) -> &str {
    let trimmed = value.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    }
}

pub(crate) fn split_quoted_arg(rest: &str) -> (String, String) {
    let trimmed = rest.trim();
    if trimmed.starts_with('"') {
        if let Some(end) = trimmed[1..].find('"') {
            let first = trimmed[1..1 + end].to_string();
            let tail = trimmed[2 + end..].trim().to_string();
            return (first, tail);
        }
    }
    let (first, tail) = split_head(trimmed);
    (first.to_string(), tail.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_script(name: &str, source: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rdbg_script_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join(name);
        fs::write(&path, source).expect("write script");
        path
    }

    #[test]
    fn select_body_picks_default_and_named_action() {
        let script = parse_rdbg(
            PathBuf::from("demo.rdbg"),
            String::from("@name Demo\n@action First\nlog one\n@action Second\nlog two\n@script\nlog default\n"),
        );
        assert_eq!(select_script_body(&script, "").unwrap(), "log default");
        assert_eq!(select_script_body(&script, "Second").unwrap(), "log two");
        assert!(select_script_body(&script, "missing").is_err());
    }

    #[test]
    fn runner_executes_static_commands_and_logs() {
        let path = temp_script(
            "static.rdbg",
            "@name Static\n@action Info\nlog hello\nopen \"C:/Windows/System32/notepad.exe\"\ninfo\n",
        );
        let script = load_script(&path).unwrap();
        let body = select_script_body(&script, "Info").unwrap();
        let mut state = McpEngineState::default();
        let mut runner = HeadlessRunner::new(&mut state);
        runner.run_script(&body, 0);
        let out = runner.into_output();
        assert_eq!(out[0], "hello");
        assert!(out[1].contains("Loaded PE"), "{:?}", out);
        assert!(out[2].contains("image_base"), "{:?}", out);
    }

    #[test]
    fn runner_handles_goto_and_ignored_gui_commands() {
        let mut state = McpEngineState::default();
        let mut runner = HeadlessRunner::new(&mut state);
        runner.run_script("tab hex\nbottom console\ngoto 0x401000\nlog done\n", 0);
        let out = runner.into_output();
        assert_eq!(runner_cursor_line(&out, "cursor -> 0x401000"), true);
        assert!(out.iter().any(|l| l.contains("[headless] ignored: tab hex")));
        assert_eq!(out.last().map(String::as_str), Some("done"));
    }

    fn runner_cursor_line(out: &[String], expected: &str) -> bool {
        out.iter().any(|line| line == expected)
    }

    #[test]
    fn runner_unknown_command_reports_error() {
        let mut state = McpEngineState::default();
        let mut runner = HeadlessRunner::new(&mut state);
        runner.run_script("nope\n", 0);
        let out = runner.into_output();
        assert!(out[0].contains("unsupported script command"));
    }

    #[test]
    fn split_quoted_arg_reads_quoted_path_with_tail() {
        let (first, tail) = split_quoted_arg("\"C:/Program Files/app.exe\" -x 1");
        assert_eq!(first, "C:/Program Files/app.exe");
        assert_eq!(tail, "-x 1");
    }

    #[test]
    fn cli_script_list_runs_on_example_files_if_present() {
        let dir = std::env::temp_dir().join(format!("rdbg_script_list_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("list.rdbg");
        fs::write(&path, "@name Listed\n@version 3.0\n@action Go\nlog go\n@script\nlog hi\n")
            .expect("write");
        let script = load_script(&path).unwrap();
        assert_eq!(script.name, "Listed");
        assert_eq!(script.version, "3.0");
        assert_eq!(script.actions.len(), 1);
    }
}
