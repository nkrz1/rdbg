use super::*;

pub(crate) fn render_emulate_tab(ui: &mut egui::Ui, state: &mut GuiState) {
    ui.heading("Execution Emulation");
    ui.label(
        egui::RichText::new(
            "Emulate an x64 code region with the local overlay. Writes stay local. Imports and Windows APIs are not emulated.",
        )
        .weak()
        .small(),
    );
    ui.separator();

    let mut run = false;
    let mut step = false;
    let mut reset = false;
    egui::Grid::new("emulate_form")
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.label("Start (hex, empty = RIP / entry)");
            ui.add(
                egui::TextEdit::singleline(&mut state.emu_start)
                    .desired_width(180.0)
                    .font(egui::TextStyle::Monospace),
            );
            ui.end_row();
            ui.label("Stop address (hex, empty = none)");
            ui.add(
                egui::TextEdit::singleline(&mut state.emu_stop)
                    .desired_width(180.0)
                    .font(egui::TextStyle::Monospace),
            );
            ui.end_row();
            ui.label("Max instructions");
            ui.add(
                egui::TextEdit::singleline(&mut state.emu_max)
                    .desired_width(180.0)
                    .font(egui::TextStyle::Monospace),
            );
            ui.end_row();
            ui.label("Trace limit");
            ui.add(
                egui::TextEdit::singleline(&mut state.emu_trace_limit)
                    .desired_width(180.0)
                    .font(egui::TextStyle::Monospace),
            );
            ui.end_row();
            ui.label("Trace instructions");
            ui.checkbox(&mut state.emu_trace, "");
            ui.end_row();
        });
    ui.horizontal(|ui| {
        if ui.button("Emulate").clicked() {
            run = true;
        }
        if ui.button("Step").clicked() {
            step = true;
        }
        if ui.button("Reset").clicked() {
            reset = true;
        }
        if ui.button("Clear result").clicked() {
            let mcp = mcp_arc(state);
            let mut guard = lock_mcp(&mcp);
            guard.emulation = None;
            guard.emulation_error = None;
            state.emu_message.clear();
        }
    });
    ui.label(
        egui::RichText::new("Step executes one instruction and keeps registers, overlay and trace between steps. Reset starts a fresh step session.")
            .weak()
            .small(),
    );

    if reset {
        state.emu_reg_edit = None;
        let (is_error, text) = execute_emulate_call(state, serde_json::json!({ "action": "reset" }));
        if is_error {
            push_error_log(state, format!("emulate reset failed: {text}"));
        }
    }

    if run || step {
        let active = {
            let mcp = mcp_arc(state);
            let guard = lock_mcp(&mcp);
            guard.emulation_state.is_some()
        };
        let continuing_step = step && active;
        let mut args = serde_json::Map::new();
        args.insert(
            "action".into(),
            serde_json::json!(if step { "step" } else { "run" }),
        );
        if !continuing_step {
            let start = state.emu_start.trim();
            if !start.is_empty() {
                args.insert("start".into(), serde_json::json!(start));
            }
            let stop = state.emu_stop.trim();
            if !stop.is_empty() {
                args.insert("stop".into(), serde_json::json!(stop));
            }
            let max = state.emu_max.trim();
            if let Ok(value) = max.parse::<u64>() {
                args.insert("max_instructions".into(), serde_json::json!(value));
            }
        }
        let trace_limit = state.emu_trace_limit.trim();
        if let Ok(value) = trace_limit.parse::<u64>() {
            args.insert("trace_limit".into(), serde_json::json!(value));
        }
        args.insert("trace".into(), serde_json::json!(state.emu_trace));
        execute_emulate_call(state, serde_json::Value::Object(args));
    }

    if !state.emu_message.is_empty() {
        let color = if state.emu_message.starts_with("emulate start=") {
            theme::green()
        } else {
            theme::orange()
        };
        let first = state.emu_message.lines().next().unwrap_or("").to_string();
        ui.label(egui::RichText::new(first).monospace().color(color));
    }
    ui.separator();

    let (result, failure) = {
        let mcp = mcp_arc(state);
        let guard = lock_mcp(&mcp);
        (guard.emulation.clone(), guard.emulation_error.clone())
    };
    let Some(result) = result else {
        ui.label(egui::RichText::new("No emulation result yet.").weak());
        return;
    };
    if let Some(message) = &failure {
        ui.label(
            egui::RichText::new(message)
                .monospace()
                .strong()
                .color(theme::red()),
        );
    }

    let mut nav: Option<Address> = None;
    ui.horizontal_wrapped(|ui| {
        ui.label(
            egui::RichText::new(format!("stop={} ", result.stop_reason.label()))
                .monospace()
                .strong()
                .color(theme::orange()),
        );
        ui.label(
            egui::RichText::new(format!(
                "executed={}  start=0x{:x}  stop={}  rip=0x{:x}",
                result.executed,
                result.start,
                if result.stop == 0 {
                    String::from("-")
                } else {
                    format!("0x{:x}", result.stop)
                },
                result.cpu.rip
            ))
            .monospace(),
        );
    });
    if let Some(addr) = result.fault_address {
        ui.label(
            egui::RichText::new(format!(
                "Memory fault at 0x{addr:x} during {}",
                if result.fault_is_write { "write" } else { "read" }
            ))
            .monospace()
            .color(theme::red()),
        );
    }

    egui::ScrollArea::both()
        .id_salt("emulate_result")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            egui::CollapsingHeader::new("Registers")
                .default_open(true)
                .show(ui, |ui| {
                let mut register_rows: Vec<(&str, u64)> = Vec::with_capacity(20);
                register_rows.push(("rip", result.cpu.rip));
                for (index, name) in rdbg_emu::REGISTER_NAMES.iter().enumerate() {
                    register_rows.push((name, result.cpu.gpr[index]));
                }
                register_rows.push(("rflags", result.cpu.rflags));
                register_rows.push(("fs_base", result.cpu.fs_base));
                register_rows.push(("gs_base", result.cpu.gs_base));
                let mut register_commit: Option<(String, u64)> = None;
                ui.label(
                    egui::RichText::new("Double-click a register value to edit it, then press Enter.")
                        .weak()
                        .small(),
                );
                egui::Grid::new("emulate_regs")
                    .striped(true)
                    .spacing([12.0, 2.0])
                    .show(ui, |ui| {
                        for (name, value) in register_rows {
                            ui.label(
                                egui::RichText::new(format!("{name:<8}"))
                                    .monospace()
                                    .strong(),
                            );
                            let is_editing = state
                                .emu_reg_edit
                                .as_ref()
                                .map(|(edited, _)| edited == name)
                                .unwrap_or(false);
                            if is_editing {
                                let mut cancel = false;
                                let mut commit: Option<u64> = None;
                                if let Some((_, buffer)) = state.emu_reg_edit.as_mut() {
                                    let resp = ui.add(
                                        egui::TextEdit::singleline(buffer)
                                            .desired_width(170.0)
                                            .font(egui::TextStyle::Monospace),
                                    );
                                    if resp.lost_focus()
                                        && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                    {
                                        if let Some(parsed) = parse_hex(buffer) {
                                            commit = Some(parsed);
                                        } else {
                                            cancel = true;
                                        }
                                    } else if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                                        cancel = true;
                                    }
                                }
                                if let Some(parsed) = commit {
                                    register_commit = Some((name.to_string(), parsed));
                                    state.emu_reg_edit = None;
                                } else if cancel {
                                    state.emu_reg_edit = None;
                                }
                            } else {
                                let resp = ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(format!("0x{value:016x}"))
                                            .monospace()
                                            .color(theme::cyan()),
                                    )
                                    .sense(egui::Sense::click()),
                                );
                                if resp.double_clicked() {
                                    state.emu_reg_edit =
                                        Some((name.to_string(), format!("0x{value:x}")));
                                } else if resp.clicked() {
                                    nav = Some(value);
                                }
                                resp.context_menu(|ui| {
                                    if ui.button("Edit value").clicked() {
                                        state.emu_reg_edit =
                                            Some((name.to_string(), format!("0x{value:x}")));
                                        ui.close_menu();
                                    }
                                });
                            }
                            ui.end_row();
                        }
                    });
                if let Some((name, value)) = register_commit {
                    let mut registers = serde_json::Map::new();
                    registers.insert(name, serde_json::json!(format!("0x{value:x}")));
                    execute_emulate_call(
                        state,
                        serde_json::json!({ "action": "set", "registers": registers }),
                    );
                }
            });

            egui::CollapsingHeader::new(format!("Memory writes ({})", result.writes.len()))
                .default_open(true)
                .show(ui, |ui| {
                    if result.writes.is_empty() {
                        ui.label(egui::RichText::new("(none)").weak());
                    }
                    for write in &result.writes {
                        let hex: String = write
                            .bytes
                            .iter()
                            .map(|b| format!("{b:02x} "))
                            .collect();
                        if ui
                            .link(
                                egui::RichText::new(format!(
                                    "0x{:016x}  {} ({} bytes, after step {})",
                                    write.address,
                                    hex.trim_end(),
                                    write.bytes.len(),
                                    write.after_step
                                ))
                                .monospace()
                                .color(theme::cyan()),
                            )
                            .clicked()
                        {
                            nav = Some(write.address);
                        }
                    }
                });

            egui::CollapsingHeader::new(format!("Instruction trace ({})", result.trace.len()))
                .default_open(true)
                .show(ui, |ui| {
                    if result.trace.is_empty() {
                        ui.label(egui::RichText::new("(empty)").weak());
                    }
                    for (index, step) in result.trace.iter().enumerate() {
                        let text = rdbg_disasm::disassemble_slice(
                            rdbg_core::Arch::X64,
                            step.rip,
                            &step.bytes,
                            1,
                        )
                        .into_iter()
                        .next()
                        .map(|insn| insn.text)
                        .unwrap_or_default();
                        let hex: String = step
                            .bytes
                            .iter()
                            .map(|b| format!("{b:02x} "))
                            .collect();
                        let line = format!(
                            "#{index:<5} 0x{:016x}  {:<28} {text}",
                            step.rip,
                            hex.trim_end()
                        );
                        if ui
                            .link(egui::RichText::new(line).monospace().color(theme::text()))
                            .clicked()
                        {
                            nav = Some(step.rip);
                        }
                    }
                });
        });

    if let Some(addr) = nav {
        state.cursor_addr = addr;
        state.cursor_input = format!("0x{addr:x}");
        state.hex_addr_input = format!("0x{addr:x}");
        state.scroll_to_cursor = true;
    }
}

pub(crate) fn execute_emulate_call(state: &mut GuiState, args: serde_json::Value) -> (bool, String) {
    let outcome = {
        let mcp = mcp_arc(state);
        let mut guard = lock_mcp(&mcp);
        rdbg_mcp::call_tool_local(&mut guard, "debug_emulate", &args)
    };
    let is_error = outcome["isError"].as_bool().unwrap_or(false);
    let text = outcome["content"][0]["text"].as_str().unwrap_or("").to_string();
    state.emu_message = text.clone();
    for line in text.lines().take(40) {
        push_log(
            state,
            if is_error {
                format!("emulate failed: {line}")
            } else {
                line.to_string()
            },
        );
    }
    if let Some(error) = emulation_error_text(&text, is_error) {
        push_error_log(state, error);
    }
    (is_error, text)
}
