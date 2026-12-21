use super::*;

pub(crate) fn open_calculator_dialog(state: &mut GuiState) {
    state.calc_open = true;
    state.calc_focus = true;
}

pub(crate) fn render_calculator_dialog(ctx: &egui::Context, state: &mut GuiState) {
    if !state.calc_open {
        return;
    }
    let mut open = true;
    let mut escape = false;
    let mut input = state.calc_input.clone();
    egui::Window::new("Calculator")
        .collapsible(false)
        .resizable(false)
        .open(&mut open)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            let resp = ui.add(
                egui::TextEdit::singleline(&mut input)
                    .desired_width(380.0)
                    .font(egui::TextStyle::Monospace)
                    .hint_text("0x10+4, 255, (0xFF & 0x0F) << 2"),
            );
            if state.calc_focus {
                resp.request_focus();
                state.calc_focus = false;
            }
            if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                escape = true;
            }
            ui.separator();
            match rdbg_core::format_calculator(input.trim()) {
                Ok(lines) => {
                    for line in lines {
                        ui.horizontal(|ui| {
                            ui.label(egui::RichText::new(&line).monospace());
                            if ui.small_button("Copy").clicked() {
                                let value = line
                                    .split_whitespace()
                                    .last()
                                    .unwrap_or("")
                                    .to_string();
                                ui.ctx().copy_text(value);
                            }
                        });
                    }
                }
                Err(e) => {
                    ui.label(egui::RichText::new(e.to_string()).color(theme::red()));
                }
            }
            ui.label(
                egui::RichText::new("Example: (0x140001000 - 0x140000000) * 2 | Ctrl+Shift+C")
                    .weak()
                    .small(),
            );
        });
    state.calc_input = input;
    if escape {
        open = false;
    }
    if !open {
        state.calc_open = false;
        state.calc_focus = false;
    }
}
