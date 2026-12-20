use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PaletteAction {
    Center(CenterTab),
    Bottom(BottomTab),
    OpenSettings,
    Goto,
    Assemble,
    Comment,
    Label,
}

const SHORTCUTS: &[(&str, &str)] = &[
    ("F1", "Shortcut help"),
    ("F2", "Toggle software breakpoint at cursor"),
    ("F3", "Go to next breakpoint"),
    ("F4", "Run to cursor"),
    ("F5", "Decompile at cursor"),
    ("F7", "Step into"),
    ("F8", "Step over"),
    ("F9", "Continue"),
    ("Ctrl+F9", "Until return"),
    ("Space", "Assemble at cursor"),
    (";", "Add / edit comment"),
    (":", "Set / edit label"),
    ("Ctrl+Z / Ctrl+Y", "Revert / redo the last live patch"),
    ("Double-click", "Edit instruction (Disassembly/CPU) or bytes (Hex)"),
    ("Right-click", "Copy, assemble, label, comment, breakpoints, Set RIP here"),
    ("Ctrl+G", "Go to address / expression"),
    ("Ctrl+P / Ctrl+K", "Command palette"),
    ("Ctrl+Shift+P", "Command palette"),
    ("X", "Xrefs to cursor"),
    ("G", "Open Control Flow graph"),
    ("H", "Follow in Hex"),
    ("M", "Open Maps panel"),
    ("B", "Open Breakpoints panel"),
    ("C", "Open CPU view"),
    ("D", "Open Disassembly view"),
];

pub(crate) fn render_shortcuts_dialog(ctx: &egui::Context, state: &mut GuiState) {
    if !state.shortcuts_open {
        return;
    }
    let mut close = false;
    egui::Window::new("Keyboard shortcuts (F1)")
        .collapsible(false)
        .resizable(false)
        .fixed_size(egui::vec2(440.0, 0.0))
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("shortcuts_scroll")
                .max_height(420.0)
                .show(ui, |ui| {
                    egui::Grid::new("shortcuts_grid")
                        .num_columns(2)
                        .spacing([18.0, 6.0])
                        .show(ui, |ui| {
                            for (key, action) in SHORTCUTS {
                                ui.label(
                                    egui::RichText::new(*key)
                                        .monospace()
                                        .strong()
                                        .color(theme::orange()),
                                );
                                ui.label(*action);
                                ui.end_row();
                            }
                        });
                });
            ui.separator();
            if ui.button("Close").clicked() {
                close = true;
            }
            if ui.input(|i| i.key_pressed(egui::Key::F1) || i.key_pressed(egui::Key::Escape)) {
                close = true;
            }
        });
    if close {
        state.shortcuts_open = false;
    }
}

const ALL_CENTER_TABS: [CenterTab; 20] = [
    CenterTab::Disassembly,
    CenterTab::Cpu,
    CenterTab::Functions,
    CenterTab::Decompiler,
    CenterTab::Cfg,
    CenterTab::CallGraph,
    CenterTab::References,
    CenterTab::Seh,
    CenterTab::Symbols,
    CenterTab::Script,
    CenterTab::Plugins,
    CenterTab::Searchers,
    CenterTab::Hex,
    CenterTab::Imports,
    CenterTab::Exports,
    CenterTab::Sections,
    CenterTab::FileInfo,
    CenterTab::Iocs,
    CenterTab::BinDiff,
    CenterTab::Security,
];

const ALL_BOTTOM_TABS: [BottomTab; 13] = [
    BottomTab::Breakpoints,
    BottomTab::Patches,
    BottomTab::Watch,
    BottomTab::ApiCalls,
    BottomTab::Coverage,
    BottomTab::Trace,
    BottomTab::Maps,
    BottomTab::Modules,
    BottomTab::Symbols,
    BottomTab::Threads,
    BottomTab::History,
    BottomTab::Mcp,
    BottomTab::Console,
];

fn palette_items(state: &GuiState) -> Vec<(String, PaletteAction)> {
    let mut items = Vec::new();
    for tab in ALL_CENTER_TABS {
        if tab.visible_in(state.mode) {
            items.push((
                format!("Open tab: {}", favorites::center_tab_label(tab)),
                PaletteAction::Center(tab),
            ));
        }
    }
    for tab in ALL_BOTTOM_TABS {
        if tab.visible_in(state.mode) {
            items.push((
                format!("Open panel: {}", favorites::bottom_tab_label(tab)),
                PaletteAction::Bottom(tab),
            ));
        }
    }
    items.push((String::from("Go to address..."), PaletteAction::Goto));
    items.push((
        String::from("Assemble instruction at cursor..."),
        PaletteAction::Assemble,
    ));
    items.push((
        String::from("Add / edit comment at cursor..."),
        PaletteAction::Comment,
    ));
    items.push((
        String::from("Set / edit label at cursor..."),
        PaletteAction::Label,
    ));
    items.push((String::from("Open Preferences"), PaletteAction::OpenSettings));
    items
}

fn filter_items(items: &[(String, PaletteAction)], query: &str) -> Vec<(String, PaletteAction)> {
    let query = query.trim().to_lowercase();
    if query.is_empty() {
        return items.to_vec();
    }
    let tokens: Vec<&str> = query.split_whitespace().collect();
    items
        .iter()
        .filter(|(label, _)| {
            let lower = label.to_lowercase();
            tokens.iter().all(|token| lower.contains(token))
        })
        .cloned()
        .collect()
}

fn apply_palette_action(state: &mut GuiState, action: PaletteAction) {
    match action {
        PaletteAction::Center(tab) => {
            state.center_tab = tab;
            state.main_open = true;
        }
        PaletteAction::Bottom(tab) => state.bottom_tab = tab,
        PaletteAction::OpenSettings => settings::open_settings(state),
        PaletteAction::Goto => open_goto_dialog(state),
        PaletteAction::Assemble => open_assemble_dialog(state),
        PaletteAction::Comment => open_comment_editor_at_cursor(state),
        PaletteAction::Label => open_label_editor_at_cursor(state),
    }
}

pub(crate) fn render_palette(ctx: &egui::Context, state: &mut GuiState) {
    if !state.palette_open {
        return;
    }
    let items = palette_items(state);
    let mut query = state.palette_query.clone();
    let mut execute: Option<PaletteAction> = None;
    let mut close = false;
    egui::Window::new("Command Palette")
        .title_bar(false)
        .collapsible(false)
        .resizable(false)
        .fixed_size(egui::vec2(520.0, 0.0))
        .anchor(egui::Align2::CENTER_TOP, [0.0, 90.0])
        .show(ctx, |ui| {
            let resp = ui.add(
                egui::TextEdit::singleline(&mut query)
                    .desired_width(500.0)
                    .hint_text("Type a command (Ctrl+Shift+P)..."),
            );
            if state.palette_focus {
                resp.request_focus();
                state.palette_focus = false;
            }
            let filtered = filter_items(&items, &query);
            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                if let Some((_, action)) = filtered.first() {
                    execute = Some(*action);
                }
            }
            if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                close = true;
            }
            ui.separator();
            egui::ScrollArea::vertical()
                .id_salt("palette_list")
                .max_height(320.0)
                .show(ui, |ui| {
                    if filtered.is_empty() {
                        ui.label(egui::RichText::new("No matching command").weak());
                    }
                    for (index, (label, action)) in filtered.iter().enumerate() {
                        let text = if index == 0 {
                            format!("▶ {label}")
                        } else {
                            label.clone()
                        };
                        if ui
                            .selectable_label(index == 0, egui::RichText::new(text).monospace())
                            .clicked()
                        {
                            execute = Some(*action);
                        }
                    }
                });
        });
    state.palette_query = query;
    if let Some(action) = execute {
        apply_palette_action(state, action);
        state.palette_open = false;
        state.palette_query.clear();
    } else if close {
        state.palette_open = false;
        state.palette_query.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_matches_all_tokens_case_insensitively() {
        let items = vec![
            (String::from("Open tab: Disassembly"), PaletteAction::Center(CenterTab::Disassembly)),
            (String::from("Open panel: Console"), PaletteAction::Bottom(BottomTab::Console)),
        ];
        let found = filter_items(&items, "TAB dis");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].1, PaletteAction::Center(CenterTab::Disassembly));
        assert_eq!(filter_items(&items, "").len(), 2);
        assert!(filter_items(&items, "zzz").is_empty());
    }
}
