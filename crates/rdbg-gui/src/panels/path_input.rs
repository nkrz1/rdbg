use super::*;

/// Renders a path field like the main toolbar path bar: click the path button
/// to browse with a file dialog, or click "..." to type the path manually.
/// Returns true when the value was changed through the dialog.
pub(crate) fn render_path_input(
    ui: &mut egui::Ui,
    value: &mut String,
    editing: &mut Option<&'static str>,
    key: &'static str,
    placeholder: &str,
    browse_hint: &str,
    dialog_title: &str,
    filter_label: &str,
    filter_pattern: &str,
    desired_width: f32,
    save: bool,
) -> bool {
    if *editing == Some(key) {
        let edit_resp = ui.add(
            egui::TextEdit::singleline(value)
                .desired_width(desired_width)
                .hint_text(placeholder),
        );
        if edit_resp.lost_focus() || ui.input(|i| i.key_pressed(egui::Key::Escape)) {
            *editing = None;
            return false;
        }
        if !edit_resp.has_focus() {
            edit_resp.request_focus();
        }
        return false;
    }
    let shown = if value.trim().is_empty() {
        placeholder
    } else {
        value.as_str()
    };
    let path_resp = ui
        .add(
            egui::Button::new(egui::RichText::new(shown).monospace())
                .min_size(egui::vec2(desired_width, 0.0)),
        )
        .on_hover_text(browse_hint);
    let mut changed = false;
    if path_resp.clicked() {
        let picked = if save {
            rdbg_win32::save_file_dialog(dialog_title, filter_label, filter_pattern)
        } else {
            rdbg_win32::open_file_dialog(dialog_title, filter_label, filter_pattern)
        };
        if let Some(path) = picked {
            *value = path;
            changed = true;
        }
    }
    if ui.small_button("...").on_hover_text("Type a path").clicked() {
        *editing = Some(key);
    }
    changed
}
