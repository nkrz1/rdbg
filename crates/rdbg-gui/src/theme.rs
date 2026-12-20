use eframe::egui::{self, Color32, Stroke, Vec2};

pub const TEXT: Color32 = Color32::from_rgb(214, 216, 222);
pub const MUTED: Color32 = Color32::from_rgb(128, 133, 143);
pub const ORANGE: Color32 = Color32::from_rgb(238, 162, 96);
pub const BLUE: Color32 = Color32::from_rgb(106, 169, 255);
pub const GREEN: Color32 = Color32::from_rgb(126, 211, 143);
pub const RED: Color32 = Color32::from_rgb(242, 109, 109);
pub const CYAN: Color32 = Color32::from_rgb(103, 218, 230);
pub const YELLOW: Color32 = Color32::from_rgb(238, 205, 108);
pub const PURPLE: Color32 = Color32::from_rgb(190, 150, 245);
pub const BG: Color32 = Color32::from_rgb(25, 26, 29);
pub const PANEL: Color32 = Color32::from_rgb(32, 33, 37);
pub const HEADER: Color32 = Color32::from_rgb(44, 46, 52);
pub const BORDER: Color32 = Color32::from_rgb(58, 61, 70);
pub const EXTREME_BG: Color32 = Color32::from_rgb(19, 20, 23);
pub const FAINT_BG: Color32 = Color32::from_rgb(38, 40, 45);
pub const WIDGET_BG: Color32 = Color32::from_rgb(41, 43, 49);
pub const WIDGET_HOVER: Color32 = Color32::from_rgb(55, 59, 68);
pub const WIDGET_ACTIVE: Color32 = Color32::from_rgb(70, 75, 86);
pub const SELECTION_BG: Color32 = Color32::from_rgb(86, 58, 36);

pub fn apply(ctx: &egui::Context) {
    let mut v = egui::Visuals::dark();
    v.panel_fill = PANEL;
    v.window_fill = PANEL;
    v.extreme_bg_color = EXTREME_BG;
    v.faint_bg_color = FAINT_BG;
    v.override_text_color = Some(TEXT);
    v.hyperlink_color = BLUE;
    v.warn_fg_color = YELLOW;
    v.error_fg_color = RED;
    v.selection.bg_fill = SELECTION_BG;
    v.selection.stroke = Stroke::new(1.0_f32, ORANGE);
    v.widgets.noninteractive.bg_fill = PANEL;
    v.widgets.noninteractive.weak_bg_fill = PANEL;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT);
    v.widgets.inactive.bg_fill = WIDGET_BG;
    v.widgets.inactive.weak_bg_fill = WIDGET_BG;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT);
    v.widgets.hovered.bg_fill = WIDGET_HOVER;
    v.widgets.hovered.weak_bg_fill = WIDGET_HOVER;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, ORANGE);
    v.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, TEXT);
    v.widgets.active.bg_fill = WIDGET_ACTIVE;
    v.widgets.active.weak_bg_fill = WIDGET_ACTIVE;
    v.widgets.active.bg_stroke = Stroke::new(1.0_f32, ORANGE);
    v.widgets.active.fg_stroke = Stroke::new(1.0_f32, TEXT);
    v.widgets.open.bg_fill = WIDGET_HOVER;
    v.widgets.open.weak_bg_fill = WIDGET_HOVER;
    v.widgets.open.bg_stroke = Stroke::new(1.0_f32, BORDER);
    v.widgets.open.fg_stroke = Stroke::new(1.0_f32, TEXT);
    ctx.style_mut(|style| {
        style.visuals = v;
        style.spacing.item_spacing = Vec2::new(6.0, 4.0);
        style.spacing.button_padding = Vec2::new(8.0, 3.0);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn theme_palette_colors_match_definition() {
        assert_eq!(TEXT, Color32::from_rgb(214, 216, 222));
        assert_eq!(ORANGE, Color32::from_rgb(238, 162, 96));
        assert_eq!(BG, Color32::from_rgb(25, 26, 29));
        assert_eq!(SELECTION_BG, Color32::from_rgb(86, 58, 36));
    }

    #[test]
    fn theme_apply_sets_dark_visuals_and_spacing() {
        let ctx = egui::Context::default();
        apply(&ctx);
        let style = ctx.style();
        assert_eq!(style.visuals.panel_fill, PANEL);
        assert_eq!(style.visuals.extreme_bg_color, EXTREME_BG);
        assert_eq!(style.visuals.selection.bg_fill, SELECTION_BG);
        assert_eq!(style.spacing.item_spacing, Vec2::new(6.0, 4.0));
        assert_eq!(style.spacing.button_padding, Vec2::new(8.0, 3.0));
    }
}
