use std::sync::{OnceLock, RwLock};

use eframe::egui::{self, Color32, Stroke, Vec2};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ThemeColors {
    pub text: [u8; 3],
    pub muted: [u8; 3],
    pub accent: [u8; 3],
    pub blue: [u8; 3],
    pub green: [u8; 3],
    pub red: [u8; 3],
    pub cyan: [u8; 3],
    pub yellow: [u8; 3],
    pub purple: [u8; 3],
    pub bg: [u8; 3],
    pub panel: [u8; 3],
    pub header: [u8; 3],
    pub border: [u8; 3],
    pub extreme_bg: [u8; 3],
    pub faint_bg: [u8; 3],
    pub widget_bg: [u8; 3],
    pub widget_hover: [u8; 3],
    pub widget_active: [u8; 3],
    pub selection_bg: [u8; 3],
}

impl Default for ThemeColors {
    fn default() -> Self {
        Self {
            text: [214, 216, 222],
            muted: [128, 133, 143],
            accent: [238, 162, 96],
            blue: [106, 169, 255],
            green: [126, 211, 143],
            red: [242, 109, 109],
            cyan: [103, 218, 230],
            yellow: [238, 205, 108],
            purple: [190, 150, 245],
            bg: [25, 26, 29],
            panel: [32, 33, 37],
            header: [44, 46, 52],
            border: [58, 61, 70],
            extreme_bg: [19, 20, 23],
            faint_bg: [38, 40, 45],
            widget_bg: [41, 43, 49],
            widget_hover: [55, 59, 68],
            widget_active: [70, 75, 86],
            selection_bg: [86, 58, 36],
        }
    }
}

impl ThemeColors {
    pub fn light() -> Self {
        Self {
            text: [32, 34, 38],
            muted: [110, 116, 126],
            accent: [196, 106, 28],
            blue: [32, 102, 200],
            green: [28, 132, 64],
            red: [196, 48, 48],
            cyan: [16, 132, 148],
            yellow: [160, 118, 16],
            purple: [120, 72, 190],
            bg: [246, 247, 249],
            panel: [238, 240, 243],
            header: [224, 227, 232],
            border: [196, 200, 208],
            extreme_bg: [255, 255, 255],
            faint_bg: [231, 233, 238],
            widget_bg: [232, 235, 240],
            widget_hover: [214, 219, 227],
            widget_active: [198, 204, 214],
            selection_bg: [250, 221, 186],
        }
    }

    pub fn high_contrast() -> Self {
        Self {
            text: [245, 245, 245],
            muted: [170, 170, 170],
            accent: [255, 190, 60],
            blue: [120, 200, 255],
            green: [100, 255, 130],
            red: [255, 90, 90],
            cyan: [80, 240, 255],
            yellow: [255, 240, 80],
            purple: [210, 160, 255],
            bg: [0, 0, 0],
            panel: [10, 10, 10],
            header: [26, 26, 30],
            border: [110, 110, 120],
            extreme_bg: [0, 0, 0],
            faint_bg: [18, 18, 22],
            widget_bg: [28, 28, 34],
            widget_hover: [48, 48, 58],
            widget_active: [70, 70, 86],
            selection_bg: [90, 60, 0],
        }
    }

    pub fn text(&self) -> Color32 {
        rgb(self.text)
    }

    pub fn muted(&self) -> Color32 {
        rgb(self.muted)
    }

    pub fn accent(&self) -> Color32 {
        rgb(self.accent)
    }

    pub fn blue(&self) -> Color32 {
        rgb(self.blue)
    }

    pub fn green(&self) -> Color32 {
        rgb(self.green)
    }

    pub fn red(&self) -> Color32 {
        rgb(self.red)
    }

    pub fn cyan(&self) -> Color32 {
        rgb(self.cyan)
    }

    pub fn yellow(&self) -> Color32 {
        rgb(self.yellow)
    }

    pub fn purple(&self) -> Color32 {
        rgb(self.purple)
    }

    pub fn bg(&self) -> Color32 {
        rgb(self.bg)
    }

    pub fn panel(&self) -> Color32 {
        rgb(self.panel)
    }

    pub fn header(&self) -> Color32 {
        rgb(self.header)
    }

    pub fn border(&self) -> Color32 {
        rgb(self.border)
    }

    pub fn extreme_bg(&self) -> Color32 {
        rgb(self.extreme_bg)
    }

    pub fn faint_bg(&self) -> Color32 {
        rgb(self.faint_bg)
    }

    pub fn widget_bg(&self) -> Color32 {
        rgb(self.widget_bg)
    }

    pub fn widget_hover(&self) -> Color32 {
        rgb(self.widget_hover)
    }

    pub fn widget_active(&self) -> Color32 {
        rgb(self.widget_active)
    }

    pub fn selection_bg(&self) -> Color32 {
        rgb(self.selection_bg)
    }
}

fn rgb(c: [u8; 3]) -> Color32 {
    Color32::from_rgb(c[0], c[1], c[2])
}

static ACTIVE: OnceLock<RwLock<ThemeColors>> = OnceLock::new();

fn active_lock() -> &'static RwLock<ThemeColors> {
    ACTIVE.get_or_init(|| RwLock::new(ThemeColors::default()))
}

pub fn set_active(colors: ThemeColors) {
    *active_lock().write().unwrap_or_else(|p| p.into_inner()) = colors;
}

pub fn active() -> ThemeColors {
    *active_lock().read().unwrap_or_else(|p| p.into_inner())
}

pub fn text() -> Color32 {
    active().text()
}

pub fn muted() -> Color32 {
    active().muted()
}

pub fn orange() -> Color32 {
    active().accent()
}

pub fn blue() -> Color32 {
    active().blue()
}

pub fn green() -> Color32 {
    active().green()
}

pub fn red() -> Color32 {
    active().red()
}

pub fn cyan() -> Color32 {
    active().cyan()
}

pub fn yellow() -> Color32 {
    active().yellow()
}

pub fn purple() -> Color32 {
    active().purple()
}

pub fn bg() -> Color32 {
    active().bg()
}

pub fn panel() -> Color32 {
    active().panel()
}

pub fn header() -> Color32 {
    active().header()
}

pub fn border() -> Color32 {
    active().border()
}

pub fn selection_bg() -> Color32 {
    active().selection_bg()
}

pub fn apply(ctx: &egui::Context) {
    let c = active();
    let mut v = egui::Visuals::dark();
    v.panel_fill = c.panel();
    v.window_fill = c.panel();
    v.extreme_bg_color = c.extreme_bg();
    v.faint_bg_color = c.faint_bg();
    v.override_text_color = Some(c.text());
    v.hyperlink_color = c.blue();
    v.warn_fg_color = c.yellow();
    v.error_fg_color = c.red();
    v.selection.bg_fill = c.selection_bg();
    v.selection.stroke = Stroke::new(1.0_f32, c.accent());
    v.widgets.noninteractive.bg_fill = c.panel();
    v.widgets.noninteractive.weak_bg_fill = c.panel();
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, c.border());
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, c.text());
    v.widgets.inactive.bg_fill = c.widget_bg();
    v.widgets.inactive.weak_bg_fill = c.widget_bg();
    v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, c.border());
    v.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, c.text());
    v.widgets.hovered.bg_fill = c.widget_hover();
    v.widgets.hovered.weak_bg_fill = c.widget_hover();
    v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, c.accent());
    v.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, c.text());
    v.widgets.active.bg_fill = c.widget_active();
    v.widgets.active.weak_bg_fill = c.widget_active();
    v.widgets.active.bg_stroke = Stroke::new(1.0_f32, c.accent());
    v.widgets.active.fg_stroke = Stroke::new(1.0_f32, c.text());
    v.widgets.open.bg_fill = c.widget_hover();
    v.widgets.open.weak_bg_fill = c.widget_hover();
    v.widgets.open.bg_stroke = Stroke::new(1.0_f32, c.border());
    v.widgets.open.fg_stroke = Stroke::new(1.0_f32, c.text());
    ctx.style_mut(|style| {
        style.visuals = v;
        style.spacing.item_spacing = Vec2::new(6.0, 4.0);
        style.spacing.button_padding = Vec2::new(8.0, 3.0);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn default_theme_colors_match_legacy_palette() {
        let c = ThemeColors::default();
        assert_eq!(c.text(), Color32::from_rgb(214, 216, 222));
        assert_eq!(c.accent(), Color32::from_rgb(238, 162, 96));
        assert_eq!(c.bg(), Color32::from_rgb(25, 26, 29));
        assert_eq!(c.selection_bg(), Color32::from_rgb(86, 58, 36));
    }

    #[test]
    fn set_active_changes_accessors_and_default_restores() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let mut custom = ThemeColors::default();
        custom.accent = [1, 2, 3];
        set_active(custom);
        assert_eq!(orange(), Color32::from_rgb(1, 2, 3));
        set_active(ThemeColors::default());
        assert_eq!(orange(), Color32::from_rgb(238, 162, 96));
    }

    #[test]
    fn theme_apply_sets_visuals_and_spacing() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        set_active(ThemeColors::default());
        let ctx = egui::Context::default();
        apply(&ctx);
        let style = ctx.style();
        assert_eq!(style.visuals.panel_fill, Color32::from_rgb(32, 33, 37));
        assert_eq!(style.visuals.extreme_bg_color, Color32::from_rgb(19, 20, 23));
        assert_eq!(style.visuals.selection.bg_fill, Color32::from_rgb(86, 58, 36));
        assert_eq!(style.spacing.item_spacing, Vec2::new(6.0, 4.0));
        assert_eq!(style.spacing.button_padding, Vec2::new(8.0, 3.0));
    }

    #[test]
    fn light_and_high_contrast_presets_differ_from_default() {
        let dark = ThemeColors::default();
        assert_ne!(dark, ThemeColors::light());
        assert_ne!(dark, ThemeColors::high_contrast());
        assert_eq!(ThemeColors::light().bg(), Color32::from_rgb(246, 247, 249));
    }
}
