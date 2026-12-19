use std::collections::HashMap;
use std::time::{Duration, Instant};

use eframe::egui::{self, Align2, Color32, FontId, Painter, Pos2, Rect, Stroke, Vec2};
use rdbg_mcp::{ActivityFeed, ActivityStatus, AiActivity};

const ACTIVE_HOLD: Duration = Duration::from_secs(10);
const CURSOR_SPEED: f32 = 900.0;

pub struct AiOverlay {
    cursor: Pos2,
    has_cursor: bool,
    target: Pos2,
    target_rect: Option<Rect>,
    last_sequence: u64,
    clicked_sequence: u64,
    click_time: Option<Instant>,
    click_pos: Pos2,
}

impl Default for AiOverlay {
    fn default() -> Self {
        Self {
            cursor: Pos2::ZERO,
            has_cursor: false,
            target: Pos2::ZERO,
            target_rect: None,
            last_sequence: 0,
            clicked_sequence: 0,
            click_time: None,
            click_pos: Pos2::ZERO,
        }
    }
}

impl AiOverlay {
    pub fn render(
        &mut self,
        ctx: &egui::Context,
        entries: &[AiActivity],
        targets: &HashMap<&'static str, Rect>,
        mcp_addr: Option<&str>,
        now: Instant,
    ) -> Option<AiActivity> {
        let remaining = lock_remaining_from(entries, now)?;
        let current = current_entry(entries)?;
        let screen = ctx.screen_rect();

        if self.last_sequence != current.sequence {
            self.last_sequence = current.sequence;
            let resolved = resolve_target(&current.tool, &current.args_text, targets);
            let (pos, rect) = match resolved {
                Some((pos, rect)) => (pos, rect),
                None => (fallback_target(&current.tool, screen, current.sequence), None),
            };
            self.target = pos;
            self.target_rect = rect;
            if !self.has_cursor {
                self.cursor = Pos2::new(screen.right() - 240.0, screen.bottom() - 140.0);
                self.has_cursor = true;
            }
        }

        let dt = ctx.input(|i| i.stable_dt).clamp(0.0, 0.1);
        let delta = self.target - self.cursor;
        let distance = delta.length();
        if distance > 0.5 {
            let step = (dt * CURSOR_SPEED).min(distance);
            self.cursor += delta * (step / distance);
        }
        let arrived = (self.target - self.cursor).length() <= 2.0;

        let mut clicked_entry = None;
        if arrived && self.clicked_sequence != current.sequence {
            self.clicked_sequence = current.sequence;
            self.click_time = Some(now);
            self.click_pos = self.target;
            clicked_entry = Some(current.clone());
        }

        let painter = ctx.layer_painter(egui::LayerId::new(
            egui::Order::Foreground,
            egui::Id::new("ai_control_overlay"),
        ));
        painter.rect_filled(screen, 0.0, Color32::from_rgba_unmultiplied(8, 16, 40, 26));

        self.draw_click_effect(&painter, now);
        let pressed = self
            .click_time
            .map(|t| now.saturating_duration_since(t) < Duration::from_millis(150))
            .unwrap_or(false);
        draw_cursor(&painter, self.cursor, pressed);
        draw_pill(&painter, screen, current, remaining, mcp_addr, now, arrived);
        draw_typed_line(&painter, screen, current, now);
        ctx.request_repaint();
        clicked_entry
    }

    fn draw_click_effect(&mut self, painter: &Painter, now: Instant) {
        let Some(started) = self.click_time else {
            return;
        };
        let elapsed = now.saturating_duration_since(started).as_secs_f32();
        if elapsed > 0.55 {
            self.click_time = None;
            return;
        }
        let fade = (1.0 - elapsed / 0.55).clamp(0.0, 1.0);
        let radius = 8.0 + elapsed * 60.0;
        let alpha = (fade * 210.0) as u8;
        painter.circle_stroke(
            self.click_pos,
            radius,
            Stroke::new(2.0_f32, Color32::from_rgba_unmultiplied(110, 210, 255, alpha)),
        );
        painter.circle_filled(
            self.click_pos,
            4.0,
            Color32::from_rgba_unmultiplied(160, 230, 255, alpha),
        );
        if let Some(rect) = self.target_rect {
            let glow = rect.expand(2.0);
            let fill_alpha = (fade * 70.0) as u8;
            let stroke_alpha = (fade * 220.0) as u8;
            painter.rect_filled(
                glow,
                egui::Rounding::same(5.0),
                Color32::from_rgba_unmultiplied(150, 220, 255, fill_alpha),
            );
            painter.rect_stroke(
                glow,
                egui::Rounding::same(5.0),
                Stroke::new(
                    1.5_f32,
                    Color32::from_rgba_unmultiplied(170, 235, 255, stroke_alpha),
                ),
            );
        }
    }
}

pub fn sync_ai_console(console_log: &mut Vec<String>, seen: &mut u64, entries: &[AiActivity]) {
    for entry in entries {
        if entry.sequence <= *seen || entry.status == ActivityStatus::Running {
            continue;
        }
        let status = match entry.status {
            ActivityStatus::Done => "ok",
            ActivityStatus::Error => "error",
            ActivityStatus::Running => "running",
        };
        console_log.push(format!(
            "[AI] {}({}) -> {status}: {}",
            entry.tool, entry.args_text, entry.summary
        ));
        *seen = entry.sequence;
    }
    if console_log.len() > 400 {
        let excess = console_log.len() - 400;
        console_log.drain(0..excess);
    }
}

pub fn lock_remaining(activity: &ActivityFeed, now: Instant) -> Option<Duration> {
    lock_remaining_from(&activity.entries(), now)
}

fn lock_remaining_from(entries: &[AiActivity], now: Instant) -> Option<Duration> {
    if entries
        .iter()
        .any(|e| e.status == ActivityStatus::Running)
    {
        return Some(Duration::from_secs(3600));
    }
    let last_finished = entries.iter().filter_map(|e| e.finished_at).max()?;
    let elapsed = now.saturating_duration_since(last_finished);
    if elapsed < ACTIVE_HOLD {
        Some(ACTIVE_HOLD - elapsed)
    } else {
        None
    }
}

fn current_entry(entries: &[AiActivity]) -> Option<&AiActivity> {
    entries
        .iter()
        .rev()
        .find(|e| e.status == ActivityStatus::Running)
        .or_else(|| entries.last())
}

fn resolve_target(
    tool: &str,
    args_text: &str,
    targets: &HashMap<&'static str, Rect>,
) -> Option<(Pos2, Option<Rect>)> {
    for key in target_keys(tool, args_text) {
        if let Some(rect) = targets.get(key) {
            return Some((rect.center(), Some(*rect)));
        }
    }
    None
}

fn target_keys(tool: &str, args_text: &str) -> &'static [&'static str] {
    match tool {
        "decompile" => &["btn.decompile", "tab.decompiler"],
        "disassemble" => &["tab.disassembly"],
        "cfg" => &["tab.cfg"],
        "search" => &["tab.searchers"],
        "pe_open" => &["btn.open_pe"],
        "pe_info" => &["tab.fileinfo"],
        "pe_imports" => &["tab.imports"],
        "pe_exports" => &["tab.exports"],
        "pe_strings" => &["tab.strings"],
        "pe_iocs" => &["tab.iocs"],
        "debug_launch" => &["btn.launch_debug"],
        "debug_attach" => &["btn.launch_debug"],
        "debug_control" => &["btn.continue", "btn.stop", "btn.launch_debug"],
        "debug_bp_add" => &["btn.add_bp", "btab.breakpoints"],
        "debug_eval" => &["panel.registers"],
        "debug_security" => &["tab.security"],
        "debug_minidump" => &["btn.minidump"],
        "debug_state" => {
            if args_text.contains("view=modules") {
                &["btab.modules"]
            } else if args_text.contains("view=threads") {
                &["btab.threads"]
            } else if args_text.contains("view=maps") {
                &["btab.maps"]
            } else if args_text.contains("view=breakpoints") {
                &["btab.breakpoints"]
            } else if args_text.contains("view=registers")
                || args_text.contains("view=stack")
                || args_text.contains("view=callstack")
            {
                &["panel.registers"]
            } else {
                &["btab.console"]
            }
        }
        _ => &[],
    }
}

fn fallback_target(tool: &str, screen: Rect, sequence: u64) -> Pos2 {
    let (fx, fy) = if tool.starts_with("pe_") {
        (0.48, 0.36)
    } else {
        match tool {
            "disassemble" | "decompile" => (0.30, 0.10),
            "cfg" | "search" => (0.42, 0.10),
            "debug_bp_add" => (0.24, 0.80),
            "debug_state" => (0.88, 0.32),
            _ => (0.50, 0.45),
        }
    };
    let jitter_x = ((sequence % 5) as f32 - 2.0) * 16.0;
    let jitter_y = ((sequence % 3) as f32 - 1.0) * 10.0;
    Pos2::new(
        screen.left() + screen.width() * fx + jitter_x,
        screen.top() + screen.height() * fy + jitter_y,
    )
}

fn draw_cursor(painter: &Painter, pos: Pos2, pressed: bool) {
    let scale = if pressed { 1.05 } else { 1.25 };
    let outline = Stroke::new(1.4_f32, Color32::from_rgb(10, 18, 32));
    let arrow = vec![
        pos,
        pos + Vec2::new(0.0, 20.0) * scale,
        pos + Vec2::new(15.0, 15.0) * scale,
    ];
    let tail = vec![
        pos + Vec2::new(6.0, 13.0) * scale,
        pos + Vec2::new(9.0, 21.0) * scale,
        pos + Vec2::new(12.0, 20.0) * scale,
        pos + Vec2::new(9.0, 12.5) * scale,
    ];
    painter.add(egui::Shape::convex_polygon(
        tail,
        Color32::from_rgb(250, 252, 255),
        outline,
    ));
    painter.add(egui::Shape::convex_polygon(
        arrow,
        Color32::from_rgb(250, 252, 255),
        outline,
    ));
    let ring_alpha = if pressed { 230 } else { 130 };
    painter.circle_stroke(
        pos,
        14.0,
        Stroke::new(
            1.2_f32,
            Color32::from_rgba_unmultiplied(110, 210, 255, ring_alpha),
        ),
    );
}

fn pill_label(
    current: &AiActivity,
    remaining: Duration,
    mcp_addr: Option<&str>,
    arrived: bool,
) -> String {
    let state = if current.status == ActivityStatus::Running {
        if arrived {
            "working".to_string()
        } else {
            "moving".to_string()
        }
    } else {
        format!("{:.0}s", remaining.as_secs_f32().ceil())
    };
    match mcp_addr {
        Some(addr) => format!("AI  {}  {state}  {addr}", current.tool),
        None => format!("AI  {}  {state}", current.tool),
    }
}

fn draw_pill(
    painter: &Painter,
    screen: Rect,
    current: &AiActivity,
    remaining: Duration,
    mcp_addr: Option<&str>,
    now: Instant,
    arrived: bool,
) {
    let label = pill_label(current, remaining, mcp_addr, arrived);
    let font = FontId::monospace(11.5);
    let char_w = 7.0;
    let width = 34.0 + label.chars().count() as f32 * char_w;
    let rect = Rect::from_min_size(
        Pos2::new(screen.center().x - width / 2.0, screen.top() + 8.0),
        Vec2::new(width, 24.0),
    );
    painter.rect_filled(
        rect,
        egui::Rounding::same(12.0),
        Color32::from_rgba_unmultiplied(14, 20, 36, 215),
    );
    painter.rect_stroke(
        rect,
        egui::Rounding::same(12.0),
        Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(110, 190, 235, 90)),
    );
    let pulse = ((now.elapsed().as_secs_f32() * 3.0).sin() * 0.5 + 0.5) * 0.6 + 0.4;
    let dot_alpha = (pulse * 235.0) as u8;
    painter.circle_filled(
        Pos2::new(rect.left() + 14.0, rect.center().y),
        3.5,
        if current.status == ActivityStatus::Error {
            Color32::from_rgb(255, 120, 120)
        } else {
            Color32::from_rgba_unmultiplied(110, 230, 180, dot_alpha)
        },
    );
    painter.text(
        Pos2::new(rect.left() + 24.0, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        font,
        Color32::from_rgb(214, 226, 242),
    );
}

fn draw_typed_line(painter: &Painter, screen: Rect, current: &AiActivity, now: Instant) {
    let full = if current.args_text.is_empty() {
        format!("{}()", current.tool)
    } else {
        format!("{}({})", current.tool, current.args_text)
    };
    let elapsed = now
        .saturating_duration_since(current.started_at)
        .as_secs_f32();
    let typed_count = ((elapsed * 42.0) as usize).min(full.chars().count());
    let mut typed: String = full.chars().take(typed_count).collect();
    if typed_count < full.chars().count() {
        let blink = (now.elapsed().as_secs_f32() * 2.5).sin() > 0.0;
        typed.push_str(if blink { "|" } else { " " });
    }
    let mut line = truncate_chars(&typed, 72);
    if current.status != ActivityStatus::Running {
        if current.status == ActivityStatus::Error {
            line.push_str("  err");
        } else {
            line.push_str("  ok");
        }
    }
    let font = FontId::monospace(11.0);
    painter.text(
        Pos2::new(screen.center().x, screen.top() + 38.0),
        Align2::CENTER_TOP,
        line,
        font,
        Color32::from_rgba_unmultiplied(165, 185, 210, 220),
    );
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let trimmed = text.replace('\n', " ");
    if trimmed.chars().count() > max_chars {
        let cut: String = trimmed.chars().take(max_chars).collect();
        format!("{cut}…")
    } else {
        trimmed
    }
}
