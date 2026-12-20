use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use eframe::egui::{self, Color32, Pos2, Rect, Stroke, Vec2};
use rdbg_core::Address;
use rdbg_disasm::{CallGraph, CfgEdge, ControlFlowGraph};

use crate::panels::highlight_asm;
use crate::settings::{format_disasm_text, Settings};
use crate::theme;

pub fn draw_cfg_canvas(
    ui: &mut egui::Ui,
    cfg: &ControlFlowGraph,
    pan: &mut Vec2,
    zoom: &mut f32,
    selected_addr: &mut Address,
    node_positions: &mut HashMap<Address, Pos2>,
    image_base: Option<u64>,
    show_rva: bool,
    settings: &Settings,
    labels: &HashMap<Address, String>,
) {
    let rect = ui.available_rect_before_wrap();
    let response = ui.allocate_rect(rect, egui::Sense::drag());
    if response.dragged() {
        *pan += response.drag_delta();
    }
    if response.hovered() {
        let scroll = ui.input(|i| i.raw_scroll_delta.y);
        if scroll != 0.0 {
            *zoom = (*zoom * (1.0 + scroll * 0.001)).clamp(0.4, 2.0);
        }
    }

    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 0.0, theme::bg());

    if cfg.blocks.is_empty() {
        painter.text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            "No basic blocks at current address",
            egui::FontId::monospace(13.0),
            Color32::GRAY,
        );
        return;
    }

    let z = *zoom;
    let levels = compute_cfg_levels(cfg);
    let mut by_level: BTreeMap<usize, Vec<Address>> = BTreeMap::new();
    for (&addr, &lvl) in &levels {
        by_level.entry(lvl).or_default().push(addr);
    }

    let mut world_pos: BTreeMap<Address, Pos2> = BTreeMap::new();
    let mut box_sizes: BTreeMap<Address, Vec2> = BTreeMap::new();
    let mut y_cursor = 24.0f32;
    for (_lvl, addrs) in &by_level {
        let mut row_max_h = 0.0f32;
        let row_w: f32 = addrs
            .iter()
            .map(|addr| cfg_box_size(cfg, *addr).0)
            .sum::<f32>()
            + (addrs.len().saturating_sub(1)) as f32 * 36.0;
        let mut x_cursor = (rect.width() * 0.5 - row_w * 0.5).max(20.0);
        for &addr in addrs {
            if !cfg.blocks.contains_key(&addr) {
                continue;
            }
            let (w, h) = cfg_box_size(cfg, addr);
            let pos = node_positions
                .get(&addr)
                .copied()
                .unwrap_or(Pos2::new(x_cursor, y_cursor));
            world_pos.insert(addr, pos);
            box_sizes.insert(addr, Vec2::new(w, h));
            x_cursor += w + 36.0;
            row_max_h = row_max_h.max(h);
        }
        y_cursor += row_max_h + 48.0;
    }

    let mut layout: BTreeMap<Address, Rect> = BTreeMap::new();
    for (&addr, &pos) in &world_pos {
        let size = box_sizes[&addr] * z;
        let screen_pos = rect.min + *pan + pos.to_vec2() * z;
        layout.insert(addr, Rect::from_min_size(screen_pos, size));
    }

    for (&addr, box_rect) in layout.iter_mut() {
        let node_id = egui::Id::new(("cfg_node", addr));
        let node_resp = ui.interact(*box_rect, node_id, egui::Sense::click_and_drag());
        if node_resp.dragged() {
            let delta_world = node_resp.drag_delta() / z;
            let current_world = node_positions
                .get(&addr)
                .copied()
                .unwrap_or_else(|| {
                    ((box_rect.min - rect.min - *pan) / z).to_pos2()
                });
            let updated = current_world + delta_world;
            node_positions.insert(addr, updated);
            let screen_pos = rect.min + *pan + updated.to_vec2() * z;
            *box_rect = Rect::from_min_size(screen_pos, box_sizes[&addr] * z);
        }
        if node_resp.clicked() {
            *selected_addr = addr;
        }
        if node_resp.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::Grab);
        }
    }

    for (&src_addr, bb) in &cfg.blocks {
        let Some(&src_rect) = layout.get(&src_addr) else {
            continue;
        };
        for (lane, edge) in bb.edges.iter().enumerate() {
            let (dst_addr, color) = match *edge {
                CfgEdge::TrueBranch(t) => (t, Color32::from_rgb(80, 200, 120)),
                CfgEdge::FalseBranch(t) => (t, Color32::from_rgb(220, 90, 90)),
                CfgEdge::Jump(t) => (t, Color32::from_rgb(100, 165, 245)),
                CfgEdge::Fallthrough(t) => (t, Color32::from_rgb(160, 160, 170)),
            };
            if let Some(&dst_rect) = layout.get(&dst_addr) {
                draw_graph_edge(
                    &painter,
                    src_rect,
                    dst_rect,
                    src_addr == dst_addr,
                    color,
                    z,
                    lane as f32 * 10.0 * z,
                );
            }
        }
    }

    for (&addr, &box_rect) in &layout {
        let Some(bb) = cfg.blocks.get(&addr) else {
            continue;
        };
        let is_selected = *selected_addr == addr;
        let border_color = if is_selected {
            theme::orange()
        } else {
            theme::border()
        };
        painter.rect_filled(box_rect, 4.0 * z, theme::panel());
        painter.rect_stroke(box_rect, 4.0 * z, Stroke::new(1.5_f32, border_color));

        let header_h = 22.0 * z;
        let header_rect = Rect::from_min_size(box_rect.min, Vec2::new(box_rect.width(), header_h));
        painter.rect_filled(header_rect, 4.0 * z, theme::header());
        let shown = match (show_rva, image_base) {
            (true, Some(base)) => addr.wrapping_sub(base),
            _ => addr,
        };
        let header_text = match labels.get(&addr) {
            Some(label) => format!("{label} ({shown:x})"),
            None => format!("loc_{shown:x}"),
        };
        painter.text(
            header_rect.left_center() + Vec2::new(8.0 * z, 0.0),
            egui::Align2::LEFT_CENTER,
            header_text,
            egui::FontId::monospace(11.5 * z),
            theme::orange(),
        );

        let line_h = 15.0 * z;
        for (i, insn) in bb.instructions.iter().enumerate() {
            let text_pos = Pos2::new(
                box_rect.left() + 8.0 * z,
                header_rect.bottom() + 4.0 * z + i as f32 * line_h,
            );
            let formatted = format_disasm_text(&insn.text, settings);
            let job = highlight_asm(&formatted, insn.flow, 11.0 * z);
            let galley = ui.fonts(|fonts| fonts.layout_job(job));
            painter.galley(text_pos, galley, theme::text());
        }
    }
}

fn cfg_box_size(cfg: &ControlFlowGraph, addr: Address) -> (f32, f32) {
    let Some(bb) = cfg.blocks.get(&addr) else {
        return (220.0, 36.0);
    };
    let max_chars = bb
        .instructions
        .iter()
        .map(|i| i.text.len())
        .max()
        .unwrap_or(16);
    let w = (max_chars as f32 * 7.5 + 32.0).clamp(220.0, 420.0);
    let h = 22.0 + (bb.instructions.len().max(1) as f32) * 15.0 + 10.0;
    (w, h)
}

pub fn draw_callgraph_canvas(
    ui: &mut egui::Ui,
    cg: &CallGraph,
    entry: Address,
    pan: &mut Vec2,
    zoom: &mut f32,
    selected_addr: &mut Address,
    node_positions: &mut HashMap<Address, Pos2>,
    image_base: Option<u64>,
    show_rva: bool,
    labels: &HashMap<Address, String>,
) {
    let rect = ui.available_rect_before_wrap();
    let response = ui.allocate_rect(rect, egui::Sense::drag());
    if response.dragged() {
        *pan += response.drag_delta();
    }
    if response.hovered() {
        let scroll = ui.input(|i| i.raw_scroll_delta.y);
        if scroll != 0.0 {
            *zoom = (*zoom * (1.0 + scroll * 0.001)).clamp(0.4, 2.0);
        }
    }

    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 0.0, theme::bg());

    if cg.nodes.is_empty() {
        painter.text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            "No call graph nodes discovered",
            egui::FontId::monospace(13.0),
            Color32::GRAY,
        );
        return;
    }

    let z = *zoom;
    let levels = compute_cg_levels(cg, entry);
    let mut by_level: BTreeMap<usize, Vec<Address>> = BTreeMap::new();
    for (&addr, &lvl) in &levels {
        by_level.entry(lvl).or_default().push(addr);
    }

    let box_size = Vec2::new(210.0, 54.0);
    let mut world_pos: BTreeMap<Address, Pos2> = BTreeMap::new();
    let mut y_cursor = 28.0f32;
    for (_lvl, addrs) in &by_level {
        let total_w = addrs.len() as f32 * (box_size.x + 28.0) - 28.0;
        let mut x_cursor = (rect.width() * 0.5 - total_w * 0.5).max(20.0);
        for &addr in addrs {
            let pos = node_positions
                .get(&addr)
                .copied()
                .unwrap_or(Pos2::new(x_cursor, y_cursor));
            world_pos.insert(addr, pos);
            x_cursor += box_size.x + 28.0;
        }
        y_cursor += box_size.y + 56.0;
    }

    let mut layout: BTreeMap<Address, Rect> = BTreeMap::new();
    for (&addr, &pos) in &world_pos {
        let screen_pos = rect.min + *pan + pos.to_vec2() * z;
        layout.insert(addr, Rect::from_min_size(screen_pos, box_size * z));
    }

    for (&addr, box_rect) in layout.iter_mut() {
        let node_id = egui::Id::new(("callgraph_node", addr));
        let node_resp = ui.interact(*box_rect, node_id, egui::Sense::click_and_drag());
        if node_resp.dragged() {
            let delta_world = node_resp.drag_delta() / z;
            let current_world = node_positions
                .get(&addr)
                .copied()
                .unwrap_or_else(|| {
                    ((box_rect.min - rect.min - *pan) / z).to_pos2()
                });
            let updated = current_world + delta_world;
            node_positions.insert(addr, updated);
            let screen_pos = rect.min + *pan + updated.to_vec2() * z;
            *box_rect = Rect::from_min_size(screen_pos, box_size * z);
        }
        if node_resp.clicked() {
            *selected_addr = addr;
        }
        if node_resp.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::Grab);
        }
    }

    for (&src_addr, node) in &cg.nodes {
        let Some(&src_rect) = layout.get(&src_addr) else {
            continue;
        };
        for (lane, &callee) in node.callees.iter().enumerate() {
            if let Some(&dst_rect) = layout.get(&callee) {
                draw_graph_edge(
                    &painter,
                    src_rect,
                    dst_rect,
                    src_addr == callee,
                    Color32::from_rgb(100, 165, 245),
                    z,
                    lane as f32 * 10.0 * z,
                );
            }
        }
    }

    for (&addr, &box_rect) in &layout {
        let Some(node) = cg.nodes.get(&addr) else {
            continue;
        };
        let is_selected = *selected_addr == addr;
        let border = if is_selected {
            theme::orange()
        } else {
            theme::blue()
        };
        painter.rect_filled(box_rect, 5.0 * z, theme::panel());
        painter.rect_stroke(box_rect, 5.0 * z, Stroke::new(1.5_f32, border));
        painter.text(
            Pos2::new(box_rect.left() + 10.0 * z, box_rect.top() + 8.0 * z),
            egui::Align2::LEFT_TOP,
            labels.get(&addr).cloned().unwrap_or_else(|| node.name.clone()),
            egui::FontId::monospace(12.0 * z),
            theme::orange(),
        );
        painter.text(
            Pos2::new(box_rect.left() + 10.0 * z, box_rect.top() + 28.0 * z),
            egui::Align2::LEFT_TOP,
            format!(
                "0x{:x} (in:{} out:{})",
                match (show_rva, image_base) {
                    (true, Some(base)) => addr.wrapping_sub(base),
                    _ => addr,
                },
                node.callers.len(),
                node.callees.len()
            ),
            egui::FontId::monospace(10.5 * z),
            theme::muted(),
        );
    }
}

fn draw_graph_edge(
    painter: &egui::Painter,
    src: Rect,
    dst: Rect,
    self_loop: bool,
    color: Color32,
    zoom: f32,
    lane: f32,
) {
    let stroke = Stroke::new(1.6_f32 * zoom.max(0.6), color);
    if self_loop {
        let y1 = src.top() + src.height() * 0.3;
        let y2 = src.top() + src.height() * 0.7;
        let out = 26.0 * zoom + lane;
        let p0 = Pos2::new(src.right(), y1);
        let p1 = Pos2::new(src.right() + out, y1);
        let p2 = Pos2::new(src.right() + out, y2);
        let p3 = Pos2::new(src.right(), y2);
        for pair in [(p0, p1), (p1, p2), (p2, p3)] {
            painter.line_segment([pair.0, pair.1], stroke);
        }
        draw_arrow_head(painter, p2, p3, stroke);
        return;
    }
    if dst.top() >= src.bottom() - 2.0 {
        let start = Pos2::new(src.center().x + lane * 0.4, src.bottom());
        let end = Pos2::new(dst.center().x, dst.top());
        let mid_y = (start.y + end.y) * 0.5;
        let p1 = Pos2::new(start.x, mid_y);
        let p2 = Pos2::new(end.x, mid_y);
        for pair in [(start, p1), (p1, p2), (p2, end)] {
            painter.line_segment([pair.0, pair.1], stroke);
        }
        draw_arrow_head(painter, p2, end, stroke);
        return;
    }
    let lane_x = src.right().max(dst.right()) + 22.0 * zoom + lane;
    let (start_y, end_x, end_y) = if dst.bottom() <= src.top() + 2.0 {
        (src.top() + src.height() * 0.3, dst.right(), dst.top() + dst.height() * 0.35)
    } else {
        (src.center().y, dst.left(), dst.center().y)
    };
    let start = Pos2::new(src.right(), start_y);
    let p1 = Pos2::new(lane_x, start_y);
    let p2 = Pos2::new(lane_x, end_y);
    let end = Pos2::new(end_x, end_y);
    for pair in [(start, p1), (p1, p2), (p2, end)] {
        painter.line_segment([pair.0, pair.1], stroke);
    }
    draw_arrow_head(painter, p2, end, stroke);
}

fn draw_arrow_head(painter: &egui::Painter, from: Pos2, tip: Pos2, stroke: Stroke) {
    let delta = tip - from;
    if delta.length_sq() < 0.01 {
        return;
    }
    let dir = delta.normalized();
    let perp = egui::vec2(-dir.y, dir.x);
    let size = 7.0 * stroke.width.max(1.0);
    let back = tip - dir * size;
    painter.line_segment([tip, back + perp * size * 0.45], stroke);
    painter.line_segment([tip, back - perp * size * 0.45], stroke);
}

fn compute_cfg_levels(cfg: &ControlFlowGraph) -> BTreeMap<Address, usize> {
    let mut levels = BTreeMap::new();
    let mut queue = VecDeque::new();
    levels.insert(cfg.entry, 0);
    queue.push_back(cfg.entry);

    while let Some(addr) = queue.pop_front() {
        let lvl = levels[&addr];
        if let Some(bb) = cfg.blocks.get(&addr) {
            for edge in &bb.edges {
                let target = match *edge {
                    CfgEdge::Fallthrough(t)
                    | CfgEdge::Jump(t)
                    | CfgEdge::TrueBranch(t)
                    | CfgEdge::FalseBranch(t) => t,
                };
                if cfg.blocks.contains_key(&target) && !levels.contains_key(&target) {
                    levels.insert(target, lvl + 1);
                    queue.push_back(target);
                }
            }
        }
    }
    for &addr in cfg.blocks.keys() {
        levels.entry(addr).or_insert(0);
    }
    levels
}

fn compute_cg_levels(cg: &CallGraph, entry: Address) -> BTreeMap<Address, usize> {
    let mut levels = BTreeMap::new();
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    if cg.nodes.contains_key(&entry) {
        levels.insert(entry, 0);
        visited.insert(entry);
        queue.push_back(entry);
    }
    while let Some(addr) = queue.pop_front() {
        let lvl = levels[&addr];
        if let Some(node) = cg.nodes.get(&addr) {
            for &callee in &node.callees {
                if cg.nodes.contains_key(&callee) && visited.insert(callee) {
                    levels.insert(callee, lvl + 1);
                    queue.push_back(callee);
                }
            }
        }
    }
    for &addr in cg.nodes.keys() {
        levels.entry(addr).or_insert(0);
    }
    levels
}
