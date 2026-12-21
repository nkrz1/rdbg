use super::*;

struct FunctionRange {
    start: u64,
    end: u64,
    name: String,
}

struct CpuInfo {
    source: Option<(Box<dyn MemorySource>, rdbg_core::Arch)>,
    regs: Option<rdbg_core::RegisterState>,
    functions: Vec<FunctionRange>,
    modules: Vec<rdbg_core::ModuleInfo>,
    image_ranges: Vec<(u64, u64, bool)>,
}

impl CpuInfo {
    fn build(state: &mut GuiState) -> Self {
        let source = active_source(state).map(|(src, arch, _)| (src, arch));
        let (regs, modules, translation, image_ranges) = {
            let mcp = mcp_arc(state);
            let guard = lock_mcp(&mcp);
            let session = guard.session.as_ref();
            let regs = session.and_then(|sess| sess.registers().ok());
            let modules = session.map(|sess| sess.modules.clone()).unwrap_or_default();
            let (translation, ranges) = match guard.pe.as_ref() {
                Some(pe) => {
                    let tr = session.and_then(|_| {
                        rdbg_mcp::address_translation(pe, &modules, guard.pe_path.as_deref())
                    });
                    let ranges = pe
                        .sections
                        .iter()
                        .map(|section| {
                            let start = pe.info.image_base + section.virtual_address as u64;
                            let size = section
                                .virtual_size
                                .max(section.raw_size)
                                .max(1) as u64;
                            (
                                start,
                                start.wrapping_add(size),
                                section.protection.execute,
                            )
                        })
                        .collect();
                    (tr, ranges)
                }
                None => (None, Vec::new()),
            };
            (regs, modules, translation, ranges)
        };
        let functions = state
            .functions
            .iter()
            .map(|entry| {
                let start = rdbg_mcp::apply_address_translation(translation, entry.address);
                let end = if entry.size > 0 {
                    start.wrapping_add(entry.size)
                } else {
                    start.wrapping_add(1)
                };
                FunctionRange {
                    start,
                    end,
                    name: entry.name.clone(),
                }
            })
            .collect();
        Self {
            source,
            regs,
            functions,
            modules,
            image_ranges,
        }
    }

    fn resolve_symbol(&self, addr: u64) -> Option<String> {
        if addr == 0 {
            return None;
        }
        let idx = self.functions.partition_point(|f| f.start <= addr);
        if idx > 0 {
            let f = &self.functions[idx - 1];
            if addr < f.end.max(f.start.wrapping_add(1)) {
                let offset = addr.wrapping_sub(f.start);
                return Some(if offset == 0 {
                    f.name.clone()
                } else {
                    format!("{}+0x{offset:x}", f.name)
                });
            }
        }
        if let Some(module) = self
            .modules
            .iter()
            .find(|m| addr >= m.base && addr < m.base.wrapping_add(m.size))
        {
            return Some(format!("{}+0x{:x}", module.name, addr - module.base));
        }
        if let Some((_, _, exec)) = self
            .image_ranges
            .iter()
            .find(|(start, end, _)| addr >= *start && addr < *end)
        {
            return Some(if *exec {
                format!("sub_{addr:x}")
            } else {
                format!("0x{addr:x}")
            });
        }
        None
    }

    fn read_bytes(&self, addr: u64, len: usize) -> Option<Vec<u8>> {
        let (source, _) = self.source.as_ref()?;
        let mut buf = vec![0u8; len];
        let n = source.read_bytes(addr, &mut buf).ok()?;
        buf.truncate(n);
        if buf.is_empty() {
            None
        } else {
            Some(buf)
        }
    }

    fn memory_comment(&self, expr: &str) -> Option<String> {
        let zero_regs = rdbg_core::RegisterState::default();
        let regs = self.regs.as_ref().unwrap_or(&zero_regs);
        let addr = eval_memory_expr(expr, regs)?;
        let bytes = self.read_bytes(addr, 64)?;
        if let Some(text) = find_ascii_string(&bytes) {
            return Some(format!("[{expr}] := \"{text}\""));
        }
        if let Some(text) = find_utf16_string(&bytes) {
            return Some(format!("[{expr}] := \"{text}\""));
        }
        if bytes.len() >= 8 {
            let value = u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]);
            if let Some(sym) = self.resolve_symbol(value) {
                return Some(format!("[{expr}] := {sym}"));
            }
        }
        None
    }

    fn comment_for(&self, line: &DisasmLine) -> String {
        let mut parts: Vec<String> = Vec::new();
        for expr in bracket_expressions(&line.text).into_iter().take(2) {
            if let Some(text) = self.memory_comment(&expr) {
                parts.push(text);
            }
        }
        if let Some(regs) = &self.regs {
            for token in register_tokens(&line.text).into_iter().take(6) {
                let lower = token.to_ascii_lowercase();
                if is_frame_or_flag_register(&lower) {
                    continue;
                }
                if let Some(value) = register_value(regs, &lower) {
                    if let Some(sym) = self.resolve_symbol(value) {
                        let text = format!("{lower} := {sym}");
                        if !parts.iter().any(|p| p == &text) {
                            parts.push(text);
                        }
                    }
                }
                if parts.len() >= 3 {
                    break;
                }
            }
        }
        if let Some(target) = line.target {
            if let Some(sym) = self.resolve_symbol(target) {
                if !sym.starts_with("0x") {
                    let text = format!("-> {sym}");
                    if !parts.iter().any(|p| p == &text) {
                        parts.push(text);
                    }
                }
            }
        }
        truncate_chars(&parts.join("  "), 150)
    }
}

fn truncate_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        let mut out: String = text.chars().take(max.saturating_sub(3)).collect();
        out.push_str("...");
        out
    }
}

fn find_ascii_string(bytes: &[u8]) -> Option<String> {
    let mut text = String::new();
    for &byte in bytes {
        if (0x20..=0x7E).contains(&byte) {
            text.push(byte as char);
            if text.len() >= 48 {
                break;
            }
        } else {
            break;
        }
    }
    if text.len() >= 4 {
        Some(text)
    } else {
        None
    }
}

fn find_utf16_string(bytes: &[u8]) -> Option<String> {
    let mut text = String::new();
    for pair in bytes.chunks_exact(2) {
        let value = u16::from_le_bytes([pair[0], pair[1]]);
        if (0x20..=0x7E).contains(&value) {
            text.push(value as u8 as char);
            if text.len() >= 48 {
                break;
            }
        } else {
            break;
        }
    }
    if text.len() >= 4 {
        Some(text)
    } else {
        None
    }
}

fn bracket_expressions(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    for (idx, ch) in text.char_indices() {
        match ch {
            '[' => start = Some(idx + 1),
            ']' => {
                if let Some(s) = start.take() {
                    if s <= idx {
                        out.push(text[s..idx].to_string());
                    }
                }
            }
            _ => {}
        }
    }
    out
}

fn register_tokens(text: &str) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    let mut current = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '%' {
            current.push(ch);
        } else if !current.is_empty() {
            if is_asm_register(&current) && !tokens.contains(&current) {
                tokens.push(current.clone());
            }
            current.clear();
        }
    }
    if !current.is_empty() && is_asm_register(&current) && !tokens.contains(&current) {
        tokens.push(current);
    }
    tokens
}

fn is_frame_or_flag_register(lower: &str) -> bool {
    matches!(
        lower.trim_start_matches('%'),
        "rsp" | "esp" | "rbp" | "ebp" | "rip" | "eip" | "rflags" | "eflags" | "flags"
            | "cs" | "ds" | "es" | "fs" | "gs" | "ss"
    )
}

fn register_value(regs: &rdbg_core::RegisterState, lower: &str) -> Option<u64> {
    let name = lower.trim_start_matches('%');
    let (value, mask32) = match name {
        "rax" | "eax" => (regs.rax, name == "eax"),
        "rbx" | "ebx" => (regs.rbx, name == "ebx"),
        "rcx" | "ecx" => (regs.rcx, name == "ecx"),
        "rdx" | "edx" => (regs.rdx, name == "edx"),
        "rsi" | "esi" => (regs.rsi, name == "esi"),
        "rdi" | "edi" => (regs.rdi, name == "edi"),
        "rbp" | "ebp" => (regs.rbp, name == "ebp"),
        "rsp" | "esp" => (regs.rsp, name == "esp"),
        "rip" | "eip" => (regs.rip, name == "eip"),
        "r8" | "r8d" => (regs.r8, name == "r8d"),
        "r9" | "r9d" => (regs.r9, name == "r9d"),
        "r10" | "r10d" => (regs.r10, name == "r10d"),
        "r11" | "r11d" => (regs.r11, name == "r11d"),
        "r12" | "r12d" => (regs.r12, name == "r12d"),
        "r13" | "r13d" => (regs.r13, name == "r13d"),
        "r14" | "r14d" => (regs.r14, name == "r14d"),
        "r15" | "r15d" => (regs.r15, name == "r15d"),
        _ => return None,
    };
    if mask32 {
        Some(value & 0xFFFF_FFFF)
    } else {
        Some(value)
    }
}

fn parse_asm_number(token: &str) -> Option<u64> {
    let lower = token.to_ascii_lowercase();
    if let Some(hex) = lower.strip_prefix("0x") {
        return u64::from_str_radix(hex, 16).ok();
    }
    if let Some(hex) = lower.strip_suffix('h') {
        return u64::from_str_radix(hex, 16).ok();
    }
    lower.parse::<u64>().ok()
}

fn eval_memory_expr(expr: &str, regs: &rdbg_core::RegisterState) -> Option<u64> {
    let cleaned = expr.trim();
    if cleaned.is_empty() {
        return None;
    }
    let mut total: i128 = 0;
    let bytes = cleaned.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx >= bytes.len() {
            break;
        }
        let mut sign: i128 = 1;
        if bytes[idx] == b'+' {
            idx += 1;
        } else if bytes[idx] == b'-' {
            sign = -1;
            idx += 1;
        }
        let start = idx;
        while idx < bytes.len() && bytes[idx] != b'+' && bytes[idx] != b'-' {
            idx += 1;
        }
        let term = cleaned[start..idx].trim();
        if term.is_empty() {
            return None;
        }
        let value = eval_term(term, regs)?;
        total = total.checked_add(sign * value as i128)?;
    }
    if total < 0 || total > u64::MAX as i128 {
        None
    } else {
        Some(total as u64)
    }
}

fn eval_term(term: &str, regs: &rdbg_core::RegisterState) -> Option<u64> {
    if let Some((left, right)) = term.split_once('*') {
        let scale = parse_asm_number(right.trim())?;
        let base = register_value(regs, &left.trim().to_ascii_lowercase())
            .or_else(|| parse_asm_number(left.trim()))?;
        return Some(base.wrapping_mul(scale));
    }
    if let Some(value) = register_value(regs, &term.to_ascii_lowercase()) {
        return Some(value);
    }
    parse_asm_number(term)
}

fn draw_cpu_branch_arrow(
    painter: &egui::Painter,
    x: f32,
    content_x: f32,
    y_src: f32,
    y_dst: f32,
    dashed: bool,
    color: egui::Color32,
) {
    let stroke = egui::Stroke::new(1.2_f32, color);
    painter.line_segment([egui::pos2(content_x, y_src), egui::pos2(x, y_src)], stroke);
    if dashed {
        let mut y = y_src.min(y_dst);
        let end = y_src.max(y_dst);
        while y < end {
            let seg_end = (y + 4.0).min(end);
            painter.line_segment([egui::pos2(x, y), egui::pos2(x, seg_end)], stroke);
            y += 8.0;
        }
    } else {
        painter.line_segment([egui::pos2(x, y_src), egui::pos2(x, y_dst)], stroke);
    }
    painter.line_segment([egui::pos2(x, y_dst), egui::pos2(content_x, y_dst)], stroke);
    painter.line_segment(
        [
            egui::pos2(content_x - 4.0, y_dst - 3.0),
            egui::pos2(content_x, y_dst),
        ],
        stroke,
    );
    painter.line_segment(
        [
            egui::pos2(content_x - 4.0, y_dst + 3.0),
            egui::pos2(content_x, y_dst),
        ],
        stroke,
    );
}

fn collect_visible_branches(
    lines: &[DisasmLine],
    first: usize,
    last: usize,
) -> Vec<(usize, usize, InsnFlow)> {
    let mut branches = Vec::new();
    for (idx, line) in lines.iter().enumerate().take(last).skip(first) {
        let Some(target) = line.target else {
            continue;
        };
        let Ok(target_idx) = lines.binary_search_by_key(&target, |l| l.address) else {
            continue;
        };
        if target_idx >= first && target_idx < last && target_idx != idx {
            branches.push((idx, target_idx, line.flow));
        }
    }
    branches
}

fn assign_branch_lanes(branches: &[(usize, usize, InsnFlow)]) -> Vec<(usize, usize, usize, InsnFlow)> {
    let mut sorted = branches.to_vec();
    sorted.sort_by_key(|(src, dst, _)| (*src.min(dst), *src.max(dst)));
    let mut lanes: Vec<Vec<(usize, usize)>> = Vec::new();
    let mut out = Vec::new();
    for (src, dst, flow) in sorted {
        let lo = src.min(dst);
        let hi = src.max(dst);
        let mut chosen = None;
        for (lane_idx, lane) in lanes.iter_mut().enumerate() {
            let overlaps = lane
                .iter()
                .any(|(a, b)| !(hi < *a || lo > *b));
            if !overlaps {
                lane.push((lo, hi));
                chosen = Some(lane_idx);
                break;
            }
        }
        let lane_idx = match chosen {
            Some(idx) => idx,
            None => {
                lanes.push(vec![(lo, hi)]);
                lanes.len() - 1
            }
        };
        out.push((src, dst, lane_idx.min(8), flow));
    }
    out
}

pub(crate) fn render_cpu_tab(ui: &mut egui::Ui, state: &mut GuiState) {
    if !state.functions_loaded && active_source(state).is_some() {
        discover_functions(state);
    }
    let live_rip = sync_live_rip(state);
    render_disasm_toolbar(ui, state, live_rip);
    build_disasm_lines(state);
    let row_h = 20.0;
    let total = state.disasm_lines.len();
    let cursor_addr = state.cursor_addr;
    let scroll_target = if state.scroll_to_cursor {
        state
            .disasm_lines
            .iter()
            .position(|line| line.address == cursor_addr)
            .map(|idx| idx as f32 * row_h)
    } else {
        None
    };
    if state.scroll_to_cursor {
        state.scroll_to_cursor = false;
    }
    let settings = state.settings.clone();
    let info = CpuInfo::build(state);
    let comments = state.asm_comments.clone();
    let labels = state.asm_labels.clone();
    let copy_ctx = RowCopyContext::from_state(state);
    let lines = &state.disasm_lines;
    let mut nav: Option<Address> = None;
    let mut row_action: Option<RowMenuAction> = None;
    let bp_addrs = breakpoint_addresses(state);
    let bookmarks = bookmark_marks(state);
    egui::ScrollArea::both()
        .id_salt("cpu_main")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let origin = ui.cursor().min;
            if let Some(y) = scroll_target {
                let rect = egui::Rect::from_min_size(
                    egui::pos2(origin.x, origin.y + y),
                    egui::vec2(1.0, row_h),
                );
                ui.scroll_to_rect(rect, Some(egui::Align::Center));
            }
            let clip = ui.clip_rect();
            let view_h = clip.height().max(row_h);
            let view_top = (clip.top() - origin.y).max(0.0);
            let first = ((view_top / row_h).floor() as usize)
                .saturating_sub(3)
                .min(total);
            let visible = ((view_h / row_h).ceil() as usize).saturating_add(8);
            let last = first.saturating_add(visible).min(total);
            if first > 0 {
                ui.add_space(first as f32 * row_h);
            }
            let rows_origin = ui.cursor().min;
            let content_w = ui.available_width().max(1100.0);
            let show_address = settings.disassembler.show_address;
            let show_bytes = settings.disassembler.show_bytes;
            let show_arrows = settings.disassembler.show_arrows;
            let show_info = settings.disassembler.show_info;
            let gutter_w = if show_arrows { 60.0 } else { 16.0 };
            let addr_w = if show_address { 145.0 } else { 0.0 };
            let hex_w = if show_bytes { 216.0 } else { 0.0 };
            let right_w = if show_info {
                (content_w * 0.32).clamp(220.0, 520.0)
            } else {
                0.0
            };
            let asm_w = (content_w - gutter_w - addr_w - hex_w - right_w - 24.0).max(200.0);
            for line in lines[first..last].iter() {
                let is_rip = live_rip == Some(line.address);
                let is_cursor = cursor_addr == line.address;
                let fill = if is_cursor {
                    Some(egui::Color32::from_rgb(32, 72, 122))
                } else if is_rip {
                    Some(egui::Color32::from_rgb(30, 46, 38))
                } else {
                    None
                };
                let addr_color = if is_rip {
                    egui::Color32::from_rgb(130, 225, 150)
                } else {
                    theme::orange()
                };
                let formatted = settings::format_disasm_text(&line.text, &settings);
                let comment = if show_info {
                    info.comment_for(line)
                } else {
                    String::new()
                };
                ui.allocate_ui_with_layout(
                    egui::vec2(content_w, row_h),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        let mut frame = egui::Frame::none();
                        if let Some(color) = fill {
                            frame = frame.fill(color);
                        }
                        frame.show(ui, |ui| {
                            ui.set_min_width(content_w);
                            ui.set_min_height(row_h - 2.0);
                            let row_resp = ui.interact(
                                ui.max_rect(),
                                ui.id().with(("cpu_row_ctx", line.address)),
                                egui::Sense::click(),
                            );
                            if row_resp.clicked() {
                                nav = Some(line.address);
                            }
                            row_resp.context_menu(|ui| {
                                if let Some(action) =
                                    disasm_row_context_menu(ui, line, &formatted, &copy_ctx)
                                {
                                    row_action = Some(action);
                                }
                            });
                            ui.horizontal(|ui| {
                                let (sel_rect, _) = ui.allocate_exact_size(
                                    egui::vec2(3.0, row_h - 4.0),
                                    egui::Sense::hover(),
                                );
                                if is_cursor {
                                    ui.painter().rect_filled(sel_rect, 0.0, theme::blue());
                                } else if let Some((color, _)) = bookmarks.get(&line.address) {
                                    ui.painter().rect_filled(sel_rect, 0.0, *color);
                                }
                                let (gutter_rect, _) = ui.allocate_exact_size(
                                    egui::vec2(gutter_w, row_h - 2.0),
                                    egui::Sense::hover(),
                                );
                                if bp_addrs.contains(&line.address) {
                                    ui.painter().text(
                                        egui::pos2(gutter_rect.left() + 14.0, gutter_rect.center().y),
                                        egui::Align2::CENTER_CENTER,
                                        "●",
                                        egui::FontId::monospace(11.0),
                                        theme::red(),
                                    );
                                }
                                if show_address {
                                    let addr_resp = ui.add(
                                        egui::Label::new(
                                            egui::RichText::new(format!("0x{:016x}", line.address))
                                                .monospace()
                                                .color(addr_color),
                                        )
                                        .sense(egui::Sense::click()),
                                    );
                                    if addr_resp.clicked() {
                                        nav = Some(line.address);
                                    }
                                    addr_resp.context_menu(|ui| {
                                        if let Some(action) =
                                            disasm_row_context_menu(ui, line, &line.text, &copy_ctx)
                                        {
                                            row_action = Some(action);
                                        }
                                    });
                                    ui.add_space(8.0);
                                }
                                if let Some(user_label) = labels.get(&line.address) {
                                    ui.label(
                                        egui::RichText::new(format!("{user_label}:"))
                                            .monospace()
                                            .strong()
                                            .color(theme::green()),
                                    );
                                }
                                if show_bytes {
                                    ui.allocate_ui_with_layout(
                                        egui::vec2(hex_w, 18.0),
                                        egui::Layout::left_to_right(egui::Align::Center),
                                        |ui| {
                                            let hex: String = line.hex.chars().take(30).collect();
                                            ui.label(
                                                egui::RichText::new(format!("{hex:<30}"))
                                                    .monospace()
                                                    .color(theme::muted()),
                                            );
                                        },
                                    );
                                }
                                ui.allocate_ui_with_layout(
                                    egui::vec2(asm_w, 18.0),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        let asm_resp = ui.add(
                                            egui::Label::new(highlight_asm(
                                                &formatted,
                                                line.flow,
                                                12.0,
                                            ))
                                            .sense(egui::Sense::click()),
                                        );
                                        if asm_resp.double_clicked() {
                                            row_action = Some(RowMenuAction::Assemble(line.address));
                                        } else if asm_resp.clicked() {
                                            nav = Some(line.address);
                                        }
                                        asm_resp.context_menu(|ui| {
                                            if let Some(action) =
                                                disasm_row_context_menu(ui, line, &formatted, &copy_ctx)
                                            {
                                                row_action = Some(action);
                                            }
                                        });
                                    },
                                );
                                ui.add_space(8.0);
                                if !comment.is_empty() {
                                    ui.label(
                                        egui::RichText::new(comment)
                                            .monospace()
                                            .color(egui::Color32::from_rgb(150, 210, 150)),
                                    );
                                }
                                if let Some(user_comment) = comments.get(&line.address) {
                                    ui.label(
                                        egui::RichText::new(format!("; {user_comment}"))
                                            .monospace()
                                            .color(theme::yellow()),
                                    );
                                }
                                if let Some((color, bookmark_text)) = bookmarks.get(&line.address) {
                                    if !bookmark_text.is_empty() {
                                        ui.label(
                                            egui::RichText::new(format!("★ {bookmark_text}"))
                                                .monospace()
                                                .color(*color),
                                        );
                                    }
                                }
                            });
                        });
                    },
                );
            }
            let branches = collect_visible_branches(lines, first, last);
            let lanes = assign_branch_lanes(&branches);
            let painter = ui.painter_at(clip);
            if show_arrows { for (src, dst, lane, flow) in lanes {
                let y_src = rows_origin.y + (src - first) as f32 * row_h + row_h * 0.5;
                let y_dst = rows_origin.y + (dst - first) as f32 * row_h + row_h * 0.5;
                let x = rows_origin.x + 12.0 + lane as f32 * 5.0;
                let content_x = rows_origin.x + gutter_w - 6.0;
                let dashed = matches!(flow, InsnFlow::ConditionalBranch);
                draw_cpu_branch_arrow(
                    &painter,
                    x,
                    content_x,
                    y_src,
                    y_dst,
                    dashed,
                    disasm_flow_color(flow),
                );
            } }
            if last < total {
                ui.add_space((total - last) as f32 * row_h);
            }
        });
    if let Some(dst) = nav {
        navigate_to(state, dst);
    }
    if let Some(action) = row_action {
        apply_row_action(state, action);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eval_memory_expr_handles_register_displacements_and_scales() {
        let mut regs = rdbg_core::RegisterState::default();
        regs.rsp = 0x1000;
        regs.rbp = 0x2000;
        regs.rax = 0x3000;
        assert_eq!(eval_memory_expr("rsp+0x50", &regs), Some(0x1050));
        assert_eq!(eval_memory_expr("rbp-0x20", &regs), Some(0x1FE0));
        assert_eq!(eval_memory_expr("rax*4+0x10", &regs), Some(0xC010));
        assert_eq!(eval_memory_expr("0x140001000", &regs), Some(0x140001000));
        assert_eq!(eval_memory_expr("bogus", &regs), None);
    }

    #[test]
    fn bracket_expressions_and_register_tokens_parse_instruction_text() {
        let text = "mov dword ptr [rbp-0x20], ecx";
        assert_eq!(bracket_expressions(text), vec![String::from("rbp-0x20")]);
        let regs = register_tokens(text);
        assert!(regs.iter().any(|r| r == "rbp"));
        assert!(regs.iter().any(|r| r == "ecx"));
    }

    #[test]
    fn string_helpers_detect_ascii_and_utf16() {
        assert_eq!(find_ascii_string(b"\x00hello"), None);
        assert_eq!(find_ascii_string(b"hello world\x00"), Some(String::from("hello world")));
        let utf16: Vec<u8> = "wide".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        assert_eq!(find_utf16_string(&utf16), Some(String::from("wide")));
    }

    #[test]
    fn branch_lanes_do_not_overlap_on_same_lane() {
        let branches = vec![
            (1usize, 4usize, InsnFlow::UnconditionalBranch),
            (2usize, 3usize, InsnFlow::ConditionalBranch),
        ];
        let lanes = assign_branch_lanes(&branches);
        let lane_inner = lanes.iter().find(|(s, _, _, _)| *s == 2).map(|(_, _, l, _)| *l);
        let lane_outer = lanes.iter().find(|(s, _, _, _)| *s == 1).map(|(_, _, l, _)| *l);
        assert_ne!(lane_inner, lane_outer);
    }
}
