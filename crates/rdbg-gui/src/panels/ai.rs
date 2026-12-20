use super::*;

pub fn apply_ai_click(state: &mut GuiState, entry: &AiActivity) {
    let address = extract_arg(&entry.args_text, "address")
        .trim_start_matches("0x")
        .parse::<u64>()
        .ok();
    match entry.tool.as_str() {
        "decompile" => {
            state.center_tab = CenterTab::Decompiler;
            if let Some(addr) = address {
                state.cursor_addr = addr;
                state.cursor_input = format!("0x{addr:x}");
            }
            state.pending_ai_decompile = true;
        }
        "disassemble" => {
            state.center_tab = CenterTab::Disassembly;
            if let Some(addr) = address {
                navigate_to(state, addr);
            }
        }
        "cfg" => {
            state.center_tab = CenterTab::Cfg;
            if let Some(addr) = address {
                navigate_to(state, addr);
            }
        }
        "search" => {
            state.center_tab = CenterTab::Searchers;
            let query = extract_arg(&entry.args_text, "query").trim_matches('"').to_string();
            if !query.is_empty() {
                state.search_query = query;
            }
            let mode = extract_arg(&entry.args_text, "mode");
            let target = match mode.as_str() {
                "wide" => SearchMode::Wide,
                "hex" => SearchMode::Hex,
                "asm" => SearchMode::Assembly,
                "rop" => SearchMode::RopGadgets,
                "value" => SearchMode::Value,
                "coderefs" | "refs" => SearchMode::CodeRefs,
                "magic" => SearchMode::Magic,
                _ => SearchMode::Ascii,
            };
            switch_search_mode(state, target);
            run_gui_search(state);
        }
        "pe_info" => state.center_tab = CenterTab::FileInfo,
        "pe_imports" => state.center_tab = CenterTab::Imports,
        "pe_exports" => state.center_tab = CenterTab::Exports,
        "pe_strings" => {
            state.center_tab = CenterTab::Searchers;
            switch_search_mode(state, SearchMode::Ascii);
        }
        "pe_iocs" => state.center_tab = CenterTab::Iocs,
        "debug_security" => state.center_tab = CenterTab::Security,
        "debug_bp_add" => {
            state.bottom_tab = BottomTab::Breakpoints;
            if let Some(addr) = address {
                state.bp_addr_input = format!("0x{addr:x}");
            }
        }
        "debug_state" => {
            let view = extract_arg(&entry.args_text, "view");
            state.bottom_tab = match view.as_str() {
                "modules" => BottomTab::Modules,
                "threads" => BottomTab::Threads,
                "maps" => BottomTab::Maps,
                "breakpoints" => BottomTab::Breakpoints,
                "stack" | "callstack" => BottomTab::Console,
                _ => state.bottom_tab,
            };
        }
        "debug_launch" | "debug_attach" => state.bottom_tab = BottomTab::Console,
        _ => {}
    }
}


pub fn update_pending_ai_decompile(state: &mut GuiState) {
    if !state.pending_ai_decompile || state.activity.is_running() {
        return;
    }
    state.pending_ai_decompile = false;
    let Some((src, arch, default_addr)) = active_source(state) else {
        return;
    };
    let target = if state.cursor_addr != 0 {
        state.cursor_addr
    } else {
        default_addr
    };
    let started = std::time::Instant::now();
    match decompile_to_text(state, src.as_ref(), arch, target) {
        Ok(code) => {
            let elapsed = started.elapsed().as_secs_f64() * 1000.0;
            push_log(
                state,
                format!(
                    "decompiled 0x{target:x} ({} chars) in {:.3} ms",
                    code.len(),
                    elapsed
                ),
            );
            open_decompiler_tab(state, target, code);
        }
        Err(e) => {
            let elapsed = started.elapsed().as_secs_f64() * 1000.0;
            push_log(state, format!("decompile 0x{target:x} failed in {:.3} ms: {e}", elapsed));
        }
    }
}


