    use super::*;

    fn system_exe(name: &str) -> String {
        let dir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
        format!(r"{dir}\System32\{name}")
    }

    fn loaded_state(name: &str) -> GuiState {
        let mut state = GuiState::default();
        state.target_path = system_exe(name);
        crate::load_static_pe(&mut state);
        state
    }

    fn run_cmd(state: &mut GuiState, cmd: &str) -> String {
        state.console_log.clear();
        execute_console_cmd(state, cmd);
        state.console_log.join("\n")
    }

    fn assert_ok(state: &mut GuiState, cmd: &str, expected: &str) {
        let out = run_cmd(state, cmd);
        assert!(
            out.contains(expected),
            "command `{cmd}` expected `{expected}`, got:\n{out}"
        );
        if !expected.starts_with("(unknown") {
            assert!(!out.contains("unknown command"), "command `{cmd}` was unknown");
        }
    }

    #[test]
    fn known_function_symbols_skip_generated_names_and_include_pdb() {
        let mut state = GuiState::default();
        state.functions.push(FunctionEntry {
            address: 0x140001000,
            name: String::from("rdbg_add"),
            size: 0,
            kind: "export",
        });
        state.functions.push(FunctionEntry {
            address: 0x140001020,
            name: String::from("sub_140001020"),
            size: 0,
            kind: "call",
        });
        state.functions.push(FunctionEntry {
            address: 0x140001030,
            name: String::from("entry_0x140001030"),
            size: 0,
            kind: "entry",
        });
        state.pdb_symbols.push(rdbg_decompiler::pdb::PdbSymbol {
            address: 0x140001040,
            name: String::from("pdb_function"),
            kind: String::from("Function"),
        });
        let symbols = known_function_symbols(&state);
        assert!(symbols.iter().any(|(addr, name)| *addr == 0x140001000 && name == "rdbg_add"));
        assert!(symbols.iter().any(|(addr, name)| *addr == 0x140001040 && name == "pdb_function"));
        assert!(!symbols.iter().any(|(addr, _)| *addr == 0x140001020));
        assert!(!symbols.iter().any(|(addr, _)| *addr == 0x140001030));
    }

    #[test]
    fn calculator_console_command_and_dialog_work() {
        let mut state = GuiState::default();
        let out = run_cmd(&mut state, "calc 0xFF+1");
        assert!(out.contains("hex:    0x100"), "calc output:\n{out}");
        assert!(out.contains("dec:    256"), "calc output:\n{out}");
        let out = run_cmd(&mut state, "calc nope");
        assert!(out.contains("calc failed:"), "calc output:\n{out}");
        open_calculator_dialog(&mut state);
        assert!(state.calc_open);
        assert!(state.calc_focus);
    }

    #[test]
    fn goto_dialog_prefills_cursor_and_requests_focus() {
        let mut state = GuiState::default();
        state.cursor_addr = 0x140001000;
        open_goto_dialog(&mut state);
        assert!(state.goto_open);
        assert!(state.goto_focus);
        assert_eq!(state.goto_input, "0x140001000");
    }

    #[test]
    fn toggle_breakpoint_without_session_logs_error() {
        let mut state = GuiState::default();
        toggle_breakpoint_at(&mut state, 0x140001000);
        assert!(state
            .console_log
            .last()
            .map(|line| line.contains("no active debug session"))
            .unwrap_or(false));
    }

    #[test]
    fn console_static_commands_work() {
        let mut state = loaded_state("notepad.exe");
        let entry = state.cursor_addr;
        assert_ne!(entry, 0);
        let entry_hex = format!("0x{entry:x}");
        assert_ok(&mut state, "help", "info | sections");
        assert_ok(&mut state, "info", "Arch:");
        assert_ok(&mut state, "sections", "entropy=");
        assert_ok(&mut state, "imports", "!");
        assert_ok(&mut state, "exports", "(no exports)");
        assert_ok(&mut state, "strings", "0x");
        assert_ok(&mut state, "iocs", "> iocs");
        assert_ok(&mut state, "symbols", "import");
        assert_ok(&mut state, "functions", "size=0x");
        assert_ok(&mut state, &format!("disasm {entry_hex} 8"), "instructions disassembled");
        assert_ok(&mut state, &format!("decompile {entry_hex}"), "decompiled");
        assert_ok(&mut state, &format!("cfg {entry_hex}"), "CFG at");
        let refs_out = run_cmd(&mut state, &format!("refs {entry_hex}"));
        assert!(refs_out.contains("references collected"), "refs output:\n{refs_out}");
        let target_ref = refs_out
            .lines()
            .filter_map(|l| l.split_once("-> "))
            .filter_map(|(_, rhs)| rhs.split_whitespace().next())
            .next()
            .map(str::to_string);
        if let Some(target) = target_ref {
            let out = run_cmd(&mut state, &format!("search coderefs {target}"));
            assert!(out.contains("results collected (CodeRefs)"), "coderefs:\n{out}");
        }
        assert_ok(&mut state, "search ascii This", "results collected (Ascii)");
        assert_ok(&mut state, "search wide This", "results collected (Wide)");
        assert_ok(&mut state, "search hex 4D 5A", "results collected (Hex)");
        assert_ok(&mut state, "search asm ret", "results collected (Assembly)");
        assert_ok(&mut state, "search rop", "results collected (RopGadgets)");
        assert_ok(&mut state, "search value 0x5a4d", "results collected (Value)");
        assert_ok(&mut state, "search magic", "results collected (Magic)");
        assert_ok(&mut state, &format!("goto {entry_hex}"), "goto 0x");
        assert_ok(&mut state, "tab functions", "tab -> functions");
        assert_ok(&mut state, "tab bogus", "unknown tab");
        assert_ok(&mut state, "bottom console", "bottom -> console");
        assert_ok(&mut state, "bottom bogus", "unknown panel");
        assert_ok(&mut state, &format!("hex {entry_hex} 32"), "bytes read at");
        assert_ok(&mut state, "write 90 90", "write: runtime only");
        assert_ok(&mut state, "goto", "usage: goto");
        assert_ok(&mut state, "search bogus", "results collected");
        for cmd in [
            "regs", "bt", "stack", "bl", "bc", "bd", "be", "bph", "bpm", "refresh",
            "watch list", "coverage list", "trace list", "seh", "maps", "modules", "threads",
            "detach", "stop", "guards", "guards-revert", "patch list",
        ] {
            assert_ok(&mut state, cmd, ": runtime only");
        }
        assert_ok(&mut state, "bp", "bp: runtime only");
        assert_ok(&mut state, "runtocursor", "runtocursor: runtime only");
        assert_ok(&mut state, "watch add rax", "watch: runtime only");
        assert_ok(&mut state, "nope", "(unknown command; type help)");
    }

    #[test]
    fn console_clear_and_stale_disasm_do_not_spam() {
        let mut state = loaded_state("notepad.exe");
        let entry = state.cursor_addr;
        execute_console_cmd(&mut state, "clear");
        assert!(state.console_log.is_empty());
        state.console_log.push("line".into());
        execute_console_cmd(&mut state, "cls");
        assert!(state.console_log.is_empty());
        state.cursor_addr = 0x7ff9f7615246;
        build_disasm_lines(&mut state);
        let lines_after_first = state.console_log.len();
        build_disasm_lines(&mut state);
        build_disasm_lines(&mut state);
        assert_eq!(state.console_log.len(), lines_after_first);
        state.last_live_rip = 0x1234;
        reset_view_after_live_session(&mut state);
        assert_eq!(state.cursor_addr, entry);
        assert_eq!(state.last_live_rip, 0);
    }

    #[test]
    fn plugin_scripts_work() {
        let mut state = loaded_state("notepad.exe");
        let entry = state.cursor_addr;
        let script = format!(
            "log plugin-log\ncmd info\ntab hex\nbottom maps\ngoto 0x{entry:x}\nsearch ascii This\ndecompile\nmcp pe_info {{}}\nmcp nope {{}}\nopen {}\nhelp\n",
            system_exe("notepad.exe")
        );
        run_plugin_script(&mut state, &script);
        let log = state.console_log.join("\n");
        assert!(log.contains("plugin-log"), "{log}");
        assert!(log.contains("Arch:"), "{log}");
        assert!(log.contains("[plugin] decompiled 0x"), "{log}");
        assert!(log.contains("[plugin] mcp pe_info: ok"), "{log}");
        assert!(log.contains("[plugin] mcp nope: error"), "{log}");
        assert!(log.contains("script commands:"), "{log}");
        assert!(log.contains("Loaded PE:"), "{log}");
        assert_eq!(state.center_tab, CenterTab::Decompiler);
    }

    #[test]
    fn script_actions_select_and_run_all_command_families() {
        let mut state = loaded_state("notepad.exe");
        let entry = state.cursor_addr;
        let source = format!(
            "@name Demo Script\n@action Inspect\nlog script-log\ncmd info\nsearch ascii This\ntab sections\nbottom console\ngoto 0x{entry:x}\nsettings engine\nsleep 1\nmcp pe_info {{}}\n@action Decompile\ndecompile\n@script\nlog default-ran\n"
        );
        state.scripts = vec![plugins::parse_plugin(
            std::path::PathBuf::from("demo.rdbg"),
            source,
        )];
        state.scripts_loaded = true;
        run_script_action(&mut state, "Demo Script", "Inspect");
        let log = state.console_log.join("\n");
        assert!(log.contains("script-log"), "{log}");
        assert!(log.contains("Arch:"), "{log}");
        assert!(log.contains("results collected (Ascii)"), "{log}");
        assert!(log.contains("[plugin] mcp pe_info: ok"), "{log}");
        assert!(state.settings_open);
        assert_eq!(state.settings_tab, settings::SettingsTab::Engine);
        assert_eq!(state.center_tab, CenterTab::Disassembly);
        assert_eq!(state.bottom_tab, BottomTab::Console);
        run_script_action(&mut state, "Demo Script", "Decompile");
        assert!(state.console_log.join("\n").contains("[plugin] decompiled 0x"));
        assert_eq!(state.center_tab, CenterTab::Decompiler);
        run_plugin_script(&mut state, "script Demo Script\n");
        assert!(state.console_log.join("\n").contains("default-ran"));
    }

    #[test]
    fn tab_drag_drops_into_requested_dock_side() {
        let rect = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(800.0, 600.0));
        let mut state = loaded_state("notepad.exe");
        state.center_tab = CenterTab::Disassembly;
        state.dock_tab = Some(CenterTab::Cfg);
        apply_tab_drop(
            &mut state,
            CenterTab::Cpu,
            CenterTab::Disassembly,
            egui::pos2(400.0, 590.0),
            rect,
        );
        assert_eq!(state.center_tab, CenterTab::Disassembly);
        assert_eq!(state.dock_tab, Some(CenterTab::Cpu));
        assert_eq!(state.dock_side, DockSide::Bottom);
        apply_tab_drop(
            &mut state,
            CenterTab::Cfg,
            CenterTab::Disassembly,
            egui::pos2(5.0, 300.0),
            rect,
        );
        assert_eq!(state.center_tab, CenterTab::Disassembly);
        assert_eq!(state.dock_tab, Some(CenterTab::Cfg));
        assert_eq!(state.dock_side, DockSide::Left);
    }

    #[test]
    fn decompiler_tabs_keep_previous_results() {
        let mut state = loaded_state("notepad.exe");
        open_decompiler_tab(&mut state, 0x140001000, String::from("first"));
        open_decompiler_tab(&mut state, 0x140002000, String::from("second"));
        assert_eq!(state.decompiler_tabs.len(), 2);
        assert_eq!(state.decompiler_tabs[0].text, "first");
        assert_eq!(state.decompiler_tabs[1].text, "second");
        assert_eq!(state.active_decompiler_tab, Some(1));
        assert_eq!(state.decompiled_text, "second");
        open_decompiler_tab(&mut state, 0x140001000, String::from("first-v2"));
        assert_eq!(state.decompiler_tabs.len(), 2);
        assert_eq!(state.active_decompiler_tab, Some(0));
        assert_eq!(state.decompiled_text, "first-v2");
    }

    #[test]
    fn drop_side_prefers_nearest_edge_and_center_returns_none() {
        let rect = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(800.0, 600.0));
        assert_eq!(drop_side_for_pointer(egui::pos2(400.0, 10.0), rect), Some(DockSide::Top));
        assert_eq!(drop_side_for_pointer(egui::pos2(790.0, 300.0), rect), Some(DockSide::Right));
        assert_eq!(drop_side_for_pointer(egui::pos2(400.0, 300.0), rect), None);
    }

    #[test]
    fn dock_defaults() {
        let state = GuiState::default();
        assert_eq!(state.dock_side, DockSide::Bottom);
        assert_eq!(state.dock_tab, Some(CenterTab::Cfg));
        assert!(state.main_open);
    }

    #[test]
    fn sub_token_parsing_and_click_lookup() {
        assert_eq!(parse_sub_token("sub_0x000140004a50"), Some(0x140004a50));
        assert_eq!(parse_sub_token("sub_7ff78c4d1a10"), Some(0x7ff78c4d1a10));
        assert_eq!(parse_sub_token("main"), None);
        assert_eq!(parse_sub_token("sub_zz"), None);
        let code = "void f() { sub_0x140004a50(&x); }";
        let idx = code.find("sub_0x").unwrap_or(0) + 4;
        assert_eq!(decompile_token_address(code, idx, &[]), Some(0x140004a50));
        assert_eq!(decompile_token_address(code, 0, &[]), None);
        let known = vec![(0x140002fb0, String::from("rdbg_add"))];
        let named = "return rdbg_add(x);";
        assert_eq!(
            decompile_token_address(named, 10, &known),
            Some(0x140002fb0)
        );
        assert_eq!(decompile_token_address(named, 0, &known), None);
    }

    #[test]
    fn asm_text_flow_matches_disassembly_colors() {
        assert_eq!(disasm_flow_color(asm_text_flow("call 0x140001000")), disasm_flow_color(InsnFlow::Call));
        assert_eq!(disasm_flow_color(asm_text_flow("jne 0x140001000")), disasm_flow_color(InsnFlow::ConditionalBranch));
        assert_eq!(disasm_flow_color(asm_text_flow("ret")), disasm_flow_color(InsnFlow::Return));
        assert_eq!(disasm_flow_color(asm_text_flow("syscall")), disasm_flow_color(InsnFlow::Syscall));
        assert_eq!(disasm_flow_color(asm_text_flow("mov eax, 1")), theme::text());
    }

    #[test]
    fn search_results_persist_per_mode() {
        let mut state = loaded_state("notepad.exe");
        state.search_mode = SearchMode::Assembly;
        state.search_query = String::from("jmp");
        run_gui_search(&mut state);
        let asm_items = state.search_items.clone();
        let asm_count = state.search_loaded_mode;
        assert_eq!(asm_count, Some(SearchMode::Assembly));
        switch_search_mode(&mut state, SearchMode::Hex);
        assert!(state.search_query.is_empty());
        state.search_query = String::from("4d 5a");
        run_gui_search(&mut state);
        let hex_items = state.search_items.clone();
        assert_eq!(state.search_loaded_mode, Some(SearchMode::Hex));
        switch_search_mode(&mut state, SearchMode::Assembly);
        assert_eq!(state.search_query, "jmp");
        assert_eq!(state.search_items, asm_items);
        assert_eq!(state.search_loaded_mode, Some(SearchMode::Assembly));
        switch_search_mode(&mut state, SearchMode::Hex);
        assert_eq!(state.search_query, "4d 5a");
        assert_eq!(state.search_items, hex_items);
    }

    #[test]
    fn coderefs_and_magic_searches_run() {
        let mut state = loaded_state("notepad.exe");
        let entry = state.cursor_addr;
        switch_search_mode(&mut state, SearchMode::CodeRefs);
        state.search_query.clear();
        state.cursor_addr = entry;
        run_gui_search(&mut state);
        let log = state.console_log.join("\n");
        assert!(log.contains("results collected (CodeRefs)"), "{log}");
        switch_search_mode(&mut state, SearchMode::Magic);
        state.search_query.clear();
        run_gui_search(&mut state);
        let log = state.console_log.join("\n");
        assert!(log.contains("results collected (Magic)"), "{log}");
        assert_eq!(state.search_loaded_mode, Some(SearchMode::Magic));
        assert_eq!(state.search_query, "");
    }

    #[test]
    fn script_action_chain_plugins_and_scripts_by_name() {
        let mut state = loaded_state("notepad.exe");
        let script = plugins::parse_plugin(
            std::path::PathBuf::from("a.rdbg"),
            String::from("@name Chain\n@action Ping\nlog ping-ok\n"),
        );
        state.scripts = vec![script];
        state.scripts_loaded = true;
        run_plugin_script(&mut state, "script Chain Ping\n");
        assert!(state.console_log.join("\n").contains("ping-ok"));
    }

    fn launch_session(state: &mut GuiState) {
        let exe = system_exe("cmd.exe");
        let result = {
            let mcp = mcp_arc(state);
            let mut guard = lock_mcp(&mcp);
            rdbg_mcp::call_tool(
                &mut guard,
                "debug_launch",
                &serde_json::json!({ "exe_path": exe, "args": "/c exit" }),
            )
        };
        let text = result.pointer("/content/0/text").and_then(|v| v.as_str()).unwrap_or("");
        assert!(text.contains("Launched"), "launch failed: {text}");
    }

    fn session_rip(state: &GuiState) -> Address {
        let mcp = mcp_arc(state);
        let guard = lock_mcp(&mcp);
        guard.session.as_ref().expect("session").registers().expect("regs").rip
    }

    #[test]
    fn console_live_commands_work() {
        let mut state = loaded_state("cmd.exe");
        state.mode = GuiMode::Runtime;
        launch_session(&mut state);
        let rip = session_rip(&state);
        let rip_hex = format!("0x{rip:x}");
        assert_ok(&mut state, "regs", "RIP=0x");
        assert_ok(&mut state, "bt", "#0");
        assert_ok(&mut state, "stack", "0x");
        assert_ok(&mut state, &format!("bp {rip_hex}"), "Breakpoint #");
        assert_ok(&mut state, "bpc 1 rax == 0", "breakpoint #1 condition updated");
        assert_ok(&mut state, "bl", "if rax == 0");
        assert_ok(&mut state, "bd 1", "breakpoint #1 disabled");
        assert_ok(&mut state, "be 1", "breakpoint #1 enabled");
        assert_ok(&mut state, "patch list", "(no live patches)");
        assert_ok(&mut state, "guards", "anti-BSOD guards:");
        assert_ok(&mut state, "guards-revert", "anti-BSOD guards reverted");
        assert_ok(&mut state, &format!("runtocursor {rip_hex}"), "SingleStep");
        assert_ok(&mut state, &format!("bph {rip_hex} 1 1"), "hardware slot 1 size 1");
        assert_ok(&mut state, &format!("bpm {rip_hex} 0x1000"), "memory size 0x1000");
        assert_ok(&mut state, "bl", "Memory");
        assert_ok(&mut state, "bc", "breakpoint #");
        assert_ok(&mut state, "refresh", "state refreshed in");
        assert_ok(&mut state, "watch add rax", "watch added: rax");
        assert_ok(&mut state, "watch add [rsp+8]", "watch added");
        assert_ok(&mut state, "watch", "rax = 0x");
        assert_ok(&mut state, "watch list", "rax = 0x");
        assert_ok(&mut state, "watch remove 0", "watch removed: rax");
        assert_ok(&mut state, "watch clear", "watches cleared");
        assert_ok(&mut state, "watch remove 99", "usage: watch remove");
        assert_ok(&mut state, "watch add", "usage: watch add");
        assert_ok(&mut state, "coverage start", "coverage recording started");
        assert_ok(&mut state, "coverage on", "coverage recording started");
        assert_ok(&mut state, "coverage list", "coverage addresses");
        assert_ok(&mut state, "coverage stop", "coverage recording stopped");
        assert_ok(&mut state, "coverage off", "coverage recording stopped");
        assert_ok(&mut state, "coverage clear", "coverage cleared");
        assert_ok(&mut state, "trace on", "trace enabled");
        assert_ok(&mut state, "trace list", "trace entries");
        assert_ok(&mut state, "trace off", "trace disabled");
        assert_ok(&mut state, "trace clear", "trace cleared");
        assert_ok(&mut state, "e dbg.trace=true", "trace enabled");
        assert_ok(&mut state, "e dbg.trace=false", "trace disabled");
        assert_ok(&mut state, "e dbg.trace=true", "trace enabled");
        assert_ok(&mut state, "si", "SingleStep");
        assert_ok(&mut state, "so", "SingleStep");
        assert_ok(&mut state, "sout", "SingleStep");
        assert_ok(&mut state, "sb", "rip:");
        assert_ok(&mut state, "trace list", "[");
        assert_ok(&mut state, "untilret", "SingleStep");
        let rip_now = session_rip(&state);
        assert_ok(&mut state, &format!("runtocursor 0x{rip_now:x}"), "SingleStep");
        assert_ok(&mut state, "restart", "restarted");
        assert_ok(&mut state, "detach", "detached");
        launch_session(&mut state);
        assert_ok(&mut state, "c", "ProcessExit");
        assert_ok(&mut state, "c", "(no active debug session)");
        assert_ok(&mut state, "regs", "(no active debug session)");
        launch_session(&mut state);
        assert_ok(&mut state, "stop", "stopped");
    }

    #[test]
    fn console_tab_keys_cover_all_tabs() {
        assert_eq!(center_tab_key(CenterTab::Disassembly), "tab.disassembly");
        assert_eq!(center_tab_key(CenterTab::FileInfo), "tab.fileinfo");
        assert_eq!(center_tab_key(CenterTab::Security), "tab.security");
        assert_eq!(bottom_tab_key(BottomTab::Console), "btab.console");
        assert_eq!(bottom_tab_key(BottomTab::Threads), "btab.threads");
    }

    #[test]
    fn extract_arg_reads_key_value_tokens() {
        assert_eq!(extract_arg("id=1, addr=0x1000", "addr"), "0x1000");
        assert_eq!(extract_arg("addr=0x1000, size=4", "addr"), "0x1000");
        assert_eq!(extract_arg("size=4", "addr"), "");
        assert_eq!(extract_arg("addr= 0x20 ", "addr"), "0x20");
    }

    #[test]
    fn parse_search_mode_maps_tokens_and_defaults_to_ascii() {
        assert_eq!(parse_search_mode("wide"), SearchMode::Wide);
        assert_eq!(parse_search_mode("HEX"), SearchMode::Hex);
        assert_eq!(parse_search_mode("asm"), SearchMode::Assembly);
        assert_eq!(parse_search_mode("assembly"), SearchMode::Assembly);
        assert_eq!(parse_search_mode("rop"), SearchMode::RopGadgets);
        assert_eq!(parse_search_mode("value"), SearchMode::Value);
        assert_eq!(parse_search_mode("coderefs"), SearchMode::CodeRefs);
        assert_eq!(parse_search_mode("magic"), SearchMode::Magic);
        assert_eq!(parse_search_mode("unknown"), SearchMode::Ascii);
    }

    #[test]
    fn decode_hex_bytes_parses_and_rejects_bad_input() {
        assert_eq!(decode_hex_bytes("90 90 cc"), Some(vec![0x90, 0x90, 0xcc]));
        assert_eq!(decode_hex_bytes(""), Some(Vec::new()));
        assert_eq!(decode_hex_bytes("9"), None);
        assert_eq!(decode_hex_bytes("zz"), None);
    }

    #[test]
    fn runtime_console_command_classification() {
        for cmd in ["c", "continue", "si", "regs", "bp", "bph", "bpm", "watch", "coverage", "trace", "patch", "guards"] {
            assert!(is_runtime_console_cmd(cmd), "{cmd} should be runtime");
        }
        for cmd in ["help", "info", "sections", "search", "goto", "tab", "decompile", "hex"] {
            assert!(!is_runtime_console_cmd(cmd), "{cmd} should be static");
        }
    }

    #[test]
    fn gui_mode_state_visibility_rules() {
        let static_state = GuiState::for_mode(GuiMode::Static);
        assert_eq!(static_state.mode, GuiMode::Static);
        assert_eq!(static_state.bottom_tab, BottomTab::Console);
        assert!(!CenterTab::Security.visible_in(GuiMode::Static));
        assert!(!CenterTab::Seh.visible_in(GuiMode::Static));
        assert!(CenterTab::Disassembly.visible_in(GuiMode::Static));
        assert!(!CenterTab::Imports.visible_in(GuiMode::Runtime));
        assert!(!CenterTab::Iocs.visible_in(GuiMode::Runtime));
        assert!(CenterTab::Security.visible_in(GuiMode::Runtime));
        assert!(BottomTab::Console.visible_in(GuiMode::Static));
        assert!(!BottomTab::Watch.visible_in(GuiMode::Static));
        assert!(BottomTab::Watch.visible_in(GuiMode::Runtime));
    }

    #[test]
    fn pdb_prompt_resolves_relative_pdb_next_to_pe() {
        let dir = std::env::temp_dir().join(format!("rdbg_gui_pdb_prompt_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let pe = dir.join("app.exe");
        let pdb = dir.join("app.pdb");
        std::fs::write(&pdb, b"pdb").expect("write pdb");
        let prompt = pdb_prompt_for(pe.to_string_lossy().as_ref(), r"C:\build\app.pdb")
            .expect("prompt");
        assert_eq!(prompt.display_name, "app.pdb");
        assert_eq!(prompt.pdb_path, pdb.to_string_lossy());
        assert!(prompt.load_types && prompt.load_names);
        assert!(pdb_prompt_for(pe.to_string_lossy().as_ref(), "missing.pdb").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn emulation_error_text_extracts_failure_line() {
        let text = "emulate start=0x1000\nEmulation failed: instruction not supported by x64emu at 0x1000\nregisters rip=0x1000";
        assert_eq!(
            emulation_error_text(text, false).as_deref(),
            Some("Emulation failed: instruction not supported by x64emu at 0x1000")
        );
        assert_eq!(emulation_error_text("emulate start=0x1000\nregisters", false), None);
        assert_eq!(
            emulation_error_text("bad args", true).as_deref(),
            Some("emulate failed: bad args")
        );
    }

    #[test]
    fn gui_emulate_actions_do_not_record_ai_activity() {
        let mut state = loaded_state("notepad.exe");
        let out = run_cmd(&mut state, "emulate 0x140001000 0x140001020 3");
        assert!(out.contains("emulate start="), "emulate output:\n{out}");
        execute_emulate_call(&mut state, serde_json::json!({ "action": "step" }));
        assert!(!state.console_log.join("\n").contains("[AI]"));
        let mcp = mcp_arc(&state);
        let entries = lock_mcp(&mcp).activity.entries();
        assert!(entries.is_empty(), "unexpected activity: {entries:?}");
    }

    #[test]
    fn push_error_log_uses_error_prefix() {
        let mut state = GuiState::default();
        state.console_log.clear();
        push_error_log(&mut state, "boom".into());
        assert_eq!(state.console_log, vec![format!("{ERROR_LOG_PREFIX}boom")]);
    }

    #[test]
    fn pdb_prompt_accepts_absolute_existing_pdb() {
        let dir = std::env::temp_dir().join(format!("rdbg_gui_pdb_abs_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let pdb = dir.join("symbols.pdb");
        std::fs::write(&pdb, b"pdb").expect("write pdb");
        let prompt = pdb_prompt_for("missing.exe", pdb.to_string_lossy().as_ref()).expect("prompt");
        assert_eq!(prompt.display_name, "symbols.pdb");
        assert_eq!(prompt.pdb_path, pdb.to_string_lossy());
        let _ = std::fs::remove_dir_all(&dir);
    }
