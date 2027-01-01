use std::fs;
use std::io;
use std::path::PathBuf;

use rdbg_core::Address;

use crate::panels::{BottomTab, CenterTab};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FavoriteAction {
    CenterTab(CenterTab),
    BottomTab(BottomTab),
    Address(Address),
    Command(String),
    PluginAction { plugin: String, action: String },
    ScriptAction { script: String, action: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Favorite {
    pub label: String,
    pub action: FavoriteAction,
}

pub fn favorites_path() -> PathBuf {
    PathBuf::from("favorites.txt")
}

pub fn center_tab_key(tab: CenterTab) -> &'static str {
    match tab {
        CenterTab::Disassembly => "disassembly",
        CenterTab::Cpu => "cpu",
        CenterTab::Emulate => "emulate",
        CenterTab::Functions => "functions",
        CenterTab::Decompiler => "decompiler",
        CenterTab::Cfg => "cfg",
        CenterTab::CallGraph => "callgraph",
        CenterTab::References => "references",
        CenterTab::Seh => "seh",
        CenterTab::Symbols => "symbols",
        CenterTab::Script => "script",
        CenterTab::Plugins => "plugins",
        CenterTab::Searchers => "searchers",
        CenterTab::Hex => "hex",
        CenterTab::Imports => "imports",
        CenterTab::Exports => "exports",
        CenterTab::Sections => "sections",
        CenterTab::FileInfo => "fileinfo",
        CenterTab::Iocs => "iocs",
        CenterTab::BinDiff => "bindiff",
        CenterTab::Security => "security",
    }
}

pub fn center_tab_from_key(key: &str) -> Option<CenterTab> {
    let tab = match key.trim().to_ascii_lowercase().as_str() {
        "disassembly" | "disasm" => CenterTab::Disassembly,
        "cpu" => CenterTab::Cpu,
        "emulate" | "emu" => CenterTab::Emulate,
        "functions" | "funcs" => CenterTab::Functions,
        "decompiler" | "decompile" => CenterTab::Decompiler,
        "cfg" | "controlflow" => CenterTab::Cfg,
        "callgraph" => CenterTab::CallGraph,
        "references" | "refs" => CenterTab::References,
        "seh" => CenterTab::Seh,
        "symbols" => CenterTab::Symbols,
        "script" => CenterTab::Script,
        "plugins" => CenterTab::Plugins,
        "searchers" | "search" => CenterTab::Searchers,
        "hex" => CenterTab::Hex,
        "imports" => CenterTab::Imports,
        "exports" => CenterTab::Exports,
        "sections" => CenterTab::Sections,
        "fileinfo" | "info" => CenterTab::FileInfo,
        "iocs" => CenterTab::Iocs,
        "bindiff" | "diff" => CenterTab::BinDiff,
        "security" => CenterTab::Security,
        _ => return None,
    };
    Some(tab)
}

pub fn center_tab_label(tab: CenterTab) -> &'static str {
    match tab {
        CenterTab::Disassembly => "Disassembly",
        CenterTab::Cpu => "CPU",
        CenterTab::Emulate => "Emulate",
        CenterTab::Functions => "Functions",
        CenterTab::Decompiler => "Decompiler",
        CenterTab::Cfg => "Control Flow",
        CenterTab::CallGraph => "Call Graph",
        CenterTab::References => "References",
        CenterTab::Seh => "SEH",
        CenterTab::Symbols => "Symbols",
        CenterTab::Script => "Script",
        CenterTab::Plugins => "Plugins",
        CenterTab::Searchers => "Searchers",
        CenterTab::Hex => "Hex",
        CenterTab::Imports => "Imports",
        CenterTab::Exports => "Exports",
        CenterTab::Sections => "Sections",
        CenterTab::FileInfo => "File Info & Flags",
        CenterTab::Iocs => "IOCs",
        CenterTab::BinDiff => "Binary Diff",
        CenterTab::Security => "Security & Monitors",
    }
}

pub fn bottom_tab_key(tab: BottomTab) -> &'static str {
    match tab {
        BottomTab::Breakpoints => "breakpoints",
        BottomTab::Patches => "patches",
        BottomTab::Watch => "watch",
        BottomTab::Bookmarks => "bookmarks",
        BottomTab::ApiCalls => "apicalls",
        BottomTab::Unpack => "unpack",
        BottomTab::Coverage => "coverage",
        BottomTab::Trace => "trace",
        BottomTab::Maps => "maps",
        BottomTab::Modules => "modules",
        BottomTab::Symbols => "symbols",
        BottomTab::Threads => "threads",
        BottomTab::History => "history",
        BottomTab::Diagnostics => "diagnostics",
        BottomTab::Mcp => "mcp",
        BottomTab::Console => "console",
    }
}

pub fn bottom_tab_from_key(key: &str) -> Option<BottomTab> {
    let tab = match key.trim().to_ascii_lowercase().as_str() {
        "breakpoints" | "bp" => BottomTab::Breakpoints,
        "patches" | "patch" => BottomTab::Patches,
        "watch" => BottomTab::Watch,
        "bookmarks" | "bookmark" | "bm" => BottomTab::Bookmarks,
        "apicalls" | "api" | "apitrace" => BottomTab::ApiCalls,
        "unpack" => BottomTab::Unpack,
        "coverage" => BottomTab::Coverage,
        "trace" => BottomTab::Trace,
        "maps" => BottomTab::Maps,
        "modules" => BottomTab::Modules,
        "symbols" => BottomTab::Symbols,
        "threads" => BottomTab::Threads,
        "history" => BottomTab::History,
        "diagnostics" | "events" | "diag" => BottomTab::Diagnostics,
        "mcp" | "journal" => BottomTab::Mcp,
        "console" => BottomTab::Console,
        _ => return None,
    };
    Some(tab)
}

pub fn bottom_tab_label(tab: BottomTab) -> &'static str {
    match tab {
        BottomTab::Breakpoints => "Breakpoints",
        BottomTab::Patches => "Patches",
        BottomTab::Watch => "Watch",
        BottomTab::Bookmarks => "Bookmarks",
        BottomTab::ApiCalls => "API Calls",
        BottomTab::Unpack => "Unpack",
        BottomTab::Coverage => "Coverage",
        BottomTab::Trace => "Trace",
        BottomTab::Maps => "Maps",
        BottomTab::Modules => "Modules",
        BottomTab::Symbols => "Symbols",
        BottomTab::Threads => "Threads",
        BottomTab::History => "History",
        BottomTab::Diagnostics => "Diagnostics",
        BottomTab::Mcp => "MCP",
        BottomTab::Console => "Console",
    }
}

pub fn add_favorite(favorites: &mut Vec<Favorite>, fav: Favorite) -> bool {
    if favorites.iter().any(|f| f.action == fav.action && f.label == fav.label) {
        return false;
    }
    favorites.push(fav);
    true
}

pub fn load_favorites() -> Vec<Favorite> {
    fs::read_to_string(favorites_path())
        .map(|text| parse_favorites(&text))
        .unwrap_or_default()
}

pub fn parse_favorites(text: &str) -> Vec<Favorite> {
    text.lines().filter_map(parse_line).collect()
}

fn parse_line(line: &str) -> Option<Favorite> {
    let mut parts = line.splitn(4, '\t');
    let kind = parts.next()?;
    let label = parts.next()?.replace('\n', " ");
    let payload = parts.next()?;
    let extra = parts.next().unwrap_or("");
    let action = match kind {
        "tab" => FavoriteAction::CenterTab(center_tab_from_key(payload)?),
        "btab" => FavoriteAction::BottomTab(bottom_tab_from_key(payload)?),
        "addr" => FavoriteAction::Address(u64::from_str_radix(payload.trim_start_matches("0x"), 16).ok()?),
        "cmd" => FavoriteAction::Command(payload.to_string()),
        "plugin" => FavoriteAction::PluginAction {
            plugin: payload.to_string(),
            action: extra.to_string(),
        },
        "script" => FavoriteAction::ScriptAction {
            script: payload.to_string(),
            action: extra.to_string(),
        },
        _ => return None,
    };
    Some(Favorite { label, action })
}

pub fn format_favorite(fav: &Favorite) -> String {
    let label = fav.label.replace(['\n', '\t'], " ");
    match &fav.action {
        FavoriteAction::CenterTab(t) => format!("tab\t{label}\t{}", center_tab_key(*t)),
        FavoriteAction::BottomTab(t) => format!("btab\t{label}\t{}", bottom_tab_key(*t)),
        FavoriteAction::Address(a) => format!("addr\t{label}\t0x{a:x}"),
        FavoriteAction::Command(c) => format!("cmd\t{label}\t{}", c.replace('\n', " ")),
        FavoriteAction::PluginAction { plugin, action } => {
            format!("plugin\t{label}\t{}\t{}", plugin.replace('\t', " "), action.replace('\t', " "))
        }
        FavoriteAction::ScriptAction { script, action } => {
            format!("script\t{label}\t{}\t{}", script.replace('\t', " "), action.replace('\t', " "))
        }
    }
}

pub fn save_favorites(favorites: &[Favorite]) -> io::Result<()> {
    let text = favorites
        .iter()
        .map(format_favorite)
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(favorites_path(), text)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CENTER_TABS: [CenterTab; 21] = [
        CenterTab::Disassembly,
        CenterTab::Cpu,
        CenterTab::Emulate,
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

    const BOTTOM_TABS: [BottomTab; 15] = [
        BottomTab::Breakpoints,
        BottomTab::Patches,
        BottomTab::Watch,
        BottomTab::Bookmarks,
        BottomTab::ApiCalls,
        BottomTab::Coverage,
        BottomTab::Trace,
        BottomTab::Maps,
        BottomTab::Modules,
        BottomTab::Symbols,
        BottomTab::Threads,
        BottomTab::History,
        BottomTab::Diagnostics,
        BottomTab::Mcp,
        BottomTab::Console,
    ];

    #[test]
    fn center_tab_keys_roundtrip_for_all_tabs() {
        for tab in CENTER_TABS {
            let key = center_tab_key(tab);
            assert_eq!(center_tab_from_key(key), Some(tab));
        }
    }

    #[test]
    fn bottom_tab_keys_roundtrip_for_all_tabs() {
        for tab in BOTTOM_TABS {
            let key = bottom_tab_key(tab);
            assert_eq!(bottom_tab_from_key(key), Some(tab));
        }
    }

    #[test]
    fn center_tab_keys_are_unique() {
        let mut keys: Vec<&str> = CENTER_TABS.iter().map(|t| center_tab_key(*t)).collect();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), CENTER_TABS.len());
    }

    #[test]
    fn center_tab_aliases_and_case_are_accepted() {
        assert_eq!(center_tab_from_key("  DISASM "), Some(CenterTab::Disassembly));
        assert_eq!(center_tab_from_key("funcs"), Some(CenterTab::Functions));
        assert_eq!(center_tab_from_key("decompile"), Some(CenterTab::Decompiler));
        assert_eq!(center_tab_from_key("controlflow"), Some(CenterTab::Cfg));
        assert_eq!(center_tab_from_key("refs"), Some(CenterTab::References));
        assert_eq!(center_tab_from_key("search"), Some(CenterTab::Searchers));
        assert_eq!(center_tab_from_key("info"), Some(CenterTab::FileInfo));
    }

    #[test]
    fn unknown_tab_keys_return_none() {
        assert_eq!(center_tab_from_key("bogus"), None);
        assert_eq!(center_tab_from_key(""), None);
        assert_eq!(bottom_tab_from_key("bogus"), None);
    }

    #[test]
    fn bottom_tab_aliases_and_labels() {
        assert_eq!(bottom_tab_from_key("BP"), Some(BottomTab::Breakpoints));
        assert_eq!(bottom_tab_label(BottomTab::Console), "Console");
        assert_eq!(center_tab_label(CenterTab::Cfg), "Control Flow");
        assert_eq!(center_tab_label(CenterTab::FileInfo), "File Info & Flags");
        assert_eq!(center_tab_label(CenterTab::Security), "Security & Monitors");
    }

    #[test]
    fn favorites_roundtrip_all_action_kinds() {
        let favorites = vec![
            Favorite {
                label: String::from("Hex view"),
                action: FavoriteAction::CenterTab(CenterTab::Hex),
            },
            Favorite {
                label: String::from("Console"),
                action: FavoriteAction::BottomTab(BottomTab::Console),
            },
            Favorite {
                label: String::from("Entry point"),
                action: FavoriteAction::Address(0x14000_1234),
            },
            Favorite {
                label: String::from("Strings"),
                action: FavoriteAction::Command(String::from("search ascii This")),
            },
            Favorite {
                label: String::from("Plugin action"),
                action: FavoriteAction::PluginAction {
                    plugin: String::from("Tools"),
                    action: String::from("Run"),
                },
            },
            Favorite {
                label: String::from("Script action"),
                action: FavoriteAction::ScriptAction {
                    script: String::from("Demo"),
                    action: String::from("Analyze"),
                },
            },
        ];
        let text = favorites.iter().map(format_favorite).collect::<Vec<_>>().join("\n");
        assert_eq!(parse_favorites(&text), favorites);
    }

    #[test]
    fn format_favorite_sanitizes_label_and_command() {
        let fav = Favorite {
            label: String::from("line1\nline2\tend"),
            action: FavoriteAction::Command(String::from("log a\nb")),
        };
        let line = format_favorite(&fav);
        assert_eq!(line, "cmd\tline1 line2 end\tlog a b");
        assert_eq!(parse_favorites(&line).len(), 1);
    }

    #[test]
    fn parse_favorites_skips_malformed_lines() {
        let text = "bogus\tlabel\tvalue\ntab\tlabel\tnot-a-tab\naddr\tBad\tzzzz\ncmd\tOk\tlog hi\n";
        let parsed = parse_favorites(text);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].label, "Ok");
    }

    #[test]
    fn parse_favorite_address_accepts_hex_prefix() {
        let parsed = parse_favorites("addr\tEntry\t0x1a2b\n");
        assert_eq!(parsed[0].action, FavoriteAction::Address(0x1a2b));
    }

    #[test]
    fn add_favorite_rejects_duplicates() {
        let mut favorites = Vec::new();
        let fav = Favorite {
            label: String::from("Hex"),
            action: FavoriteAction::CenterTab(CenterTab::Hex),
        };
        assert!(add_favorite(&mut favorites, fav.clone()));
        assert!(!add_favorite(&mut favorites, fav));
        let other = Favorite {
            label: String::from("Other label"),
            action: FavoriteAction::CenterTab(CenterTab::Hex),
        };
        assert!(add_favorite(&mut favorites, other));
        assert_eq!(favorites.len(), 2);
    }
}
