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
        CenterTab::Strings => "strings",
        CenterTab::Imports => "imports",
        CenterTab::Exports => "exports",
        CenterTab::Sections => "sections",
        CenterTab::FileInfo => "fileinfo",
        CenterTab::Iocs => "iocs",
        CenterTab::Security => "security",
    }
}

pub fn center_tab_from_key(key: &str) -> Option<CenterTab> {
    let tab = match key.trim().to_ascii_lowercase().as_str() {
        "disassembly" | "disasm" => CenterTab::Disassembly,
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
        "strings" => CenterTab::Strings,
        "imports" => CenterTab::Imports,
        "exports" => CenterTab::Exports,
        "sections" => CenterTab::Sections,
        "fileinfo" | "info" => CenterTab::FileInfo,
        "iocs" => CenterTab::Iocs,
        "security" => CenterTab::Security,
        _ => return None,
    };
    Some(tab)
}

pub fn center_tab_label(tab: CenterTab) -> &'static str {
    match tab {
        CenterTab::Disassembly => "Disassembly",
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
        CenterTab::Strings => "Strings",
        CenterTab::Imports => "Imports",
        CenterTab::Exports => "Exports",
        CenterTab::Sections => "Sections",
        CenterTab::FileInfo => "File Info & Flags",
        CenterTab::Iocs => "IOCs",
        CenterTab::Security => "Security & Monitors",
    }
}

pub fn bottom_tab_key(tab: BottomTab) -> &'static str {
    match tab {
        BottomTab::Breakpoints => "breakpoints",
        BottomTab::Watch => "watch",
        BottomTab::Coverage => "coverage",
        BottomTab::Trace => "trace",
        BottomTab::Maps => "maps",
        BottomTab::Modules => "modules",
        BottomTab::Threads => "threads",
        BottomTab::Console => "console",
    }
}

pub fn bottom_tab_from_key(key: &str) -> Option<BottomTab> {
    let tab = match key.trim().to_ascii_lowercase().as_str() {
        "breakpoints" | "bp" => BottomTab::Breakpoints,
        "watch" => BottomTab::Watch,
        "coverage" => BottomTab::Coverage,
        "trace" => BottomTab::Trace,
        "maps" => BottomTab::Maps,
        "modules" => BottomTab::Modules,
        "threads" => BottomTab::Threads,
        "console" => BottomTab::Console,
        _ => return None,
    };
    Some(tab)
}

pub fn bottom_tab_label(tab: BottomTab) -> &'static str {
    match tab {
        BottomTab::Breakpoints => "Breakpoints",
        BottomTab::Watch => "Watch",
        BottomTab::Coverage => "Coverage",
        BottomTab::Trace => "Trace",
        BottomTab::Maps => "Maps",
        BottomTab::Modules => "Modules",
        BottomTab::Threads => "Threads",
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
