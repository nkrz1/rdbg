use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShortcutAction {
    pub id: &'static str,
    pub label: &'static str,
    pub default_binding: &'static str,
}

pub const SHORTCUT_ACTIONS: &[ShortcutAction] = &[
    ShortcutAction { id: "help", label: "Shortcut help", default_binding: "F1" },
    ShortcutAction { id: "toggle_breakpoint", label: "Toggle software breakpoint at cursor", default_binding: "F2" },
    ShortcutAction { id: "next_breakpoint", label: "Go to next breakpoint", default_binding: "F3" },
    ShortcutAction { id: "run_to_cursor", label: "Run to cursor", default_binding: "F4" },
    ShortcutAction { id: "decompile", label: "Decompile at cursor", default_binding: "F5" },
    ShortcutAction { id: "step_into", label: "Step into", default_binding: "F7" },
    ShortcutAction { id: "step_over", label: "Step over", default_binding: "F8" },
    ShortcutAction { id: "continue_run", label: "Continue", default_binding: "F9" },
    ShortcutAction { id: "until_return", label: "Until return", default_binding: "Ctrl+F9" },
    ShortcutAction { id: "assemble", label: "Assemble at cursor", default_binding: "Space" },
    ShortcutAction { id: "comment", label: "Add / edit comment", default_binding: ";" },
    ShortcutAction { id: "label", label: "Set / edit label", default_binding: ":" },
    ShortcutAction { id: "bookmark", label: "Add / edit bookmark at cursor", default_binding: "Ctrl+D" },
    ShortcutAction { id: "xrefs", label: "Xrefs to cursor", default_binding: "X" },
    ShortcutAction { id: "cfg", label: "Open Control Flow graph", default_binding: "G" },
    ShortcutAction { id: "hex", label: "Follow in Hex", default_binding: "H" },
    ShortcutAction { id: "maps", label: "Open Maps panel", default_binding: "M" },
    ShortcutAction { id: "breakpoints", label: "Open Breakpoints panel", default_binding: "B" },
    ShortcutAction { id: "cpu", label: "Open CPU view", default_binding: "C" },
    ShortcutAction { id: "disassembly", label: "Open Disassembly view", default_binding: "D" },
    ShortcutAction { id: "goto", label: "Go to address / expression", default_binding: "Ctrl+G" },
    ShortcutAction { id: "calculator", label: "Open hex / decimal calculator", default_binding: "Ctrl+Shift+C" },
    ShortcutAction { id: "palette", label: "Command palette", default_binding: "Ctrl+P, Ctrl+Shift+P, Ctrl+K" },
    ShortcutAction { id: "patch_undo", label: "Revert the last live patch", default_binding: "Ctrl+Z" },
    ShortcutAction { id: "patch_redo", label: "Redo the last reverted patch", default_binding: "Ctrl+Y" },
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyChord {
    pub ctrl: bool,
    pub shift: bool,
    pub alt: bool,
    pub key: String,
}

const NAMED_KEYS: &[&str] = &[
    "Space", "Semicolon", "Colon", "Comma", "Period", "Slash", "Minus", "Equals", "Enter",
    "Escape", "Tab", "Backspace", "Delete", "Insert", "Home", "End", "PageUp", "PageDown",
    "ArrowUp", "ArrowDown", "ArrowLeft", "ArrowRight",
];

fn canonical_key(name: &str) -> Option<String> {
    let trimmed = name.trim();
    if trimmed.len() == 1 {
        let ch = trimmed.chars().next()?;
        if ch.is_ascii_alphanumeric() {
            return Some(ch.to_ascii_uppercase().to_string());
        }
        let symbol = match ch {
            ';' => Some("Semicolon"),
            ':' => Some("Colon"),
            ',' => Some("Comma"),
            '.' => Some("Period"),
            '/' => Some("Slash"),
            '-' => Some("Minus"),
            '=' => Some("Equals"),
            _ => None,
        };
        if let Some(name) = symbol {
            return Some(name.to_string());
        }
    }
    if let Some(found) = NAMED_KEYS.iter().find(|key| key.eq_ignore_ascii_case(trimmed)) {
        return Some((*found).to_string());
    }
    let upper = trimmed.to_ascii_uppercase();
    if let Some(rest) = upper.strip_prefix('F') {
        if let Ok(number) = rest.parse::<u8>() {
            if (1..=12).contains(&number) {
                return Some(format!("F{number}"));
            }
        }
    }
    None
}

pub fn parse_key_chord(text: &str) -> Option<KeyChord> {
    let tokens: Vec<&str> = text.split('+').map(str::trim).collect();
    let (key_token, modifier_tokens) = tokens.split_last()?;
    let key = canonical_key(key_token)?;
    let mut chord = KeyChord {
        ctrl: false,
        shift: false,
        alt: false,
        key,
    };
    for token in modifier_tokens {
        let lower = token.to_ascii_lowercase();
        match lower.as_str() {
            "ctrl" | "control" => chord.ctrl = true,
            "shift" => chord.shift = true,
            "alt" => chord.alt = true,
            _ => return None,
        }
    }
    Some(chord)
}

pub fn format_key_chord(chord: &KeyChord) -> String {
    let mut parts = Vec::new();
    if chord.ctrl {
        parts.push(String::from("Ctrl"));
    }
    if chord.shift {
        parts.push(String::from("Shift"));
    }
    if chord.alt {
        parts.push(String::from("Alt"));
    }
    let key = match chord.key.as_str() {
        "Semicolon" => ";",
        "Colon" => ":",
        "Comma" => ",",
        "Period" => ".",
        "Slash" => "/",
        "Minus" => "-",
        "Equals" => "=",
        other => other,
    };
    parts.push(key.to_string());
    parts.join("+")
}

pub fn parse_binding_list(spec: &str) -> Option<Vec<KeyChord>> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Some(Vec::new());
    }
    let mut chords = Vec::new();
    for item in trimmed.split(',') {
        let item = item.trim();
        if item.is_empty() {
            return None;
        }
        let chord = parse_key_chord(item)?;
        if chords.contains(&chord) {
            return None;
        }
        chords.push(chord);
    }
    Some(chords)
}

pub fn normalize_shortcut_spec(spec: &str) -> std::result::Result<String, String> {
    let chords = parse_binding_list(spec).ok_or_else(|| format!("invalid shortcut: {spec}"))?;
    Ok(chords
        .iter()
        .map(format_key_chord)
        .collect::<Vec<_>>()
        .join(", "))
}

pub fn default_shortcut_bindings() -> BTreeMap<String, String> {
    SHORTCUT_ACTIONS
        .iter()
        .map(|action| (action.id.to_string(), action.default_binding.to_string()))
        .collect()
}

pub fn normalize_shortcut_bindings(
    bindings: &BTreeMap<String, String>,
) -> std::result::Result<BTreeMap<String, String>, String> {
    let mut normalized = BTreeMap::new();
    for action in SHORTCUT_ACTIONS {
        let spec = bindings
            .get(action.id)
            .map(String::as_str)
            .unwrap_or(action.default_binding);
        normalized.insert(action.id.to_string(), normalize_shortcut_spec(spec)?);
    }
    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shortcut_action_ids_are_unique() {
        let mut ids: Vec<&str> = SHORTCUT_ACTIONS.iter().map(|a| a.id).collect();
        let total = ids.len();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), total);
    }

    #[test]
    fn default_bindings_normalize_cleanly() {
        let bindings = default_shortcut_bindings();
        let normalized = normalize_shortcut_bindings(&bindings).unwrap();
        assert_eq!(normalized, bindings);
    }

    #[test]
    fn parse_key_chord_handles_modifiers_and_aliases() {
        let chord = parse_key_chord("shift+ctrl+f9").unwrap();
        assert_eq!(
            chord,
            KeyChord { ctrl: true, shift: true, alt: false, key: String::from("F9") }
        );
        assert_eq!(format_key_chord(&chord), "Ctrl+Shift+F9");
        assert_eq!(parse_key_chord(";").unwrap().key, "Semicolon");
        assert_eq!(parse_key_chord("space").unwrap().key, "Space");
        assert_eq!(parse_key_chord("bogus").is_none(), true);
        assert!(parse_key_chord("Ctrl+").is_none());
        assert!(parse_key_chord("Ctrl+F13").is_none());
    }

    #[test]
    fn parse_binding_list_rejects_empty_items_and_duplicates() {
        assert!(parse_binding_list("Ctrl+P, Ctrl+Shift+P, Ctrl+K").unwrap().len() == 3);
        assert_eq!(parse_binding_list("").unwrap(), Vec::new());
        assert!(parse_binding_list("Ctrl+P,,Ctrl+K").is_none());
        assert!(parse_binding_list("Ctrl+P, ctrl+p").is_none());
        assert_eq!(normalize_shortcut_spec(" ctrl+p ").unwrap(), "Ctrl+P");
    }

    #[test]
    fn normalize_bindings_fills_missing_actions_with_defaults() {
        let mut bindings = BTreeMap::new();
        bindings.insert(String::from("help"), String::from(""));
        let normalized = normalize_shortcut_bindings(&bindings).unwrap();
        assert_eq!(normalized.get("help").map(String::as_str), Some(""));
        assert_eq!(normalized.get("goto").map(String::as_str), Some("Ctrl+G"));
    }
}
