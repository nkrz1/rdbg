use std::collections::HashMap;

use rdbg_core::Address;

pub(crate) fn parse_sub_token(token: &str) -> Option<Address> {
    let rest = token.strip_prefix("sub_")?;
    let hex = rest
        .strip_prefix("0x")
        .or_else(|| rest.strip_prefix("0X"))
        .unwrap_or(rest);
    if hex.is_empty() || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

pub fn apply_symbol_names(text: &str, symbols: &[(Address, String)]) -> String {
    let known: HashMap<Address, &str> = symbols
        .iter()
        .filter(|(_, name)| !name.is_empty() && !name.starts_with("sub_"))
        .map(|(addr, name)| (*addr, name.as_str()))
        .collect();
    if known.is_empty() {
        return text.to_string();
    }
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            while i < chars.len() {
                out.push(chars[i]);
                let done = chars[i] == '\n';
                i += 1;
                if done {
                    break;
                }
            }
        } else if c == '"' || c == '\'' {
            let quote = c;
            out.push(c);
            i += 1;
            while i < chars.len() {
                let current = chars[i];
                out.push(current);
                i += 1;
                if current == '\\' && i < chars.len() {
                    out.push(chars[i]);
                    i += 1;
                } else if current == quote {
                    break;
                }
            }
        } else if c.is_ascii_alphanumeric() || c == '_' {
            let start = i;
            i += 1;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            let token: String = chars[start..i].iter().collect();
            if let Some(addr) = parse_sub_token(&token) {
                if let Some(name) = known.get(&addr) {
                    out.push_str(name);
                    continue;
                }
            }
            out.push_str(&token);
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn symbols() -> Vec<(Address, String)> {
        vec![
            (0x140001000, String::from("rdbg_add")),
            (0x140001020, String::from("rdbg_checksum")),
            (0x140001040, String::from("sub_140001040")),
        ]
    }

    #[test]
    fn replaces_known_sub_tokens_with_symbol_names() {
        let text = "return rdbg_add(sub_140001020(x), sub_140001040(y));";
        assert_eq!(
            apply_symbol_names(text, &symbols()),
            "return rdbg_add(rdbg_checksum(x), sub_140001040(y));"
        );
    }

    #[test]
    fn replaces_leading_zero_sub_tokens() {
        let text = "call sub_0000000140001000();";
        assert_eq!(
            apply_symbol_names(text, &symbols()),
            "call rdbg_add();"
        );
    }

    #[test]
    fn leaves_strings_and_line_comments_unchanged() {
        let text = "s = \"sub_140001000\"; // sub_140001020\nv = sub_140001000;";
        assert_eq!(
            apply_symbol_names(text, &symbols()),
            "s = \"sub_140001000\"; // sub_140001020\nv = rdbg_add;"
        );
    }

    #[test]
    fn keeps_unknown_and_malformed_sub_tokens() {
        let text = "sub_140001000 sub_14000zzzz sub_ xsub_140001000";
        assert_eq!(
            apply_symbol_names(text, &symbols()),
            "rdbg_add sub_14000zzzz sub_ xsub_140001000"
        );
    }

    #[test]
    fn empty_symbols_return_original_text() {
        let text = "return sub_140001000();";
        assert_eq!(apply_symbol_names(text, &[]), text);
    }
}
