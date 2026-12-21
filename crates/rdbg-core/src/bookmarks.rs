use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::annotations::{escape_text, target_data_path, unescape_text};
use crate::hex::parse_hex_u64;
use crate::types::Address;

pub const BOOKMARK_COLORS: &[&str] = &[
    "yellow", "red", "orange", "green", "cyan", "blue", "purple",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bookmark {
    pub text: String,
    pub color: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Bookmarks {
    pub entries: BTreeMap<Address, Bookmark>,
}

pub fn normalize_bookmark_color(name: &str) -> Option<&'static str> {
    let trimmed = name.trim();
    BOOKMARK_COLORS
        .iter()
        .copied()
        .find(|color| color.eq_ignore_ascii_case(trimmed))
}

pub fn bookmarks_path(target: &str) -> PathBuf {
    target_data_path("bookmarks", "txt", target)
}

pub fn format_bookmarks(bookmarks: &Bookmarks) -> String {
    bookmarks
        .entries
        .iter()
        .map(|(addr, bm)| {
            format!("0x{addr:x}\t{}\t{}", bm.color, escape_text(&bm.text))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn parse_bookmarks(text: &str) -> Bookmarks {
    let mut bookmarks = Bookmarks::default();
    for line in text.lines() {
        let mut parts = line.splitn(3, '\t');
        let addr_text = parts.next().unwrap_or("");
        let color_text = parts.next().unwrap_or("");
        let body = parts.next().unwrap_or("");
        let Some(addr) = parse_hex_u64(addr_text) else {
            continue;
        };
        let color = normalize_bookmark_color(color_text).unwrap_or("yellow");
        bookmarks.entries.insert(
            addr,
            Bookmark {
                text: unescape_text(body),
                color: color.to_string(),
            },
        );
    }
    bookmarks
}

pub fn load_bookmarks_file(path: &Path) -> Bookmarks {
    fs::read_to_string(path)
        .map(|text| parse_bookmarks(&text))
        .unwrap_or_default()
}

pub fn save_bookmarks_file(path: &Path, bookmarks: &Bookmarks) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(path, format_bookmarks(bookmarks))
}

impl Bookmarks {
    pub fn load(target: &str) -> Self {
        load_bookmarks_file(&bookmarks_path(target))
    }

    pub fn save(&self, target: &str) -> io::Result<()> {
        save_bookmarks_file(&bookmarks_path(target), self)
    }

    pub fn set(
        &mut self,
        addr: Address,
        text: &str,
        color: Option<&str>,
    ) -> std::result::Result<String, String> {
        let resolved_color = match color {
            Some(name) => normalize_bookmark_color(name)
                .ok_or_else(|| format!("unknown bookmark color: {name}"))?
                .to_string(),
            None => self
                .entries
                .get(&addr)
                .map(|bm| bm.color.clone())
                .unwrap_or_else(|| String::from("yellow")),
        };
        self.entries.insert(
            addr,
            Bookmark {
                text: text.trim().to_string(),
                color: resolved_color.clone(),
            },
        );
        Ok(resolved_color)
    }

    pub fn remove(&mut self, addr: Address) -> bool {
        self.entries.remove(&addr).is_some()
    }

    pub fn list_lines(&self) -> Vec<String> {
        self.entries
            .iter()
            .map(|(addr, bm)| format!("0x{addr:x} [{}] {}", bm.color, bm.text))
            .collect()
    }
}

pub fn bookmark_action(
    bookmarks: &mut Bookmarks,
    action: Option<&str>,
    addr: Option<Address>,
    text: &str,
    color: Option<&str>,
) -> std::result::Result<Vec<String>, String> {
    match action.unwrap_or("list").trim().to_ascii_lowercase().as_str() {
        "list" => {
            let lines = bookmarks.list_lines();
            if lines.is_empty() {
                Ok(vec![String::from("(no bookmarks)")])
            } else {
                Ok(lines)
            }
        }
        "set" | "add" => {
            let addr = addr.ok_or_else(|| String::from("usage: bookmark <addr> [color] [text]"))?;
            let color_name = bookmarks.set(addr, text, color)?;
            let trimmed = text.trim();
            if trimmed.is_empty() {
                Ok(vec![format!("bookmark set at 0x{addr:x} [{color_name}]")])
            } else {
                Ok(vec![format!(
                    "bookmark set at 0x{addr:x} [{color_name}]: {trimmed}"
                )])
            }
        }
        "remove" | "delete" => {
            let addr = addr.ok_or_else(|| String::from("usage: bookmark remove <addr>"))?;
            if bookmarks.remove(addr) {
                Ok(vec![format!("bookmark removed at 0x{addr:x}")])
            } else {
                Ok(vec![format!("no bookmark at 0x{addr:x}")])
            }
        }
        "clear" => {
            let count = bookmarks.entries.len();
            bookmarks.entries.clear();
            Ok(vec![format!("bookmarks cleared ({count})")])
        }
        other => Err(format!("unknown bookmark action: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bookmarks_format_parse_roundtrip() {
        let mut bookmarks = Bookmarks::default();
        bookmarks.set(0x140001000, "crypto loop\tmain", Some("red")).unwrap();
        bookmarks.set(0x140002000, "", None).unwrap();
        let text = format_bookmarks(&bookmarks);
        assert_eq!(parse_bookmarks(&text), bookmarks);
        assert_eq!(bookmarks.entries.get(&0x140001000).unwrap().color, "red");
        assert_eq!(bookmarks.entries.get(&0x140002000).unwrap().color, "yellow");
    }

    #[test]
    fn bookmarks_path_is_per_target() {
        assert_ne!(bookmarks_path(r"C:\a\app.exe"), bookmarks_path(r"C:\b\app.exe"));
        assert!(bookmarks_path(r"C:\a\app.exe")
            .to_string_lossy()
            .starts_with("bookmarks"));
    }

    #[test]
    fn bookmark_action_validates_color_and_handles_actions() {
        let mut bookmarks = Bookmarks::default();
        assert!(bookmark_action(&mut bookmarks, Some("set"), Some(0x1000), "x", Some("pink")).is_err());
        let out = bookmark_action(&mut bookmarks, Some("set"), Some(0x1000), "entry", Some("GREEN")).unwrap();
        assert!(out[0].contains("green"));
        assert_eq!(bookmarks.entries.get(&0x1000).unwrap().text, "entry");
        assert!(bookmark_action(&mut bookmarks, Some("list"), None, "", None)
            .unwrap()[0]
            .contains("0x1000 [green] entry"));
        assert!(bookmark_action(&mut bookmarks, Some("remove"), Some(0x1000), "", None)
            .unwrap()[0]
            .contains("removed"));
        assert!(bookmark_action(&mut bookmarks, Some("list"), None, "", None).unwrap()[0]
            .contains("(no bookmarks)"));
        assert!(bookmark_action(&mut bookmarks, Some("clear"), None, "", None).is_ok());
        assert!(bookmark_action(&mut bookmarks, Some("bogus"), None, "", None).is_err());
    }

    #[test]
    fn parse_bookmarks_skips_invalid_lines_and_defaults_color() {
        let parsed = parse_bookmarks("0x2000\tweird\tnote\nzzzz\tline\n0x1000\tblue\thi\n");
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(parsed.entries.get(&0x2000).unwrap().color, "yellow");
        assert_eq!(parsed.entries.get(&0x1000).unwrap().color, "blue");
    }
}
