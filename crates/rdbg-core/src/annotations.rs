use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::hex::parse_hex_u64;
use crate::types::Address;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TargetAnnotations {
    pub comments: BTreeMap<Address, String>,
    pub labels: BTreeMap<Address, String>,
}

fn path_hash(target: &str) -> u64 {
    let lower = target.replace('/', "\\").to_ascii_lowercase();
    let mut hash = 0xcbf29ce484222325u64;
    for byte in lower.as_bytes() {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn sanitize_name(target: &str) -> String {
    let name = Path::new(target)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("target");
    let cleaned: String = name
        .chars()
        .map(|c| {
            let lower = c.to_ascii_lowercase();
            if lower.is_ascii_alphanumeric() || lower == '.' || lower == '-' {
                lower
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        String::from("target")
    } else {
        cleaned
    }
}

pub(crate) fn target_data_path(dir: &str, extension: &str, target: &str) -> PathBuf {
    PathBuf::from(dir).join(format!(
        "{}_{:016x}.{extension}",
        sanitize_name(target),
        path_hash(target)
    ))
}

pub fn annotations_path(target: &str) -> PathBuf {
    target_data_path("annotations", "txt", target)
}

pub(crate) fn escape_text(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace(['\n', '\r'], "\\n")
}

pub(crate) fn unescape_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('t') => out.push('\t'),
            Some('n') => out.push('\n'),
            Some('\\') => out.push('\\'),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

pub fn format_annotations(annotations: &TargetAnnotations) -> String {
    let mut lines = Vec::new();
    for (addr, text) in &annotations.labels {
        lines.push(format!("label\t0x{addr:x}\t{}", escape_text(text)));
    }
    for (addr, text) in &annotations.comments {
        lines.push(format!("comment\t0x{addr:x}\t{}", escape_text(text)));
    }
    lines.join("\n")
}

pub fn parse_annotations(text: &str) -> TargetAnnotations {
    let mut annotations = TargetAnnotations::default();
    for line in text.lines() {
        let mut parts = line.splitn(3, '\t');
        let kind = parts.next().unwrap_or("");
        let addr_text = parts.next().unwrap_or("");
        let body = parts.next().unwrap_or("");
        let Some(addr) = parse_hex_u64(addr_text) else {
            continue;
        };
        let body = unescape_text(body);
        if body.trim().is_empty() {
            continue;
        }
        match kind {
            "label" => {
                annotations.labels.insert(addr, body);
            }
            "comment" => {
                annotations.comments.insert(addr, body);
            }
            _ => {}
        }
    }
    annotations
}

pub fn load_annotations_file(path: &Path) -> TargetAnnotations {
    fs::read_to_string(path)
        .map(|text| parse_annotations(&text))
        .unwrap_or_default()
}

pub fn save_annotations_file(path: &Path, annotations: &TargetAnnotations) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(path, format_annotations(annotations))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnnotationKind {
    Label,
    Comment,
}

impl AnnotationKind {
    pub fn noun(self) -> &'static str {
        match self {
            AnnotationKind::Label => "label",
            AnnotationKind::Comment => "comment",
        }
    }
}

impl TargetAnnotations {
    pub fn set(&mut self, kind: AnnotationKind, addr: Address, text: &str) {
        let map = match kind {
            AnnotationKind::Label => &mut self.labels,
            AnnotationKind::Comment => &mut self.comments,
        };
        if text.trim().is_empty() {
            map.remove(&addr);
        } else {
            map.insert(addr, text.trim().to_string());
        }
    }

    pub fn remove(&mut self, kind: AnnotationKind, addr: Address) -> bool {
        let map = match kind {
            AnnotationKind::Label => &mut self.labels,
            AnnotationKind::Comment => &mut self.comments,
        };
        map.remove(&addr).is_some()
    }

    pub fn list_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for (addr, text) in &self.labels {
            lines.push(format!("label 0x{addr:x} {text}"));
        }
        for (addr, text) in &self.comments {
            lines.push(format!("comment 0x{addr:x} {text}"));
        }
        lines
    }

    pub fn load(target: &str) -> Self {
        load_annotations_file(&annotations_path(target))
    }

    pub fn save(&self, target: &str) -> io::Result<()> {
        save_annotations_file(&annotations_path(target), self)
    }

    pub fn remove_empty(&mut self) {
        self.labels.retain(|_, text| !text.trim().is_empty());
        self.comments.retain(|_, text| !text.trim().is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_is_stable_and_differs_for_same_file_name() {
        let a = annotations_path(r"C:\one\app.exe");
        let b = annotations_path(r"C:\two\app.exe");
        assert_ne!(a, b);
        assert_eq!(a, annotations_path(r"c:/one/APP.EXE"));
        assert!(a.file_name().unwrap().to_string_lossy().starts_with("app.exe_"));
    }

    #[test]
    fn annotations_format_and_parse_roundtrip() {
        let mut annotations = TargetAnnotations::default();
        annotations.labels.insert(0x140001000, String::from("main\tentry"));
        annotations.comments.insert(0x140001010, String::from("line1\nline2\\end"));
        let text = format_annotations(&annotations);
        assert_eq!(parse_annotations(&text), annotations);
    }

    #[test]
    fn parse_annotations_skips_bad_lines_and_empty_text() {
        let parsed = parse_annotations(
            "label\t0x1000\thello\nbogus\t0x2000\tx\nlabel\t0x3000\t\ncomment\tzzzz\tnope\ncomment\t0x4000\tnote\n",
        );
        assert_eq!(parsed.labels.len(), 1);
        assert_eq!(parsed.labels.get(&0x1000).map(String::as_str), Some("hello"));
        assert_eq!(parsed.comments.len(), 1);
        assert_eq!(parsed.comments.get(&0x4000).map(String::as_str), Some("note"));
    }

    #[test]
    fn set_remove_and_list_annotations() {
        let mut annotations = TargetAnnotations::default();
        annotations.set(AnnotationKind::Label, 0x1000, "main");
        annotations.set(AnnotationKind::Comment, 0x2000, "note");
        annotations.set(AnnotationKind::Label, 0x1000, "  ");
        assert!(annotations.labels.is_empty());
        assert_eq!(annotations.list_lines(), vec![String::from("comment 0x2000 note")]);
        assert!(annotations.remove(AnnotationKind::Comment, 0x2000));
        assert!(!annotations.remove(AnnotationKind::Comment, 0x2000));
    }
}
