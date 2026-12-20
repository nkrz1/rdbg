use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use rdbg_core::Address;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TargetAnnotations {
    pub comments: BTreeMap<String, String>,
    pub labels: BTreeMap<String, String>,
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

pub fn annotations_path(target: &str) -> PathBuf {
    PathBuf::from("annotations").join(format!(
        "{}_{:016x}.json",
        sanitize_name(target),
        path_hash(target)
    ))
}

pub fn load(target: &str) -> TargetAnnotations {
    fs::read_to_string(annotations_path(target))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

pub fn save(target: &str, annotations: &TargetAnnotations) -> io::Result<()> {
    let path = annotations_path(target);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let text = serde_json::to_string_pretty(annotations)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    fs::write(path, text)
}

pub fn to_address_map(entries: &BTreeMap<String, String>) -> HashMap<Address, String> {
    entries
        .iter()
        .filter_map(|(key, value)| {
            let addr = Address::from_str_radix(key.trim_start_matches("0x"), 16).ok()?;
            Some((addr, value.clone()))
        })
        .collect()
}

pub fn from_address_map(map: &HashMap<Address, String>) -> BTreeMap<String, String> {
    map.iter()
        .map(|(addr, value)| (format!("0x{addr:x}"), value.clone()))
        .collect()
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
    fn address_map_roundtrip() {
        let mut map = HashMap::new();
        map.insert(0x140001000, String::from("entry"));
        let encoded = from_address_map(&map);
        assert_eq!(encoded.get("0x140001000").map(String::as_str), Some("entry"));
        assert_eq!(to_address_map(&encoded), map);
    }

    #[test]
    fn annotations_serialize_roundtrip() {
        let mut annotations = TargetAnnotations::default();
        annotations.comments.insert(String::from("0x1000"), String::from("note"));
        annotations.labels.insert(String::from("0x2000"), String::from("main"));
        let text = serde_json::to_string(&annotations).unwrap();
        let decoded: TargetAnnotations = serde_json::from_str(&text).unwrap();
        assert_eq!(decoded, annotations);
    }
}
