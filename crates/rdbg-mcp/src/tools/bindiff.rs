use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FunctionDiffKind {
    Unchanged,
    Modified,
    Added,
    Removed,
}

impl FunctionDiffKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Unchanged => "unchanged",
            Self::Modified => "modified",
            Self::Added => "added",
            Self::Removed => "removed",
        }
    }
}

#[derive(Debug, Clone)]
pub struct FunctionDiff {
    pub name: String,
    pub rva: u64,
    pub kind: FunctionDiffKind,
    pub old_size: usize,
    pub new_size: usize,
    pub changed_bytes: usize,
}

#[derive(Debug, Clone, Default)]
pub struct BinDiff {
    pub functions: Vec<FunctionDiff>,
    pub added: usize,
    pub removed: usize,
    pub modified: usize,
    pub unchanged: usize,
}

const MAX_FUNCTION_BYTES: usize = 0x10_0000;

fn function_key(pe: &PeImage, func: &FunctionInfo) -> String {
    let rva = func.address.saturating_sub(pe.info.image_base);
    if func.kind == "export" {
        format!("name:{}", func.name.to_ascii_lowercase())
    } else {
        format!("rva:{rva:x}")
    }
}

fn read_function_bytes(pe: &PeImage, func: &FunctionInfo) -> Vec<u8> {
    let size = (func.size as usize).clamp(1, MAX_FUNCTION_BYTES);
    pe.read_exact(func.address, size)
        .unwrap_or_else(|_| vec![0u8; size])
}

fn count_changed_bytes(old: &[u8], new: &[u8]) -> usize {
    let max_len = old.len().max(new.len());
    (0..max_len)
        .filter(|&i| old.get(i).copied() != new.get(i).copied())
        .count()
}

pub fn diff_pe_images(old: &PeImage, new: &PeImage) -> BinDiff {
    let old_funcs = discover_pe_functions(old);
    let new_funcs = discover_pe_functions(new);
    let old_map: BTreeMap<String, &FunctionInfo> = old_funcs
        .iter()
        .map(|func| (function_key(old, func), func))
        .collect();
    let new_map: BTreeMap<String, &FunctionInfo> = new_funcs
        .iter()
        .map(|func| (function_key(new, func), func))
        .collect();
    let mut keys: Vec<&String> = old_map.keys().chain(new_map.keys()).collect();
    keys.sort();
    keys.dedup();
    let mut diff = BinDiff::default();
    for key in keys {
        let old_func = old_map.get(key).copied();
        let new_func = new_map.get(key).copied();
        let reference = new_func.or(old_func);
        let Some(reference) = reference else {
            continue;
        };
        let rva = reference.address.saturating_sub(new.info.image_base);
        let name = reference.name.clone();
        if let (Some(old_func), Some(new_func)) = (old_func, new_func) {
            let old_bytes = read_function_bytes(old, old_func);
            let new_bytes = read_function_bytes(new, new_func);
            let changed = count_changed_bytes(&old_bytes, &new_bytes);
            let kind = if changed == 0 && old_func.size == new_func.size {
                FunctionDiffKind::Unchanged
            } else {
                FunctionDiffKind::Modified
            };
            let entry = FunctionDiff {
                name,
                rva,
                kind,
                old_size: old_func.size as usize,
                new_size: new_func.size as usize,
                changed_bytes: changed,
            };
            match kind {
                FunctionDiffKind::Modified => diff.modified += 1,
                _ => diff.unchanged += 1,
            }
            diff.functions.push(entry);
        } else if let Some(old_func) = old_func {
            diff.removed += 1;
            diff.functions.push(FunctionDiff {
                name,
                rva: old_func.address.saturating_sub(old.info.image_base),
                kind: FunctionDiffKind::Removed,
                old_size: old_func.size as usize,
                new_size: 0,
                changed_bytes: old_func.size as usize,
            });
        } else if let Some(new_func) = new_func {
            diff.added += 1;
            diff.functions.push(FunctionDiff {
                name,
                rva: new_func.address.saturating_sub(new.info.image_base),
                kind: FunctionDiffKind::Added,
                old_size: 0,
                new_size: new_func.size as usize,
                changed_bytes: new_func.size as usize,
            });
        }
    }
    diff
}

pub fn diff_pe_files(path_old: &str, path_new: &str) -> std::result::Result<BinDiff, String> {
    let old_bytes = fs::read(path_old).map_err(|e| format!("read {path_old}: {e}"))?;
    let new_bytes = fs::read(path_new).map_err(|e| format!("read {path_new}: {e}"))?;
    let old = PeImage::parse(old_bytes).map_err(|e| format!("parse {path_old}: {e}"))?;
    let new = PeImage::parse(new_bytes).map_err(|e| format!("parse {path_new}: {e}"))?;
    Ok(diff_pe_images(&old, &new))
}

pub fn format_bin_diff(diff: &BinDiff, limit: usize) -> Vec<String> {
    let mut lines = vec![format!(
        "binary diff: added={} removed={} modified={} unchanged={}",
        diff.added, diff.removed, diff.modified, diff.unchanged
    )];
    let mut listed = 0usize;
    for func in &diff.functions {
        if func.kind == FunctionDiffKind::Unchanged {
            continue;
        }
        if listed >= limit {
            lines.push(format!("... ({} more changes)", diff.added + diff.removed + diff.modified - listed));
            break;
        }
        lines.push(match func.kind {
            FunctionDiffKind::Modified => format!(
                "modified rva=0x{:x} changed={} old={} new={} {}",
                func.rva, func.changed_bytes, func.old_size, func.new_size, func.name
            ),
            FunctionDiffKind::Added => format!(
                "added rva=0x{:x} size={} {}",
                func.rva, func.new_size, func.name
            ),
            FunctionDiffKind::Removed => format!(
                "removed rva=0x{:x} size={} {}",
                func.rva, func.old_size, func.name
            ),
            FunctionDiffKind::Unchanged => continue,
        });
        listed += 1;
    }
    if diff.added + diff.removed + diff.modified == 0 {
        lines.push(String::from("no function differences"));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_changed_bytes_for_different_lengths() {
        assert_eq!(count_changed_bytes(&[1, 2, 3], &[1, 9, 3]), 1);
        assert_eq!(count_changed_bytes(&[1, 2], &[1, 2, 3]), 1);
        assert_eq!(count_changed_bytes(&[], &[]), 0);
    }

    #[test]
    fn formats_added_removed_modified_lines() {
        let diff = BinDiff {
            functions: vec![
                FunctionDiff {
                    name: String::from("a"),
                    rva: 0x1000,
                    kind: FunctionDiffKind::Modified,
                    old_size: 10,
                    new_size: 12,
                    changed_bytes: 3,
                },
                FunctionDiff {
                    name: String::from("b"),
                    rva: 0x2000,
                    kind: FunctionDiffKind::Removed,
                    old_size: 8,
                    new_size: 0,
                    changed_bytes: 8,
                },
                FunctionDiff {
                    name: String::from("c"),
                    rva: 0x3000,
                    kind: FunctionDiffKind::Added,
                    old_size: 0,
                    new_size: 6,
                    changed_bytes: 6,
                },
            ],
            added: 1,
            removed: 1,
            modified: 1,
            unchanged: 0,
        };
        let lines = format_bin_diff(&diff, 10);
        assert!(lines[0].contains("modified=1"));
        assert!(lines[1].starts_with("modified rva=0x1000"));
        assert!(lines[2].starts_with("removed rva=0x2000"));
        assert!(lines[3].starts_with("added rva=0x3000"));
    }
}
