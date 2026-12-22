use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::annotations::{
    escape_text, format_annotations, parse_annotations, unescape_text, TargetAnnotations,
};
use crate::bookmarks::{format_bookmarks, parse_bookmarks, Bookmarks};
use crate::hex::{parse_hex_bytes, parse_hex_u64};
use crate::snapshot::MemorySnapshot;
use crate::types::{Address, Arch};
use crate::{RdbgError, Result};

pub const PROJECT_HEADER: &str = "RDBGPROJ 1";
const PROJECT_VERSION: u32 = 1;
const MAX_PROJECT_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;
const MAX_SINGLE_SNAPSHOT_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectBreakpointKind {
    Software,
    Hardware { slot: u8, size: u8 },
    Memory { size: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectBreakpoint {
    pub id: u32,
    pub address: Address,
    pub kind: ProjectBreakpointKind,
    pub enabled: bool,
    pub hit_count: u64,
    pub skip_count: u32,
    pub condition: Option<String>,
    pub original_byte: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectPatch {
    pub address: Address,
    pub old_bytes: Vec<u8>,
    pub new_bytes: Vec<u8>,
    pub label: String,
    pub id: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectHistoryEntry {
    pub timestamp_ms: u64,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Project {
    pub metadata: BTreeMap<String, String>,
    pub binary_hash: String,
    pub architecture: String,
    pub symbols: Vec<String>,
    pub types: Vec<String>,
    pub structs: Vec<String>,
    pub annotations: TargetAnnotations,
    pub bookmarks: Bookmarks,
    pub breakpoints: Vec<ProjectBreakpoint>,
    pub patches: Vec<ProjectPatch>,
    pub analysis: Vec<String>,
    pub snapshots: Vec<MemorySnapshot>,
    pub history: Vec<ProjectHistoryEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectDiffEntry {
    pub section: String,
    pub key: String,
    pub before: Option<String>,
    pub after: Option<String>,
}

impl ProjectDiffEntry {
    pub fn is_added(&self) -> bool {
        self.before.is_none() && self.after.is_some()
    }

    pub fn is_removed(&self) -> bool {
        self.before.is_some() && self.after.is_none()
    }

    pub fn is_changed(&self) -> bool {
        self.before.is_some() && self.after.is_some()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProjectDiff {
    pub entries: Vec<ProjectDiffEntry>,
}

impl ProjectDiff {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn added(&self) -> usize {
        self.entries.iter().filter(|e| e.is_added()).count()
    }

    pub fn removed(&self) -> usize {
        self.entries.iter().filter(|e| e.is_removed()).count()
    }

    pub fn changed(&self) -> usize {
        self.entries.iter().filter(|e| e.is_changed()).count()
    }
}

impl Project {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_history(&mut self, timestamp_ms: u64, text: impl Into<String>) {
        self.history.push(ProjectHistoryEntry {
            timestamp_ms,
            text: text.into(),
        });
    }
}

/// Returns the `.rdbgproj` path associated with a target path.
pub fn project_path_for(target: &str) -> PathBuf {
    let trimmed = target.trim();
    if trimmed.to_ascii_lowercase().ends_with(".rdbgproj") {
        return PathBuf::from(trimmed);
    }
    PathBuf::from(format!("{trimmed}.rdbgproj"))
}

pub fn format_project(project: &Project) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{PROJECT_HEADER}");

    out.push_str("\n[metadata]\n");
    for (key, value) in &project.metadata {
        let _ = writeln!(out, "{}\t{}", escape_text(key), escape_text(value));
    }

    out.push_str("\n[binary_hash]\n");
    let _ = writeln!(out, "{}", escape_text(&project.binary_hash));

    out.push_str("\n[architecture]\n");
    let _ = writeln!(out, "{}", escape_text(&project.architecture));

    write_text_lines(&mut out, "symbols", &project.symbols);
    write_text_lines(&mut out, "types", &project.types);
    write_text_lines(&mut out, "structs", &project.structs);

    out.push_str("\n[annotations]\n");
    let annotations = format_annotations(&project.annotations);
    if !annotations.is_empty() {
        out.push_str(&annotations);
        out.push('\n');
    }

    out.push_str("\n[bookmarks]\n");
    let bookmarks = format_bookmarks(&project.bookmarks);
    if !bookmarks.is_empty() {
        out.push_str(&bookmarks);
        out.push('\n');
    }

    out.push_str("\n[breakpoints]\n");
    for bp in &project.breakpoints {
        let (kind, slot, size) = match bp.kind {
            ProjectBreakpointKind::Software => ("software", 0u8, 0u64),
            ProjectBreakpointKind::Hardware { slot, size } => ("hardware", slot, size as u64),
            ProjectBreakpointKind::Memory { size } => ("memory", 0u8, size),
        };
        let original = bp
            .original_byte
            .map(|byte| format!("{byte:02x}"))
            .unwrap_or_else(|| String::from("-"));
        let condition = bp
            .condition
            .as_deref()
            .map(escape_text)
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "{}\t0x{:x}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            bp.id,
            bp.address,
            kind,
            slot,
            size,
            u8::from(bp.enabled),
            bp.hit_count,
            bp.skip_count,
            condition,
            original
        );
    }

    out.push_str("\n[patches]\n");
    for patch in &project.patches {
        let _ = writeln!(
            out,
            "0x{:x}\t{}\t{}\t{}\t{}",
            patch.address,
            encode_hex(&patch.old_bytes),
            encode_hex(&patch.new_bytes),
            escape_text(&patch.label),
            patch.id
        );
    }

    write_text_lines(&mut out, "analysis", &project.analysis);

    out.push_str("\n[snapshots]\n");
    for snapshot in &project.snapshots {
        let _ = writeln!(
            out,
            "{}\t0x{:x}\t{}",
            escape_text(&snapshot.name),
            snapshot.base,
            encode_hex(&snapshot.bytes)
        );
    }

    out.push_str("\n[history]\n");
    for entry in &project.history {
        let _ = writeln!(
            out,
            "{}\t{}",
            entry.timestamp_ms,
            escape_text(&entry.text)
        );
    }
    out
}

fn write_text_lines(out: &mut String, section: &str, lines: &[String]) {
    let _ = writeln!(out, "\n[{section}]");
    for line in lines {
        let _ = writeln!(out, "{}", escape_text(line));
    }
}

pub fn parse_project(text: &str) -> Result<Project> {
    let mut lines = text.lines();
    let header = lines
        .next()
        .map(|line| line.trim_start_matches('\u{feff}').trim_end_matches('\r'))
        .ok_or_else(|| RdbgError::InvalidFormat(String::from("empty project file")))?;
    let version = header
        .strip_prefix("RDBGPROJ ")
        .and_then(|value| value.trim().parse::<u32>().ok())
        .ok_or_else(|| RdbgError::InvalidFormat(format!("invalid project header: {header}")))?;
    if version != PROJECT_VERSION {
        return Err(RdbgError::InvalidFormat(format!(
            "unsupported project version: {version}"
        )));
    }

    let mut project = Project::new();
    let mut section = String::new();
    let mut snapshot_bytes = 0usize;

    for (index, raw_line) in lines.enumerate() {
        let line_no = index + 2;
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        match section.as_str() {
            "metadata" => parse_metadata_line(&mut project, line, line_no)?,
            "binary_hash" => project.binary_hash = unescape_text(line.trim()),
            "architecture" => project.architecture = unescape_text(line.trim()),
            "symbols" => project.symbols.push(unescape_text(line)),
            "types" => project.types.push(unescape_text(line)),
            "structs" => project.structs.push(unescape_text(line)),
            "annotations" => {
                let parsed = parse_annotations(line);
                project.annotations.labels.extend(parsed.labels);
                project.annotations.comments.extend(parsed.comments);
            }
            "bookmarks" => {
                let parsed = parse_bookmarks(line);
                project.bookmarks.entries.extend(parsed.entries);
            }
            "breakpoints" => project
                .breakpoints
                .push(parse_breakpoint_line(line, line_no)?),
            "patches" => project.patches.push(parse_patch_line(line, line_no)?),
            "analysis" => project.analysis.push(unescape_text(line)),
            "snapshots" => {
                let snapshot = parse_snapshot_line(line, line_no, &mut snapshot_bytes)?;
                project.snapshots.push(snapshot);
            }
            "history" => project.history.push(parse_history_line(line, line_no)?),
            "" => {
                return Err(RdbgError::InvalidFormat(format!(
                    "line {line_no}: content before first section"
                )))
            }
            // Unknown sections are ignored so newer files stay readable.
            _ => {}
        }
    }
    Ok(project)
}

fn parse_metadata_line(project: &mut Project, line: &str, line_no: usize) -> Result<()> {
    let Some((key, value)) = line.split_once('\t') else {
        return Err(RdbgError::InvalidFormat(format!(
            "line {line_no}: metadata entry must be key<TAB>value"
        )));
    };
    let key = unescape_text(key);
    if key.trim().is_empty() {
        return Err(RdbgError::InvalidFormat(format!(
            "line {line_no}: empty metadata key"
        )));
    }
    project.metadata.insert(key, unescape_text(value));
    Ok(())
}

fn parse_bool_field(value: &str, line_no: usize, field: &str) -> Result<bool> {
    match value.trim() {
        "1" | "true" | "True" | "TRUE" => Ok(true),
        "0" | "false" | "False" | "FALSE" => Ok(false),
        _ => Err(RdbgError::InvalidFormat(format!(
            "line {line_no}: invalid {field} boolean: {value}"
        ))),
    }
}

fn parse_breakpoint_line(line: &str, line_no: usize) -> Result<ProjectBreakpoint> {
    let fields: Vec<&str> = line.split('\t').collect();
    if fields.len() != 10 {
        return Err(RdbgError::InvalidFormat(format!(
            "line {line_no}: breakpoint needs 10 fields"
        )));
    }
    let parse_err = |what: &str, value: &str| {
        RdbgError::InvalidFormat(format!("line {line_no}: invalid breakpoint {what}: {value}"))
    };
    let id = fields[0]
        .trim()
        .parse::<u32>()
        .map_err(|_| parse_err("id", fields[0]))?;
    let address = parse_hex_u64(fields[1])
        .ok_or_else(|| parse_err("address", fields[1]))?;
    let slot = fields[3]
        .trim()
        .parse::<u8>()
        .map_err(|_| parse_err("slot", fields[3]))?;
    let size = fields[4]
        .trim()
        .parse::<u64>()
        .map_err(|_| parse_err("size", fields[4]))?;
    let kind = match fields[2].trim().to_ascii_lowercase().as_str() {
        "software" => ProjectBreakpointKind::Software,
        "hardware" => {
            if slot > 3 || size == 0 {
                return Err(parse_err("hardware slot/size", fields[2]));
            }
            ProjectBreakpointKind::Hardware {
                slot,
                size: size as u8,
            }
        }
        "memory" => {
            if size == 0 {
                return Err(parse_err("memory size", fields[4]));
            }
            ProjectBreakpointKind::Memory { size }
        }
        other => return Err(parse_err("kind", other)),
    };
    let enabled = parse_bool_field(fields[5], line_no, "enabled")?;
    let hit_count = fields[6]
        .trim()
        .parse::<u64>()
        .map_err(|_| parse_err("hit count", fields[6]))?;
    let skip_count = fields[7]
        .trim()
        .parse::<u32>()
        .map_err(|_| parse_err("skip count", fields[7]))?;
    let condition_raw = unescape_text(fields[8]);
    let condition = if condition_raw.trim().is_empty() {
        None
    } else {
        Some(condition_raw)
    };
    let original_byte = match fields[9].trim() {
        "" | "-" => None,
        value => Some(
            u8::from_str_radix(value.trim_start_matches("0x"), 16)
                .map_err(|_| parse_err("original byte", value))?,
        ),
    };
    Ok(ProjectBreakpoint {
        id,
        address,
        kind,
        enabled,
        hit_count,
        skip_count,
        condition,
        original_byte,
    })
}

fn parse_patch_line(line: &str, line_no: usize) -> Result<ProjectPatch> {
    let fields: Vec<&str> = line.split('\t').collect();
    if fields.len() != 5 {
        return Err(RdbgError::InvalidFormat(format!(
            "line {line_no}: patch needs 5 fields"
        )));
    }
    let parse_err = |what: &str, value: &str| {
        RdbgError::InvalidFormat(format!("line {line_no}: invalid patch {what}: {value}"))
    };
    let address =
        parse_hex_u64(fields[0]).ok_or_else(|| parse_err("address", fields[0]))?;
    let old_bytes =
        parse_hex_bytes(fields[1]).map_err(|_| parse_err("old bytes", fields[1]))?;
    let new_bytes =
        parse_hex_bytes(fields[2]).map_err(|_| parse_err("new bytes", fields[2]))?;
    let id = fields[4]
        .trim()
        .parse::<u64>()
        .map_err(|_| parse_err("id", fields[4]))?;
    Ok(ProjectPatch {
        address,
        old_bytes,
        new_bytes,
        label: unescape_text(fields[3]),
        id,
    })
}

fn parse_snapshot_line(
    line: &str,
    line_no: usize,
    total_bytes: &mut usize,
) -> Result<MemorySnapshot> {
    let fields: Vec<&str> = line.split('\t').collect();
    if fields.len() != 3 {
        return Err(RdbgError::InvalidFormat(format!(
            "line {line_no}: snapshot needs 3 fields"
        )));
    }
    let base = parse_hex_u64(fields[1]).ok_or_else(|| {
        RdbgError::InvalidFormat(format!("line {line_no}: invalid snapshot base: {}", fields[1]))
    })?;
    let bytes = parse_hex_bytes(fields[2]).map_err(|err| {
        RdbgError::InvalidFormat(format!("line {line_no}: invalid snapshot bytes: {err}"))
    })?;
    if bytes.len() > MAX_SINGLE_SNAPSHOT_BYTES {
        return Err(RdbgError::InvalidFormat(format!(
            "line {line_no}: snapshot exceeds {MAX_SINGLE_SNAPSHOT_BYTES} bytes"
        )));
    }
    *total_bytes = total_bytes.saturating_add(bytes.len());
    if *total_bytes > MAX_PROJECT_SNAPSHOT_BYTES {
        return Err(RdbgError::InvalidFormat(format!(
            "line {line_no}: project snapshots exceed {MAX_PROJECT_SNAPSHOT_BYTES} bytes"
        )));
    }
    Ok(MemorySnapshot {
        name: unescape_text(fields[0]),
        base,
        bytes,
    })
}

fn parse_history_line(line: &str, line_no: usize) -> Result<ProjectHistoryEntry> {
    let Some((timestamp, text)) = line.split_once('\t') else {
        return Err(RdbgError::InvalidFormat(format!(
            "line {line_no}: history entry must be timestamp<TAB>text"
        )));
    };
    let timestamp_ms = timestamp.trim().parse::<u64>().map_err(|_| {
        RdbgError::InvalidFormat(format!(
            "line {line_no}: invalid history timestamp: {timestamp}"
        ))
    })?;
    Ok(ProjectHistoryEntry {
        timestamp_ms,
        text: unescape_text(text),
    })
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub fn save_project(project: &Project, path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(path, format_project(project))
}

pub fn load_project(path: &Path) -> Result<Project> {
    let text = fs::read_to_string(path)?;
    parse_project(&text)
}

pub fn format_project_summary(project: &Project) -> String {
    format!(
        "rdbgproj v{PROJECT_VERSION}: arch={} hash={} metadata={} symbols={} types={} structs={} annotations={} bookmarks={} breakpoints={} patches={} analysis={} snapshots={} history={}",
        if project.architecture.is_empty() {
            "-"
        } else {
            project.architecture.as_str()
        },
        if project.binary_hash.is_empty() {
            "-"
        } else {
            project.binary_hash.as_str()
        },
        project.metadata.len(),
        project.symbols.len(),
        project.types.len(),
        project.structs.len(),
        project.annotations.labels.len() + project.annotations.comments.len(),
        project.bookmarks.entries.len(),
        project.breakpoints.len(),
        project.patches.len(),
        project.analysis.len(),
        project.snapshots.len(),
        project.history.len()
    )
}

pub fn compare_projects(before: &Project, after: &Project) -> ProjectDiff {
    let mut entries = Vec::new();

    let before_meta: BTreeMap<String, String> = before
        .metadata
        .iter()
        .map(|(key, value)| (escape_text(key), escape_text(value)))
        .collect();
    let after_meta: BTreeMap<String, String> = after
        .metadata
        .iter()
        .map(|(key, value)| (escape_text(key), escape_text(value)))
        .collect();
    diff_map(&mut entries, "metadata", &before_meta, &after_meta);

    let mut before_scalars = BTreeMap::new();
    let mut after_scalars = BTreeMap::new();
    before_scalars.insert("binary_hash".to_string(), before.binary_hash.clone());
    before_scalars.insert("architecture".to_string(), before.architecture.clone());
    after_scalars.insert("binary_hash".to_string(), after.binary_hash.clone());
    after_scalars.insert("architecture".to_string(), after.architecture.clone());
    diff_map(&mut entries, "project", &before_scalars, &after_scalars);

    diff_list(&mut entries, "symbols", &before.symbols, &after.symbols);
    diff_list(&mut entries, "types", &before.types, &after.types);
    diff_list(&mut entries, "structs", &before.structs, &after.structs);
    diff_list(&mut entries, "analysis", &before.analysis, &after.analysis);
    diff_list(
        &mut entries,
        "history",
        &before
            .history
            .iter()
            .map(|entry| format!("{}\t{}", entry.timestamp_ms, escape_text(&entry.text)))
            .collect::<Vec<_>>(),
        &after
            .history
            .iter()
            .map(|entry| format!("{}\t{}", entry.timestamp_ms, escape_text(&entry.text)))
            .collect::<Vec<_>>(),
    );

    let before_annotations = format_annotations(&before.annotations)
        .lines()
        .map(escape_text)
        .collect::<Vec<_>>();
    let after_annotations = format_annotations(&after.annotations)
        .lines()
        .map(escape_text)
        .collect::<Vec<_>>();
    diff_list(
        &mut entries,
        "annotations",
        &before_annotations,
        &after_annotations,
    );

    let before_bookmarks = format_bookmarks(&before.bookmarks)
        .lines()
        .map(escape_text)
        .collect::<Vec<_>>();
    let after_bookmarks = format_bookmarks(&after.bookmarks)
        .lines()
        .map(escape_text)
        .collect::<Vec<_>>();
    diff_list(
        &mut entries,
        "bookmarks",
        &before_bookmarks,
        &after_bookmarks,
    );

    let before_bps = before
        .breakpoints
        .iter()
        .map(|bp| (format!("id={}", bp.id), breakpoint_value(bp)))
        .collect();
    let after_bps = after
        .breakpoints
        .iter()
        .map(|bp| (format!("id={}", bp.id), breakpoint_value(bp)))
        .collect();
    diff_map(&mut entries, "breakpoints", &before_bps, &after_bps);

    let before_patches = before
        .patches
        .iter()
        .map(|patch| (format!("0x{:x}", patch.address), patch_value(patch)))
        .collect();
    let after_patches = after
        .patches
        .iter()
        .map(|patch| (format!("0x{:x}", patch.address), patch_value(patch)))
        .collect();
    diff_map(&mut entries, "patches", &before_patches, &after_patches);

    let before_snapshots = before
        .snapshots
        .iter()
        .map(|snap| (escape_text(&snap.name), snapshot_value(snap)))
        .collect();
    let after_snapshots = after
        .snapshots
        .iter()
        .map(|snap| (escape_text(&snap.name), snapshot_value(snap)))
        .collect();
    diff_map(&mut entries, "snapshots", &before_snapshots, &after_snapshots);

    ProjectDiff { entries }
}

fn breakpoint_value(bp: &ProjectBreakpoint) -> String {
    let kind = match bp.kind {
        ProjectBreakpointKind::Software => format!("software original={:?}", bp.original_byte),
        ProjectBreakpointKind::Hardware { slot, size } => {
            format!("hardware slot={slot} size={size}")
        }
        ProjectBreakpointKind::Memory { size } => format!("memory size={size}"),
    };
    format!(
        "0x{:x} {kind} enabled={} hit={} skip={} condition={}",
        bp.address,
        bp.enabled,
        bp.hit_count,
        bp.skip_count,
        bp.condition.as_deref().unwrap_or("")
    )
}

fn patch_value(patch: &ProjectPatch) -> String {
    format!(
        "old={} new={} label={} id={}",
        encode_hex(&patch.old_bytes),
        encode_hex(&patch.new_bytes),
        escape_text(&patch.label),
        patch.id
    )
}

fn snapshot_value(snapshot: &MemorySnapshot) -> String {
    format!(
        "base=0x{:x} size={} sha256={}",
        snapshot.base,
        snapshot.bytes.len(),
        project_hash(&snapshot.bytes)
    )
}

fn diff_list(entries: &mut Vec<ProjectDiffEntry>, section: &str, before: &[String], after: &[String]) {
    let before_map = lines_map(before);
    let after_map = lines_map(after);
    diff_map(entries, section, &before_map, &after_map);
}

fn lines_map(lines: &[String]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for line in lines {
        let count = counts.entry(line.as_str()).or_insert(0);
        *count += 1;
        let key = if *count == 1 {
            line.clone()
        } else {
            format!("{line} #{}", *count)
        };
        map.insert(key, line.clone());
    }
    map
}

fn diff_map(
    entries: &mut Vec<ProjectDiffEntry>,
    section: &str,
    before: &BTreeMap<String, String>,
    after: &BTreeMap<String, String>,
) {
    for (key, before_value) in before {
        match after.get(key) {
            None => entries.push(ProjectDiffEntry {
                section: section.to_string(),
                key: key.clone(),
                before: Some(before_value.clone()),
                after: None,
            }),
            Some(after_value) if before_value != after_value => {
                entries.push(ProjectDiffEntry {
                    section: section.to_string(),
                    key: key.clone(),
                    before: Some(before_value.clone()),
                    after: Some(after_value.clone()),
                })
            }
            Some(_) => {}
        }
    }
    for (key, after_value) in after {
        if !before.contains_key(key) {
            entries.push(ProjectDiffEntry {
                section: section.to_string(),
                key: key.clone(),
                before: None,
                after: Some(after_value.clone()),
            });
        }
    }
}

pub fn format_project_diff(diff: &ProjectDiff) -> Vec<String> {
    if diff.entries.is_empty() {
        return vec![String::from("no project changes")];
    }
    let mut lines = vec![format!(
        "project diff: added={} removed={} changed={}",
        diff.added(),
        diff.removed(),
        diff.changed()
    )];
    for entry in &diff.entries {
        let marker = if entry.is_added() {
            '+'
        } else if entry.is_removed() {
            '-'
        } else {
            '~'
        };
        let text = match (&entry.before, &entry.after) {
            (None, Some(after)) => format!("{after}"),
            (Some(before), None) => format!("{before}"),
            (Some(before), Some(after)) => format!("{before} -> {after}"),
            (None, None) => String::new(),
        };
        lines.push(format!("{marker} [{}] {}: {text}", entry.section, entry.key));
    }
    lines
}

/// Architecture stored in a project as a short stable string.
pub fn project_architecture(arch: Arch) -> &'static str {
    match arch {
        Arch::X86 => "x86",
        Arch::X64 => "x64",
    }
}

/// Computes the lowercase SHA-256 hex digest used for binary and snapshot
/// fingerprints.
pub fn project_hash(bytes: &[u8]) -> String {
    let digest = sha256(bytes);
    encode_hex(&digest)
}

fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 72) & !63);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in chunk.chunks_exact(4).take(16).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_project() -> Project {
        let mut project = Project::new();
        project
            .metadata
            .insert("name".into(), "sample\tanalysis".into());
        project.metadata.insert("analyst".into(), "a\\b".into());
        project.binary_hash = String::from("0123abcd");
        project.architecture = String::from("x64");
        project.symbols.push("sub_140001000".into());
        project.symbols.push("line1\nline2".into());
        project.types.push("struct Vec3 { x: f32 }".into());
        project.structs.push("Player".into());
        project.annotations.labels.insert(0x140001000, "main".into());
        project
            .annotations
            .comments
            .insert(0x140001010, "line1\nline2\\end".into());
        project.bookmarks.set(0x140001000, "crypto", Some("red")).unwrap();
        project.breakpoints.push(ProjectBreakpoint {
            id: 1,
            address: 0x140001000,
            kind: ProjectBreakpointKind::Software,
            enabled: true,
            hit_count: 3,
            skip_count: 1,
            condition: Some("rax == 1 && rcx\t!= 0".into()),
            original_byte: Some(0x48),
        });
        project.breakpoints.push(ProjectBreakpoint {
            id: 2,
            address: 0x140002000,
            kind: ProjectBreakpointKind::Hardware {
                slot: 2,
                size: 4,
            },
            enabled: false,
            hit_count: 0,
            skip_count: 0,
            condition: None,
            original_byte: None,
        });
        project.breakpoints.push(ProjectBreakpoint {
            id: 3,
            address: 0x2000,
            kind: ProjectBreakpointKind::Memory { size: 16 },
            enabled: true,
            hit_count: 9,
            skip_count: 0,
            condition: None,
            original_byte: None,
        });
        project.patches.push(ProjectPatch {
            address: 0x140001000,
            old_bytes: vec![0x48, 0x89],
            new_bytes: vec![0x90, 0x90],
            label: String::from("nop\tpatch"),
            id: 7,
        });
        project.analysis.push("found unpacking loop".into());
        project.snapshots.push(MemorySnapshot {
            name: String::from("stack"),
            base: 0x1000,
            bytes: vec![0xde, 0xad, 0xbe, 0xef],
        });
        project.push_history(1_700_000_000_000, "created\nproject");
        project
    }

    #[test]
    fn project_roundtrip_with_all_sections() {
        let project = sample_project();
        let text = format_project(&project);
        assert!(text.starts_with("RDBGPROJ 1\n"));
        let parsed = parse_project(&text).unwrap();
        assert_eq!(parsed, project);
        assert_eq!(format_project(&parsed), text);
    }

    #[test]
    fn project_tolerates_missing_sections_and_crlf() {
        let project = parse_project("RDBGPROJ 1\r\n[binary_hash]\r\nabc\r\n").unwrap();
        assert_eq!(project.binary_hash, "abc");
        assert!(project.symbols.is_empty());
        assert!(project.breakpoints.is_empty());
    }

    #[test]
    fn project_rejects_bad_header_and_version() {
        assert!(parse_project("").is_err());
        assert!(parse_project("NOPE 1\n").is_err());
        assert!(parse_project("RDBGPROJ 2\n").is_err());
        assert!(parse_project("RDBGPROJ x\n").is_err());
    }

    #[test]
    fn project_rejects_malformed_known_lines() {
        assert!(parse_project("RDBGPROJ 1\n[metadata]\nno-tab\n").is_err());
        assert!(parse_project("RDBGPROJ 1\n[breakpoints]\n1\tzz\tsoftware\n").is_err());
        assert!(parse_project("RDBGPROJ 1\n[patches]\n0x10\tzz\t90\tlabel\t1\n").is_err());
        assert!(parse_project("RDBGPROJ 1\n[patches]\n0x10\t90\t90\tlabel\tx\n").is_err());
        assert!(parse_project("RDBGPROJ 1\n[snapshots]\nname\t0x1000\tzz\n").is_err());
        assert!(parse_project("RDBGPROJ 1\n[history]\nnot-a-number\ttext\n").is_err());
    }

    #[test]
    fn project_ignores_unknown_sections() {
        let parsed = parse_project("RDBGPROJ 1\n[future]\nwhatever\n[symbols]\nmain\n").unwrap();
        assert_eq!(parsed.symbols, vec![String::from("main")]);
    }

    #[test]
    fn escaping_roundtrips_metadata_and_text() {
        let mut project = Project::new();
        project
            .metadata
            .insert("key\twith=chars".into(), "value\nwith\tchars\\".into());
        project.symbols.push("a\tb\nc\\d".into());
        let text = format_project(&project);
        let parsed = parse_project(&text).unwrap();
        assert_eq!(parsed.metadata, project.metadata);
        assert_eq!(parsed.symbols, project.symbols);
    }

    #[test]
    fn project_diff_reports_added_removed_and_changed() {
        let before = sample_project();
        let mut after = before.clone();
        after.metadata.insert("new".into(), "value".into());
        after.metadata.remove("analyst");
        after.symbols.push("extra_symbol".into());
        after.breakpoints[0].hit_count = 99;
        after.breakpoints.remove(2);
        after.patches[0].new_bytes = vec![0xcc; 2];
        after.snapshots[0].bytes[0] = 0x00;

        let diff = compare_projects(&before, &after);
        assert!(!diff.is_empty());
        assert!(diff.added() >= 2);
        assert!(diff.removed() >= 2);
        assert!(diff.changed() >= 3);
        let lines = format_project_diff(&diff);
        assert!(lines[0].contains("added="));
        assert!(lines.iter().any(|line| line.starts_with("+ [metadata] new: value")));
        assert!(lines.iter().any(|line| line.starts_with("- [metadata] analyst:")));
        assert!(lines.iter().any(|line| line.starts_with("~ [breakpoints] id=1:")));
        assert!(lines.iter().any(|line| line.starts_with("~ [patches] 0x140001000:")));
        assert!(lines.iter().any(|line| line.starts_with("~ [snapshots] stack:")));
    }

    #[test]
    fn project_diff_equal_is_empty() {
        let project = sample_project();
        let diff = compare_projects(&project, &project);
        assert!(diff.is_empty());
        assert_eq!(format_project_diff(&diff), vec![String::from("no project changes")]);
    }

    #[test]
    fn project_hash_matches_sha256_vectors() {
        assert_eq!(
            project_hash(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            project_hash(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            project_hash(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn project_summary_and_helpers() {
        let project = sample_project();
        let summary = format_project_summary(&project);
        assert!(summary.contains("arch=x64"));
        assert!(summary.contains("breakpoints=3"));
        assert!(summary.contains("snapshots=1"));
        assert_eq!(project_architecture(Arch::X86), "x86");
        assert_eq!(project_architecture(Arch::X64), "x64");
        assert_eq!(project_path_for("C:\\a\\app.exe"), PathBuf::from("C:\\a\\app.exe.rdbgproj"));
        assert_eq!(project_path_for("a.rdbgproj"), PathBuf::from("a.rdbgproj"));
    }

    #[test]
    fn project_save_and_load_roundtrip() {
        let project = sample_project();
        let dir = std::env::temp_dir().join(format!(
            "rdbg_project_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let path = dir.join("sample.rdbgproj");
        save_project(&project, &path).unwrap();
        let loaded = load_project(&path).unwrap();
        assert_eq!(loaded, project);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_size_caps_are_enforced() {
        let big = format!("RDBGPROJ 1\n[snapshots]\nbig\t0x1000\t{}", "00".repeat(MAX_SINGLE_SNAPSHOT_BYTES + 1));
        assert!(parse_project(&big).is_err());
    }
}
