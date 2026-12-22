use std::fs;

use rdbg_core::project::{
    compare_projects, format_project_diff, format_project_summary, load_project, project_architecture,
    project_hash, project_path_for, save_project, Project, ProjectBreakpoint,
    ProjectBreakpointKind, ProjectPatch,
};
use rdbg_win32::console::{
    add_hardware_breakpoint, add_memory_breakpoint, add_software_breakpoint,
};
use serde_json::Value;

use crate::activity::now_epoch_ms;
use crate::tools::McpEngineState;

fn target_path(state: &McpEngineState) -> std::result::Result<String, String> {
    state
        .session
        .as_ref()
        .and_then(|sess| sess.executable_path().map(str::to_string))
        .or_else(|| state.pe_path.clone())
        .ok_or_else(|| String::from("no PE target loaded"))
}

fn capture_project(state: &mut McpEngineState) -> std::result::Result<Project, String> {
    state.sync_annotations();
    state.sync_bookmarks();
    let target = target_path(state)?;
    let mut project = Project::new();
    project
        .metadata
        .insert(String::from("target"), target.clone());
    project.metadata.insert(
        String::from("target_name"),
        std::path::Path::new(&target)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(&target)
            .to_string(),
    );
    project
        .metadata
        .insert(String::from("saved_at_ms"), now_epoch_ms().to_string());
    if let Some(sess) = &state.session {
        project.metadata.insert(String::from("pid"), sess.pid.to_string());
        project.architecture = project_architecture(sess.arch()).to_string();
    } else if let Some(pe) = &state.pe {
        project.architecture = project_architecture(pe.info.arch).to_string();
    }
    if let Ok(bytes) = fs::read(&target) {
        project.binary_hash = project_hash(&bytes);
    }
    project.symbols = state
        .pdb_symbols
        .iter()
        .map(|sym| format!("0x{:x}\t{}\t{}", sym.address, sym.kind, sym.name))
        .collect();
    let mut kinds: Vec<String> = state
        .pdb_symbols
        .iter()
        .map(|sym| sym.kind.clone())
        .filter(|kind| !kind.trim().is_empty())
        .collect();
    kinds.sort();
    kinds.dedup();
    project.types = kinds;
    if let Some(previous) = &state.project {
        project.history = previous.history.clone();
    }
    project.annotations = state.annotations.clone();
    project.bookmarks = state.bookmarks.clone();
    if let Some(sess) = &state.session {
        project.breakpoints = sess
            .breakpoints
            .list()
            .iter()
            .map(|bp| ProjectBreakpoint {
                id: bp.id,
                address: bp.address,
                kind: match bp.kind {
                    rdbg_core::BreakpointKind::Software => ProjectBreakpointKind::Software,
                    rdbg_core::BreakpointKind::Hardware { slot, size } => {
                        ProjectBreakpointKind::Hardware { slot, size }
                    }
                    rdbg_core::BreakpointKind::Memory { size } => {
                        ProjectBreakpointKind::Memory { size }
                    }
                },
                enabled: bp.enabled,
                hit_count: bp.hit_count,
                skip_count: bp.skip_count,
                condition: bp.condition.clone(),
                original_byte: bp.original_byte,
            })
            .collect();
        project.patches = sess
            .live_patches
            .iter()
            .enumerate()
            .map(|(index, (address, old, new, module, rva))| ProjectPatch {
                address: *address,
                old_bytes: old.clone(),
                new_bytes: new.clone(),
                label: format!("{module}+0x{rva:x}"),
                id: index as u64 + 1,
            })
            .collect();
        project.snapshots = sess.snapshots.clone();
        project.analysis = rdbg_win32::events::format_event_lines(sess.events.events())
            .into_iter()
            .rev()
            .take(500)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .map(|line| format!("event {line}"))
            .collect();
        for line in rdbg_win32::format_unpack_report(&sess.unpack) {
            project.analysis.push(format!("unpack {line}"));
        }
    }
    Ok(project)
}

fn resolve_path(
    state: &McpEngineState,
    args: &Value,
    key: &str,
) -> std::result::Result<String, String> {
    if let Some(path) = args.get(key).and_then(|v| v.as_str()) {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    if let Some(path) = state.project_path.as_deref() {
        return Ok(path.to_string());
    }
    let target = target_path(state)?;
    project_path_for(&target)
        .to_str()
        .map(str::to_string)
        .ok_or_else(|| String::from("cannot derive project path"))
}

fn save_project_action(
    state: &mut McpEngineState,
    args: &Value,
    history_message: &str,
) -> std::result::Result<String, String> {
    let path = resolve_path(state, args, "path")?;
    let mut project = capture_project(state)?;
    if let Ok(existing) = load_project(std::path::Path::new(&path)) {
        project.history = existing.history;
    }
    project.push_history(now_epoch_ms(), history_message);
    save_project(&project, std::path::Path::new(&path)).map_err(|e| e.to_string())?;
    state.project = Some(project.clone());
    state.project_path = Some(path.clone());
    Ok(format!(
        "saved {path}\n{}",
        format_project_summary(&project)
    ))
}

fn apply_loaded_project(
    state: &mut McpEngineState,
    project: &Project,
) -> Vec<String> {
    let mut lines = Vec::new();
    let target = project
        .metadata
        .get("target")
        .cloned()
        .or_else(|| {
            state
                .session
                .as_ref()
                .and_then(|sess| sess.executable_path().map(str::to_string))
        })
        .or_else(|| state.pe_path.clone());
    state.annotations = project.annotations.clone();
    state.bookmarks = project.bookmarks.clone();
    if let Some(target) = &target {
        state.annotations_target = Some(target.clone());
        state.bookmarks_target = Some(target.clone());
        if let Err(e) = state.annotations.save(target) {
            lines.push(format!("warning: annotations not saved: {e}"));
        }
        if let Err(e) = state.bookmarks.save(target) {
            lines.push(format!("warning: bookmarks not saved: {e}"));
        }
    }
    if let Some(sess) = state.session.as_mut() {
        sess.snapshots = project.snapshots.clone();
        lines.push(format!("restored {} snapshot(s)", project.snapshots.len()));
        for bp in project.breakpoints.iter().filter(|bp| bp.enabled) {
            let result = match bp.kind {
                ProjectBreakpointKind::Software => add_software_breakpoint(sess, bp.address),
                ProjectBreakpointKind::Hardware { slot, size } => {
                    add_hardware_breakpoint(sess, bp.address, slot, size)
                }
                ProjectBreakpointKind::Memory { size } => {
                    add_memory_breakpoint(sess, bp.address, size)
                }
            };
            match result {
                Ok(id) => {
                    let _ = sess.set_breakpoint_skip(id, bp.skip_count);
                    let _ = sess.set_breakpoint_condition(id, bp.condition.clone());
                }
                Err(e) => lines.push(format!(
                    "warning: breakpoint at 0x{:x} not restored: {e}",
                    bp.address
                )),
            }
        }
        for patch in &project.patches {
            match sess.write_memory_patch(patch.address, &patch.new_bytes) {
                Ok(_) => {}
                Err(e) => lines.push(format!(
                    "warning: patch at 0x{:x} not restored: {e}",
                    patch.address
                )),
            }
        }
    } else if !project.breakpoints.is_empty() || !project.patches.is_empty() {
        lines.push(String::from(
            "no active debug session: breakpoints and patches were not applied",
        ));
    }
    lines.push(format!(
        "restored {} annotation label(s), {} comment(s), {} bookmark(s), {} symbol(s)",
        project.annotations.labels.len(),
        project.annotations.comments.len(),
        project.bookmarks.entries.len(),
        project.symbols.len()
    ));
    lines
}

pub fn project_action(
    state: &mut McpEngineState,
    args: &Value,
) -> std::result::Result<String, String> {
    let action = args
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or("summary")
        .trim()
        .to_ascii_lowercase();
    match action.as_str() {
        "save" | "export" => {
            let result = save_project_action(state, args, "saved project");
            if result.is_ok() && args.get("autosave").and_then(|v| v.as_bool()) == Some(true) {
                state.project_autosave = true;
            }
            if let Some(path) = args.get("path").and_then(|v| v.as_str()) {
                if !path.trim().is_empty() {
                    state.project_path = Some(path.trim().to_string());
                }
            }
            result
        }
        "load" | "import" => {
            let path = args
                .get("path")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|path| !path.is_empty())
                .ok_or_else(|| String::from("missing project path"))?;
            let project = load_project(std::path::Path::new(path)).map_err(|e| e.to_string())?;
            let mut lines = apply_loaded_project(state, &project);
            state.project = Some(project.clone());
            state.project_path = Some(path.to_string());
            lines.insert(0, format!("loaded {path}"));
            lines.push(format_project_summary(&project));
            Ok(lines.join("\n"))
        }
        "summary" | "status" | "show" => {
            if let Some(project) = state.project.clone() {
                Ok(format_project_summary(&project))
            } else {
                let project = capture_project(state)?;
                Ok(format_project_summary(&project))
            }
        }
        "autosave" => {
            let mode = args
                .get("mode")
                .and_then(|v| v.as_str())
                .unwrap_or("status")
                .trim()
                .to_ascii_lowercase();
            match mode.as_str() {
                "on" | "enable" | "true" => {
                    state.project_autosave = true;
                    Ok(String::from("project autosave on"))
                }
                "off" | "disable" | "false" => {
                    state.project_autosave = false;
                    Ok(String::from("project autosave off"))
                }
                _ => Ok(format!(
                    "project autosave {} path={}",
                    if state.project_autosave { "on" } else { "off" },
                    state
                        .project_path
                        .as_deref()
                        .unwrap_or("(no project path)")
                )),
            }
        }
        "compare" | "diff" => {
            let path_a = args
                .get("path")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|path| !path.is_empty())
                .ok_or_else(|| String::from("usage: project compare <a.rdbgproj> [b.rdbgproj]"))?;
            let before =
                load_project(std::path::Path::new(path_a)).map_err(|e| e.to_string())?;
            let after = match args
                .get("other")
                .or_else(|| args.get("path_b"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|path| !path.is_empty())
            {
                Some(other) => {
                    load_project(std::path::Path::new(other)).map_err(|e| e.to_string())?
                }
                None => capture_project(state)?,
            };
            let diff = compare_projects(&before, &after);
            let mut lines = format_project_diff(&diff);
            lines.insert(
                0,
                format!(
                    "project diff: added={} removed={} changed={}",
                    diff.added(),
                    diff.removed(),
                    diff.changed()
                ),
            );
            Ok(lines.join("\n"))
        }
        "history" => {
            let path = resolve_path(state, args, "path")?;
            let project = load_project(std::path::Path::new(&path)).map_err(|e| e.to_string())?;
            if project.history.is_empty() {
                return Ok(String::from("(no project history)"));
            }
            Ok(project
                .history
                .iter()
                .map(|entry| format!("{}\t{}", entry.timestamp_ms, entry.text))
                .collect::<Vec<_>>()
                .join("\n"))
        }
        other => Err(format!("unknown project action: {other}")),
    }
}

/// Autosaves the project after a successful mutating MCP tool.
pub(crate) fn autosave_after_tool(state: &mut McpEngineState, tool: &str) {
    if !state.project_autosave || state.project_path.is_none() {
        return;
    }
    let relevant = matches!(
        tool,
        "memory_write"
            | "debug_bp_add"
            | "debug_bp_remove"
            | "debug_bp_toggle"
            | "debug_patch"
            | "debug_annotation"
            | "debug_bookmark"
            | "debug_snapshot"
            | "debug_unpack"
    );
    if !relevant {
        return;
    }
    let path = state.project_path.clone().unwrap_or_default();
    let _ = save_project_action(
        state,
        &serde_json::json!({ "path": path }),
        &format!("autosave after {tool}"),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn temp_project(name: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "rdbg_project_test_{}_{}.rdbgproj",
            std::process::id(),
            name
        ));
        let _ = fs::remove_file(&path);
        path
    }

    #[test]
    fn project_save_load_history_and_compare_work() {
        let path = temp_project("roundtrip");
        let path_text = path.to_string_lossy().to_string();
        let mut state = McpEngineState::default();
        state.pe_path = Some(String::from("C:/tests/demo.exe"));
        let saved = project_action(
            &mut state,
            &json!({ "action": "save", "path": path_text }),
        )
        .expect("save");
        assert!(saved.contains("saved"));
        state
            .annotations
            .comments
            .insert(0x1000, String::from("entry comment"));
        state
            .bookmarks
            .entries
            .insert(0x1010, rdbg_core::Bookmark { text: String::from("interesting"), color: String::from("red") });
        project_action(&mut state, &json!({ "action": "save", "path": path_text }))
            .expect("second save");

        let mut loaded = McpEngineState::default();
        let result = project_action(
            &mut loaded,
            &json!({ "action": "load", "path": path_text }),
        )
        .expect("load");
        assert!(result.contains("loaded"));
        assert_eq!(
            loaded.annotations.comments.get(&0x1000).map(String::as_str),
            Some("entry comment")
        );
        assert!(loaded.bookmarks.entries.contains_key(&0x1010));

        let history = project_action(
            &mut loaded,
            &json!({ "action": "history", "path": path_text }),
        )
        .expect("history");
        assert!(history.contains("saved project"));

        state
            .annotations
            .labels
            .insert(0x2000, String::from("new label"));
        let diff = project_action(
            &mut state,
            &json!({ "action": "compare", "path": path_text }),
        )
        .expect("compare");
        assert!(diff.contains("added="), "{diff}");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn project_autosave_flag_is_reported() {
        let mut state = McpEngineState::default();
        state.pe_path = Some(String::from("C:/tests/demo.exe"));
        let on = project_action(&mut state, &json!({ "action": "autosave", "mode": "on" }))
            .expect("on");
        assert!(on.contains("on"));
        assert!(state.project_autosave);
        let status = project_action(&mut state, &json!({ "action": "autosave" }))
            .expect("status");
        assert!(status.contains("project autosave on"));
        let off = project_action(&mut state, &json!({ "action": "autosave", "mode": "off" }))
            .expect("off");
        assert!(off.contains("off"));
        assert!(!state.project_autosave);
    }
}
