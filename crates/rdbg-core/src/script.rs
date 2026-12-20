use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct RdbgAction {
    pub label: String,
    pub script: String,
}

#[derive(Debug, Clone)]
pub struct RdbgScript {
    pub name: String,
    pub version: String,
    pub description: String,
    pub disabled: bool,
    pub path: PathBuf,
    pub source: String,
    pub default_script: String,
    pub actions: Vec<RdbgAction>,
}

pub fn parse_rdbg(path: PathBuf, source: String) -> RdbgScript {
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("script")
        .to_string();
    let mut script = RdbgScript {
        name: stem,
        version: String::from("1.0"),
        description: String::new(),
        disabled: false,
        path,
        source: source.clone(),
        default_script: String::new(),
        actions: Vec::new(),
    };
    let mut current_action: Option<usize> = None;
    for line in source.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("@name ") {
            script.name = rest.trim().to_string();
        } else if let Some(rest) = trimmed.strip_prefix("@version ") {
            script.version = rest.trim().to_string();
        } else if let Some(rest) = trimmed.strip_prefix("@description ") {
            script.description = rest.trim().to_string();
        } else if let Some(rest) = trimmed.strip_prefix("@disabled ") {
            script.disabled = rest.trim().eq_ignore_ascii_case("true");
        } else if let Some(rest) = trimmed.strip_prefix("@action ") {
            script.actions.push(RdbgAction {
                label: rest.trim().to_string(),
                script: String::new(),
            });
            current_action = Some(script.actions.len() - 1);
        } else if trimmed == "@script" {
            current_action = None;
        } else if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with('#') {
            continue;
        } else {
            match current_action {
                None => append_line(&mut script.default_script, trimmed),
                Some(idx) => {
                    if let Some(action) = script.actions.get_mut(idx) {
                        append_line(&mut action.script, trimmed);
                    }
                }
            }
        }
    }
    script
}

fn append_line(target: &mut String, line: &str) {
    if !target.is_empty() {
        target.push('\n');
    }
    target.push_str(line);
}

pub fn rdbg_source_with_disabled(source: &str, disabled: bool) -> String {
    let value = if disabled { "true" } else { "false" };
    let mut replaced = false;
    let mut out: Vec<String> = source
        .lines()
        .map(|line| {
            if line.trim_start().starts_with("@disabled ") {
                replaced = true;
                format!("@disabled {value}")
            } else {
                line.to_string()
            }
        })
        .collect();
    if !replaced {
        out.push(format!("@disabled {value}"));
    }
    let mut joined = out.join("\n");
    joined.push('\n');
    joined
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_rdbg_reads_metadata_actions_and_default_script() {
        let source = String::from(
            "@name Demo\n@version 2.5\n@description Sample\n@disabled false\n@action First\ntab hex\n@action Second\ndecompile\n@script\nlog loaded\n",
        );
        let script = parse_rdbg(PathBuf::from("demo.rdbg"), source);
        assert_eq!(script.name, "Demo");
        assert_eq!(script.version, "2.5");
        assert_eq!(script.actions.len(), 2);
        assert_eq!(script.actions[0].label, "First");
        assert_eq!(script.actions[0].script, "tab hex");
        assert_eq!(script.actions[1].script, "decompile");
        assert_eq!(script.default_script, "log loaded");
    }

    #[test]
    fn parse_rdbg_defaults_and_disabled_flag() {
        let script = parse_rdbg(PathBuf::from("dir/tools.rdbg"), String::from("@disabled TRUE\nlog hi\n"));
        assert_eq!(script.name, "tools");
        assert_eq!(script.version, "1.0");
        assert!(script.disabled);
        assert_eq!(script.default_script, "log hi");
    }

    #[test]
    fn source_with_disabled_replaces_or_appends() {
        let replaced = rdbg_source_with_disabled("@name Demo\n@disabled false\n@script\nlog hi\n", true);
        assert!(replaced.contains("@disabled true"));
        assert!(!replaced.contains("@disabled false"));
        let appended = rdbg_source_with_disabled("@name Demo\n@script\nlog hi", false);
        assert!(appended.ends_with("@disabled false\n"));
    }
}
