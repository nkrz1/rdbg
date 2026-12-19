use std::fs;
use std::io;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct PluginAction {
    pub label: String,
    pub script: String,
}

#[derive(Debug, Clone)]
pub struct Plugin {
    pub name: String,
    pub version: String,
    pub description: String,
    pub disabled: bool,
    pub path: PathBuf,
    pub source: String,
    pub default_script: String,
    pub actions: Vec<PluginAction>,
}

const SAMPLE_PLUGIN: &str = "@name Example
@version 1.0
@description Demo plugin: goto, tab, bottom, search, decompile, cmd, mcp, log, open are available in scripts.
@disabled false
@action Functions List
tab functions
@action Search Strings
search ascii \"\"
@action Sections View
tab sections
@action Decompile Cursor
decompile
@action PE Info via MCP
mcp pe_info {}
@action Registers In Console
bottom console
cmd regs
@script
log Example plugin loaded
";

pub fn plugins_dir() -> PathBuf {
    PathBuf::from("plugins")
}

pub fn ensure_defaults() -> io::Result<()> {
    let dir = plugins_dir();
    fs::create_dir_all(&dir)?;
    let has_plugin = fs::read_dir(&dir)
        .map(|entries| {
            entries
                .filter_map(|e| e.ok())
                .any(|e| e.path().extension().and_then(|x| x.to_str()) == Some("rdbg"))
        })
        .unwrap_or(false);
    if !has_plugin {
        fs::write(dir.join("example.rdbg"), SAMPLE_PLUGIN)?;
    }
    Ok(())
}

pub fn load_plugins() -> Vec<Plugin> {
    let dir = plugins_dir();
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("rdbg"))
        .collect();
    paths.sort();
    paths
        .into_iter()
        .filter_map(|path| {
            let source = fs::read_to_string(&path).ok()?;
            Some(parse_plugin(path, source))
        })
        .collect()
}

pub fn parse_plugin(path: PathBuf, source: String) -> Plugin {
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("plugin")
        .to_string();
    let mut plugin = Plugin {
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
            plugin.name = rest.trim().to_string();
        } else if let Some(rest) = trimmed.strip_prefix("@version ") {
            plugin.version = rest.trim().to_string();
        } else if let Some(rest) = trimmed.strip_prefix("@description ") {
            plugin.description = rest.trim().to_string();
        } else if let Some(rest) = trimmed.strip_prefix("@disabled ") {
            plugin.disabled = rest.trim().eq_ignore_ascii_case("true");
        } else if let Some(rest) = trimmed.strip_prefix("@action ") {
            plugin.actions.push(PluginAction {
                label: rest.trim().to_string(),
                script: String::new(),
            });
            current_action = Some(plugin.actions.len() - 1);
        } else if trimmed == "@script" {
            current_action = None;
        } else if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with('#') {
            continue;
        } else {
            match current_action {
                None => append_line(&mut plugin.default_script, trimmed),
                Some(idx) => {
                    if let Some(action) = plugin.actions.get_mut(idx) {
                        append_line(&mut action.script, trimmed);
                    }
                }
            }
        }
    }
    plugin
}

fn append_line(target: &mut String, line: &str) {
    if !target.is_empty() {
        target.push('\n');
    }
    target.push_str(line);
}

pub fn save_plugin(plugin: &Plugin) -> io::Result<()> {
    if let Some(parent) = plugin.path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&plugin.path, &plugin.source)
}

pub fn source_with_disabled(source: &str, disabled: bool) -> String {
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

pub fn create_plugin_file(name: &str) -> io::Result<PathBuf> {
    let dir = plugins_dir();
    fs::create_dir_all(&dir)?;
    let mut idx = 1usize;
    loop {
        let candidate = if idx == 1 {
            dir.join(format!("{name}.rdbg"))
        } else {
            dir.join(format!("{name}_{idx}.rdbg"))
        };
        if !candidate.exists() {
            let source = format!(
                "@name {name}\n@version 1.0\n@description\n@disabled false\n@action Status\nlog {name} ready\n@script\nlog {name} ready\n"
            );
            fs::write(&candidate, source)?;
            return Ok(candidate);
        }
        idx += 1;
        if idx > 999 {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "could not allocate plugin filename",
            ));
        }
    }
}
