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
@description Demo plugin: open, launch, attach, goto, tab, bottom, search, decompile, cmd, mcp, plugin, script, pdb, settings, sleep, log and all console commands are available.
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

const SAMPLE_SCRIPT: &str = "@name Example Script
@version 1.0
@description Demo script: every console command and every MCP tool is available. Choose an action or run the default script.
@disabled false
@action Analyze Entry
tab disassembly
cmd functions
mcp pe_info {}
@action Strings & IOCs
tab strings
search ascii http
cmd iocs
@action Decompile Entry
decompile
@action Sections & Imports
tab sections
cmd imports
@action Live Registers
mcp debug_state {\"view\":\"registers\"}
cmd bl
@action Load PDB
pdb auto
@script
log Example script ready
";

pub fn plugins_dir() -> PathBuf {
    PathBuf::from("plugins")
}

pub fn scripts_dir() -> PathBuf {
    PathBuf::from("scripts")
}

fn ensure_default_in(dir: &PathBuf, file_name: &str, sample: &str) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let has_file = fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(|e| e.ok())
                .any(|e| e.path().extension().and_then(|x| x.to_str()) == Some("rdbg"))
        })
        .unwrap_or(false);
    if !has_file {
        fs::write(dir.join(file_name), sample)?;
    }
    Ok(())
}

pub fn ensure_defaults() -> io::Result<()> {
    ensure_default_in(&plugins_dir(), "example.rdbg", SAMPLE_PLUGIN)
}

pub fn ensure_script_defaults() -> io::Result<()> {
    ensure_default_in(&scripts_dir(), "example.rdbg", SAMPLE_SCRIPT)
}

fn load_from_dir(dir: PathBuf) -> Vec<Plugin> {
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

pub fn load_plugins() -> Vec<Plugin> {
    load_from_dir(plugins_dir())
}

pub fn load_scripts() -> Vec<Plugin> {
    load_from_dir(scripts_dir())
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

fn create_file_in(dir: PathBuf, name: &str) -> io::Result<PathBuf> {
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
                "could not allocate script filename",
            ));
        }
    }
}

pub fn create_plugin_file(name: &str) -> io::Result<PathBuf> {
    create_file_in(plugins_dir(), name)
}

pub fn create_script_file(name: &str) -> io::Result<PathBuf> {
    create_file_in(scripts_dir(), name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static CWD_LOCK: Mutex<()> = Mutex::new(());

    struct TempCwd {
        original: PathBuf,
        dir: PathBuf,
    }

    impl TempCwd {
        fn enter(name: &str) -> Self {
            let original = std::env::current_dir().expect("cwd");
            let dir = std::env::temp_dir().join(format!("rdbg_gui_{name}_{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("temp dir");
            std::env::set_current_dir(&dir).expect("enter temp dir");
            Self { original, dir }
        }
    }

    impl Drop for TempCwd {
        fn drop(&mut self) {
            let _ = std::env::set_current_dir(&self.original);
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn parse_plugin_reads_metadata_and_default_script() {
        let source = String::from(
            "@name Demo\n@version 2.5\n@description Sample plugin\n@disabled false\n// comment\n# other\n@script\nlog ready\nlog done\n",
        );
        let plugin = parse_plugin(PathBuf::from("demo.rdbg"), source.clone());
        assert_eq!(plugin.name, "Demo");
        assert_eq!(plugin.version, "2.5");
        assert_eq!(plugin.description, "Sample plugin");
        assert!(!plugin.disabled);
        assert_eq!(plugin.default_script, "log ready\nlog done");
        assert!(plugin.actions.is_empty());
        assert_eq!(plugin.source, source);
    }

    #[test]
    fn parse_plugin_collects_actions_and_default_tail() {
        let source = String::from(
            "@name Demo\n@action First\ntab hex\nsearch ascii \"x\"\n@action Second\ndecompile\n@script\nlog loaded\n",
        );
        let plugin = parse_plugin(PathBuf::from("demo.rdbg"), source);
        assert_eq!(plugin.actions.len(), 2);
        assert_eq!(plugin.actions[0].label, "First");
        assert_eq!(plugin.actions[0].script, "tab hex\nsearch ascii \"x\"");
        assert_eq!(plugin.actions[1].label, "Second");
        assert_eq!(plugin.actions[1].script, "decompile");
        assert_eq!(plugin.default_script, "log loaded");
    }

    #[test]
    fn parse_plugin_uses_file_stem_and_defaults() {
        let plugin = parse_plugin(PathBuf::from("dir/tools.rdbg"), String::from("log hi\n"));
        assert_eq!(plugin.name, "tools");
        assert_eq!(plugin.version, "1.0");
        assert!(plugin.description.is_empty());
        assert!(!plugin.disabled);
        assert_eq!(plugin.default_script, "log hi");
    }

    #[test]
    fn parse_plugin_disabled_flag_is_case_insensitive() {
        let enabled = parse_plugin(PathBuf::from("a.rdbg"), String::from("@disabled false\n"));
        let disabled = parse_plugin(PathBuf::from("a.rdbg"), String::from("@disabled TRUE\n"));
        assert!(!enabled.disabled);
        assert!(disabled.disabled);
    }

    #[test]
    fn source_with_disabled_replaces_existing_line() {
        let source = "@name Demo\n@disabled false\n@script\nlog hi\n";
        let updated = source_with_disabled(source, true);
        assert!(updated.contains("@disabled true"));
        assert!(!updated.contains("@disabled false"));
        assert!(updated.ends_with('\n'));
    }

    #[test]
    fn source_with_disabled_appends_when_missing() {
        let source = "@name Demo\n@script\nlog hi";
        let updated = source_with_disabled(source, false);
        assert_eq!(updated, "@name Demo\n@script\nlog hi\n@disabled false\n");
    }

    #[test]
    fn save_plugin_writes_source_to_disk() {
        let dir = std::env::temp_dir().join(format!("rdbg_gui_save_plugin_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("nested").join("demo.rdbg");
        let plugin = Plugin {
            name: String::from("Demo"),
            version: String::from("1.0"),
            description: String::new(),
            disabled: false,
            path: path.clone(),
            source: String::from("@name Demo\n"),
            default_script: String::new(),
            actions: Vec::new(),
        };
        save_plugin(&plugin).expect("save plugin");
        assert_eq!(fs::read_to_string(&path).expect("read plugin"), "@name Demo\n");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ensure_script_defaults_creates_action_script() {
        let _lock = CWD_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _cwd = TempCwd::enter("script_defaults");
        ensure_script_defaults().expect("script defaults");
        let scripts = load_scripts();
        assert_eq!(scripts.len(), 1);
        assert_eq!(scripts[0].name, "Example Script");
        assert!(scripts[0].actions.len() >= 5);
        assert!(scripts[0].actions.iter().any(|a| a.label == "Decompile Entry"));
    }

    #[test]
    fn create_script_file_allocates_unique_names_in_scripts_dir() {
        let _lock = CWD_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _cwd = TempCwd::enter("create_script");
        let first = create_script_file("beta").expect("first script");
        let second = create_script_file("beta").expect("second script");
        assert!(first.starts_with(scripts_dir()));
        assert_eq!(first.file_name().and_then(|n| n.to_str()), Some("beta.rdbg"));
        assert_eq!(second.file_name().and_then(|n| n.to_str()), Some("beta_2.rdbg"));
        let loaded = load_scripts();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].actions[0].label, "Status");
    }

    #[test]
    fn create_plugin_file_allocates_unique_names() {
        let _lock = CWD_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _cwd = TempCwd::enter("create_plugin");
        let first = create_plugin_file("alpha").expect("first plugin");
        let second = create_plugin_file("alpha").expect("second plugin");
        assert_eq!(first.file_name().and_then(|n| n.to_str()), Some("alpha.rdbg"));
        assert_eq!(second.file_name().and_then(|n| n.to_str()), Some("alpha_2.rdbg"));
        let source = fs::read_to_string(&second).expect("read created plugin");
        let plugin = parse_plugin(second, source);
        assert_eq!(plugin.name, "alpha");
        assert_eq!(plugin.actions.len(), 1);
        assert_eq!(plugin.actions[0].label, "Status");
    }
}
