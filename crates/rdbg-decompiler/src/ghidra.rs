use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rdbg_core::{Address, RdbgError, Result};

static RUN_COUNTER: AtomicU64 = AtomicU64::new(0);
static SESSION: OnceLock<Mutex<Option<GhidraSession>>> = OnceLock::new();

#[derive(Debug, Clone)]
pub struct PdbSymbol {
    pub address: Address,
    pub name: String,
    pub kind: String,
}

#[derive(Debug, Clone, Default)]
pub struct PdbInfo {
    pub symbols: Vec<PdbSymbol>,
    pub types: Vec<String>,
}

struct GhidraSession {
    pe_path: String,
    analysis: bool,
    child: Child,
    stream: BufReader<TcpStream>,
    base: PathBuf,
    cache: HashMap<Address, String>,
    pdb_info: Option<PdbInfo>,
}

impl Drop for GhidraSession {
    fn drop(&mut self) {
        let pid = self.child.id().to_string();
        let _ = Command::new("taskkill")
            .args(["/F", "/T", "/PID", &pid])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.base);
    }
}

pub fn shutdown_ghidra() {
    let cache = SESSION.get_or_init(|| Mutex::new(None));
    let mut guard = match cache.lock() {
        Ok(guard) => guard,
        Err(poison) => poison.into_inner(),
    };
    let _ = guard.take();
}

pub fn prewarm_ghidra(pe_path: &str) {
    let path = pe_path.to_string();
    std::thread::spawn(move || {
        let cache = SESSION.get_or_init(|| Mutex::new(None));
        let mut guard = match cache.lock() {
            Ok(guard) => guard,
            Err(poison) => poison.into_inner(),
        };
        let needs_new = guard
            .as_ref()
            .map(|session| session.pe_path != path)
            .unwrap_or(true);
        if needs_new {
            let _ = guard.take();
            if let Ok(session) = spawn_session(&path, false) {
                *guard = Some(session);
            }
        }
    });
}

pub fn decompile_with_ghidra(pe_path: &str, address: Address) -> Result<String> {
    let cache = SESSION.get_or_init(|| Mutex::new(None));
    let mut guard = match cache.lock() {
        Ok(guard) => guard,
        Err(poison) => poison.into_inner(),
    };
    ensure_session_locked(&mut guard, pe_path, false)?;
    let session = guard
        .as_mut()
        .ok_or_else(|| RdbgError::Unsupported("Ghidra session unavailable".into()))?;
    if let Some(code) = session.cache.get(&address) {
        return Ok(code.clone());
    }
    let code = request(session, &format!("0x{address:x}\n"))?;
    let code = code.trim().to_string();
    session.cache.insert(address, code.clone());
    Ok(code)
}

pub fn load_pdb_info(pe_path: &str) -> Result<PdbInfo> {
    let cache = SESSION.get_or_init(|| Mutex::new(None));
    let mut guard = match cache.lock() {
        Ok(guard) => guard,
        Err(poison) => poison.into_inner(),
    };
    ensure_session_locked(&mut guard, pe_path, true)?;
    let session = guard
        .as_mut()
        .ok_or_else(|| RdbgError::Unsupported("Ghidra session unavailable".into()))?;
    if let Some(info) = &session.pdb_info {
        return Ok(info.clone());
    }
    let body = request(session, "PDBINFO\n")?;
    let info = parse_pdb_info(&body);
    session.pdb_info = Some(info.clone());
    Ok(info)
}

fn ensure_session_locked(
    guard: &mut Option<GhidraSession>,
    pe_path: &str,
    require_analysis: bool,
) -> Result<()> {
    let needs_new = match guard.as_ref() {
        Some(session) => {
            session.pe_path != pe_path || (require_analysis && !session.analysis)
        }
        None => true,
    };
    if needs_new {
        let _ = guard.take();
        *guard = Some(spawn_session(pe_path, require_analysis)?);
    }
    Ok(())
}

fn parse_pdb_info(body: &str) -> PdbInfo {
    let mut symbols = Vec::new();
    let mut types = Vec::new();
    for line in body.lines() {
        let mut parts = line.split('\t');
        match parts.next() {
            Some("S") => {
                let (Some(addr), Some(name), Some(kind)) =
                    (parts.next(), parts.next(), parts.next())
                else {
                    continue;
                };
                if let Ok(address) = u64::from_str_radix(addr, 16) {
                    symbols.push(PdbSymbol {
                        address,
                        name: name.to_string(),
                        kind: kind.to_string(),
                    });
                }
            }
            Some("T") => {
                let Some(name) = parts.next() else {
                    continue;
                };
                if !name.is_empty() {
                    types.push(name.to_string());
                }
            }
            _ => {}
        }
    }
    types.sort();
    types.dedup();
    PdbInfo { symbols, types }
}

pub fn find_ghidra_home() -> Option<PathBuf> {
    for var in ["RDBG_GHIDRA_HOME", "GHIDRA_HOME"] {
        if let Some(value) = std::env::var_os(var) {
            let dir = PathBuf::from(value);
            if let Some(found) = find_child_home(&dir) {
                return Some(found);
            }
        }
    }
    let mut bases = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        bases.push(cwd);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            bases.push(dir.to_path_buf());
        }
    }
    for base in bases {
        for ancestor in base.ancestors() {
            if let Some(found) = find_child_home(&ancestor.join("ghidra")) {
                return Some(found);
            }
        }
    }
    None
}

fn ghidra_script_dir(home: &Path) -> Option<PathBuf> {
    let dir = home.parent()?.join("scripts");
    dir.join("rdbg_decompile_server.java")
        .is_file()
        .then_some(dir)
}

fn is_ghidra_home(dir: &Path) -> bool {
    dir.join("support").join("analyzeHeadless.bat").is_file()
}

fn find_child_home(dir: &Path) -> Option<PathBuf> {
    if is_ghidra_home(dir) {
        return Some(dir.to_path_buf());
    }
    let entries = fs::read_dir(dir).ok()?;
    let mut dirs: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| path.is_dir())
        .collect();
    dirs.sort();
    dirs.into_iter().find(|path| is_ghidra_home(path))
}

fn spawn_session(pe_path: &str, analysis: bool) -> Result<GhidraSession> {
    let home = find_ghidra_home()
        .ok_or_else(|| RdbgError::Unsupported("Ghidra installation not found".into()))?;
    let script_dir = ghidra_script_dir(&home).ok_or_else(|| {
        RdbgError::Unsupported("Ghidra rdbg_decompile_server.java not found".into())
    })?;
    let bat = home.join("support").join("analyzeHeadless.bat");
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let counter = RUN_COUNTER.fetch_add(1, Ordering::SeqCst);
    let base = std::env::temp_dir().join(format!(
        "rdbg_ghidra_{}_{}_{}",
        std::process::id(),
        stamp,
        counter
    ));
    let project_dir = base.join("project");
    let ready_file = base.join("port.txt");
    let log_path = base.join("headless.log");
    fs::create_dir_all(&project_dir)?;
    let log = fs::File::create(&log_path)?;
    let log_err = log.try_clone()?;
    let mut command = Command::new("cmd");
    command.arg("/C").arg(&bat).arg(&project_dir).arg("rdbgproj");
    command.arg("-import").arg(pe_path);
    if !analysis {
        command.arg("-noanalysis");
    }
    command
        .arg("-scriptPath")
        .arg(&script_dir)
        .arg("-postScript")
        .arg("rdbg_decompile_server.java")
        .arg(&ready_file)
        .arg("-deleteProject")
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err));
    let mut child = command.spawn()?;
    let port = match wait_for_port(&mut child, &ready_file) {
        Some(port) => port,
        None => {
            kill_process_tree(&mut child);
            let detail = log_tail(&log_path);
            let _ = fs::remove_dir_all(&base);
            return Err(RdbgError::Unsupported(format!(
                "Ghidra headless failed to start: {detail}"
            )));
        }
    };
    let tcp = match connect_with_retry(port) {
        Some(stream) => stream,
        None => {
            kill_process_tree(&mut child);
            let detail = log_tail(&log_path);
            let _ = fs::remove_dir_all(&base);
            return Err(RdbgError::Unsupported(format!(
                "Ghidra headless connection failed: {detail}"
            )));
        }
    };
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(180)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(30)));
    Ok(GhidraSession {
        pe_path: pe_path.to_string(),
        analysis,
        child,
        stream: BufReader::new(tcp),
        base,
        cache: HashMap::new(),
        pdb_info: None,
    })
}

fn wait_for_port(child: &mut Child, ready_file: &Path) -> Option<u16> {
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if let Ok(text) = fs::read_to_string(ready_file) {
            if let Ok(port) = text.trim().parse::<u16>() {
                if port != 0 {
                    return Some(port);
                }
            }
        }
        if let Ok(Some(_)) = child.try_wait() {
            return None;
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn connect_with_retry(port: u16) -> Option<TcpStream> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(stream) = TcpStream::connect(("127.0.0.1", port)) {
            return Some(stream);
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn request(session: &mut GhidraSession, request: &str) -> Result<String> {
    session
        .stream
        .get_mut()
        .write_all(request.as_bytes())
        .map_err(RdbgError::from)?;
    let mut header = String::new();
    session
        .stream
        .read_line(&mut header)
        .map_err(RdbgError::from)?;
    let mut parts = header.split_whitespace();
    let status = parts.next().unwrap_or("");
    let len = parts
        .next()
        .and_then(|value| value.parse::<usize>().ok())
        .ok_or_else(|| {
            RdbgError::Unsupported(format!("invalid Ghidra response: {}", header.trim()))
        })?;
    let mut payload = vec![0u8; len];
    session
        .stream
        .read_exact(&mut payload)
        .map_err(RdbgError::from)?;
    let text = String::from_utf8_lossy(&payload).to_string();
    if status == "OK" {
        Ok(text)
    } else {
        Err(RdbgError::Unsupported(format!(
            "Ghidra request failed: {text}"
        )))
    }
}

fn kill_process_tree(child: &mut Child) {
    let pid = child.id().to_string();
    let _ = Command::new("taskkill")
        .args(["/F", "/T", "/PID", &pid])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = child.wait();
}

fn log_tail(path: &Path) -> String {
    let text = fs::read_to_string(path).unwrap_or_default();
    text.lines()
        .rev()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| "no log output".into())
}
