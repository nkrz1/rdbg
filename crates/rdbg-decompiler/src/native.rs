use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use rdbg_core::{Address, Arch, MemoryRegion, MemorySource, RdbgError, Result};

const END_MARKER: &str = "<<<RDBG_END>>>";
const OK_MARKER: &str = "<<<RDBG_OK>>>";
const ERR_MARKER: &str = "<<<RDBG_ERR>>>";
const MAX_IMAGE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_REGION_GAP: u64 = 2 * 1024 * 1024;
const COPY_CHUNK: usize = 64 * 1024;
const SIGNATURE_BYTES: usize = 64;

static SESSION: OnceLock<Mutex<Option<NativeSession>>> = OnceLock::new();
static IMAGE_COUNTER: AtomicU64 = AtomicU64::new(0);

struct NativeSession {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    image_path: PathBuf,
    signature: u64,
    arch: Arch,
    cache: HashMap<(Address, String), String>,
}

impl Drop for NativeSession {
    fn drop(&mut self) {
        let _ = self.stdin.write_all(b"QUIT\n");
        let _ = self.stdin.flush();
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_file(&self.image_path);
    }
}

fn arch_id(arch: Arch) -> &'static str {
    match arch {
        Arch::X86 => "x86:LE:32:default",
        Arch::X64 => "x86:LE:64:default",
    }
}

fn find_native_engine() -> Option<(PathBuf, Option<PathBuf>)> {
    let exe_name = if cfg!(windows) {
        "rdbg_decomp.exe"
    } else {
        "rdbg_decomp"
    };
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Some(cwd) = std::env::current_dir().ok() {
        roots.push(cwd);
    }
    if let Some(exe) = std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf)) {
        roots.push(exe);
    }
    for root in roots {
        for ancestor in root.ancestors() {
            for dir in [ancestor.join("decompiler"), ancestor.to_path_buf()] {
                let exe = dir.join(exe_name);
                if exe.is_file() {
                    let langs = dir.join("languages");
                    let found = langs.join("x86.ldefs").is_file().then_some(langs);
                    return Some((exe, found));
                }
            }
        }
    }
    None
}

fn select_cluster(regions: &[MemoryRegion], entry: Address) -> Vec<MemoryRegion> {
    let mut candidates: Vec<&MemoryRegion> = regions
        .iter()
        .filter(|r| r.size > 0 && !r.protection.guard)
        .collect();
    candidates.sort_by_key(|r| r.base);
    if candidates.is_empty() {
        return Vec::new();
    }
    let anchor = candidates
        .iter()
        .position(|r| entry >= r.base && entry < r.base + r.size)
        .or_else(|| {
            candidates
                .iter()
                .filter(|r| r.protection.execute)
                .min_by_key(|r| r.base.abs_diff(entry))
                .and_then(|target| candidates.iter().position(|r| std::ptr::eq(*r, *target)))
        })
        .unwrap_or(0);
    let mut lo = anchor;
    let mut hi = anchor;
    let mut total = candidates[anchor].size;
    loop {
        let mut expanded = false;
        if lo > 0 {
            let prev = candidates[lo - 1];
            let gap = candidates[lo].base.saturating_sub(prev.base + prev.size);
            if gap <= MAX_REGION_GAP && total + prev.size <= MAX_IMAGE_BYTES {
                lo -= 1;
                total += prev.size;
                expanded = true;
            }
        }
        if hi + 1 < candidates.len() {
            let next = candidates[hi + 1];
            let gap = next.base.saturating_sub(candidates[hi].base + candidates[hi].size);
            if gap <= MAX_REGION_GAP && total + next.size <= MAX_IMAGE_BYTES {
                hi += 1;
                total += next.size;
                expanded = true;
            }
        }
        if !expanded {
            break;
        }
    }
    candidates[lo..=hi].iter().map(|r| (*r).clone()).collect()
}

fn build_image(source: &dyn MemorySource, entry: Address) -> Result<(Address, Vec<u8>)> {
    let regions = source.regions()?;
    let cluster = select_cluster(&regions, entry);
    if cluster.is_empty() {
        return Err(RdbgError::InvalidAddress(entry));
    }
    let base = cluster
        .iter()
        .map(|r| r.base)
        .min()
        .ok_or(RdbgError::InvalidAddress(entry))?;
    let end = cluster
        .iter()
        .map(|r| r.base.saturating_add(r.size))
        .max()
        .ok_or(RdbgError::InvalidAddress(entry))?;
    let size = end.saturating_sub(base).min(MAX_IMAGE_BYTES) as usize;
    let mut bytes = vec![0u8; size];
    let mut buf = vec![0u8; COPY_CHUNK];
    for region in &cluster {
        let off = region.base.saturating_sub(base) as usize;
        if off >= size {
            continue;
        }
        let limit = region
            .base
            .saturating_add(region.size)
            .saturating_sub(base)
            .min(size as u64) as usize;
        let mut pos = off;
        while pos < limit {
            let want = (limit - pos).min(buf.len());
            match source.read_bytes(base + pos as u64, &mut buf[..want]) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    bytes[pos..pos + n].copy_from_slice(&buf[..n]);
                    pos += n;
                }
            }
        }
    }
    Ok((base, bytes))
}

fn compute_signature(source: &dyn MemorySource, base: Address, len: usize, entry: Address) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in [base.to_le_bytes(), (len as u64).to_le_bytes()].concat() {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(0x100_0000_01b3);
    }
    let mut probe = [0u8; SIGNATURE_BYTES];
    let read = source
        .read_bytes(entry, &mut probe)
        .map(|n| n.min(SIGNATURE_BYTES))
        .unwrap_or(0);
    for byte in &probe[..read] {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x100_0000_01b3);
    }
    hash
}

fn request(session: &mut NativeSession, command: &str) -> Result<String> {
    session.stdin.write_all(command.as_bytes())?;
    session.stdin.flush()?;
    let mut lines: Vec<String> = Vec::new();
    let mut saw_end = false;
    loop {
        let mut line = String::new();
        let n = session.stdout.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        let clean = line.trim_end_matches(['\r', '\n']).to_string();
        if clean == END_MARKER {
            saw_end = true;
            break;
        }
        lines.push(clean);
    }
    if !saw_end {
        return Err(RdbgError::Unsupported(
            "native decompiler ended unexpectedly".into(),
        ));
    }
    if let Some(first) = lines.first() {
        if first == OK_MARKER {
            lines.remove(0);
        } else if first.starts_with(ERR_MARKER) {
            let msg = first.trim_start_matches(ERR_MARKER).trim().to_string();
            return Err(RdbgError::Unsupported(format!(
                "native decompiler error: {msg}"
            )));
        }
    }
    while lines.first().map(|l| l.is_empty()).unwrap_or(false) {
        lines.remove(0);
    }
    Ok(lines.join("\n").trim_end().to_string())
}

pub fn shutdown_native() {
    let cache = SESSION.get_or_init(|| Mutex::new(None));
    let mut guard = match cache.lock() {
        Ok(guard) => guard,
        Err(poison) => poison.into_inner(),
    };
    let _ = guard.take();
}

pub fn decompile_with_native(
    source: &dyn MemorySource,
    arch: Arch,
    entry: Address,
    name: Option<&str>,
) -> Result<String> {
    let (exe, langs) = find_native_engine().ok_or_else(|| {
        RdbgError::Unsupported("native decompiler rdbg_decomp not found".into())
    })?;
    let (base, bytes) = build_image(source, entry)?;
    let signature = compute_signature(source, base, bytes.len(), entry);
    let lock = SESSION.get_or_init(|| Mutex::new(None));
    let mut guard = match lock.lock() {
        Ok(guard) => guard,
        Err(poison) => poison.into_inner(),
    };
    let needs_reload = match guard.as_ref() {
        Some(session) => session.signature != signature || session.arch != arch,
        None => true,
    };
    if needs_reload {
        let _ = guard.take();
        let image_path = std::env::temp_dir().join(format!(
            "rdbg_decomp_img_{}_{}.bin",
            std::process::id(),
            IMAGE_COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        fs::write(&image_path, &bytes)?;
        let session =
            spawn_session_with_image(&exe, langs.as_deref(), base, arch, signature, image_path)?;
        *guard = Some(session);
    }
    let session = guard
        .as_mut()
        .ok_or_else(|| RdbgError::Unsupported("native decompiler session unavailable".into()))?;
    let fn_name = name.unwrap_or("").to_string();
    let key = (entry, fn_name.clone());
    if let Some(cached) = session.cache.get(&key) {
        return Ok(cached.clone());
    }
    let command = format!("DECOMPILE {:x} {}\n", entry, fn_name);
    let code = request(session, &command)?;
    session.cache.insert(key, code.clone());
    Ok(code)
}

fn spawn_session_with_image(
    exe: &Path,
    langs: Option<&Path>,
    base: Address,
    arch: Arch,
    signature: u64,
    image_path: PathBuf,
) -> Result<NativeSession> {
    let mut command = Command::new(exe);
    if let Some(dir) = langs {
        command.arg(dir);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| RdbgError::Unsupported("native decompiler stdin unavailable".into()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| RdbgError::Unsupported("native decompiler stdout unavailable".into()))?;
    let mut session = NativeSession {
        child,
        stdin,
        stdout: BufReader::new(stdout),
        image_path,
        signature,
        arch,
        cache: HashMap::new(),
    };
    let load = format!(
        "LOAD {} {:x} {}\n",
        arch_id(arch),
        base,
        session.image_path.display()
    );
    if let Err(err) = request(&mut session, &load) {
        let _ = fs::remove_file(&session.image_path);
        return Err(err);
    }
    Ok(session)
}
