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
const EMBEDDED_ENGINE: &[u8] = include_bytes!("../../../decompiler/rdbg_decomp.exe");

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

fn find_native_engine() -> Option<PathBuf> {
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
                    return Some(exe);
                }
            }
        }
    }
    extract_embedded_engine()
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x100_0000_01b3);
    }
    hash
}

fn embedded_engine_file_name() -> String {
    let suffix = if cfg!(windows) { ".exe" } else { "" };
    format!(
        "rdbg_decomp_embedded_{:016x}{suffix}",
        fnv1a(EMBEDDED_ENGINE)
    )
}

fn extract_embedded_engine() -> Option<PathBuf> {
    let name = embedded_engine_file_name();
    let temp = std::env::temp_dir();
    let path = temp.join(&name);
    let expected_len = EMBEDDED_ENGINE.len() as u64;
    if fs::metadata(&path)
        .map(|meta| meta.len() == expected_len)
        .unwrap_or(false)
    {
        return Some(path);
    }
    let staging = temp.join(format!("{name}.{}.tmp", std::process::id()));
    if fs::write(&staging, EMBEDDED_ENGINE).is_err() {
        return None;
    }
    if fs::rename(&staging, &path).is_err() {
        let _ = fs::remove_file(&staging);
        if !path.is_file() {
            return None;
        }
    }
    Some(path)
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
    let exe = find_native_engine().ok_or_else(|| {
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
            spawn_session_with_image(&exe, base, arch, signature, image_path)?;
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
    base: Address,
    arch: Arch,
    signature: u64,
    image_path: PathBuf,
) -> Result<NativeSession> {
    let mut command = Command::new(exe);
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

#[cfg(test)]
mod tests {
    use super::*;
    use rdbg_core::MemoryProtection;

    fn region(base: Address, size: u64, execute: bool, guard: bool) -> MemoryRegion {
        let protection = MemoryProtection {
            read: true,
            write: false,
            execute,
            guard,
        };
        MemoryRegion {
            base,
            size,
            protection,
            allocation_protection: protection,
            is_private: false,
            is_image: true,
            label: None,
        }
    }

    struct FakeMemory {
        regions: Vec<MemoryRegion>,
        data: Vec<u8>,
    }

    impl FakeMemory {
        fn new(regions: Vec<MemoryRegion>, data: Vec<u8>) -> Self {
            Self { regions, data }
        }

        fn from_regions(regions: Vec<MemoryRegion>) -> Self {
            let base = regions.iter().map(|r| r.base).min().unwrap_or(0);
            let end = regions
                .iter()
                .map(|r| r.base.saturating_add(r.size))
                .max()
                .unwrap_or(0);
            let size = end.saturating_sub(base) as usize;
            let mut data = vec![0u8; size];
            for (i, b) in data.iter_mut().enumerate() {
                *b = ((base as usize + i) & 0xff) as u8;
            }
            Self { regions, data }
        }

        fn base(&self) -> Address {
            self.regions.iter().map(|r| r.base).min().unwrap_or(0)
        }
    }

    impl MemorySource for FakeMemory {
        fn read_bytes(&self, address: Address, buf: &mut [u8]) -> Result<usize> {
            let base = self.base();
            if address >= base {
                let off = (address - base) as usize;
                if off < self.data.len() {
                    let n = (self.data.len() - off).min(buf.len());
                    buf[..n].copy_from_slice(&self.data[off..off + n]);
                    return Ok(n);
                }
            }
            let in_region = self
                .regions
                .iter()
                .any(|r| address >= r.base && address < r.base + r.size);
            if in_region {
                for b in buf.iter_mut() {
                    *b = 0;
                }
                Ok(buf.len())
            } else {
                Ok(0)
            }
        }

        fn regions(&self) -> Result<Vec<MemoryRegion>> {
            Ok(self.regions.clone())
        }
    }

    struct FailingMemory {
        regions: Vec<MemoryRegion>,
    }

    impl MemorySource for FailingMemory {
        fn read_bytes(&self, _address: Address, _buf: &mut [u8]) -> Result<usize> {
            Err(RdbgError::InvalidAddress(0))
        }

        fn regions(&self) -> Result<Vec<MemoryRegion>> {
            Ok(self.regions.clone())
        }
    }

    #[test]
    fn arch_id_maps_both_architectures() {
        assert_eq!(arch_id(Arch::X86), "x86:LE:32:default");
        assert_eq!(arch_id(Arch::X64), "x86:LE:64:default");
    }

    #[test]
    fn select_cluster_returns_empty_without_regions() {
        assert!(select_cluster(&[], 0x1000).is_empty());
        let guarded = vec![region(0x1000, 0x100, false, true)];
        assert!(select_cluster(&guarded, 0x1000).is_empty());
        let zero = vec![region(0x1000, 0, true, false)];
        assert!(select_cluster(&zero, 0x1000).is_empty());
    }

    #[test]
    fn select_cluster_merges_neighbors_within_gap_limit() {
        let regions = vec![
            region(0x1000, 0x100, false, false),
            region(0x1100, 0x100, true, false),
            region(0x2000, 0x100, false, false),
        ];
        let cluster = select_cluster(&regions, 0x1150);
        assert_eq!(cluster.len(), 3);
    }

    #[test]
    fn select_cluster_stops_at_large_gap() {
        let gap = MAX_REGION_GAP + 1;
        let regions = vec![
            region(0x1000, 0x100, true, false),
            region(0x1000 + 0x100 + gap, 0x100, true, false),
        ];
        let cluster = select_cluster(&regions, 0x1010);
        assert_eq!(cluster.len(), 1);
        assert_eq!(cluster[0].base, 0x1000);
    }

    #[test]
    fn select_cluster_prefers_nearest_executable_region() {
        let regions = vec![
            region(0x1000, 0x100, false, false),
            region(0x30_0000, 0x100, true, false),
            region(0x60_0000, 0x100, true, false),
        ];
        let cluster = select_cluster(&regions, 0x5f_0000);
        assert_eq!(cluster.len(), 1);
        assert_eq!(cluster[0].base, 0x60_0000);
    }

    #[test]
    fn select_cluster_respects_image_size_cap() {
        let big = 200 * 1024 * 1024u64;
        let regions = vec![
            region(0x1000, big, true, false),
            region(0x1000 + big + 0x10, 100 * 1024 * 1024, false, false),
        ];
        let cluster = select_cluster(&regions, 0x1010);
        assert_eq!(cluster.len(), 1);
    }

    #[test]
    fn build_image_copies_regions_and_zero_fills_gaps() {
        let regions = vec![
            region(0x1000, 0x10, true, false),
            region(0x1020, 0x10, false, false),
        ];
        let mut data = vec![0u8; 0x30];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i as u8) + 1;
        }
        let mem = FakeMemory::new(regions, data.clone());
        let (base, bytes) = build_image(&mem, 0x1000).unwrap();
        assert_eq!(base, 0x1000);
        assert_eq!(bytes.len(), 0x30);
        assert_eq!(&bytes[0..0x10], &data[0..0x10]);
        assert!(bytes[0x10..0x20].iter().all(|b| *b == 0));
        assert_eq!(&bytes[0x20..0x30], &data[0x20..0x30]);
    }

    #[test]
    fn build_image_rejects_empty_cluster() {
        let mem = FailingMemory { regions: vec![] };
        let err = build_image(&mem, 0x1000).unwrap_err();
        assert!(matches!(err, RdbgError::InvalidAddress(0x1000)));
    }

    #[test]
    fn build_image_handles_read_errors_with_zeros() {
        let mem = FailingMemory {
            regions: vec![region(0x2000, 0x10, true, false)],
        };
        let (base, bytes) = build_image(&mem, 0x2000).unwrap();
        assert_eq!(base, 0x2000);
        assert_eq!(bytes.len(), 0x10);
        assert!(bytes.iter().all(|b| *b == 0));
    }

    #[test]
    fn compute_signature_is_deterministic_and_sensitive_to_inputs() {
        let regions = vec![region(0x1000, 0x100, true, false)];
        let mem = FakeMemory::from_regions(regions.clone());
        let a = compute_signature(&mem, 0x1000, 0x100, 0x1010);
        let b = compute_signature(&mem, 0x1000, 0x100, 0x1010);
        assert_eq!(a, b);
        assert_ne!(a, compute_signature(&mem, 0x2000, 0x100, 0x1010));
        assert_ne!(a, compute_signature(&mem, 0x1000, 0x80, 0x1010));
        assert_ne!(a, compute_signature(&mem, 0x1000, 0x100, 0x1020));
    }

    #[test]
    fn compute_signature_only_hashes_first_probe_bytes() {
        let regions = vec![region(0x1000, 0x200, true, false)];
        let mut low = vec![0u8; 0x200];
        let mut high = vec![0u8; 0x200];
        high[0x80] = 0xff;
        let a = compute_signature(&FakeMemory::new(regions.clone(), low.clone()), 0x1000, 0x200, 0x1000);
        let b = compute_signature(&FakeMemory::new(regions, high), 0x1000, 0x200, 0x1000);
        assert_eq!(a, b);
        low[0x10] = 1;
        let c = compute_signature(&FakeMemory::new(vec![region(0x1000, 0x200, true, false)], low), 0x1000, 0x200, 0x1000);
        assert_ne!(a, c);
    }

    #[test]
    fn compute_signature_tolerates_unreadable_entry() {
        let mem = FailingMemory {
            regions: vec![region(0x1000, 0x10, true, false)],
        };
        let sig = compute_signature(&mem, 0x1000, 0x10, 0x1000);
        let mem2 = FailingMemory {
            regions: vec![region(0x1000, 0x10, true, false)],
        };
        assert_eq!(sig, compute_signature(&mem2, 0x1000, 0x10, 0x1000));
    }

    #[test]
    fn embedded_engine_is_valid_pe_and_extracts_once() {
        assert!(EMBEDDED_ENGINE.starts_with(b"MZ"));
        let first = extract_embedded_engine().unwrap();
        let second = extract_embedded_engine().unwrap();
        assert_eq!(first, second);
        assert_eq!(
            fs::metadata(&first).unwrap().len(),
            EMBEDDED_ENGINE.len() as u64
        );
        let _ = fs::remove_file(&first);
    }

    #[test]
    fn marker_constants_match_protocol() {
        assert_eq!(END_MARKER, "<<<RDBG_END>>>");
        assert_eq!(OK_MARKER, "<<<RDBG_OK>>>");
        assert_eq!(ERR_MARKER, "<<<RDBG_ERR>>>");
    }
}
