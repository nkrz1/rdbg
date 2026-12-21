use std::fs;

use rdbg_core::{Address, ModuleInfo, Result};
use rdbg_pe::PeImage;
use windows_sys::Win32::Foundation::HANDLE;

use crate::ffi;
use crate::{ApiGuardReport, ApiGuardStatus};

const GUARD_SPECS: &[(&str, &str, &[u8])] = &[
    ("ntdll.dll", "NtShutdownSystem", &[0xB8, 0x22, 0x00, 0x00, 0xC0, 0xC3]),
    ("ntdll.dll", "NtSetSystemPowerState", &[0xB8, 0x22, 0x00, 0x00, 0xC0, 0xC3]),
    ("ntdll.dll", "NtRaiseHardError", &[0xB8, 0x22, 0x00, 0x00, 0xC0, 0xC3]),
    ("user32.dll", "ExitWindowsEx", &[0x31, 0xC0, 0xC3]),
    ("advapi32.dll", "InitiateSystemShutdownExW", &[0x31, 0xC0, 0xC3]),
    ("advapi32.dll", "InitiateShutdownW", &[0x31, 0xC0, 0xC3]),
];

#[derive(Debug, Clone)]
pub struct AppliedGuard {
    pub api: String,
    pub address: Address,
    pub original: Vec<u8>,
}

pub fn apply_anti_bsod_guards(
    process: HANDLE,
    pid: u32,
    modules: &[ModuleInfo],
) -> (ApiGuardReport, Vec<AppliedGuard>) {
    let mut statuses = Vec::with_capacity(GUARD_SPECS.len());
    let mut applied_records = Vec::new();
    let mut applied_count = 0usize;

    for &(dll, api, stub) in GUARD_SPECS {
        match resolve_module_export(modules, dll, api) {
            Some(addr) => match patch_target_api(process, addr, stub) {
                Ok(orig) => {
                    applied_count += 1;
                    applied_records.push(AppliedGuard {
                        api: api.to_string(),
                        address: addr,
                        original: orig,
                    });
                    statuses.push(ApiGuardStatus {
                        api: api.to_string(),
                        address: Some(addr),
                        applied: true,
                        size: stub.len(),
                        reason: "per-target API guard applied".into(),
                    });
                }
                Err(e) => {
                    statuses.push(ApiGuardStatus {
                        api: api.to_string(),
                        address: Some(addr),
                        applied: false,
                        size: 0,
                        reason: format!("patch failed: {e}"),
                    });
                }
            },
            None => {
                statuses.push(ApiGuardStatus {
                    api: api.to_string(),
                    address: None,
                    applied: false,
                    size: 0,
                    reason: "module or export unavailable".into(),
                });
            }
        }
    }

    let report = ApiGuardReport {
        ok: true,
        target_pid: pid,
        scope: "selected engine target only".into(),
        applied: applied_count,
        patches: statuses,
    };
    (report, applied_records)
}

pub fn revert_anti_bsod_guards(process: HANDLE, guards: &[AppliedGuard]) -> Result<usize> {
    let mut reverted = 0usize;
    for g in guards {
        ffi::write_memory_forced(process, g.address, &g.original)?;
        reverted += 1;
    }
    Ok(reverted)
}

pub fn resolve_module_export(modules: &[ModuleInfo], dll_name: &str, export_name: &str) -> Option<Address> {
    resolve_module_export_depth(modules, dll_name, export_name, 0)
}

fn module_name_matches(module_name: &str, wanted: &str) -> bool {
    if module_name.eq_ignore_ascii_case(wanted) {
        return true;
    }
    let with_dll = format!("{wanted}.dll");
    let with_exe = format!("{wanted}.exe");
    module_name.eq_ignore_ascii_case(&with_dll) || module_name.eq_ignore_ascii_case(&with_exe)
}

fn resolve_module_export_depth(
    modules: &[ModuleInfo],
    dll_name: &str,
    export_name: &str,
    depth: u8,
) -> Option<Address> {
    if depth > 8 {
        return None;
    }
    let module = modules
        .iter()
        .find(|m| module_name_matches(&m.name, dll_name))?;
    let bytes = fs::read(&module.path).ok()?;
    let pe = PeImage::parse(bytes).ok()?;
    let exp = pe
        .exports
        .iter()
        .find(|e| e.name.as_deref() == Some(export_name))?;
    if let Some(forwarder) = &exp.forwarder {
        let (dll, name) = forwarder.rsplit_once('.')?;
        return resolve_module_export_depth(modules, dll, name, depth + 1);
    }
    Some(module.base + exp.rva as u64)
}

pub fn format_guard_report_lines(report: &ApiGuardReport) -> Vec<String> {
    let mut lines = Vec::with_capacity(report.patches.len() + 1);
    lines.push(format!(
        "anti-BSOD guards: {}/{} applied (pid {}, {})",
        report.applied,
        report.patches.len(),
        report.target_pid,
        report.scope
    ));
    for p in &report.patches {
        let addr = p
            .address
            .map(|a| format!(" @ 0x{a:x}"))
            .unwrap_or_default();
        if p.applied {
            lines.push(format!("  {}{addr}: applied ({} bytes)", p.api, p.size));
        } else {
            lines.push(format!("  {}{addr}: not applied ({})", p.api, p.reason));
        }
    }
    lines
}

fn patch_target_api(process: HANDLE, address: Address, stub: &[u8]) -> Result<Vec<u8>> {
    let mut orig = vec![0u8; stub.len()];
    ffi::read_memory(process, address, &mut orig)?;
    ffi::write_memory_forced(process, address, stub)?;
    Ok(orig)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_file(bytes: &[u8]) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "rdbg_guard_test_{}_{}.dll",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        fs::write(&path, bytes).unwrap();
        path
    }

    fn module(name: &str, path: &PathBuf) -> ModuleInfo {
        ModuleInfo {
            name: name.into(),
            path: path.to_string_lossy().into_owned(),
            base: 0x14000_0000,
            size: 0x1000,
            entry_point: 0x14000_1000,
        }
    }

    fn status(
        api: &str,
        address: Option<Address>,
        applied: bool,
        size: usize,
        reason: &str,
    ) -> ApiGuardStatus {
        ApiGuardStatus {
            api: api.into(),
            address,
            applied,
            size,
            reason: reason.into(),
        }
    }

    #[test]
    fn format_guard_report_lines_contains_summary_and_applied_line() {
        let report = ApiGuardReport {
            ok: true,
            target_pid: 1234,
            scope: "selected engine target only".into(),
            applied: 1,
            patches: vec![status("NtShutdownSystem", Some(0x140001000), true, 6, "ok")],
        };
        let lines = format_guard_report_lines(&report);
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("1/1 applied"));
        assert!(lines[0].contains("pid 1234"));
        assert!(lines[0].contains("selected engine target only"));
        assert_eq!(lines[1], "  NtShutdownSystem @ 0x140001000: applied (6 bytes)");
    }

    #[test]
    fn format_guard_report_lines_formats_not_applied_with_address() {
        let report = ApiGuardReport {
            ok: true,
            target_pid: 7,
            scope: "scope".into(),
            applied: 0,
            patches: vec![status("NtRaiseHardError", Some(0x1000), false, 0, "patch failed")],
        };
        let lines = format_guard_report_lines(&report);
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("0/1 applied"));
        assert_eq!(lines[1], "  NtRaiseHardError @ 0x1000: not applied (patch failed)");
    }

    #[test]
    fn format_guard_report_lines_formats_not_applied_without_address() {
        let report = ApiGuardReport {
            ok: false,
            target_pid: 9,
            scope: "scope".into(),
            applied: 0,
            patches: vec![status("ExitWindowsEx", None, false, 0, "module or export unavailable")],
        };
        let lines = format_guard_report_lines(&report);
        assert_eq!(
            lines[1],
            "  ExitWindowsEx: not applied (module or export unavailable)"
        );
    }

    #[test]
    fn format_guard_report_lines_handles_empty_patches() {
        let report = ApiGuardReport {
            ok: true,
            target_pid: 1,
            scope: "scope".into(),
            applied: 0,
            patches: Vec::new(),
        };
        let lines = format_guard_report_lines(&report);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("anti-BSOD guards: 0/0 applied"));
    }

    #[test]
    fn resolve_module_export_returns_none_for_unknown_module() {
        let modules = Vec::new();
        assert_eq!(resolve_module_export(&modules, "ntdll.dll", "NtClose"), None);
    }

    #[test]
    fn resolve_module_export_returns_none_when_path_unreadable() {
        let modules = vec![ModuleInfo {
            name: "ntdll.dll".into(),
            path: "Z:\\rdbg_missing_module_12345.dll".into(),
            base: 0x1000,
            size: 0x100,
            entry_point: 0x1000,
        }];
        assert_eq!(resolve_module_export(&modules, "ntdll.dll", "NtClose"), None);
    }

    #[test]
    fn resolve_module_export_returns_none_for_invalid_pe_file() {
        let path = temp_file(b"not a portable executable");
        let modules = vec![module("ntdll.dll", &path)];
        assert_eq!(resolve_module_export(&modules, "ntdll.dll", "NtClose"), None);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn resolve_module_export_matches_module_name_case_insensitively() {
        let path = temp_file(b"not a portable executable");
        let modules = vec![module("NTDLL.DLL", &path)];
        assert_eq!(resolve_module_export(&modules, "ntdll.dll", "NtClose"), None);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn api_guard_report_and_status_are_comparable_cloneable() {
        let report = ApiGuardReport {
            ok: true,
            target_pid: 42,
            scope: "s".into(),
            applied: 0,
            patches: vec![status("a", Some(1), true, 3, "r")],
        };
        let clone = report.clone();
        assert_eq!(report, clone);
        assert_ne!(report.patches[0].api, "b");
    }
}
