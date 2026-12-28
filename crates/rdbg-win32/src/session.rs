use std::collections::HashMap;
use std::path::Path;
use std::time::Instant;

use rdbg_core::{
    Address, Arch, BreakpointKind, MemoryByteDiff, MemoryRegion, MemorySnapshot, MemorySource,
    ModuleInfo, PatchRecord, RdbgError, RegisterState, Result, StopReason, ThreadInfo,
};
use rdbg_disasm::{disassemble_from, InsnFlow};
use windows_sys::Win32::Foundation::{
    DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED, EXCEPTION_BREAKPOINT, EXCEPTION_SINGLE_STEP, HANDLE,
    STATUS_GUARD_PAGE_VIOLATION,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    CREATE_PROCESS_DEBUG_EVENT, CREATE_THREAD_DEBUG_EVENT, DEBUG_EVENT, EXCEPTION_DEBUG_EVENT,
    EXIT_PROCESS_DEBUG_EVENT, EXIT_THREAD_DEBUG_EVENT, LOAD_DLL_DEBUG_EVENT,
    OUTPUT_DEBUG_STRING_EVENT, UNLOAD_DLL_DEBUG_EVENT,
};

use crate::api_trace::{
    collect_api_call_args, decode_api_call_args, decode_return_status,
    read_call_return_address,
};
pub use crate::api_trace::{ApiArgument, ApiCall};
use crate::breakpoints::BreakpointManager;
use crate::events::{exception_name, DiagnosticKind, DiagnosticLog};
use crate::expr::{eval_condition, eval_expression};
use crate::ffi;
use crate::guards::resolve_module_export;
use crate::memory::ProcessMemory;
use crate::memory_map::{build_memory_map, MemoryMapRow, MemorySection};
use crate::trace::{diff_windows, CoverageTracker, MemoryChange, MemoryWrite, ReverseHistory, TraceRecorder};
use crate::unpack::{UnpackAssistant, UnpackEvent};
use crate::unwind::{module_seh_handlers_for_pc, unwind_frame, SehHandler};
use rdbg_pe::{PeImage, PeRuntimeFunction};

#[derive(Debug, Clone)]
pub struct CallstackFrame {
    pub index: usize,
    pub address: Address,
    pub sp: Address,
    pub symbol: String,
    pub via: String,
}

#[derive(Debug, Clone)]
pub struct Checkpoint {
    pub name: String,
    pub registers: RegisterState,
    pub memory: Vec<(Address, Vec<u8>)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsCallbackInfo {
    pub order: usize,
    pub module: String,
    pub index: usize,
    pub address: Address,
    pub rva: u64,
    pub hit_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessNode {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub is_target: bool,
    pub attached: bool,
    pub exited: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct FollowedProcess {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    process: HANDLE,
    pub exited: Option<u32>,
    pub events: u64,
}

#[derive(Debug, Clone)]
struct TlsTable {
    image_base: u64,
    callbacks_rva: u32,
    is_64bit: bool,
    callbacks: Vec<u64>,
    iat_callback: Option<(String, String)>,
}

const HISTORY_WINDOW_BYTES: usize = 0x1_0000;
const MAX_CHECKPOINT_BYTES: usize = 256 * 1024 * 1024;

struct MemoryWindow {
    base: Address,
    bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct WatchEntry {
    pub expression: String,
    pub value: std::result::Result<u64, String>,
}

#[derive(Debug, Clone)]
pub struct ApiHook {
    pub address: Address,
    pub name: String,
    bp_id: u32,
    owned_bp: bool,
    pub auto: bool,
}

#[derive(Debug, Clone)]
struct ApiPendingReturn {
    call_id: u64,
    tid: u32,
    return_address: Address,
    started: Instant,
}

#[derive(Debug, Clone)]
struct ApiReturnSite {
    original_byte: u8,
    pending: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApiGuardKind {
    HideThread,
    QueryProcessInfo,
    QueryThreadInfo,
    WudfDebugger,
    YieldExecution,
    NtClose,
    SetHandleProtection,
    QueryObject,
    QuerySystemInfo,
    GetContextThread,
    TickCount,
    QueryPerfCounter,
    NtQueryPerfCounter,
}

#[derive(Debug, Clone, Copy)]
struct ApiGuard {
    address: Address,
    original_byte: u8,
    kind: ApiGuardKind,
}

const API_GUARD_SPECS: &[(&str, &str, ApiGuardKind)] = &[
    ("ntdll.dll", "NtSetInformationThread", ApiGuardKind::HideThread),
    ("ntdll.dll", "ZwSetInformationThread", ApiGuardKind::HideThread),
    ("ntdll.dll", "NtQueryInformationProcess", ApiGuardKind::QueryProcessInfo),
    ("ntdll.dll", "ZwQueryInformationProcess", ApiGuardKind::QueryProcessInfo),
    ("ntdll.dll", "NtQueryInformationThread", ApiGuardKind::QueryThreadInfo),
    ("ntdll.dll", "ZwQueryInformationThread", ApiGuardKind::QueryThreadInfo),
    ("ntdll.dll", "NtYieldExecution", ApiGuardKind::YieldExecution),
    ("ntdll.dll", "ZwYieldExecution", ApiGuardKind::YieldExecution),
    ("WUDFPlatform.dll", "WudfIsAnyDebuggerPresent", ApiGuardKind::WudfDebugger),
    ("WUDFPlatform.dll", "WudfIsUserDebuggerPresent", ApiGuardKind::WudfDebugger),
    ("ntdll.dll", "NtClose", ApiGuardKind::NtClose),
    ("ntdll.dll", "ZwClose", ApiGuardKind::NtClose),
    ("ntdll.dll", "NtSetInformationObject", ApiGuardKind::SetHandleProtection),
    ("ntdll.dll", "ZwSetInformationObject", ApiGuardKind::SetHandleProtection),
    ("ntdll.dll", "NtQueryObject", ApiGuardKind::QueryObject),
    ("ntdll.dll", "ZwQueryObject", ApiGuardKind::QueryObject),
    ("ntdll.dll", "NtQuerySystemInformation", ApiGuardKind::QuerySystemInfo),
    ("ntdll.dll", "ZwQuerySystemInformation", ApiGuardKind::QuerySystemInfo),
    ("ntdll.dll", "NtGetContextThread", ApiGuardKind::GetContextThread),
    ("ntdll.dll", "ZwGetContextThread", ApiGuardKind::GetContextThread),
    ("kernel32.dll", "GetTickCount", ApiGuardKind::TickCount),
    ("kernel32.dll", "GetTickCount64", ApiGuardKind::TickCount),
    ("kernel32.dll", "QueryPerformanceCounter", ApiGuardKind::QueryPerfCounter),
    ("ntdll.dll", "NtQueryPerformanceCounter", ApiGuardKind::NtQueryPerfCounter),
    ("ntdll.dll", "ZwQueryPerformanceCounter", ApiGuardKind::NtQueryPerfCounter),
];

const STATUS_WX86_BREAKPOINT: u32 = 0x4000_001F;
const STATUS_WX86_SINGLE_STEP: u32 = 0x4000_001E;
const STATUS_PRIVILEGED_INSTRUCTION: u32 = 0xC000_0096;
const GUARD_TRAP_BYTE: u8 = 0xF4;
const STATUS_PORT_NOT_SET: u64 = 0xC000_0353;
const STATUS_INFO_LENGTH_MISMATCH: u64 = 0xC000_0004;
const STATUS_DATATYPE_MISALIGNMENT: u64 = 0x8000_0002;
const STATUS_INVALID_HANDLE: u64 = 0xC000_0008;
const STATUS_HANDLE_NOT_CLOSABLE: u64 = 0xC000_0235;
const STATUS_NO_YIELD_PERFORMED: u64 = 0x4000_0024;
const OBJECT_ALL_TYPES_INFORMATION: u64 = 3;
const OBJECT_HANDLE_FLAG_INFORMATION: u64 = 4;
const CURRENT_THREAD_PSEUDO_HANDLE: u64 = 0xFFFF_FFFF_FFFF_FFFE;
const PROCESS_DEBUG_PORT: u64 = 7;
const PROCESS_DEBUG_OBJECT_HANDLE: u64 = 0x1E;
const PROCESS_DEBUG_FLAGS: u64 = 0x1F;
const PROCESS_BASIC_INFORMATION: u64 = 0;
const THREAD_HIDE_FROM_DEBUGGER: u64 = 0x11;

fn is_breakpoint_code(code: u32) -> bool {
    code == EXCEPTION_BREAKPOINT as u32 || code == STATUS_WX86_BREAKPOINT
}

fn is_single_step_code(code: u32) -> bool {
    code == EXCEPTION_SINGLE_STEP as u32 || code == STATUS_WX86_SINGLE_STEP
}

fn breakpoint_kind_label(kind: &BreakpointKind) -> &'static str {
    match kind {
        BreakpointKind::Software => "software",
        BreakpointKind::Hardware { .. } => "hardware",
        BreakpointKind::Memory { .. } => "memory",
    }
}

fn collect_process_nodes(
    pid: u32,
    parent_pid: u32,
    name: String,
    entries: &[crate::ffi::ProcessEntry],
    followed: &[FollowedProcess],
    is_root: bool,
    visited: &mut std::collections::HashSet<u32>,
    out: &mut Vec<ProcessNode>,
) {
    if !visited.insert(pid) {
        return;
    }
    let followed_entry = followed.iter().find(|f| f.pid == pid);
    out.push(ProcessNode {
        pid,
        parent_pid,
        name,
        is_target: is_root,
        attached: is_root || followed_entry.map(|f| f.exited.is_none()).unwrap_or(false),
        exited: followed_entry.and_then(|f| f.exited),
    });
    let mut children: Vec<&crate::ffi::ProcessEntry> = entries
        .iter()
        .filter(|entry| entry.parent_pid == pid && entry.pid != pid)
        .collect();
    children.sort_by_key(|entry| entry.pid);
    for child in children {
        collect_process_nodes(
            child.pid,
            pid,
            child.name.clone(),
            entries,
            followed,
            false,
            visited,
            out,
        );
    }
}

pub struct DebugSession {
    pub pid: u32,
    pub active_tid: u32,
    process: HANDLE,
    exe_path: Option<String>,
    launch_args: String,
    exited: Option<u32>,
    polling: bool,
    paused_threads: Vec<u32>,
    pending_continue: Option<(u32, u32, i32)>,
    rearm_sw_bp: Vec<(u32, Address, u8)>,
    rearm_mem_bp: Vec<(u32, Address, u64, u32)>,
    hw_rearm_on_entry: bool,
    stop_on_rearm: bool,
    pub break_on_dll_load: bool,
    pub break_on_dll_unload: bool,
    pub break_on_exception: bool,
    pub break_on_second_chance: bool,
    pub ignore_first_chance: bool,
    pub break_on_thread_create: bool,
    pub break_on_thread_exit: bool,
    pub break_on_debug_strings: bool,
    pub break_on_tls_callbacks: bool,
    pub follow_children: bool,
    followed: Vec<FollowedProcess>,
    tls_tables: HashMap<String, TlsTable>,
    module_sections: HashMap<String, Vec<MemorySection>>,
    tls_hits: HashMap<Address, u64>,
    tls_bp_ids: HashMap<Address, u32>,
    pub exception_ignore_ranges: Vec<(u32, u32)>,
    pub exception_handled_by_debugger: bool,
    pub modules: Vec<ModuleInfo>,
    pub threads: Vec<ThreadInfo>,
    pub regions: Vec<MemoryRegion>,
    pub breakpoints: BreakpointManager,
    pub trace: TraceRecorder,
    pub history: ReverseHistory,
    pub checkpoints: Vec<Checkpoint>,
    unwind_tables: HashMap<String, Vec<PeRuntimeFunction>>,
    pub coverage: CoverageTracker,
    pub watches: Vec<String>,
    pub snapshots: Vec<MemorySnapshot>,
    pub unpack: UnpackAssistant,
    unpack_last_pc: Option<Address>,
    pub api_calls: Vec<ApiCall>,
    pub api_trace_enabled: bool,
    api_hooks: Vec<ApiHook>,
    api_next_call_id: u64,
    api_pending_returns: Vec<ApiPendingReturn>,
    api_return_sites: HashMap<Address, ApiReturnSite>,
    api_capture_stack: bool,
    pub live_patches: Vec<(Address, Vec<u8>, Vec<u8>, String, u64)>,
    pub redo_patches: Vec<(Address, Vec<u8>, Vec<u8>, String, u64)>,
    pub debug_strings: Vec<String>,
    pub events: DiagnosticLog,
    entered_main: bool,
    initial_break_seen: bool,
    stepping: bool,
    is_x86: bool,
    api_guards: Vec<ApiGuard>,
    guard_pending_contexts: Vec<(u32, Address, Address, u8)>,
    virtual_tick_counter: u64,
    protected_handles: Vec<u64>,
    anti_debug_guards_enabled: bool,
}

struct DllLaunchInfo {
    dll_path: String,
    entry_rva: u32,
}

fn strip_verbatim_prefix(path: &str) -> String {
    path.strip_prefix(r"\\?\").unwrap_or(path).to_string()
}

fn rundll32_host_path(is_64bit: bool) -> String {
    let windir = std::env::var("SystemRoot")
        .or_else(|_| std::env::var("WINDIR"))
        .unwrap_or_else(|_| r"C:\Windows".to_string());
    if !is_64bit {
        let wow64 = Path::new(&windir).join("SysWOW64").join("rundll32.exe");
        if wow64.exists() {
            return wow64.to_string_lossy().into_owned();
        }
    }
    Path::new(&windir)
        .join("System32")
        .join("rundll32.exe")
        .to_string_lossy()
        .into_owned()
}

fn resolve_launch_target(target_path: &str, args: &str) -> (String, String, Option<DllLaunchInfo>) {
    let Ok(bytes) = std::fs::read(target_path) else {
        return (target_path.to_string(), args.to_string(), None);
    };
    let Ok(pe) = rdbg_pe::PeImage::parse(bytes) else {
        return (target_path.to_string(), args.to_string(), None);
    };
    if pe.info.characteristics & 0x2000 == 0 {
        return (target_path.to_string(), args.to_string(), None);
    }
    let abs_dll = std::fs::canonicalize(target_path)
        .map(|p| strip_verbatim_prefix(&p.to_string_lossy()))
        .unwrap_or_else(|_| target_path.to_string());
    let host = rundll32_host_path(pe.info.is_64bit);
    let trimmed = args.trim();
    let host_args = if trimmed.is_empty() {
        format!("\"{abs_dll}\",#0")
    } else if trimmed.starts_with(',') {
        format!("\"{abs_dll}\"{trimmed}")
    } else {
        format!("\"{abs_dll}\",{trimmed}")
    };
    let info = DllLaunchInfo {
        dll_path: abs_dll,
        entry_rva: pe.info.entry_point_rva,
    };
    (host, host_args, Some(info))
}

fn paths_match_module(loaded_path: &str, target_dll: &str) -> bool {
    let a = strip_verbatim_prefix(loaded_path);
    let b = strip_verbatim_prefix(target_dll);
    if a.eq_ignore_ascii_case(&b) {
        return true;
    }
    match (Path::new(&a).file_name(), Path::new(&b).file_name()) {
        (Some(fa), Some(fb)) => fa.to_string_lossy().eq_ignore_ascii_case(&fb.to_string_lossy()),
        _ => false,
    }
}

impl DebugSession {
    pub fn launch(exe_path: &str, args: &str, env_block: Option<&[u16]>) -> Result<Self> {
        let (launch_exe, launch_args, dll_info) = resolve_launch_target(exe_path, args);
        let (process, thread, pid, tid) =
            ffi::create_debug_process(&launch_exe, &launch_args, env_block)?;
        ffi::close_handle(thread);
        let mut session =
            Self::new_with_handle(pid, tid, process, Some(exe_path.to_string()), args);
        let _ = session.wait_until_pause(5000)?;
        session.refresh_state()?;
        if let Some(dll) = dll_info.as_ref() {
            session.advance_to_dll_entry(dll)?;
        }
        let _ = session.unpack_observe();
        session.install_api_guards();
        if session.break_on_tls_callbacks {
            let _ = session.install_tls_breakpoints();
        }
        Ok(session)
    }

    fn advance_to_dll_entry(&mut self, dll: &DllLaunchInfo) -> Result<()> {
        const DLL_ADVANCE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);
        let prev_break_on_dll = self.break_on_dll_load;
        self.break_on_dll_load = true;
        let mut loaded_base = self
            .modules
            .iter()
            .find(|m| paths_match_module(&m.path, &dll.dll_path))
            .map(|m| m.base);
        let deadline = std::time::Instant::now() + DLL_ADVANCE_TIMEOUT;
        let mut timed_out = false;
        while loaded_base.is_none() {
            if self.exited.is_some() {
                break;
            }
            if std::time::Instant::now() >= deadline {
                timed_out = true;
                break;
            }
            match self.continue_poll(50) {
                Ok(Some(StopReason::DllLoad(ref path))) if paths_match_module(path, &dll.dll_path) => {
                    loaded_base = self
                        .modules
                        .iter()
                        .find(|m| paths_match_module(&m.path, &dll.dll_path))
                        .map(|m| m.base)
                        .or_else(|| {
                            self.events
                                .events()
                                .iter()
                                .rev()
                                .find(|e| {
                                    e.kind == DiagnosticKind::ModuleLoaded
                                        && paths_match_module(&e.detail, &dll.dll_path)
                                })
                                .and_then(|e| e.address)
                        });
                    break;
                }
                Ok(Some(StopReason::ProcessExit(_))) => break,
                Ok(Some(_)) | Ok(None) => {}
                Err(e) => {
                    self.break_on_dll_load = prev_break_on_dll;
                    return Err(e);
                }
            }
        }
        self.break_on_dll_load = prev_break_on_dll;
        if timed_out {
            self.polling = false;
            let _ = self.terminate_and_drain();
            return Err(RdbgError::Unsupported(format!(
                "timed out waiting for DLL load: {}",
                dll.dll_path
            )));
        }
        if let Some(base) = loaded_base {
            if dll.entry_rva != 0 {
                let entry_va = base + dll.entry_rva as u64;
                if self
                    .breakpoints
                    .set_temp_software(self.process, entry_va)
                    .is_ok()
                {
                    let deadline = std::time::Instant::now() + DLL_ADVANCE_TIMEOUT;
                    loop {
                        match self.continue_poll(50) {
                            Ok(Some(_)) => break,
                            Ok(None) => {
                                if self.exited.is_some()
                                    || std::time::Instant::now() >= deadline
                                {
                                    self.polling = false;
                                    let _ = self.terminate_and_drain();
                                    return Err(RdbgError::Unsupported(String::from(
                                        "timed out waiting for DLL entry point",
                                    )));
                                }
                            }
                            Err(e) => return Err(e),
                        }
                    }
                }
            }
            self.refresh_state()?;
        }
        Ok(())
    }

    pub fn attach(pid: u32) -> Result<Self> {
        ffi::debug_attach(pid)?;
        let process = ffi::open_process(pid)?;
        let mut session = Self::new_with_handle(pid, 0, process, None, "");
        let _ = session.wait_until_pause(5000)?;
        session.refresh_state()?;
        let _ = session.unpack_observe();
        session.install_api_guards();
        Ok(session)
    }

    fn new_with_handle(
        pid: u32,
        tid: u32,
        process: HANDLE,
        exe_path: Option<String>,
        args: &str,
    ) -> Self {
        let launch = exe_path.is_some();
        let module = exe_path
            .as_deref()
            .and_then(|p| Path::new(p).file_name())
            .and_then(|n| n.to_str())
            .map(|s| s.to_string());
        let mut session = Self {
            pid,
            active_tid: tid,
            process,
            exe_path,
            launch_args: args.to_string(),
            exited: None,
            polling: false,
            paused_threads: Vec::new(),
            pending_continue: None,
            rearm_sw_bp: Vec::new(),
            rearm_mem_bp: Vec::new(),
            hw_rearm_on_entry: false,
            stop_on_rearm: false,
            break_on_dll_load: false,
            break_on_dll_unload: false,
            break_on_exception: true,
            break_on_second_chance: true,
            ignore_first_chance: false,
            break_on_thread_create: false,
            break_on_thread_exit: false,
            break_on_debug_strings: false,
            break_on_tls_callbacks: false,
            follow_children: false,
            followed: Vec::new(),
            tls_tables: HashMap::new(),
            module_sections: HashMap::new(),
            tls_hits: HashMap::new(),
            tls_bp_ids: HashMap::new(),
            exception_ignore_ranges: Vec::new(),
            exception_handled_by_debugger: false,
            modules: Vec::new(),
            threads: Vec::new(),
            regions: Vec::new(),
            breakpoints: BreakpointManager::default(),
            trace: TraceRecorder::default(),
            history: ReverseHistory::default(),
            checkpoints: Vec::new(),
            unwind_tables: HashMap::new(),
            coverage: CoverageTracker::default(),
            watches: Vec::new(),
            snapshots: Vec::new(),
            unpack: UnpackAssistant::new(),
            unpack_last_pc: None,
            api_calls: Vec::new(),
            api_trace_enabled: false,
            api_hooks: Vec::new(),
            api_next_call_id: 1,
            api_pending_returns: Vec::new(),
            api_return_sites: HashMap::new(),
            api_capture_stack: true,
            live_patches: Vec::new(),
            redo_patches: Vec::new(),
            debug_strings: Vec::new(),
            events: DiagnosticLog::new(),
            entered_main: false,
            initial_break_seen: false,
            stepping: false,
            is_x86: ffi::query_wow64_peb(process).is_some(),
            api_guards: Vec::new(),
            guard_pending_contexts: Vec::new(),
            virtual_tick_counter: 0x1000_0000,
            protected_handles: Vec::new(),
            anti_debug_guards_enabled: true,
        };
        let detail = if launch { "process created" } else { "attached" };
        session.events.record(
            pid,
            tid,
            DiagnosticKind::ProcessCreated,
            None,
            module,
            detail,
        );
        session
    }

    pub fn process_handle(&self) -> HANDLE {
        self.process
    }

    pub fn executable_path(&self) -> Option<&str> {
        self.exe_path.as_deref()
    }

    pub fn memory(&self) -> ProcessMemory {
        ProcessMemory::new(self.process)
    }

    pub fn refresh_state(&mut self) -> Result<()> {
        self.ensure_not_polling()?;
        self.refresh_modules();
        let pending: Vec<(String, Address)> = self
            .modules
            .iter()
            .filter(|module| {
                !self.unwind_tables.contains_key(&module.path)
                    || !self.tls_tables.contains_key(&module.path)
            })
            .map(|module| (module.path.clone(), module.base))
            .collect();
        for (path, base) in pending {
            self.cache_module_tables(&path, base);
        }
        self.threads = ffi::list_threads(self.pid).unwrap_or_default();
        let active_alive = self
            .threads
            .iter()
            .any(|thread| thread.tid == self.active_tid);
        if self.active_tid == 0 || !active_alive {
            if let Some(first) = self.threads.first() {
                self.active_tid = first.tid;
            }
        }
        self.regions = ffi::query_regions(self.process).unwrap_or_default();
        self.cache_image_region_sections();
        if !self.entered_main {
            let in_main = self
                .main_module()
                .map(|m| (m.base, m.base.saturating_add(m.size)))
                .zip(self.registers().ok())
                .map(|((base, end), regs)| regs.rip >= base && regs.rip < end)
                .unwrap_or(false);
            if in_main {
                self.entered_main = true;
            }
        }
        Ok(())
    }

    fn cache_module_tables(&mut self, path: &str, base: Address) {
        let pe = std::fs::read(path)
            .ok()
            .and_then(|bytes| PeImage::parse(bytes).ok());
        if !self.unwind_tables.contains_key(path) {
            let funcs = pe
                .as_ref()
                .map(|pe| pe.runtime_functions.clone())
                .unwrap_or_default();
            self.unwind_tables.insert(path.to_string(), funcs);
        }
        if !self.module_sections.contains_key(path) {
            let sections = pe
                .as_ref()
                .map(|pe| build_module_sections(pe, base))
                .unwrap_or_default();
            self.module_sections.insert(path.to_string(), sections);
        }
        if !self.tls_tables.contains_key(path) {
            let iat_callback = pe.as_ref().and_then(|pe| {
                let rva = pe.info.tls_callbacks_rva;
                if rva == 0 {
                    return None;
                }
                pe.imports.iter().find_map(|module| {
                    module
                        .functions
                        .iter()
                        .find(|function| function.iat_rva == rva)
                        .and_then(|function| {
                            function
                                .name
                                .clone()
                                .map(|name| (module.dll_name.clone(), name))
                        })
                })
            });
            let table = pe
                .as_ref()
                .map(|pe| TlsTable {
                    image_base: pe.info.image_base,
                    callbacks_rva: pe.info.tls_callbacks_rva,
                    is_64bit: pe.info.is_64bit,
                    callbacks: pe.info.tls_callbacks.clone(),
                    iat_callback,
                })
                .unwrap_or(TlsTable {
                    image_base: base,
                    callbacks_rva: 0,
                    is_64bit: true,
                    callbacks: Vec::new(),
                    iat_callback: None,
                });
            self.tls_tables.insert(path.to_string(), table);
        }
    }

    fn cache_image_region_sections(&mut self) {
        let mut bases: HashMap<String, Address> = HashMap::new();
        for region in &self.regions {
            if !region.is_image {
                continue;
            }
            if let Some(label) = &region.label {
                bases
                    .entry(label.clone())
                    .and_modify(|base| *base = (*base).min(region.base))
                    .or_insert(region.base);
            }
        }
        for (path, base) in bases {
            if self.module_sections.contains_key(&path) {
                continue;
            }
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            let Ok(pe) = PeImage::parse(bytes) else {
                continue;
            };
            self.module_sections
                .insert(path, build_module_sections(&pe, base));
        }
    }

    /// Observes the current map and memory with the unpacking assistant.
    pub fn unpack_observe(&mut self) -> Vec<UnpackEvent> {
        let rows = self.memory_map();
        let memory = self.memory();
        self.unpack.observe(&rows, &self.modules, &memory)
    }

    pub fn memory_map(&self) -> Vec<MemoryMapRow> {
        let peb = ffi::query_peb(self.process).ok();
        let heap = peb.and_then(|base| {
            let mut raw = [0u8; 8];
            ffi::read_memory(self.process, base + 0x30, &mut raw).ok()?;
            let value = u64::from_le_bytes(raw);
            (value != 0).then_some(value)
        });
        let active_rsp = self.registers().ok().map(|regs| regs.rsp);
        let memory = self.memory();
        build_memory_map(
            &self.regions,
            &self.modules,
            &self.module_sections,
            &self.threads,
            peb,
            heap,
            self.active_tid,
            active_rsp,
            &memory,
        )
    }

    pub fn registers(&self) -> Result<RegisterState> {
        ffi::get_thread_registers(self.active_tid)
    }

    pub fn set_registers(&self, regs: &RegisterState) -> Result<()> {
        ffi::set_thread_registers(self.active_tid, regs)
    }

    pub fn set_rip(&mut self, address: Address) -> Result<()> {
        let mut regs = ffi::get_thread_registers(self.active_tid)?;
        regs.rip = address;
        ffi::set_thread_registers(self.active_tid, &regs)?;
        self.events.record(
            self.pid,
            self.active_tid,
            DiagnosticKind::UserAction,
            Some(address),
            None,
            format!("RIP set to 0x{address:x}"),
        );
        self.refresh_state()
    }

    pub fn select_thread(&mut self, tid: u32) -> Result<()> {
        if !self.threads.iter().any(|t| t.tid == tid) {
            return Err(RdbgError::InvalidAddress(tid as u64));
        }
        let changed = self.active_tid != tid;
        if changed {
            self.history.clear();
        }
        self.active_tid = tid;
        self.events.record(
            self.pid,
            tid,
            DiagnosticKind::ThreadSelected,
            None,
            None,
            format!("thread {tid} selected"),
        );
        Ok(())
    }

    pub fn suspend_thread(&mut self, tid: u32) -> Result<u32> {
        let previous = ffi::suspend_thread(tid)?;
        self.refresh_state()?;
        Ok(previous)
    }

    pub fn resume_thread(&mut self, tid: u32) -> Result<u32> {
        let previous = ffi::resume_thread(tid)?;
        self.refresh_state()?;
        Ok(previous)
    }

    pub fn terminate_thread(&mut self, tid: u32) -> Result<()> {
        ffi::terminate_thread(tid, 1)?;
        if self.active_tid == tid {
            self.active_tid = 0;
        }
        self.refresh_state()
    }

    pub fn load_memory_module(&mut self, path: &str) -> Result<ModuleInfo> {
        self.inject_export_call("LoadLibraryW", Some(path), 0, 8000)?;
        self.refresh_state()?;
        self.events.record(
            self.pid,
            self.active_tid,
            DiagnosticKind::UserAction,
            None,
            None,
            format!("loaded module {path}"),
        );
        let name = Path::new(path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(path);
        self.modules
            .iter()
            .find(|m| m.name.eq_ignore_ascii_case(name) || m.path.eq_ignore_ascii_case(path))
            .cloned()
            .ok_or_else(|| RdbgError::Unsupported(format!("module not loaded: {path}")))
    }

    pub fn unload_memory_module(&mut self, query: &str) -> Result<String> {
        let target = self.resolve_module(query)?;
        let code = self.inject_export_call("FreeLibrary", None, target.base, 8000)?;
        self.refresh_state()?;
        self.events.record(
            self.pid,
            self.active_tid,
            DiagnosticKind::UserAction,
            Some(target.base),
            Some(target.name.clone()),
            format!("unloaded module {}", target.name),
        );
        if code == 0 {
            return Err(RdbgError::Unsupported(format!(
                "FreeLibrary failed for {}",
                target.name
            )));
        }
        Ok(target.name)
    }

    fn resolve_module(&self, query: &str) -> Result<ModuleInfo> {
        let trimmed = query.trim();
        let base_query = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .and_then(|hex| u64::from_str_radix(hex, 16).ok());
        self.modules
            .iter()
            .find(|m| {
                m.name.eq_ignore_ascii_case(trimmed)
                    || m.path.eq_ignore_ascii_case(trimmed)
                    || base_query == Some(m.base)
            })
            .cloned()
            .ok_or_else(|| RdbgError::Unsupported(format!("module not found: {query}")))
    }

    fn inject_export_call(
        &mut self,
        export: &str,
        wide_arg: Option<&str>,
        raw_arg: u64,
        timeout_ms: u32,
    ) -> Result<u32> {
        self.ensure_not_polling()?;
        if self.exited.is_some() {
            return Err(RdbgError::Unsupported("debuggee has exited".into()));
        }
        let start = ffi::kernel_export_address(export)?;
        let (param, allocated) = match wide_arg {
            Some(arg) => {
                let bytes: Vec<u8> = ffi::to_wide_null(arg)
                    .iter()
                    .flat_map(|unit| unit.to_le_bytes())
                    .collect();
                let mem = ffi::remote_alloc(self.process, bytes.len())?;
                if let Err(e) = ffi::write_memory_forced(self.process, mem, &bytes) {
                    ffi::remote_free(self.process, mem);
                    return Err(e);
                }
                (mem, Some(mem))
            }
            None => (raw_arg, None),
        };
        self.resume_pending()?;
        let call_result = (|session: &mut Self| -> Result<u32> {
            let thread = ffi::remote_create_thread(session.process, start, param)?;
            let pump = session.pump_injection_thread(thread, timeout_ms);
            let code = ffi::remote_thread_exit_code(thread);
            ffi::close_handle(thread);
            pump?;
            code
        })(self);
        if let Some(mem) = allocated {
            ffi::remote_free(self.process, mem);
        }
        let stop_result = self.stop_after_injection();
        let code = call_result?;
        stop_result?;
        Ok(code)
    }

    fn pump_injection_thread(&mut self, thread: HANDLE, timeout_ms: u32) -> Result<()> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms as u64);
        while !ffi::wait_remote_thread(thread, 0) {
            if std::time::Instant::now() >= deadline {
                return Err(RdbgError::Unsupported("remote call timed out".into()));
            }
            let Some(ev) = ffi::wait_debug_event(self.pid, 10) else {
                continue;
            };
            if ev.dwProcessId != self.pid {
                let _ = ffi::continue_debug_event(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                continue;
            }
            if let Some(reason) = self.handle_debug_event(&ev)? {
                if matches!(reason, StopReason::ProcessExit(_)) {
                    self.pending_continue = None;
                    return Err(RdbgError::Unsupported(
                        "debuggee exited during remote call".into(),
                    ));
                }
                self.resume_pending()?;
            }
        }
        Ok(())
    }

    fn stop_after_injection(&mut self) -> Result<()> {
        if self.exited.is_some() {
            return Ok(());
        }
        ffi::debug_break_process(self.process)?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(5000);
        loop {
            let Some(ev) = ffi::wait_debug_event(self.pid, 50) else {
                if std::time::Instant::now() >= deadline {
                    return Err(RdbgError::Unsupported(
                        "could not stop debuggee after remote call".into(),
                    ));
                }
                continue;
            };
            if ev.dwProcessId != self.pid {
                let _ = ffi::continue_debug_event(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                continue;
            }
            if let Some(reason) = self.handle_debug_event(&ev)? {
                if matches!(reason, StopReason::ProcessExit(_)) {
                    return Err(RdbgError::Unsupported(
                        "debuggee exited after remote call".into(),
                    ));
                }
                return Ok(());
            }
            if std::time::Instant::now() >= deadline {
                return Err(RdbgError::Unsupported(
                    "could not stop debuggee after remote call".into(),
                ));
            }
        }
    }

    pub fn eval(&self, expr: &str) -> Result<u64> {
        let regs = self.registers()?;
        let mem = self.memory();
        eval_expression(expr, &regs, Some(&mem))
    }

    pub fn save_memory_snapshot(
        &mut self,
        name: &str,
        base: Address,
        size: usize,
    ) -> Result<()> {
        let snapshot = MemorySnapshot::capture(&self.memory(), name, base, size)?;
        if let Some(existing) = self.snapshots.iter_mut().find(|s| s.name == name) {
            *existing = snapshot;
        } else {
            self.snapshots.push(snapshot);
        }
        Ok(())
    }

    pub fn diff_memory_snapshot(&self, name: &str) -> Result<Vec<MemoryByteDiff>> {
        let snapshot = self
            .snapshots
            .iter()
            .find(|s| s.name == name)
            .ok_or_else(|| RdbgError::Unsupported(format!("unknown snapshot '{name}'")))?;
        snapshot.diff(&self.memory())
    }

    pub fn start_api_trace(&mut self) -> Result<usize> {
        if self.api_trace_enabled {
            return Ok(self.api_hooks.iter().filter(|h| h.auto).count());
        }
        let exe_path = self
            .exe_path
            .clone()
            .ok_or_else(|| RdbgError::Unsupported("no executable path for API trace".into()))?;
        let bytes = std::fs::read(&exe_path).map_err(|e| RdbgError::Unsupported(e.to_string()))?;
        let pe = rdbg_pe::PeImage::parse(bytes).map_err(|e| RdbgError::Unsupported(e.to_string()))?;
        let base = self
            .main_module()
            .map(|m| m.base)
            .ok_or_else(|| RdbgError::Unsupported("main module is not loaded".into()))?;
        let mut added = 0usize;
        for module in &pe.imports {
            for function in &module.functions {
                let iat = base.saturating_add(function.iat_rva as u64);
                let ptr_size = self.pointer_size();
                let mut raw = [0u8; 8];
                if ffi::read_memory(self.process, iat, &mut raw[..ptr_size]).is_err() {
                    continue;
                }
                let target = if ptr_size == 4 {
                    u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as u64
                } else {
                    u64::from_le_bytes(raw)
                };
                if target == 0 || self.api_hooks.iter().any(|h| h.address == target) {
                    continue;
                }
                if self
                    .breakpoints
                    .list()
                    .iter()
                    .any(|bp| bp.address == target)
                {
                    continue;
                }
                let name = function
                    .name
                    .clone()
                    .unwrap_or_else(|| format!("{}!ordinal_{}", module.dll_name, function.ordinal.unwrap_or(0)));
                if let Ok(id) = self.breakpoints.add_software(self.process, target) {
                    self.api_hooks.push(ApiHook {
                        address: target,
                        name,
                        bp_id: id,
                        owned_bp: true,
                        auto: true,
                    });
                    added += 1;
                }
            }
        }
        if added == 0 {
            for &(dll, func) in &[
                ("KERNEL32.DLL", "LoadLibraryA"),
                ("KERNEL32.DLL", "LoadLibraryW"),
                ("KERNEL32.DLL", "GetProcAddress"),
                ("KERNEL32.DLL", "VirtualProtect"),
                ("KERNEL32.DLL", "VirtualAlloc"),
            ] {
                if let Some(target) = resolve_module_export(&self.modules, dll, func) {
                    if self.api_hooks.iter().any(|h| h.address == target) {
                        continue;
                    }
                    if let Ok(id) = self.breakpoints.add_software(self.process, target) {
                        self.api_hooks.push(ApiHook {
                            address: target,
                            name: func.to_string(),
                            bp_id: id,
                            owned_bp: true,
                            auto: true,
                        });
                        added += 1;
                    }
                }
            }
        }
        self.api_trace_enabled = true;
        Ok(added)
    }

    pub fn stop_api_trace(&mut self) -> usize {
        let auto: Vec<ApiHook> = self.api_hooks.iter().filter(|h| h.auto).cloned().collect();
        self.api_hooks.retain(|h| !h.auto);
        self.api_trace_enabled = false;
        for hook in &auto {
            if hook.owned_bp {
                let _ = self.remove_breakpoint(hook.bp_id);
            }
        }
        auto.len()
    }

    pub fn hooks(&self) -> &[ApiHook] {
        &self.api_hooks
    }

    pub fn add_hook(&mut self, address: Address, name: String) -> Result<()> {
        if address == 0 {
            return Err(RdbgError::InvalidAddress(0));
        }
        if let Some(existing) = self.api_hooks.iter().find(|h| h.address == address) {
            return Err(RdbgError::Unsupported(format!(
                "hook already exists at 0x{:x} ({})",
                existing.address, existing.name
            )));
        }
        let is_guard = self.api_guards.iter().any(|guard| guard.address == address);
        let existing_bp = self
            .breakpoints
            .list()
            .iter()
            .find(|bp| {
                bp.enabled && bp.address == address && matches!(bp.kind, BreakpointKind::Software)
            })
            .map(|bp| bp.id);
        let (bp_id, owned_bp) = if is_guard {
            (0, false)
        } else {
            match existing_bp {
                Some(id) => (id, false),
                None => (self.breakpoints.add_software(self.process, address)?, true),
            }
        };
        self.api_hooks.push(ApiHook {
            address,
            name: name.clone(),
            bp_id,
            owned_bp,
            auto: false,
        });
        self.events.record(
            self.pid,
            self.active_tid,
            DiagnosticKind::UserAction,
            Some(address),
            None,
            format!("hook {name} at 0x{address:x}"),
        );
        Ok(())
    }

    pub fn remove_hook(&mut self, address: Address) -> Result<String> {
        let Some(index) = self.api_hooks.iter().position(|h| h.address == address) else {
            return Err(RdbgError::Unsupported(format!("no hook at 0x{address:x}")));
        };
        let hook = self.api_hooks.remove(index);
        if hook.owned_bp {
            let _ = self.remove_breakpoint(hook.bp_id);
        }
        if hook.auto && !self.api_hooks.iter().any(|h| h.auto) {
            self.api_trace_enabled = false;
        }
        Ok(hook.name)
    }

    pub fn clear_hooks(&mut self) -> usize {
        let hooks: Vec<ApiHook> = self.api_hooks.drain(..).collect();
        let count = hooks.len();
        for hook in hooks {
            if hook.owned_bp {
                let _ = self.remove_breakpoint(hook.bp_id);
            }
        }
        self.api_trace_enabled = false;
        self.clear_api_return_sites();
        count
    }

    pub fn clear_api_calls(&mut self) {
        self.api_calls.clear();
        self.clear_api_return_sites();
    }

    fn clear_api_return_sites(&mut self) {
        for (address, site) in self.api_return_sites.drain() {
            let _ = ffi::write_memory_forced(self.process, address, &[site.original_byte]);
        }
        self.api_pending_returns.clear();
    }

    fn build_api_call(
        &self,
        tid: u32,
        name: &str,
        address: Address,
        regs: &RegisterState,
    ) -> ApiCall {
        let mem = self.memory();
        let arch = self.arch();
        let return_address = read_call_return_address(&mem, regs, arch);
        let args = collect_api_call_args(&mem, regs, arch);
        let decoded_args = decode_api_call_args(&mem, name, &args, arch);
        let module = self
            .find_module_for_addr(address)
            .map(|m| m.name.clone())
            .unwrap_or_default();
        let callstack = if self.api_capture_stack {
            self.callstack_for_registers(regs, 16).unwrap_or_default()
        } else {
            Vec::new()
        };
        ApiCall {
            id: 0,
            tid,
            name: name.to_string(),
            module,
            address,
            caller: return_address,
            args,
            decoded_args,
            return_value: None,
            status: String::from("PENDING"),
            duration_us: None,
            callstack,
            side_effect: crate::console::api_side_effect(name),
            completed: false,
        }
    }

    fn push_api_call(&mut self, mut call: ApiCall) -> u64 {
        let id = self.api_next_call_id;
        self.api_next_call_id += 1;
        call.id = id;
        self.api_calls.push(call);
        if self.api_calls.len() > 2000 {
            let excess = self.api_calls.len() - 2000;
            self.api_calls.drain(0..excess);
        }
        id
    }

    fn should_track_api_return(&self, address: Address) -> bool {
        if address < 0x10000 {
            return false;
        }
        if self
            .breakpoints
            .list()
            .iter()
            .any(|bp| bp.enabled && bp.address == address)
        {
            return false;
        }
        if self.api_hooks.iter().any(|hook| hook.address == address) {
            return false;
        }
        !self.api_guards.iter().any(|guard| guard.address == address)
    }

    fn install_api_return_site(&mut self, address: Address) -> Result<()> {
        if let Some(site) = self.api_return_sites.get_mut(&address) {
            site.pending += 1;
            return Ok(());
        }
        let mut original = [0u8; 1];
        ffi::read_memory(self.process, address, &mut original)?;
        ffi::write_memory_forced(self.process, address, &[0xCC])?;
        self.api_return_sites.insert(
            address,
            ApiReturnSite {
                original_byte: original[0],
                pending: 1,
            },
        );
        Ok(())
    }

    fn record_api_call_entry(
        &mut self,
        tid: u32,
        name: &str,
        address: Address,
        regs: &RegisterState,
    ) {
        let call = self.build_api_call(tid, name, address, regs);
        let return_address = call.caller;
        let call_id = self.push_api_call(call);
        if self.should_track_api_return(return_address)
            && self.install_api_return_site(return_address).is_ok()
        {
            self.api_pending_returns.push(ApiPendingReturn {
                call_id,
                tid,
                return_address,
                started: Instant::now(),
            });
        }
    }

    fn record_api_guard_call(
        &mut self,
        tid: u32,
        name: &str,
        address: Address,
        regs: &RegisterState,
        status: Option<u64>,
    ) {
        let mut call = self.build_api_call(tid, name, address, regs);
        if let Some(status) = status {
            call.return_value = Some(status);
            call.status = decode_return_status(name, status, None);
            call.duration_us = Some(0);
            call.completed = true;
        }
        self.push_api_call(call);
    }

    fn read_teb_last_error(&self, tid: u32) -> Option<u32> {
        let thread = self.threads.iter().find(|t| t.tid == tid)?;
        if thread.teb_address == 0 {
            return None;
        }
        let offset = if self.target_is_x86() { 0x34 } else { 0x68 };
        let mut raw = [0u8; 4];
        ffi::read_memory(self.process, thread.teb_address.wrapping_add(offset), &mut raw).ok()?;
        Some(u32::from_le_bytes(raw))
    }

    fn complete_api_call_return(&mut self, pid: u32, tid: u32, address: Address) -> Result<bool> {
        let Some(position) = self
            .api_pending_returns
            .iter()
            .position(|p| p.tid == tid && p.return_address == address)
        else {
            return Ok(false);
        };
        let pending = self.api_pending_returns.remove(position);
        let mut regs = ffi::get_thread_registers(tid)?;
        let ret = if self.target_is_x86() {
            regs.rax & 0xFFFF_FFFF
        } else {
            regs.rax
        };
        let last_error = self.read_teb_last_error(tid);
        let call_name = self
            .api_calls
            .iter()
            .find(|c| c.id == pending.call_id)
            .map(|c| c.name.clone())
            .unwrap_or_default();
        let status = decode_return_status(&call_name, ret, last_error);
        let duration = pending.started.elapsed().as_micros() as u64;
        if let Some(call) = self.api_calls.iter_mut().find(|c| c.id == pending.call_id) {
            call.return_value = Some(ret);
            call.status = status;
            call.duration_us = Some(duration);
            call.completed = true;
        }
        let mut original = None;
        if let Some(site) = self.api_return_sites.get_mut(&address) {
            site.pending = site.pending.saturating_sub(1);
            if site.pending == 0 {
                original = self.api_return_sites.remove(&address).map(|s| s.original_byte);
            } else {
                original = Some(site.original_byte);
            }
        }
        if let Some(byte) = original {
            ffi::write_memory_forced(self.process, address, &[byte])?;
            regs.rip = address;
            if self.api_return_sites.contains_key(&address) {
                regs.rflags |= 0x100;
                ffi::set_thread_registers(tid, &regs)?;
                self.set_rearm(tid, address);
                self.stop_on_rearm = false;
            } else {
                regs.rflags &= !0x100;
                ffi::set_thread_registers(tid, &regs)?;
            }
        }
        ffi::continue_debug_event(pid, tid, DBG_CONTINUE)?;
        Ok(true)
    }

    pub fn evaluate_watches(&self) -> Vec<WatchEntry> {
        let Ok(regs) = self.registers() else {
            return Vec::new();
        };
        let mem = self.memory();
        self.watches
            .iter()
            .map(|w| WatchEntry {
                expression: w.clone(),
                value: eval_expression(w, &regs, Some(&mem)).map_err(|e| e.to_string()),
            })
            .collect()
    }

    pub fn read_stack(&self, count: usize) -> Result<Vec<(Address, u64)>> {
        let regs = self.registers()?;
        let mem = self.memory();
        let bytes = mem.read_exact(regs.rsp, count * 8)?;
        Ok(bytes
            .chunks_exact(8)
            .enumerate()
            .map(|(i, c)| {
                let val = u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
                (regs.rsp + (i * 8) as u64, val)
            })
            .collect())
    }

    pub fn callstack(&self, max_frames: usize) -> Result<Vec<CallstackFrame>> {
        let regs = self.registers()?;
        self.callstack_for_registers(&regs, max_frames)
    }

    fn callstack_for_registers(
        &self,
        regs: &RegisterState,
        max_frames: usize,
    ) -> Result<Vec<CallstackFrame>> {
        let mem = self.memory();
        let mut frames = vec![CallstackFrame {
            index: 0,
            address: regs.rip,
            sp: regs.rsp,
            symbol: self.format_symbol(regs.rip),
            via: String::from("context"),
        }];
        let mut current = (*regs).clone();
        let mut visited: Vec<Address> = vec![regs.rip];
        if self.target_is_x86() {
            let mut ebp = current.rbp & 0xFFFF_FFFF;
            while frames.len() < max_frames && ebp != 0 && ebp % 4 == 0 {
                let Ok(buf) = mem.read_exact(ebp, 8) else {
                    break;
                };
                let next_ebp = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as u64;
                let ret_addr = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) as u64;
                if ret_addr == 0
                    || !self.address_in_loaded_module(ret_addr)
                    || visited.contains(&ret_addr)
                {
                    break;
                }
                visited.push(ret_addr);
                frames.push(CallstackFrame {
                    index: frames.len(),
                    address: ret_addr,
                    sp: ebp.saturating_add(8),
                    symbol: self.format_symbol(ret_addr),
                    via: String::from("ebp"),
                });
                if next_ebp <= ebp {
                    break;
                }
                ebp = next_ebp;
            }
        } else {
            while frames.len() < max_frames {
                let step = self.find_module_for_addr(current.rip).and_then(|module| {
                    let funcs = self.unwind_tables.get(&module.path)?;
                    if funcs.is_empty() {
                        return None;
                    }
                    unwind_frame(&mem, module.base, module.size, funcs, &current)
                });
                let Some(outcome) = step else {
                    break;
                };
                let next = outcome.registers;
                if next.rip == 0 || next.rip == current.rip || visited.contains(&next.rip) {
                    break;
                }
                current = next;
                visited.push(current.rip);
                frames.push(CallstackFrame {
                    index: frames.len(),
                    address: current.rip,
                    sp: current.rsp,
                    symbol: self.format_symbol(current.rip),
                    via: outcome.via.to_string(),
                });
            }
        }
        if frames.len() < max_frames {
            let scan_base = frames.last().map(|f| f.sp).unwrap_or(regs.rsp);
            let ptr_size = self.pointer_size();
            let stack_bytes = mem.read_exact(scan_base, 512).unwrap_or_default();
            for (i, chunk) in stack_bytes.chunks_exact(ptr_size).enumerate() {
                if frames.len() >= max_frames {
                    break;
                }
                let mut raw = [0u8; 8];
                raw[..ptr_size].copy_from_slice(chunk);
                let cand = u64::from_le_bytes(raw);
                let in_code = self
                    .find_module_for_addr(cand)
                    .map(|m| cand != m.base)
                    .unwrap_or(false);
                if visited.contains(&cand) || !in_code {
                    continue;
                }
                visited.push(cand);
                frames.push(CallstackFrame {
                    index: frames.len(),
                    address: cand,
                    sp: scan_base + (i * ptr_size) as u64,
                    symbol: self.format_symbol(cand),
                    via: String::from("scan"),
                });
            }
        }
        Ok(frames)
    }

    pub fn seh_handlers(&self) -> Vec<SehHandler> {
        let mem = self.memory();
        let frames = self.callstack(64).unwrap_or_default();
        let mut out: Vec<SehHandler> = Vec::new();
        for frame in &frames {
            let Some(module) = self.find_module_for_addr(frame.address) else {
                continue;
            };
            let Some(funcs) = self.unwind_tables.get(&module.path) else {
                continue;
            };
            if funcs.is_empty() {
                continue;
            }
            for handler in
                module_seh_handlers_for_pc(&mem, module.base, module.size, funcs, frame.address)
            {
                let duplicate = out.iter().any(|existing| {
                    existing.function == handler.function
                        && existing.handler == handler.handler
                        && existing.scope_begin == handler.scope_begin
                        && existing.scope_end == handler.scope_end
                });
                if !duplicate {
                    out.push(handler);
                }
            }
        }
        out
    }

    pub fn stack_scan_candidates(&self) -> Vec<(Address, Address, String)> {
        let Ok(regs) = self.registers() else {
            return Vec::new();
        };
        let rsp = regs.rsp;
        if rsp == 0 {
            return Vec::new();
        }
        let mut found: Vec<(Address, Address, String)> = Vec::new();
        let mut seen: Vec<Address> = Vec::new();
        let Ok(stack) = self.memory().read_exact(rsp, 0x1000) else {
            return Vec::new();
        };
        let ptr_size = self.pointer_size();
        for (i, chunk) in stack.chunks_exact(ptr_size).enumerate() {
            let mut raw = [0u8; 8];
            raw[..ptr_size].copy_from_slice(chunk);
            let val = u64::from_le_bytes(raw);
            if val < 0x10000 || seen.contains(&val) {
                continue;
            }
            let module = self.modules.iter().find_map(|m| {
                (val >= m.base && val < m.base.saturating_add(m.size))
                    .then(|| format!("{}+0x{:x}", m.name, val - m.base))
            });
            if let Some(module) = module {
                seen.push(val);
                found.push((rsp + (i * ptr_size) as u64, val, module));
            } else if self.regions.iter().any(|r| {
                r.protection.execute && val >= r.base && val < r.base.saturating_add(r.size)
            }) {
                seen.push(val);
                found.push((rsp + (i * ptr_size) as u64, val, String::from("<exec region>")));
            }
        }
        found
    }

    pub fn frame_registers(&self, frame: &CallstackFrame) -> Result<RegisterState> {
        let mut regs = self.registers()?;
        if frame.index > 0 {
            regs.rip = frame.address;
            regs.rsp = frame.sp;
        }
        Ok(regs)
    }

    pub fn is_polling(&self) -> bool {
        self.polling
    }

    pub fn continue_run(&mut self) -> Result<StopReason> {
        self.history.clear();
        self.continue_run_internal()
    }

    pub fn continue_exception(&mut self, handled: bool) -> Result<StopReason> {
        self.ensure_not_polling()?;
        if let Some(code) = self.exited {
            return Ok(StopReason::ProcessExit(code));
        }
        if let Some((pid, tid, _)) = self.pending_continue.take() {
            let status = if handled {
                DBG_CONTINUE
            } else {
                DBG_EXCEPTION_NOT_HANDLED
            };
            self.pending_continue = Some((pid, tid, status));
        }
        self.continue_run()
    }

    pub fn ignore_exception_code(&mut self, code: u32) {
        if !self.exception_ignore_ranges.contains(&(code, code)) {
            self.exception_ignore_ranges.push((code, code));
        }
    }

    fn continue_run_internal(&mut self) -> Result<StopReason> {
        self.ensure_not_polling()?;
        if let Some(code) = self.exited {
            return Ok(StopReason::ProcessExit(code));
        }
        self.stop_on_rearm = false;
        self.stepping = false;
        self.resume_pending()?;
        let reason = self.wait_until_pause(u32::MAX)?;
        self.refresh_state()?;
        Ok(reason)
    }

    pub fn continue_poll(&mut self, timeout_ms: u32) -> Result<Option<StopReason>> {
        if let Some(code) = self.exited {
            return Ok(Some(StopReason::ProcessExit(code)));
        }
        if !self.polling {
            self.stop_on_rearm = false;
            self.stepping = false;
            self.history.clear();
            self.resume_pending()?;
            self.polling = true;
        }
        match self.poll_debug_event(timeout_ms) {
            Ok(Some(reason)) => {
                self.polling = false;
                self.refresh_state()?;
                Ok(Some(reason))
            }
            Ok(None) => Ok(None),
            Err(e) => {
                self.polling = false;
                Err(e)
            }
        }
    }

    pub fn break_now(&mut self) -> Result<StopReason> {
        if !self.polling {
            return Err(RdbgError::Unsupported("debuggee is not running".into()));
        }
        let keep_tid = self.active_tid;
        let threads = ffi::list_threads(self.pid).unwrap_or_default();
        let mut paused = Vec::new();
        for thread in &threads {
            if ffi::suspend_thread(thread.tid).is_ok() {
                paused.push(thread.tid);
            }
        }
        if paused.is_empty() {
            return Err(RdbgError::Unsupported("no thread could be suspended".into()));
        }
        self.paused_threads = paused;
        self.polling = false;
        if threads.iter().any(|thread| thread.tid == keep_tid) {
            self.active_tid = keep_tid;
        }
        self.refresh_state()?;
        let address = self.registers().ok().map(|regs| regs.rip);
        self.events.record(
            self.pid,
            self.active_tid,
            DiagnosticKind::Paused,
            address,
            None,
            String::from("break now"),
        );
        Ok(StopReason::UserPause)
    }

    pub fn step_into(&mut self) -> Result<StopReason> {
        self.ensure_not_polling()?;
        if let Some(code) = self.exited {
            return Ok(StopReason::ProcessExit(code));
        }
        let before = self.registers().ok().map(|r| self.capture_history_window(r.rsp));
        let before_tid = self.active_tid;
        let reason = self.step_into_raw()?;
        self.refresh_state()?;
        self.record_current_step(before.as_ref(), before_tid);
        Ok(reason)
    }

    fn step_into_raw(&mut self) -> Result<StopReason> {
        self.set_trap_flag(self.active_tid)?;
        self.stop_on_rearm = self.rearm_sw_bp.iter().any(|(t, _, _)| *t == self.active_tid);
        self.stepping = true;
        self.resume_pending()?;
        self.wait_until_pause(5000)
    }

    pub fn step_over(&mut self) -> Result<StopReason> {
        self.ensure_not_polling()?;
        let regs = self.registers()?;
        let mem = self.memory();
        let insns = disassemble_from(&mem, self.arch(), regs.rip, 16, 1)?;
        if let Some(insn) = insns.first() {
            if matches!(insn.flow, InsnFlow::Call | InsnFlow::IndirectCall) {
                let next_ip = insn.address + insn.bytes.len() as u64;
                return self.run_to_cursor(next_ip);
            }
        }
        self.step_into()
    }

    pub fn step_out(&mut self) -> Result<StopReason> {
        self.ensure_not_polling()?;
        let stack = self.read_stack(1)?;
        let ret_addr = stack
            .first()
            .map(|(_, val)| *val)
            .ok_or_else(|| RdbgError::InvalidAddress(0))?;
        self.run_to_cursor(ret_addr)
    }

    pub fn run_to_cursor(&mut self, address: Address) -> Result<StopReason> {
        self.ensure_not_polling()?;
        let before = self.registers().ok().map(|r| self.capture_history_window(r.rsp));
        let before_tid = self.active_tid;
        self.breakpoints.set_temp_software(self.process, address)?;
        let reason = self.continue_run_internal()?;
        if !matches!(reason, StopReason::ProcessExit(_)) {
            self.record_current_step(before.as_ref(), before_tid);
        }
        Ok(reason)
    }

    pub fn until_return(&mut self) -> Result<StopReason> {
        self.ensure_not_polling()?;
        self.step_until_flow(|f| f == InsnFlow::Return, 4096)
    }

    pub fn until_syscall(&mut self) -> Result<StopReason> {
        self.ensure_not_polling()?;
        self.step_until_flow(|f| f == InsnFlow::Syscall, 65536)
    }

    pub fn trace_until(
        &mut self,
        condition: &str,
        step_over_calls: bool,
        max_steps: usize,
    ) -> Result<StopReason> {
        self.ensure_not_polling()?;
        let mem = self.memory();
        let limit = max_steps.clamp(1, 100_000);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(4);
        for step_idx in 0..limit {
            let step = if step_over_calls {
                let regs = self.registers()?;
                let insns = disassemble_from(&mem, self.arch(), regs.rip, 16, 1)?;
                if let Some(insn) = insns
                    .first()
                    .filter(|i| matches!(i.flow, InsnFlow::Call | InsnFlow::IndirectCall))
                {
                    let next_ip = insn.address + insn.bytes.len() as u64;
                    self.breakpoints.set_temp_software(self.process, next_ip)?;
                    self.continue_run_internal()?
                } else {
                    self.step_into_raw()?
                }
            } else {
                self.step_into_raw()?
            };
            if !matches!(step, StopReason::SingleStep) {
                self.refresh_state()?;
                return Ok(step);
            }
            let regs = self.registers()?;
            if self.trace.enabled {
                let text = disassemble_from(&mem, self.arch(), regs.rip, 16, 1)
                    .ok()
                    .and_then(|v| v.into_iter().next())
                    .map(|i| i.text)
                    .unwrap_or_else(|| "???".into());
                self.trace.record(self.active_tid, regs.rip, text, regs.clone());
            }
            if eval_condition(condition, &regs, Some(&mem), (step_idx + 1) as u64)? {
                self.refresh_state()?;
                return Ok(StopReason::SingleStep);
            }
            if std::time::Instant::now() >= deadline {
                self.refresh_state()?;
                return Err(RdbgError::Unsupported(format!(
                    "trace timeout (4s) after {} steps; condition '{condition}' not met",
                    step_idx + 1
                )));
            }
        }
        self.refresh_state()?;
        Err(RdbgError::Unsupported(format!(
            "trace condition '{condition}' not met within {limit} steps"
        )))
    }

    pub fn run_to_user_code(&mut self) -> Result<StopReason> {
        self.ensure_not_polling()?;
        let Some((base, end, entry)) = self
            .main_module()
            .map(|m| (m.base, m.base.saturating_add(m.size), m.entry_point))
        else {
            return Err(RdbgError::Unsupported("no main module loaded".into()));
        };
        let regs = self.registers()?;
        if regs.rip >= base && regs.rip < end {
            return Ok(StopReason::UserPause);
        }
        if !self.entered_main && entry != 0 {
            return self.run_to_cursor(entry);
        }
        if let Some(ret) = self.stack_return_in_range(base, end) {
            return self.run_to_cursor(ret);
        }
        let mut reason = StopReason::UserPause;
        for _ in 0..8192 {
            let regs = self.registers()?;
            if regs.rip >= base && regs.rip < end {
                reason = StopReason::UserPause;
                break;
            }
            let step = self.step_into_raw()?;
            if !matches!(step, StopReason::SingleStep) {
                reason = step;
                break;
            }
        }
        self.refresh_state()?;
        Ok(reason)
    }

    pub fn step_back(&mut self) -> Result<RegisterState> {
        self.ensure_not_polling()?;
        let (regs, writes) = self.history.plan_back().ok_or_else(|| {
            RdbgError::Unsupported("reverse history is empty or at the oldest entry".into())
        })?;
        self.apply_history_writes(&writes)?;
        self.set_registers(&regs)?;
        self.events.record(
            self.pid,
            self.active_tid,
            DiagnosticKind::UserAction,
            Some(regs.rip),
            None,
            format!(
                "step back to 0x{:x} ({} memory changes reverted)",
                regs.rip,
                writes.len()
            ),
        );
        self.refresh_state()?;
        Ok(regs)
    }

    pub fn step_forward(&mut self) -> Result<RegisterState> {
        self.ensure_not_polling()?;
        let (regs, writes) = self.history.plan_forward().ok_or_else(|| {
            RdbgError::Unsupported("reverse history is at the newest entry".into())
        })?;
        self.apply_history_writes(&writes)?;
        self.set_registers(&regs)?;
        self.events.record(
            self.pid,
            self.active_tid,
            DiagnosticKind::UserAction,
            Some(regs.rip),
            None,
            format!(
                "step forward to 0x{:x} ({} memory changes replayed)",
                regs.rip,
                writes.len()
            ),
        );
        self.refresh_state()?;
        Ok(regs)
    }

    pub fn history_goto(&mut self, index: usize) -> Result<RegisterState> {
        self.ensure_not_polling()?;
        let (regs, writes) = self.history.plan_goto(index).ok_or_else(|| {
            RdbgError::Unsupported(format!("history index out of range: {index}"))
        })?;
        self.apply_history_writes(&writes)?;
        self.set_registers(&regs)?;
        self.events.record(
            self.pid,
            self.active_tid,
            DiagnosticKind::UserAction,
            Some(regs.rip),
            None,
            format!("history goto #{index} at 0x{:x}", regs.rip),
        );
        self.refresh_state()?;
        Ok(regs)
    }

    pub fn save_checkpoint(&mut self, name: &str) -> Result<usize> {
        let name = name.trim();
        if name.is_empty() {
            return Err(RdbgError::Unsupported("checkpoint name is empty".into()));
        }
        let registers = self.registers()?;
        let mem = self.memory();
        let mut memory = Vec::new();
        let mut total = 0usize;
        for region in &self.regions {
            if !region.protection.write || region.protection.guard || region.size == 0 {
                continue;
            }
            if total + region.size as usize > MAX_CHECKPOINT_BYTES {
                continue;
            }
            let mut bytes = vec![0u8; region.size as usize];
            let mut filled = 0usize;
            while filled < bytes.len() {
                match mem.read_bytes(region.base + filled as u64, &mut bytes[filled..]) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => filled += n,
                }
            }
            bytes.truncate(filled);
            if !bytes.is_empty() {
                total += filled;
                memory.push((region.base, bytes));
            }
        }
        let checkpoint = Checkpoint {
            name: name.to_string(),
            registers,
            memory,
        };
        if let Some(existing) = self
            .checkpoints
            .iter_mut()
            .find(|c| c.name.eq_ignore_ascii_case(name))
        {
            *existing = checkpoint;
        } else {
            self.checkpoints.push(checkpoint);
        }
        Ok(total)
    }

    pub fn restore_checkpoint(&mut self, name: &str) -> Result<()> {
        let Some(checkpoint) = self
            .checkpoints
            .iter()
            .find(|c| c.name.eq_ignore_ascii_case(name.trim()))
            .cloned()
        else {
            return Err(RdbgError::Unsupported(format!("unknown checkpoint '{name}'")));
        };
        for (address, bytes) in &checkpoint.memory {
            if !bytes.is_empty() {
                ffi::write_memory_forced(self.process, *address, bytes)?;
            }
        }
        self.set_registers(&checkpoint.registers)?;
        self.events.record(
            self.pid,
            self.active_tid,
            DiagnosticKind::UserAction,
            Some(checkpoint.registers.rip),
            None,
            format!(
                "restored checkpoint '{}' ({} memory ranges)",
                checkpoint.name,
                checkpoint.memory.len()
            ),
        );
        self.refresh_state()?;
        Ok(())
    }

    pub fn clear_checkpoints(&mut self) {
        self.checkpoints.clear();
    }

    fn capture_history_window(&self, rsp: Address) -> MemoryWindow {
        let base = rsp & !0xF;
        MemoryWindow {
            base,
            bytes: self.read_history_window(base, HISTORY_WINDOW_BYTES),
        }
    }

    fn read_history_window(&self, base: Address, len: usize) -> Vec<u8> {
        let mem = self.memory();
        let mut bytes = vec![0u8; len];
        let mut filled = 0usize;
        while filled < len {
            match mem.read_bytes(base + filled as u64, &mut bytes[filled..]) {
                Ok(0) | Err(_) => break,
                Ok(n) => filled += n,
            }
        }
        bytes
    }

    fn apply_history_writes(&self, writes: &[MemoryWrite]) -> Result<()> {
        for write in writes {
            if !write.bytes.is_empty() {
                ffi::write_memory_forced(self.process, write.address, &write.bytes)?;
            }
        }
        Ok(())
    }

    pub fn detach(mut self) -> Result<()> {
        self.clear_api_return_sites();
        self.cleanup_followed();
        let _ = self.resume_pending();
        ffi::debug_detach(self.pid)?;
        ffi::close_handle(self.process);
        self.process = std::ptr::null_mut();
        Ok(())
    }

    pub fn stop(mut self) -> Result<()> {
        self.cleanup_followed();
        if self.exited.is_some() {
            return Ok(());
        }
        let _ = self.resume_pending();
        self.terminate_and_drain()
    }

    pub fn tls_callbacks(&self) -> Vec<TlsCallbackInfo> {
        let main_path = self.main_module().map(|m| m.path.clone());
        let mut modules: Vec<&ModuleInfo> = Vec::new();
        if let Some(main) = self.main_module() {
            modules.push(main);
        }
        for module in &self.modules {
            if main_path.as_deref() != Some(module.path.as_str()) {
                modules.push(module);
            }
        }
        let mut out: Vec<TlsCallbackInfo> = Vec::new();
        for module in modules {
            let Some(table) = self.tls_tables.get(&module.path) else {
                continue;
            };
            let live = self.read_live_tls_callbacks(module.base, table).unwrap_or_default();
            let delta = module.base as i128 - table.image_base as i128;
            let end = module.base.saturating_add(module.size);
            let fallback: Vec<u64> = table
                .callbacks
                .iter()
                .map(|preferred| (*preferred as i128 + delta) as u64)
                .filter(|address| *address >= module.base && *address < end)
                .collect();
            let mut addresses: Vec<u64> = Vec::new();
            if let Some((dll, function)) = &table.iat_callback {
                if let Some(address) = resolve_module_export(&self.modules, dll, function) {
                    addresses.push(address);
                } else {
                    addresses.extend(fallback);
                }
            } else {
                let count = live.len().max(fallback.len());
                for index in 0..count {
                    let live_addr = live.get(index).copied().filter(|address| {
                        *address >= 0x1_0000 && self.address_in_loaded_module(*address)
                    });
                    let addr = live_addr.or_else(|| {
                        fallback
                            .get(index)
                            .copied()
                            .filter(|address| *address >= module.base && *address < end)
                    });
                    if let Some(address) = addr {
                        addresses.push(address);
                    }
                }
            }
            for (index, address) in addresses.into_iter().enumerate() {
                let (module_name, rva) = self
                    .modules
                    .iter()
                    .find(|m| {
                        address >= m.base && address < m.base.saturating_add(m.size)
                    })
                    .map(|m| (m.name.clone(), address - m.base))
                    .unwrap_or_else(|| (module.name.clone(), 0));
                out.push(TlsCallbackInfo {
                    order: out.len(),
                    module: module_name,
                    index,
                    address,
                    rva,
                    hit_count: *self.tls_hits.get(&address).unwrap_or(&0),
                });
            }
        }
        out
    }

    pub fn arch(&self) -> Arch {
        if self.target_is_x86() {
            Arch::X86
        } else {
            Arch::X64
        }
    }

    fn target_is_x86(&self) -> bool {
        if self.is_x86 {
            return true;
        }
        self.main_module()
            .and_then(|module| self.tls_tables.get(&module.path))
            .map(|table| !table.is_64bit)
            .unwrap_or(false)
    }

    fn refresh_modules(&mut self) {
        if let Ok(mods) = ffi::list_modules(self.pid) {
            if !mods.is_empty() {
                self.modules = mods;
                for module in &mut self.modules {
                    module.entry_point =
                        read_module_entry_point(self.process, module.base).unwrap_or(0);
                }
            }
        }
    }

    fn address_in_loaded_module(&self, address: Address) -> bool {
        self.modules
            .iter()
            .any(|m| address >= m.base && address < m.base.saturating_add(m.size))
    }

    /// Read the TLS callback pointer array from live memory. The Windows loader
    /// fills import-based arrays (e.g. a callback that is an IAT slot) and
    /// applies base relocations, so live pointers are authoritative.
    fn read_live_tls_callbacks(&self, module_base: Address, table: &TlsTable) -> Option<Vec<u64>> {
        if table.callbacks_rva == 0 || self.process.is_null() {
            return None;
        }
        let array_addr = module_base.checked_add(table.callbacks_rva as u64)?;
        let step = if table.is_64bit { 8usize } else { 4usize };
        let mut out = Vec::new();
        for index in 0..64usize {
            let mut raw = [0u8; 8];
            let addr = array_addr.checked_add((index * step) as u64)?;
            ffi::read_memory(self.process, addr, &mut raw[..step]).ok()?;
            let value = if table.is_64bit {
                u64::from_le_bytes(raw)
            } else {
                u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as u64
            };
            if value == 0 {
                break;
            }
            out.push(value);
        }
        Some(out)
    }

    pub fn install_tls_breakpoints(&mut self) -> Result<usize> {
        let callbacks = self.tls_callbacks();
        let mut added = 0usize;
        for callback in callbacks {
            if !self.breakpoints.ids_for_address(callback.address).is_empty() {
                continue;
            }
            if let Ok(id) = self.breakpoints.add_software(self.process, callback.address) {
                self.tls_bp_ids.insert(callback.address, id);
                added += 1;
            }
        }
        Ok(added)
    }

    pub fn set_break_on_tls_callbacks(&mut self, enabled: bool) -> Result<usize> {
        self.break_on_tls_callbacks = enabled;
        if enabled {
            return self.install_tls_breakpoints();
        }
        let ids: Vec<(Address, u32)> = self.tls_bp_ids.drain().collect();
        for (_, id) in ids {
            if self.breakpoints.find_by_id(id).is_some() {
                let _ = self.breakpoints.remove(self.process, self.active_tid, id);
            }
        }
        Ok(0)
    }

    fn record_tls_hit(&mut self, tid: u32, addr: Address) {
        let Some(callback) = self
            .tls_callbacks()
            .into_iter()
            .find(|c| c.address == addr)
        else {
            return;
        };
        let hit = {
            let count = self.tls_hits.entry(addr).or_insert(0);
            *count += 1;
            *count
        };
        self.events.record(
            self.pid,
            tid,
            DiagnosticKind::Breakpoint,
            Some(addr),
            Some(callback.module.clone()),
            format!(
                "TLS callback #{} ({}+0x{:x}) reached (hit {hit})",
                callback.order + 1,
                callback.module,
                callback.rva
            ),
        );
    }

    pub fn process_tree(&self) -> Vec<ProcessNode> {
        let entries = ffi::list_processes().unwrap_or_default();
        let mut out = Vec::new();
        let root_name = entries
            .iter()
            .find(|entry| entry.pid == self.pid)
            .map(|entry| entry.name.clone())
            .or_else(|| {
                self.exe_path
                    .as_deref()
                    .and_then(|p| Path::new(p).file_name())
                    .and_then(|n| n.to_str())
                    .map(String::from)
            })
            .unwrap_or_else(|| format!("pid-{}", self.pid));
        let root_parent = entries
            .iter()
            .find(|entry| entry.pid == self.pid)
            .map(|entry| entry.parent_pid)
            .unwrap_or(0);
        let mut visited = std::collections::HashSet::new();
        collect_process_nodes(
            self.pid,
            root_parent,
            root_name,
            &entries,
            &self.followed,
            true,
            &mut visited,
            &mut out,
        );
        out
    }

    pub fn followed_processes(&self) -> &[FollowedProcess] {
        &self.followed
    }

    fn attach_followed(&mut self, pid: u32, parent_pid: u32, name: String) -> Result<()> {
        if pid == self.pid || self.followed.iter().any(|f| f.pid == pid) {
            return Err(RdbgError::Unsupported(format!(
                "process {pid} is already tracked"
            )));
        }
        ffi::debug_attach(pid)?;
        let process = match ffi::open_process(pid) {
            Ok(handle) => handle,
            Err(e) => {
                let _ = ffi::debug_detach(pid);
                return Err(e);
            }
        };
        self.followed.push(FollowedProcess {
            pid,
            parent_pid,
            name: name.clone(),
            process,
            exited: None,
            events: 0,
        });
        self.events.record(
            pid,
            self.active_tid,
            DiagnosticKind::ProcessCreated,
            None,
            Some(name),
            "child process followed (attached)",
        );
        Ok(())
    }

    fn poll_child_processes(&mut self) -> usize {
        if !self.follow_children {
            return 0;
        }
        let pending: Vec<ProcessNode> = self
            .process_tree()
            .into_iter()
            .filter(|node| !node.is_target && !self.followed.iter().any(|f| f.pid == node.pid))
            .collect();
        let mut added = 0usize;
        for node in pending {
            if self
                .attach_followed(node.pid, node.parent_pid, node.name)
                .is_ok()
            {
                added += 1;
            }
        }
        added
    }

    pub fn set_follow_children(&mut self, enabled: bool) -> Result<usize> {
        self.follow_children = enabled;
        if enabled {
            return Ok(self.poll_child_processes());
        }
        Ok(0)
    }

    pub fn attach_child(&mut self, pid: u32) -> Result<()> {
        let entries = ffi::list_processes().unwrap_or_default();
        let entry = entries.iter().find(|entry| entry.pid == pid);
        let parent_pid = entry.map(|e| e.parent_pid).unwrap_or(0);
        let name = entry
            .map(|e| e.name.clone())
            .unwrap_or_else(|| format!("pid-{pid}"));
        self.attach_followed(pid, parent_pid, name)
    }

    pub fn detach_child(&mut self, pid: u32) -> Result<()> {
        let Some(index) = self.followed.iter().position(|f| f.pid == pid) else {
            return Err(RdbgError::Unsupported(format!(
                "child process {pid} is not followed"
            )));
        };
        let child = self.followed.remove(index);
        if child.exited.is_none() {
            let _ = ffi::debug_detach(pid);
        }
        if !child.process.is_null() {
            ffi::close_handle(child.process);
        }
        self.events.record(
            self.pid,
            self.active_tid,
            DiagnosticKind::ProcessExited,
            None,
            Some(child.name),
            format!("child process {pid} detached"),
        );
        Ok(())
    }

    fn cleanup_followed(&mut self) {
        for child in self.followed.drain(..) {
            if child.exited.is_none() {
                let _ = ffi::debug_detach(child.pid);
            }
            if !child.process.is_null() {
                ffi::close_handle(child.process);
            }
        }
    }

    fn handle_followed_process_event(&mut self, ev: &DEBUG_EVENT) -> Result<Option<StopReason>> {
        let pid = ev.dwProcessId;
        let tid = ev.dwThreadId;
        let code = ev.dwDebugEventCode;
        if code == LOAD_DLL_DEBUG_EVENT {
            let info = unsafe { ev.u.LoadDll };
            ffi::close_handle(info.hFile);
        }
        if let Some(child) = self.followed.iter_mut().find(|f| f.pid == pid) {
            child.events += 1;
        }
        match code {
            EXIT_PROCESS_DEBUG_EVENT => {
                let exit_code = unsafe { ev.u.ExitProcess.dwExitCode };
                ffi::continue_debug_event(pid, tid, DBG_CONTINUE)?;
                if let Some(child) = self.followed.iter_mut().find(|f| f.pid == pid) {
                    child.exited = Some(exit_code);
                    if !child.process.is_null() {
                        ffi::close_handle(child.process);
                        child.process = std::ptr::null_mut();
                    }
                }
                let name = self
                    .followed
                    .iter()
                    .find(|f| f.pid == pid)
                    .map(|f| f.name.clone());
                self.events.record(
                    pid,
                    tid,
                    DiagnosticKind::ProcessExited,
                    None,
                    name,
                    format!("child exit code 0x{exit_code:08x} ({exit_code})"),
                );
                Ok(None)
            }
            EXCEPTION_DEBUG_EVENT => {
                let ex = unsafe { ev.u.Exception };
                let status = if is_breakpoint_code(ex.ExceptionRecord.ExceptionCode as u32) {
                    DBG_CONTINUE
                } else {
                    DBG_EXCEPTION_NOT_HANDLED
                };
                ffi::continue_debug_event(pid, tid, status)?;
                Ok(None)
            }
            _ => {
                ffi::continue_debug_event(pid, tid, DBG_CONTINUE)?;
                Ok(None)
            }
        }
    }

    pub fn restart(&mut self) -> Result<()> {
        self.ensure_not_polling()?;
        let Some(exe) = self.exe_path.clone() else {
            return Err(RdbgError::Unsupported("cannot restart attached process without exe path".into()));
        };
        let args = self.launch_args.clone();
        self.cleanup_followed();
        let _ = self.resume_pending();
        let _ = self.terminate_and_drain();
        self.tls_hits.clear();
        self.tls_bp_ids.clear();
        self.clear_api_return_sites();
        self.breakpoints = BreakpointManager::default();
        self.api_hooks.clear();
        self.api_trace_enabled = false;
        self.live_patches.clear();
        self.debug_strings.clear();
        self.coverage = CoverageTracker::default();
        self.trace = TraceRecorder::default();
        self.history.clear();
        self.checkpoints.clear();
        self.unpack.clear();
        self.unpack_last_pc = None;
        let (launch_exe, launch_args, dll_info) = resolve_launch_target(&exe, &args);
        let (process, thread, pid, tid) =
            ffi::create_debug_process(&launch_exe, &launch_args, None)?;
        ffi::close_handle(thread);
        self.process = process;
        self.pid = pid;
        self.active_tid = tid;
        self.is_x86 = ffi::query_wow64_peb(process).is_some();
        self.exited = None;
        self.entered_main = false;
        self.initial_break_seen = false;
        self.paused_threads.clear();
        self.pending_continue = None;
        self.rearm_sw_bp.clear();
        self.stop_on_rearm = false;
        for (_, ret_addr, _, orig_byte) in self.guard_pending_contexts.drain(..) {
            let _ = ffi::write_memory_forced(self.process, ret_addr, &[orig_byte]);
        }
        self.protected_handles.clear();
        self.polling = false;
        self.events.clear();
        let module = Path::new(&exe)
            .file_name()
            .and_then(|n| n.to_str())
            .map(|s| s.to_string());
        self.events.record(
            pid,
            tid,
            DiagnosticKind::ProcessCreated,
            None,
            module,
            "process restarted",
        );
        let (break_dll, break_unload, break_thread_create, break_thread_exit, break_debug_strings) = (
            self.break_on_dll_load,
            self.break_on_dll_unload,
            self.break_on_thread_create,
            self.break_on_thread_exit,
            self.break_on_debug_strings,
        );
        self.break_on_dll_load = false;
        self.break_on_dll_unload = false;
        self.break_on_thread_create = false;
        self.break_on_thread_exit = false;
        self.break_on_debug_strings = false;
        let wait_result = self.wait_until_pause(5000);
        self.break_on_dll_load = break_dll;
        self.break_on_dll_unload = break_unload;
        if let Some(dll) = dll_info.as_ref() {
            if wait_result.is_ok() {
                self.advance_to_dll_entry(dll)?;
            }
        }
        self.break_on_thread_create = break_thread_create;
        self.break_on_thread_exit = break_thread_exit;
        self.break_on_debug_strings = break_debug_strings;
        wait_result?;
        self.api_guards.clear();
        for (_, ret_addr, _, orig_byte) in self.guard_pending_contexts.drain(..) {
            let _ = ffi::write_memory_forced(self.process, ret_addr, &[orig_byte]);
        }
        self.protected_handles.clear();
        self.stepping = false;
        self.refresh_state()?;
        let _ = self.unpack_observe();
        self.install_api_guards();
        if self.break_on_tls_callbacks {
            let _ = self.install_tls_breakpoints();
        }
        Ok(())
    }

    fn terminate_and_drain(&mut self) -> Result<()> {
        let result = ffi::terminate_process(self.process, 1);
        if result.is_ok() {
            self.drain_exit_events();
        }
        ffi::close_handle(self.process);
        self.process = std::ptr::null_mut();
        result
    }

    fn drain_exit_events(&mut self) {
        let pid = self.pid;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while std::time::Instant::now() < deadline {
            let Some(ev) = ffi::wait_debug_event(self.pid, 50) else {
                if self.exited.is_some() {
                    break;
                }
                continue;
            };
            let event_pid = ev.dwProcessId;
            let event_tid = ev.dwThreadId;
            if ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT {
                let info = unsafe { ev.u.LoadDll };
                ffi::close_handle(info.hFile);
            }
            let _ = ffi::continue_debug_event(event_pid, event_tid, DBG_CONTINUE);
            if ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT && event_pid == pid {
                break;
            }
        }
    }

    pub fn remove_breakpoint(&mut self, id: u32) -> Result<()> {
        let Some((address, kind)) = self
            .breakpoints
            .find_by_id(id)
            .map(|bp| (bp.address, bp.kind.clone()))
        else {
            return Err(RdbgError::InvalidAddress(id as u64));
        };
        self.breakpoints.remove(self.process, self.active_tid, id)?;
        if matches!(kind, BreakpointKind::Software) && self.has_rearm_at(address) {
            self.clear_rearm_at(address);
            self.stop_on_rearm = false;
        }
        self.events.record(
            self.pid,
            self.active_tid,
            DiagnosticKind::BreakpointRemoved,
            Some(address),
            None,
            format!("breakpoint #{id} removed"),
        );
        Ok(())
    }

    pub fn set_breakpoint_enabled(&mut self, id: u32, enabled: bool) -> Result<()> {
        let Some(address) = self.breakpoints.find_by_id(id).map(|bp| bp.address) else {
            return Err(RdbgError::InvalidAddress(id as u64));
        };
        let kind = self.breakpoints.find_by_id(id).map(|bp| bp.kind.clone());
        self.breakpoints
            .set_enabled(self.process, self.active_tid, id, enabled)?;
        if !enabled
            && matches!(kind, Some(BreakpointKind::Software))
            && self.has_rearm_at(address)
        {
            self.clear_rearm_at(address);
            self.stop_on_rearm = false;
        }
        self.events.record(
            self.pid,
            self.active_tid,
            DiagnosticKind::BreakpointChanged,
            Some(address),
            None,
            format!(
                "breakpoint #{id} {}",
                if enabled { "enabled" } else { "disabled" }
            ),
        );
        Ok(())
    }

    pub fn set_breakpoint_skip(&mut self, id: u32, skip_count: u32) -> Result<()> {
        let address = self.breakpoints.find_by_id(id).map(|bp| bp.address);
        self.breakpoints.set_skip_count(id, skip_count)?;
        self.events.record(
            self.pid,
            self.active_tid,
            DiagnosticKind::BreakpointChanged,
            address,
            None,
            format!("breakpoint #{id} ignore first {skip_count} hits"),
        );
        Ok(())
    }

    pub fn set_breakpoint_condition(&mut self, id: u32, condition: Option<String>) -> Result<()> {
        let address = self.breakpoints.find_by_id(id).map(|bp| bp.address);
        self.breakpoints.set_condition(id, condition.clone())?;
        self.events.record(
            self.pid,
            self.active_tid,
            DiagnosticKind::BreakpointChanged,
            address,
            None,
            match condition {
                Some(cond) => format!("breakpoint #{id} condition: {cond}"),
                None => format!("breakpoint #{id} condition cleared"),
            },
        );
        Ok(())
    }

    pub fn write_memory_patch(&mut self, address: Address, data: &[u8]) -> Result<usize> {
        let mut original = vec![0u8; data.len()];
        ffi::read_memory(self.process, address, &mut original)?;
        ffi::write_memory_forced(self.process, address, data)?;
        let (module, rva) = self.module_rva_for(address);
        self.redo_patches.clear();
        self.live_patches
            .push((address, original, data.to_vec(), module, rva));
        self.events.record(
            self.pid,
            self.active_tid,
            DiagnosticKind::Patch,
            Some(address),
            None,
            format!("wrote {} bytes", data.len()),
        );
        Ok(data.len())
    }

    pub fn revert_patch(&mut self, index: usize) -> Result<(Address, usize)> {
        let Some(patch) = self.live_patches.get(index).cloned() else {
            return Err(RdbgError::Unsupported(format!("patch #{index} not found")));
        };
        ffi::write_memory_forced(self.process, patch.0, &patch.1)?;
        self.live_patches.remove(index);
        self.redo_patches.push(patch.clone());
        self.events.record(
            self.pid,
            self.active_tid,
            DiagnosticKind::Patch,
            Some(patch.0),
            None,
            format!("reverted patch ({} bytes)", patch.1.len()),
        );
        Ok((patch.0, patch.1.len()))
    }

    pub fn revert_all_patches(&mut self) -> Result<usize> {
        let mut reverted = 0usize;
        while let Some(patch) = self.live_patches.pop() {
            ffi::write_memory_forced(self.process, patch.0, &patch.1)?;
            reverted += patch.1.len();
            self.events.record(
                self.pid,
                self.active_tid,
                DiagnosticKind::Patch,
                Some(patch.0),
                None,
                format!("reverted patch ({} bytes)", patch.1.len()),
            );
            self.redo_patches.push(patch);
        }
        Ok(reverted)
    }

    pub fn redo_patch(&mut self, index: usize) -> Result<(Address, usize)> {
        let Some(patch) = self.redo_patches.get(index).cloned() else {
            return Err(RdbgError::InvalidAddress(index as u64));
        };
        ffi::write_memory_forced(self.process, patch.0, &patch.2)?;
        self.redo_patches.remove(index);
        self.live_patches.push(patch.clone());
        self.events.record(
            self.pid,
            self.active_tid,
            DiagnosticKind::Patch,
            Some(patch.0),
            None,
            format!("redid patch ({} bytes)", patch.2.len()),
        );
        Ok((patch.0, patch.2.len()))
    }

    pub fn redo_all_patches(&mut self) -> Result<usize> {
        let mut redone = 0usize;
        while let Some(patch) = self.redo_patches.pop() {
            ffi::write_memory_forced(self.process, patch.0, &patch.2)?;
            redone += patch.2.len();
            self.events.record(
                self.pid,
                self.active_tid,
                DiagnosticKind::Patch,
                Some(patch.0),
                None,
                format!("redid patch ({} bytes)", patch.2.len()),
            );
            self.live_patches.push(patch);
        }
        Ok(redone)
    }

    fn module_rva_for(&self, address: Address) -> (String, u64) {
        if let Some(module) = self
            .modules
            .iter()
            .find(|m| address >= m.base && address < m.base.saturating_add(m.size))
        {
            return (module.name.clone(), address - module.base);
        }
        (String::from("<memory>"), address)
    }

    pub fn save_minidump(&self, out_path: &Path, full_memory: bool) -> Result<()> {
        ffi::write_minidump(self.process, self.pid, out_path, full_memory)
    }

    pub fn import_1337(&mut self, records: &[PatchRecord]) -> Result<usize> {
        let mut applied = 0usize;
        for rec in records {
            let Some(m) = self
                .modules
                .iter()
                .find(|m| m.name.eq_ignore_ascii_case(&rec.module))
                .cloned()
            else {
                continue;
            };
            let addr = m.base + rec.rva;
            let mut current = vec![0u8; rec.patched.len()];
            ffi::read_memory(self.process, addr, &mut current)?;
            ffi::write_memory_forced(self.process, addr, &rec.patched)?;
            self.live_patches
                .push((addr, current, rec.patched.clone(), m.name, rec.rva));
            applied += rec.patched.len();
        }
        Ok(applied)
    }

    pub fn export_1337(&self) -> Vec<PatchRecord> {
        self.live_patches
            .iter()
            .map(|(_, orig, patched, module, rva)| PatchRecord {
                module: module.clone(),
                rva: *rva,
                original: orig.clone(),
                patched: patched.clone(),
                description: None,
            })
            .collect()
    }

    fn step_until_flow(&mut self, pred: fn(InsnFlow) -> bool, max_steps: usize) -> Result<StopReason> {
        let mem = self.memory();
        let mut reason = None;
        for _ in 0..max_steps {
            let regs = self.registers()?;
            let insns = disassemble_from(&mem, self.arch(), regs.rip, 16, 1)?;
            if insns.first().map(|i| pred(i.flow)).unwrap_or(false) {
                reason = Some(StopReason::SingleStep);
                break;
            }
            let before = self.registers().ok().map(|r| self.capture_history_window(r.rsp));
            let before_tid = self.active_tid;
            let step = self.step_into_raw()?;
            self.record_current_step(before.as_ref(), before_tid);
            if !matches!(step, StopReason::SingleStep) {
                reason = Some(step);
                break;
            }
        }
        self.refresh_state()?;
        reason.ok_or_else(|| {
            RdbgError::Unsupported(format!("step limit ({max_steps}) reached before target instruction"))
        })
    }

    fn set_trap_flag(&self, tid: u32) -> Result<()> {
        let mut regs = ffi::get_thread_registers(tid)?;
        regs.rflags |= 0x100;
        ffi::set_thread_registers(tid, &regs)
    }

    fn resume_pending(&mut self) -> Result<()> {
        let paused: Vec<u32> = self.paused_threads.drain(..).collect();
        for tid in paused {
            let _ = ffi::resume_thread(tid);
        }
        if self.initial_break_seen
            && !self.entered_main
            && self.breakpoints.has_enabled_hardware()
            && !self.hw_rearm_on_entry
        {
            if let Some(ep) = self
                .main_module()
                .filter(|m| m.entry_point != 0)
                .map(|m| m.entry_point)
            {
                if self.breakpoints.set_temp_software(self.process, ep).is_ok() {
                    self.hw_rearm_on_entry = true;
                }
            }
        }
        let rearm_tids: Vec<u32> = self.rearm_sw_bp.iter().map(|(tid, _, _)| *tid).collect();
        for tid in rearm_tids {
            self.set_trap_flag(tid)?;
        }
        let rearm_mem_tids: Vec<u32> = self.rearm_mem_bp.iter().map(|(tid, _, _, _)| *tid).collect();
        for tid in rearm_mem_tids {
            self.set_trap_flag(tid)?;
        }
        if let Some((pid, tid, status)) = self.pending_continue.take() {
            ffi::continue_debug_event(pid, tid, status)?;
            self.events.record(
                self.pid,
                tid,
                DiagnosticKind::Resumed,
                None,
                None,
                String::new(),
            );
        }
        Ok(())
    }

    fn ensure_not_polling(&self) -> Result<()> {
        if self.polling {
            return Err(RdbgError::Unsupported(
                "debuggee is already running".into(),
            ));
        }
        Ok(())
    }

    fn wait_until_pause(&mut self, timeout_ms: u32) -> Result<StopReason> {
        match self.poll_debug_event(timeout_ms)? {
            Some(reason) => Ok(reason),
            None => Ok(StopReason::UserPause),
        }
    }

    fn poll_debug_event(&mut self, timeout_ms: u32) -> Result<Option<StopReason>> {
        let deadline = (timeout_ms != u32::MAX)
            .then(|| std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms as u64));
        loop {
            let slice = if self.follow_children {
                timeout_ms.min(100)
            } else {
                timeout_ms
            };
            let Some(ev) = ffi::wait_debug_event(self.pid, slice) else {
                if !self.follow_children {
                    return Ok(None);
                }
                self.poll_child_processes();
                if let Some(deadline) = deadline {
                    if std::time::Instant::now() >= deadline {
                        return Ok(None);
                    }
                    continue;
                }
                continue;
            };
            if let Some(reason) = self.handle_debug_event(&ev)? {
                self.stop_on_rearm = false;
                self.record_stop_event(&reason);
                return Ok(Some(reason));
            }
        }
    }

    fn record_stop_event(&mut self, reason: &StopReason) {
        if matches!(reason, StopReason::Exception { .. }) {
            self.history.clear();
        }
        if matches!(reason, StopReason::SingleStep | StopReason::ProcessExit(_)) {
            return;
        }
        let detail = match reason {
            StopReason::InitialBreak => String::from("system breakpoint"),
            StopReason::Breakpoint(id) => format!("breakpoint #{id}"),
            StopReason::Exception { code, .. } => {
                format!("{} (0x{code:08x})", exception_name(*code))
            }
            StopReason::DllLoad(path) => format!("loaded {path}"),
            StopReason::DllUnload(name) => format!("unloaded {name}"),
            StopReason::ThreadCreate(tid) => format!("thread {tid} created"),
            StopReason::ThreadExit(tid) => format!("thread {tid} exited"),
            StopReason::DebugString(text) => format!("debug string: {text}"),
            StopReason::UserPause => String::from("paused"),
            StopReason::SingleStep | StopReason::ProcessExit(_) => String::new(),
        };
        let address = self.registers().ok().map(|r| r.rip);
        if let Some(to) = address {
            if let Some(from) = self.unpack_last_pc {
                let rows = self.memory_map();
                self.unpack
                    .record_control_transfer(from, to, &rows, &self.modules);
            }
            self.unpack_last_pc = Some(to);
        }
        self.events.record(
            self.pid,
            self.active_tid,
            DiagnosticKind::Paused,
            address,
            None,
            detail,
        );
    }

    fn handle_debug_event(&mut self, ev: &DEBUG_EVENT) -> Result<Option<StopReason>> {
        let pid = ev.dwProcessId;
        let tid = ev.dwThreadId;
        if pid != self.pid {
            if self.followed.iter().any(|f| f.pid == pid) {
                return self.handle_followed_process_event(ev);
            }
            let _ = ffi::continue_debug_event(pid, tid, DBG_CONTINUE);
            return Ok(None);
        }
        if self.active_tid != 0 && self.active_tid != tid {
            self.history.clear();
        }
        self.active_tid = tid;

        match ev.dwDebugEventCode {
            CREATE_PROCESS_DEBUG_EVENT => {
                ffi::continue_debug_event(pid, tid, DBG_CONTINUE)?;
                Ok(None)
            }
            CREATE_THREAD_DEBUG_EVENT => {
                let _ = self.breakpoints.apply_hardware_to_thread(tid);
                self.events.record(
                    self.pid,
                    tid,
                    DiagnosticKind::ThreadCreated,
                    None,
                    None,
                    format!("thread {tid} created"),
                );
                if self.break_on_thread_create {
                    self.pending_continue = Some((pid, tid, DBG_CONTINUE));
                    return Ok(Some(StopReason::ThreadCreate(tid)));
                }
                ffi::continue_debug_event(pid, tid, DBG_CONTINUE)?;
                Ok(None)
            }
            EXIT_THREAD_DEBUG_EVENT => {
                self.events.record(
                    self.pid,
                    tid,
                    DiagnosticKind::ThreadExited,
                    None,
                    None,
                    format!("thread {tid} exited"),
                );
                if self.break_on_thread_exit {
                    self.pending_continue = Some((pid, tid, DBG_CONTINUE));
                    return Ok(Some(StopReason::ThreadExit(tid)));
                }
                if self.active_tid == tid {
                    self.active_tid = 0;
                }
                ffi::continue_debug_event(pid, tid, DBG_CONTINUE)?;
                Ok(None)
            }
            UNLOAD_DLL_DEBUG_EVENT => {
                let base = unsafe { ev.u.UnloadDll.lpBaseOfDll } as u64;
                let name = self
                    .find_module_for_addr(base)
                    .map(|m| m.name.clone())
                    .unwrap_or_else(|| format!("0x{base:x}"));
                self.events.record(
                    self.pid,
                    tid,
                    DiagnosticKind::ModuleUnloaded,
                    Some(base),
                    Some(name.clone()),
                    String::new(),
                );
                if self.break_on_dll_unload {
                    self.pending_continue = Some((pid, tid, DBG_CONTINUE));
                    return Ok(Some(StopReason::DllUnload(name)));
                }
                ffi::continue_debug_event(pid, tid, DBG_CONTINUE)?;
                Ok(None)
            }
            LOAD_DLL_DEBUG_EVENT => {
                let info = unsafe { ev.u.LoadDll };
                let path = ffi::path_from_file_handle(info.hFile).unwrap_or_default();
                ffi::close_handle(info.hFile);
                let base = info.lpBaseOfDll as u64;
                let name = Path::new(&path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| format!("0x{base:x}"));
                self.events.record(
                    self.pid,
                    tid,
                    DiagnosticKind::ModuleLoaded,
                    Some(base),
                    Some(name),
                    path.clone(),
                );
                self.refresh_modules();
                let pending: Vec<(String, Address)> = self
                    .modules
                    .iter()
                    .filter(|module| !self.tls_tables.contains_key(&module.path))
                    .map(|module| (module.path.clone(), module.base))
                    .collect();
                for (path, base) in pending {
                    self.cache_module_tables(&path, base);
                }
                if self.initial_break_seen {
                    self.install_api_guards();
                }
                if self.break_on_tls_callbacks {
                    let _ = self.install_tls_breakpoints();
                }
                if self.break_on_dll_load {
                    self.pending_continue = Some((pid, tid, DBG_CONTINUE));
                    return Ok(Some(StopReason::DllLoad(path)));
                }
                ffi::continue_debug_event(pid, tid, DBG_CONTINUE)?;
                Ok(None)
            }
            OUTPUT_DEBUG_STRING_EVENT => {
                let info = unsafe { ev.u.DebugString };
                let len = info.nDebugStringLength as usize;
                let mut buf = vec![0u8; len.min(512)];
                let mut text = String::new();
                if ffi::read_memory(self.process, info.lpDebugStringData as u64, &mut buf).is_ok() {
                    text = String::from_utf8_lossy(&buf).trim_end_matches('\0').to_string();
                    self.debug_strings.push(text.clone());
                    self.events.record(
                        self.pid,
                        tid,
                        DiagnosticKind::DebugString,
                        None,
                        None,
                        text.clone(),
                    );
                }
                if self.break_on_debug_strings {
                    self.pending_continue = Some((pid, tid, DBG_CONTINUE));
                    return Ok(Some(StopReason::DebugString(text)));
                }
                ffi::continue_debug_event(pid, tid, DBG_CONTINUE)?;
                Ok(None)
            }
            EXIT_PROCESS_DEBUG_EVENT => {
                let code = unsafe { ev.u.ExitProcess.dwExitCode };
                self.events.record(
                    self.pid,
                    tid,
                    DiagnosticKind::ProcessExited,
                    None,
                    None,
                    format!("exit code 0x{code:08x} ({code})"),
                );
                self.exited = Some(code);
                ffi::continue_debug_event(pid, tid, DBG_CONTINUE)?;
                Ok(Some(StopReason::ProcessExit(code)))
            }
            EXCEPTION_DEBUG_EVENT => {
                let ex = unsafe { ev.u.Exception };
                let code = ex.ExceptionRecord.ExceptionCode as u32;
                let addr = ex.ExceptionRecord.ExceptionAddress as u64;
                let first_chance = ex.dwFirstChance != 0;

                if code == STATUS_PRIVILEGED_INSTRUCTION {
                    if let Some(guard) = self
                        .api_guards
                        .iter()
                        .find(|g| g.address == addr)
                        .copied()
                    {
                        return self.handle_api_guard(pid, tid, guard);
                    }
                }
                if is_breakpoint_code(code) {
                    if let Some(pos) = self
                        .guard_pending_contexts
                        .iter()
                        .position(|(t, ret_addr, _, _)| *t == tid && *ret_addr == addr)
                    {
                        let (_, ret_addr, p_ctx, orig_byte) =
                            self.guard_pending_contexts.remove(pos);
                        let _ = ffi::write_memory_forced(self.process, ret_addr, &[orig_byte]);
                        self.scrub_debug_registers_in_context(p_ctx);
                        if let Ok(mut regs) = ffi::get_thread_registers(tid) {
                            regs.rip = ret_addr;
                            let _ = ffi::set_thread_registers(tid, &regs);
                        }
                        ffi::continue_debug_event(pid, tid, DBG_CONTINUE)?;
                        return Ok(None);
                    }
                    if self.complete_api_call_return(pid, tid, addr)? {
                        return Ok(None);
                    }
                    if let Some(guard) = self
                        .api_guards
                        .iter()
                        .find(|g| g.address == addr)
                        .copied()
                    {
                        return self.handle_api_guard(pid, tid, guard);
                    }
                    if self.breakpoints.take_temp_software(self.process, addr)? {
                        let mut regs = ffi::get_thread_registers(tid)?;
                        regs.rip = addr;
                        ffi::set_thread_registers(tid, &regs)?;
                        if self.hw_rearm_on_entry {
                            self.hw_rearm_on_entry = false;
                            self.entered_main = true;
                            let _ = self.breakpoints.apply_hardware_to_thread(tid);
                            if let Some(bp) = self.breakpoints.find_by_address_mut(addr) {
                                if matches!(bp.kind, BreakpointKind::Hardware { .. }) {
                                    bp.hit_count += 1;
                                    let bp_id = bp.id;
                                    let hit_count = bp.hit_count;
                                    self.events.record(
                                        self.pid,
                                        tid,
                                        DiagnosticKind::Breakpoint,
                                        Some(addr),
                                        None,
                                        format!("breakpoint #{bp_id} (hardware) hit #{hit_count}"),
                                    );
                                    self.pending_continue = Some((pid, tid, DBG_CONTINUE));
                                    return Ok(Some(StopReason::Breakpoint(bp_id)));
                                }
                            }
                            ffi::continue_debug_event(pid, tid, DBG_CONTINUE)?;
                            return Ok(None);
                        }
                        self.events.record(
                            self.pid,
                            tid,
                            DiagnosticKind::Breakpoint,
                            Some(addr),
                            None,
                            "temporary breakpoint",
                        );
                        self.pending_continue = Some((pid, tid, DBG_CONTINUE));
                        return Ok(Some(StopReason::SingleStep));
                    }
                    if let Some(bp) = self.breakpoints.find_by_address_mut(addr) {
                        let kind_label = breakpoint_kind_label(&bp.kind);
                        let is_hw = matches!(bp.kind, BreakpointKind::Hardware { .. });
                        let skip_count = bp.skip_count;
                        bp.hit_count += 1;
                        let bp_id = bp.id;
                        let hit_count = bp.hit_count;
                        let condition = bp.condition.clone();
                        let original_byte = bp.original_byte;
                        let api_name = self
                            .api_hooks
                            .iter()
                            .find(|hook| hook.address == addr)
                            .map(|hook| hook.name.clone());
                        if let Some(name) = &api_name {
                            if let Ok(mut regs) = ffi::get_thread_registers(tid) {
                                regs.rip = addr;
                                self.record_api_call_entry(tid, name, addr, &regs);
                            }
                        }
                        let mut cond_met = hit_count > skip_count as u64 && api_name.is_none();
                        if let Some(orig) = original_byte {
                            ffi::write_memory_forced(self.process, addr, &[orig])?;
                            let mut regs = ffi::get_thread_registers(tid)?;
                            regs.rip = addr;
                            if cond_met {
                                if let Some(ref cond) = condition {
                                    let mem = ProcessMemory::new(self.process);
                                    if matches!(
                                        eval_condition(cond, &regs, Some(&mem), hit_count),
                                        Ok(false)
                                    ) {
                                        cond_met = false;
                                    }
                                }
                            }
                            if !cond_met {
                                regs.rflags |= 0x100;
                            }
                            ffi::set_thread_registers(tid, &regs)?;
                            self.set_rearm(tid, addr);
                            if !cond_met {
                                self.stop_on_rearm = false;
                                ffi::continue_debug_event(pid, tid, DBG_CONTINUE)?;
                                return Ok(None);
                            }
                        } else if !cond_met {
                            if is_hw {
                                if let Ok(mut regs) = ffi::get_thread_registers(tid) {
                                    regs.rflags |= 0x10000;
                                    let _ = ffi::set_thread_registers(tid, &regs);
                                }
                            }
                            ffi::continue_debug_event(pid, tid, DBG_CONTINUE)?;
                            return Ok(None);
                        } else if let Some(ref cond) = condition {
                            if let Ok(regs) = ffi::get_thread_registers(tid) {
                                let mem = ProcessMemory::new(self.process);
                                if matches!(
                                    eval_condition(cond, &regs, Some(&mem), hit_count),
                                    Ok(false)
                                ) {
                                    if is_hw {
                                        if let Ok(mut regs) = ffi::get_thread_registers(tid) {
                                            regs.rflags |= 0x10000;
                                            let _ = ffi::set_thread_registers(tid, &regs);
                                        }
                                    }
                                    ffi::continue_debug_event(pid, tid, DBG_CONTINUE)?;
                                    return Ok(None);
                                }
                            }
                        }
                        self.events.record(
                            self.pid,
                            tid,
                            DiagnosticKind::Breakpoint,
                            Some(addr),
                            None,
                            format!("breakpoint #{bp_id} ({kind_label}) hit #{hit_count}"),
                        );
                        self.record_tls_hit(tid, addr);
                        self.pending_continue = Some((pid, tid, DBG_CONTINUE));
                        return Ok(Some(StopReason::Breakpoint(bp_id)));
                    }
                    if self.in_main_module(addr) {
                        ffi::continue_debug_event(pid, tid, DBG_EXCEPTION_NOT_HANDLED)?;
                        return Ok(None);
                    }
                    // A WOW64 target raises a second loader breakpoint in the
                    // 32-bit ntdll after the initial 64-bit one. Continue past
                    // it until user code is reached.
                    if self.initial_break_seen
                        && code == STATUS_WX86_BREAKPOINT
                        && !self.entered_main
                        && self.target_is_x86()
                    {
                        ffi::continue_debug_event(pid, tid, DBG_CONTINUE)?;
                        return Ok(None);
                    }
                    self.events.record(
                        self.pid,
                        tid,
                        DiagnosticKind::SystemBreakpoint,
                        Some(addr),
                        None,
                        "system breakpoint",
                    );
                    self.pending_continue = Some((pid, tid, DBG_CONTINUE));
                    self.initial_break_seen = true;
                    return Ok(Some(StopReason::InitialBreak));
                }

                if is_single_step_code(code) || code == STATUS_GUARD_PAGE_VIOLATION as u32 {
                    let from_step = std::mem::take(&mut self.stepping);
                    if let Some((bp_addr, size, guard_prot)) = self.take_rearm_mem(tid) {
                        let _ = ffi::protect_memory(self.process, bp_addr, size as usize, guard_prot);
                        if let Ok(mut regs) = ffi::get_thread_registers(tid) {
                            regs.rflags &= !0x100;
                            let _ = ffi::set_thread_registers(tid, &regs);
                        }
                        if !from_step {
                            ffi::continue_debug_event(pid, tid, DBG_CONTINUE)?;
                            return Ok(None);
                        }
                    }
                    if code == STATUS_GUARD_PAGE_VIOLATION as u32 {
                        let access_addr = if ex.ExceptionRecord.NumberParameters >= 2 {
                            ex.ExceptionRecord.ExceptionInformation[1] as u64
                        } else {
                            addr
                        };
                        let found = self
                            .breakpoints
                            .find_memory_bp_for_page(access_addr)
                            .or_else(|| self.breakpoints.find_memory_bp_for_page(addr));
                        if let Some((bp_id, bp_addr, size, old_prot, exact_hit)) = found {
                            let guard_prot = (old_prot & !0x100u32) | 0x100u32;
                            self.set_rearm_mem(tid, bp_addr, size, guard_prot);
                            if exact_hit {
                                if let Some((hit_count, skip_count, condition)) =
                                    self.breakpoints.record_hit(bp_id)
                                {
                                    let mut cond_met = hit_count > skip_count as u64;
                                    if cond_met {
                                        if let Some(ref cond) = condition {
                                            if let Ok(regs) = ffi::get_thread_registers(tid) {
                                                let mem = ProcessMemory::new(self.process);
                                                if matches!(
                                                    eval_condition(cond, &regs, Some(&mem), hit_count),
                                                    Ok(false)
                                                ) {
                                                    cond_met = false;
                                                }
                                            }
                                        }
                                    }
                                    if cond_met {
                                        self.events.record(
                                            self.pid,
                                            tid,
                                            DiagnosticKind::Breakpoint,
                                            Some(addr),
                                            None,
                                            format!("breakpoint #{bp_id} (memory) hit #{hit_count}"),
                                        );
                                        self.pending_continue = Some((pid, tid, DBG_CONTINUE));
                                        return Ok(Some(StopReason::Breakpoint(bp_id)));
                                    }
                                }
                            }
                            let _ = self.set_trap_flag(tid);
                            ffi::continue_debug_event(pid, tid, DBG_CONTINUE)?;
                            return Ok(None);
                        }
                    }
                    if let Some((bp_addr, trap_byte)) = self.take_rearm(tid) {
                        ffi::write_memory_forced(self.process, bp_addr, &[trap_byte])?;
                        if let Ok(mut regs) = ffi::get_thread_registers(tid) {
                            regs.rflags &= !0x100;
                            let _ = ffi::set_thread_registers(tid, &regs);
                        }
                        if !self.stop_on_rearm {
                            ffi::continue_debug_event(pid, tid, DBG_CONTINUE)?;
                            return Ok(None);
                        }
                    } else if let Some(bp) = self.breakpoints.find_by_address_mut(addr) {
                        if !matches!(bp.kind, BreakpointKind::Software) {
                            let kind_label = breakpoint_kind_label(&bp.kind);
                            let skip_count = bp.skip_count;
                            bp.hit_count += 1;
                            let bp_id = bp.id;
                            let hit_count = bp.hit_count;
                            let condition = bp.condition.clone();
                            let is_hw = matches!(bp.kind, BreakpointKind::Hardware { .. });
                            let mut cond_met = hit_count > skip_count as u64;
                            if cond_met {
                                if let Some(ref cond) = condition {
                                    if let Ok(regs) = ffi::get_thread_registers(tid) {
                                        let mem = ProcessMemory::new(self.process);
                                        if matches!(
                                            eval_condition(cond, &regs, Some(&mem), hit_count),
                                            Ok(false)
                                        ) {
                                            cond_met = false;
                                        }
                                    }
                                }
                            }
                            if !cond_met {
                                if is_hw {
                                    if let Ok(mut regs) = ffi::get_thread_registers(tid) {
                                        regs.rflags |= 0x10000;
                                        let _ = ffi::set_thread_registers(tid, &regs);
                                    }
                                }
                                ffi::continue_debug_event(pid, tid, DBG_CONTINUE)?;
                                return Ok(None);
                            }
                            self.events.record(
                                self.pid,
                                tid,
                                DiagnosticKind::Breakpoint,
                                Some(addr),
                                None,
                                format!("breakpoint #{bp_id} ({kind_label}) hit #{hit_count}"),
                            );
                            self.pending_continue = Some((pid, tid, DBG_CONTINUE));
                            return Ok(Some(StopReason::Breakpoint(bp_id)));
                        }
                    }
                    if from_step && is_single_step_code(code) {
                        self.events.record(
                            self.pid,
                            tid,
                            DiagnosticKind::Step,
                            Some(addr),
                            None,
                            String::new(),
                        );
                        self.pending_continue = Some((pid, tid, DBG_CONTINUE));
                        return Ok(Some(StopReason::SingleStep));
                    }
                    ffi::continue_debug_event(pid, tid, DBG_EXCEPTION_NOT_HANDLED)?;
                    return Ok(None);
                }

                let chance = if first_chance { "first" } else { "second" };
                self.events.record(
                    self.pid,
                    tid,
                    DiagnosticKind::Exception,
                    Some(addr),
                    None,
                    format!(
                        "{} (0x{code:08x}, {chance} chance)",
                        exception_name(code)
                    ),
                );
                let ignored = self
                    .exception_ignore_ranges
                    .iter()
                    .any(|(lo, hi)| code >= *lo && code <= *hi);
                if ignored || (first_chance && self.ignore_first_chance) {
                    ffi::continue_debug_event(pid, tid, DBG_EXCEPTION_NOT_HANDLED)?;
                    return Ok(None);
                }
                let should_break = if first_chance {
                    self.break_on_exception
                } else {
                    self.break_on_second_chance
                };
                if should_break {
                    let status = if self.exception_handled_by_debugger {
                        DBG_CONTINUE
                    } else {
                        DBG_EXCEPTION_NOT_HANDLED
                    };
                    self.pending_continue = Some((pid, tid, status));
                    return Ok(Some(StopReason::Exception { code, first_chance }));
                }
                ffi::continue_debug_event(pid, tid, DBG_EXCEPTION_NOT_HANDLED)?;
                Ok(None)
            }
            _ => {
                ffi::continue_debug_event(pid, tid, DBG_CONTINUE)?;
                Ok(None)
            }
        }
    }

    pub fn anti_debug_guards_enabled(&self) -> bool {
        self.anti_debug_guards_enabled
    }

    pub fn set_anti_debug_guards(&mut self, enabled: bool) -> Result<()> {
        if enabled == self.anti_debug_guards_enabled {
            return Ok(());
        }
        self.anti_debug_guards_enabled = enabled;
        if enabled {
            self.install_api_guards();
        } else {
            self.remove_api_guards();
            self.restore_peb_state();
        }
        self.events.record(
            self.pid,
            self.active_tid,
            DiagnosticKind::UserAction,
            None,
            None,
            format!(
                "anti-anti-debug guards {}",
                if enabled { "enabled" } else { "disabled" }
            ),
        );
        Ok(())
    }

    fn remove_api_guards(&mut self) {
        let guards: Vec<ApiGuard> = self.api_guards.drain(..).collect();
        for guard in guards {
            self.clear_rearm_at(guard.address);
            let user_bp = self.breakpoints.list().iter().any(|bp| {
                bp.enabled
                    && bp.address == guard.address
                    && matches!(bp.kind, BreakpointKind::Software)
            });
            if !user_bp {
                let _ = ffi::write_memory_forced(self.process, guard.address, &[guard.original_byte]);
            }
        }
        for (_, ret_addr, _, orig_byte) in self.guard_pending_contexts.drain(..) {
            let _ = ffi::write_memory_forced(self.process, ret_addr, &[orig_byte]);
        }
        self.protected_handles.clear();
    }

    fn restore_peb_state(&self) {
        if let Ok(peb) = ffi::query_peb(self.process) {
            let _ = ffi::write_memory_forced(self.process, peb + 0x02, &[1]);
            let _ = ffi::write_memory_forced(self.process, peb + 0xBC, &0x70u32.to_le_bytes());
            let mut heap_raw = [0u8; 8];
            if ffi::read_memory(self.process, peb + 0x30, &mut heap_raw).is_ok() {
                let heap = u64::from_le_bytes(heap_raw);
                if heap != 0 {
                    let _ = ffi::write_memory_forced(self.process, heap + 0x70, &0x62u32.to_le_bytes());
                    let _ = ffi::write_memory_forced(
                        self.process,
                        heap + 0x74,
                        &0x4000_0060u32.to_le_bytes(),
                    );
                }
            }
        }
        if let Some(peb32) = ffi::query_wow64_peb(self.process) {
            let _ = ffi::write_memory_forced(self.process, peb32 + 0x02, &[1]);
            let _ = ffi::write_memory_forced(self.process, peb32 + 0x68, &0x70u32.to_le_bytes());
            let mut heap_raw = [0u8; 4];
            if ffi::read_memory(self.process, peb32 + 0x18, &mut heap_raw).is_ok() {
                let heap = u32::from_le_bytes(heap_raw) as u64;
                if heap != 0 {
                    let _ = ffi::write_memory_forced(self.process, heap + 0x40, &0x62u32.to_le_bytes());
                    let _ = ffi::write_memory_forced(
                        self.process,
                        heap + 0x44,
                        &0x4000_0060u32.to_le_bytes(),
                    );
                }
            }
        }
    }

    fn install_api_guards(&mut self) {
        if !self.anti_debug_guards_enabled {
            return;
        }
        for &(dll, export, kind) in API_GUARD_SPECS {
            let Some(address) = resolve_module_export(&self.modules, dll, export) else {
                continue;
            };
            if self.api_guards.iter().any(|g| g.address == address) {
                continue;
            }
            let mut original = [0u8; 1];
            if ffi::read_memory(self.process, address, &mut original).is_err() {
                continue;
            }
            if original[0] == 0xCC || original[0] == GUARD_TRAP_BYTE {
                continue;
            }
            if ffi::write_memory_forced(self.process, address, &[GUARD_TRAP_BYTE]).is_ok() {
                self.api_guards.push(ApiGuard {
                    address,
                    original_byte: original[0],
                    kind,
                });
            }
        }
        self.apply_peb_cleanup();
    }

    fn apply_peb_cleanup(&self) {
        if let Ok(peb) = ffi::query_peb(self.process) {
            let _ = ffi::write_memory_forced(self.process, peb + 0x02, &[0]);
            let _ = ffi::write_memory_forced(self.process, peb + 0xBC, &[0, 0, 0, 0]);
            let mut heap_raw = [0u8; 8];
            if ffi::read_memory(self.process, peb + 0x30, &mut heap_raw).is_ok() {
                let heap = u64::from_le_bytes(heap_raw);
                if heap != 0 {
                    let _ = ffi::write_memory_forced(self.process, heap + 0x70, &2u32.to_le_bytes());
                    let _ = ffi::write_memory_forced(self.process, heap + 0x74, &0u32.to_le_bytes());
                }
            }
        }
        if let Some(peb32) = ffi::query_wow64_peb(self.process) {
            let _ = ffi::write_memory_forced(self.process, peb32 + 0x02, &[0]);
            let _ = ffi::write_memory_forced(self.process, peb32 + 0x68, &[0, 0, 0, 0]);
            let mut heap_raw = [0u8; 4];
            if ffi::read_memory(self.process, peb32 + 0x18, &mut heap_raw).is_ok() {
                let heap = u32::from_le_bytes(heap_raw) as u64;
                if heap != 0 {
                    let _ = ffi::write_memory_forced(self.process, heap + 0x40, &2u32.to_le_bytes());
                    let _ = ffi::write_memory_forced(self.process, heap + 0x44, &0u32.to_le_bytes());
                }
            }
        }
    }

    fn in_main_module(&self, address: Address) -> bool {
        self.main_module()
            .map(|m| address >= m.base && address < m.base.saturating_add(m.size))
            .unwrap_or(false)
    }

    fn set_rearm(&mut self, tid: u32, address: Address) {
        self.set_rearm_byte(tid, address, 0xCC);
    }

    fn set_rearm_byte(&mut self, tid: u32, address: Address, trap_byte: u8) {
        self.rearm_sw_bp.retain(|(t, _, _)| *t != tid);
        self.rearm_sw_bp.push((tid, address, trap_byte));
    }

    fn take_rearm(&mut self, tid: u32) -> Option<(Address, u8)> {
        let index = self.rearm_sw_bp.iter().position(|(t, _, _)| *t == tid)?;
        let (_, addr, trap_byte) = self.rearm_sw_bp.remove(index);
        Some((addr, trap_byte))
    }

    fn set_rearm_mem(&mut self, tid: u32, address: Address, size: u64, guard_prot: u32) {
        self.rearm_mem_bp.retain(|(t, _, _, _)| *t != tid);
        self.rearm_mem_bp.push((tid, address, size, guard_prot));
    }

    fn take_rearm_mem(&mut self, tid: u32) -> Option<(Address, u64, u32)> {
        let index = self.rearm_mem_bp.iter().position(|(t, _, _, _)| *t == tid)?;
        let (_, addr, size, prot) = self.rearm_mem_bp.remove(index);
        Some((addr, size, prot))
    }

    fn has_rearm_at(&self, address: Address) -> bool {
        self.rearm_sw_bp.iter().any(|(_, a, _)| *a == address)
    }

    fn clear_rearm_at(&mut self, address: Address) {
        self.rearm_sw_bp.retain(|(_, a, _)| *a != address);
    }

    fn spoofed_object_type_list(&self, target_base: u64) -> Option<Vec<u8>> {
        let mut buffer = ffi::query_object_type_list().ok()?;
        let local_base = buffer.as_ptr() as u64;
        let delta = target_base.wrapping_sub(local_base);
        spoof_object_type_entries(&mut buffer, local_base, delta);
        Some(buffer)
    }

    fn build_guard_response(
        &mut self,
        regs: &RegisterState,
        guard: ApiGuard,
    ) -> Option<(u64, Option<u32>)> {
        match guard.kind {
            ApiGuardKind::HideThread => {
                if regs.rdx != THREAD_HIDE_FROM_DEBUGGER {
                    return None;
                }
                if regs.r9 != 0 {
                    return Some((STATUS_INFO_LENGTH_MISMATCH, None));
                }
                let valid_handle = regs.rcx == CURRENT_THREAD_PSEUDO_HANDLE
                    || (regs.rcx != 0
                        && regs.rcx < 0x1_0000_0000
                        && regs.rcx % 4 == 0);
                if !valid_handle {
                    return Some((STATUS_INVALID_HANDLE, None));
                }
                Some((0, None))
            }
            ApiGuardKind::QueryProcessInfo => match regs.rdx {
                PROCESS_BASIC_INFORMATION => {
                    let mut pbi = ffi::query_process_basic_information(self.process)
                        .unwrap_or([0u8; ffi::PROCESS_BASIC_INFORMATION_SIZE]);
                    if let Some(parent) = ffi::find_process_id_by_name("explorer.exe") {
                        ffi::spoof_parent_process_id(&mut pbi, parent);
                    }
                    write_guard_output(self.process, regs.r8, &pbi);
                    Some((0, Some(ffi::PROCESS_BASIC_INFORMATION_SIZE as u32)))
                }
                PROCESS_DEBUG_PORT => {
                    write_guard_output(self.process, regs.r8, &[0u8; 8]);
                    Some((0, Some(8)))
                }
                PROCESS_DEBUG_OBJECT_HANDLE => {
                    write_guard_output(self.process, regs.r8, &[0u8; 8]);
                    Some((STATUS_PORT_NOT_SET, Some(8)))
                }
                PROCESS_DEBUG_FLAGS => {
                    write_guard_output(self.process, regs.r8, &1u32.to_le_bytes());
                    Some((0, Some(4)))
                }
                _ => None,
            },
            ApiGuardKind::QueryThreadInfo => {
                if regs.rdx != THREAD_HIDE_FROM_DEBUGGER {
                    return None;
                }
                if regs.r8 % 4 != 0 {
                    return Some((STATUS_DATATYPE_MISALIGNMENT, None));
                }
                if regs.r9 != 1 {
                    return Some((STATUS_INFO_LENGTH_MISMATCH, None));
                }
                write_guard_output(self.process, regs.r8, &[1]);
                Some((0, Some(1)))
            }
            ApiGuardKind::WudfDebugger => Some((0, None)),
            ApiGuardKind::YieldExecution => Some((STATUS_NO_YIELD_PERFORMED, None)),
            ApiGuardKind::NtClose => {
                let handle = regs.rcx;
                if self.protected_handles.contains(&handle) {
                    return Some((STATUS_HANDLE_NOT_CLOSABLE, None));
                }
                if handle == 0 || handle & 3 != 0 {
                    return Some((STATUS_INVALID_HANDLE, None));
                }
                None
            }
            ApiGuardKind::SetHandleProtection => {
                if regs.rdx == OBJECT_HANDLE_FLAG_INFORMATION && regs.r9 >= 2 && regs.r8 != 0 {
                    let mut flags = [0u8; 2];
                    if ffi::read_memory(self.process, regs.r8, &mut flags).is_ok()
                        && flags[1] != 0
                        && !self.protected_handles.contains(&regs.rcx)
                    {
                        self.protected_handles.push(regs.rcx);
                    }
                }
                None
            }
            ApiGuardKind::QueryObject => {
                if regs.rdx != OBJECT_ALL_TYPES_INFORMATION {
                    return None;
                }
                let needed = ffi::query_object_type_list().ok()?.len() as u32;
                if regs.r9 < needed as u64 || regs.r8 == 0 {
                    return Some((STATUS_INFO_LENGTH_MISMATCH, Some(needed)));
                }
                let list = self.spoofed_object_type_list(regs.r8)?;
                write_guard_output(self.process, regs.r8, &list);
                Some((0, Some(needed)))
            }
            ApiGuardKind::QuerySystemInfo => {
                if regs.rcx == 0x23 && regs.rdx != 0 && regs.r8 >= 2 {
                    // SystemKernelDebuggerInformation: [KernelDebuggerEnabled=0, KernelDebuggerNotPresent=1]
                    write_guard_output(self.process, regs.rdx, &[0u8, 1u8]);
                    if regs.r9 != 0 {
                        let _ = ffi::write_memory_forced(self.process, regs.r9, &2u32.to_le_bytes());
                    }
                    return Some((0, None));
                }
                None
            }
            ApiGuardKind::GetContextThread => {
                let p_ctx = regs.rdx;
                if p_ctx != 0 {
                    let mut ret_raw = [0u8; 8];
                    if ffi::read_memory(self.process, regs.rsp, &mut ret_raw).is_ok() {
                        let ret_addr = u64::from_le_bytes(ret_raw);
                        let mut orig = [0u8; 1];
                        if ret_addr != 0
                            && ffi::read_memory(self.process, ret_addr, &mut orig).is_ok()
                            && orig[0] != 0xCC
                            && ffi::write_memory_forced(self.process, ret_addr, &[0xCC]).is_ok()
                        {
                            self.guard_pending_contexts.push((
                                self.active_tid,
                                ret_addr,
                                p_ctx,
                                orig[0],
                            ));
                        }
                    }
                }
                None
            }
            ApiGuardKind::TickCount => {
                self.virtual_tick_counter = self.virtual_tick_counter.wrapping_add(1);
                Some((self.virtual_tick_counter, None))
            }
            ApiGuardKind::QueryPerfCounter => {
                self.virtual_tick_counter = self.virtual_tick_counter.wrapping_add(1);
                let out_ptr = if self.target_is_x86() {
                    let mut raw = [0u8; 4];
                    ffi::read_memory(self.process, regs.rsp + 4, &mut raw)
                        .ok()
                        .map(|_| u32::from_le_bytes(raw) as u64)
                        .unwrap_or(0)
                } else {
                    regs.rcx
                };
                if out_ptr != 0 {
                    write_guard_output(
                        self.process,
                        out_ptr,
                        &self.virtual_tick_counter.to_le_bytes(),
                    );
                }
                Some((1, None))
            }
            ApiGuardKind::NtQueryPerfCounter => {
                self.virtual_tick_counter = self.virtual_tick_counter.wrapping_add(1);
                if regs.rcx != 0 {
                    write_guard_output(
                        self.process,
                        regs.rcx,
                        &self.virtual_tick_counter.to_le_bytes(),
                    );
                }
                if regs.rdx != 0 {
                    write_guard_output(self.process, regs.rdx, &10_000_000u64.to_le_bytes());
                }
                Some((0, None))
            }
        }
    }

    fn scrub_debug_registers_in_context(&self, p_ctx: Address) {
        if self.target_is_x86() {
            let mut flags = [0u8; 4];
            if ffi::read_memory(self.process, p_ctx, &mut flags).is_ok()
                && (u32::from_le_bytes(flags) & 0x10) != 0
            {
                let _ = ffi::write_memory_forced(self.process, p_ctx + 0x04, &[0u8; 24]);
            }
        } else {
            let mut flags = [0u8; 4];
            if ffi::read_memory(self.process, p_ctx + 0x30, &mut flags).is_ok()
                && (u32::from_le_bytes(flags) & 0x10) != 0
            {
                let _ = ffi::write_memory_forced(self.process, p_ctx + 0x48, &[0u8; 48]);
            }
        }
    }

    fn handle_api_guard(
        &mut self,
        pid: u32,
        tid: u32,
        guard: ApiGuard,
    ) -> Result<Option<StopReason>> {
        let mut regs = ffi::get_thread_registers(tid)?;
        regs.rip = guard.address;
        let hook_name = self
            .api_hooks
            .iter()
            .find(|hook| hook.address == guard.address)
            .map(|hook| hook.name.clone());
        let response = self.build_guard_response(&regs, guard);
        if let Some(name) = hook_name {
            self.record_api_guard_call(tid, &name, guard.address, &regs, response.map(|(s, _)| s));
        }
        ffi::write_memory_forced(self.process, guard.address, &[guard.original_byte])?;
        if let Some((status, out_len)) = response {
            if let Some(len) = out_len {
                write_guard_return_length(self.process, regs.rsp, len);
            }
            let mut ret = [0u8; 8];
            ffi::read_memory(self.process, regs.rsp, &mut ret)?;
            regs.rip = u64::from_le_bytes(ret);
            regs.rsp = regs.rsp.wrapping_add(8);
            regs.rax = status;
            self.events.record(
                self.pid,
                tid,
                DiagnosticKind::UserAction,
                Some(guard.address),
                None,
                String::from("anti-debug API guard hit"),
            );
        } else {
            regs.rip = guard.address;
        }
        regs.rflags |= 0x100;
        ffi::set_thread_registers(tid, &regs)?;
        self.set_rearm_byte(tid, guard.address, GUARD_TRAP_BYTE);
        self.stop_on_rearm = false;
        ffi::continue_debug_event(pid, tid, DBG_CONTINUE)?;
        Ok(None)
    }

    fn record_current_step(&mut self, before: Option<&MemoryWindow>, before_tid: u32) {
        let Ok(regs) = self.registers() else {
            return;
        };
        self.coverage.record_hit(regs.rip);
        let text = {
            let mem = self.memory();
            disassemble_from(&mem, self.arch(), regs.rip, 16, 1)
                .ok()
                .and_then(|v| v.into_iter().next())
                .map(|i| i.text)
                .unwrap_or_else(|| "???".into())
        };
        if self.trace.enabled {
            self.trace
                .record(self.active_tid, regs.rip, text.clone(), regs.clone());
        }
        let changes: Vec<MemoryChange> = match before {
            Some(window) if before_tid == self.active_tid && regs.rsp != 0 => {
                let after = self.read_history_window(window.base, window.bytes.len());
                diff_windows(&window.bytes, &after, window.base)
            }
            _ => Vec::new(),
        };
        self.history
            .record(self.active_tid, regs.rip, text, regs, changes);
    }

    fn main_module(&self) -> Option<&ModuleInfo> {
        let exe_name = self
            .exe_path
            .as_deref()
            .and_then(|p| Path::new(p).file_name())
            .and_then(|n| n.to_str());
        if let Some(name) = exe_name {
            if let Some(module) = self.modules.iter().find(|m| m.name.eq_ignore_ascii_case(name)) {
                return Some(module);
            }
        }
        self.modules.first()
    }

    fn pointer_size(&self) -> usize {
        if self.target_is_x86() {
            4
        } else {
            8
        }
    }

    fn stack_return_in_range(&self, base: Address, end: Address) -> Option<Address> {
        let regs = self.registers().ok()?;
        let mem = self.memory();
        let bytes = mem.read_exact(regs.rsp, 512).ok()?;
        bytes.chunks_exact(self.pointer_size()).find_map(|chunk| {
            let mut raw = [0u8; 8];
            raw[..chunk.len()].copy_from_slice(chunk);
            let cand = u64::from_le_bytes(raw);
            (cand >= base.saturating_add(0x1000) && cand < end).then_some(cand)
        })
    }

    fn find_module_for_addr(&self, addr: Address) -> Option<&ModuleInfo> {
        self.modules
            .iter()
            .find(|m| addr >= m.base && addr < m.base.saturating_add(m.size))
    }

    pub fn format_symbol(&self, addr: Address) -> String {
        match self.find_module_for_addr(addr) {
            Some(m) => format!("{}+0x{:x}", m.name, addr - m.base),
            None => format!("0x{addr:x}"),
        }
    }
}

impl Drop for DebugSession {
    fn drop(&mut self) {
        ffi::close_handle(self.process);
    }
}

fn build_module_sections(pe: &PeImage, base: Address) -> Vec<MemorySection> {
    pe.sections
        .iter()
        .map(|section| {
            let start = base.saturating_add(section.virtual_address as u64);
            let size = section.virtual_size.max(section.raw_size) as u64;
            MemorySection {
                name: section.name.clone(),
                start,
                end: start.saturating_add(size),
            }
        })
        .collect()
}

fn read_u32_le(data: &[u8], offset: usize) -> Option<u32> {
    let slice = data.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(data: &[u8], offset: usize) -> Option<u64> {
    let slice = data.get(offset..offset + 8)?;
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(slice);
    Some(u64::from_le_bytes(bytes))
}

fn spoof_object_type_entries(buffer: &mut [u8], local_base: u64, delta: u64) {
    let Some(count) = read_u32_le(buffer, 0) else {
        return;
    };
    let end = local_base.saturating_add(buffer.len() as u64);
    let mut pos = 8usize;
    for _ in 0..count {
        if pos + 16 > buffer.len() {
            break;
        }
        let Some(max_len) = buffer
            .get(pos + 2..pos + 4)
            .map(|s| u16::from_le_bytes([s[0], s[1]]) as usize)
        else {
            break;
        };
        let Some(string_ptr) = read_u64_le(buffer, pos + 8) else {
            break;
        };
        if string_ptr >= local_base
            && string_ptr.saturating_add(max_len as u64) <= end
            && max_len >= 2
        {
            let offset = (string_ptr - local_base) as usize;
            let name: String = buffer[offset..offset + max_len]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|c| *c != 0)
                .collect::<Vec<u16>>()
                .iter()
                .map(|c| char::from_u32(*c as u32).unwrap_or('?'))
                .collect();
            if name == "DebugObject" {
                if let Some(slot) = buffer.get_mut(pos + 16..pos + 24) {
                    slot.fill(0);
                }
            }
            if let Some(slot) = buffer.get_mut(pos + 8..pos + 16) {
                slot.copy_from_slice(&string_ptr.wrapping_add(delta).to_le_bytes());
            }
        }
        let next = ((string_ptr.wrapping_sub(local_base) as usize)
            .saturating_add(max_len)
            .saturating_add(7))
            & !7;
        if next <= pos {
            break;
        }
        pos = next;
    }
}

fn write_guard_output(process: HANDLE, address: Address, data: &[u8]) {
    if address != 0 {
        let _ = ffi::write_memory_forced(process, address, data);
    }
}

fn write_guard_return_length(process: HANDLE, stack_pointer: Address, length: u32) {
    let mut raw = [0u8; 8];
    if ffi::read_memory(process, stack_pointer.wrapping_add(0x28), &mut raw).is_err() {
        return;
    }
    let pointer = u64::from_le_bytes(raw);
    if pointer != 0 {
        let _ = ffi::write_memory_forced(process, pointer, &length.to_le_bytes());
    }
}

fn read_module_entry_point(process: HANDLE, base: Address) -> Option<Address> {
    let mut lfanew = [0u8; 4];
    ffi::read_memory(process, base + 0x3c, &mut lfanew).ok()?;
    let nt_offset = u32::from_le_bytes(lfanew) as u64;
    let mut entry = [0u8; 4];
    ffi::read_memory(process, base + nt_offset + 0x28, &mut entry).ok()?;
    let rva = u32::from_le_bytes(entry) as u64;
    (rva != 0).then_some(base + rva)
}

unsafe impl Send for DebugSession {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn continue_after_exit_returns_process_exit() {
        let dir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
        let exe = format!(r"{dir}\System32\cmd.exe");
        let mut session = match DebugSession::launch(&exe, "/c exit", None) {
            Ok(session) => session,
            Err(e) => panic!("launch failed: {e}"),
        };
        let mut first = session.continue_run();
        while matches!(first, Ok(StopReason::DllLoad(_)) | Ok(StopReason::Breakpoint(_))) {
            first = session.continue_run();
        }
        assert!(matches!(first, Ok(StopReason::ProcessExit(_))), "first: {first:?}");
        let second = session.continue_run();
        assert!(matches!(second, Ok(StopReason::ProcessExit(_))), "second: {second:?}");
    }

    #[test]
    fn hook_logs_api_calls_and_removes_cleanly() {
        let dir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
        let exe = format!(r"{dir}\System32\cmd.exe");
        let mut session = match DebugSession::launch(&exe, "/c exit", None) {
            Ok(session) => session,
            Err(e) => panic!("launch failed: {e}"),
        };
        session.break_on_exception = false;
        session.break_on_second_chance = false;
        let addr = crate::console::resolve_address_token(&session.modules, "ntdll!NtClose")
            .expect("resolve ntdll!NtClose");
        session.add_hook(addr, String::from("ntdll!NtClose")).expect("add hook");
        assert!(session.add_hook(addr, String::from("dup")).is_err());
        assert_eq!(session.hooks().len(), 1);
        let mut last = session.continue_run();
        while matches!(last, Ok(StopReason::Breakpoint(_))) {
            last = session.continue_run();
        }
        assert!(matches!(last, Ok(StopReason::ProcessExit(_))), "last: {last:?}");
        assert!(!session.api_calls.is_empty(), "hook recorded no call");
        assert_eq!(session.remove_hook(addr).ok().as_deref(), Some("ntdll!NtClose"));
        assert!(session.hooks().is_empty());
    }

    #[test]
    fn break_now_pauses_running_process_and_stays_resumable() {
        let dir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
        let exe = format!(r"{dir}\System32\cmd.exe");
        let mut session = match DebugSession::launch(&exe, "/c ping -n 4 127.0.0.1 >nul", None) {
            Ok(session) => session,
            Err(e) => panic!("launch failed: {e}"),
        };
        session.break_on_exception = false;
        session.break_on_second_chance = false;
        let mut reason = session.continue_poll(0);
        while matches!(reason, Ok(Some(StopReason::DllLoad(_))) | Ok(Some(StopReason::Breakpoint(_)))) {
            reason = session.continue_poll(0);
        }
        assert!(matches!(reason, Ok(None)), "first: {reason:?}");
        let paused = session.break_now();
        assert!(matches!(paused, Ok(StopReason::UserPause)), "paused: {paused:?}");
        assert!(session.registers().is_ok());
        let mut last = session.continue_run();
        while !matches!(last, Ok(StopReason::ProcessExit(_)) | Err(_)) {
            last = session.continue_run();
        }
        assert!(matches!(last, Ok(StopReason::ProcessExit(_))), "last: {last:?}");
    }

    #[test]
    fn resolve_launch_target_wraps_dll_with_rundll32() {
        let dir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
        let dll64 = format!(r"{dir}\System32\version.dll");
        let (host, args, info) = resolve_launch_target(&dll64, "");
        assert!(host.to_ascii_lowercase().ends_with(r"\system32\rundll32.exe"));
        assert!(args.contains("version.dll") && args.ends_with(",#0"));
        assert!(info.is_some());

        let dll32 = format!(r"{dir}\SysWOW64\version.dll");
        if Path::new(&dll32).exists() {
            let (host32, _, info32) = resolve_launch_target(&dll32, "MyExport");
            assert!(host32.to_ascii_lowercase().ends_with(r"\syswow64\rundll32.exe"));
            assert!(info32.is_some());
        }
        assert!(paths_match_module(r"\\?\C:\Windows\System32\VERSION.DLL", &dll64));
    }

    #[test]
    fn launch_dll_loads_and_stops_at_entry_point() {
        let dir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
        let dll = format!(r"{dir}\System32\version.dll");
        let bytes = std::fs::read(&dll).expect("read version.dll");
        let pe = rdbg_pe::PeImage::parse(bytes).expect("parse version.dll");
        let session = DebugSession::launch(&dll, "", None).expect("launch version.dll");
        let loaded = session
            .modules
            .iter()
            .find(|m| paths_match_module(&m.path, &dll))
            .cloned()
            .unwrap_or_else(|| {
                let mods: Vec<_> = session.modules.iter().map(|m| m.path.as_str()).collect();
                let evs: Vec<_> = session
                    .events
                    .events()
                    .iter()
                    .rev()
                    .take(10)
                    .map(|e| format!("{:?}:{}", e.kind, e.detail))
                    .collect();
                let rip = session.registers().map(|r| r.rip).ok();
                panic!(
                    "version.dll not in modules (exited={:?}, rip={:?}, mods={:?}, events={:?})",
                    session.exited, rip, mods, evs
                );
            });
        if pe.info.entry_point_rva != 0 {
            let regs = session.registers().expect("registers");
            assert_eq!(regs.rip, loaded.base + pe.info.entry_point_rva as u64);
        }
        let _ = session.stop();
    }

    #[test]
    fn launch_dll_can_be_stepped_from_another_thread() {
        let dir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
        let dll = format!(r"{dir}\System32\version.dll");
        let dll_for_thread = dll.clone();
        let mut session = std::thread::spawn(move || DebugSession::launch(&dll_for_thread, "", None))
            .join()
            .expect("join")
            .expect("launch version.dll");
        let step = session.step_into();
        let _ = session.stop();
        assert!(step.is_ok(), "cross-thread step_into after DLL entry: {step:?}");
    }

    #[test]
    fn session_can_run_and_continue_from_other_threads() {
        let dir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
        let exe = format!(r"{dir}\System32\cmd.exe");
        let mut session = std::thread::spawn(move || DebugSession::launch(&exe, "/c exit", None))
            .join()
            .expect("join")
            .expect("launch cmd.exe");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let reason = loop {
            match session.continue_poll(50) {
                Ok(Some(StopReason::ProcessExit(code))) => break Some(code),
                Ok(Some(_)) | Ok(None) => {
                    if std::time::Instant::now() >= deadline {
                        break None;
                    }
                }
                Err(e) => panic!("cross-thread continue error: {e}"),
            }
        };
        let _ = session.stop();
        assert!(reason.is_some(), "cmd.exe did not exit within 10s");
    }
}
