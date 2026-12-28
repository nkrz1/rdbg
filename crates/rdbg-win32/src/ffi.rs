use std::collections::HashMap;
use std::ffi::OsStr;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::OnceLock;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};

use rdbg_core::{
    Address, MemoryProtection, MemoryRegion, ModuleInfo, RdbgError, RegisterState, Result,
    ThreadInfo,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, FALSE, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, MAX_PATH, TRUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFinalPathNameByHandleW, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL,
    FILE_SHARE_READ,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    ContinueDebugEvent, DebugActiveProcess, DebugActiveProcessStop, DebugBreakProcess,
    FlushInstructionCache, GetThreadContext, MiniDumpNormal, MiniDumpWithFullMemory, ReadProcessMemory,
    SetThreadContext, WaitForDebugEventEx, Wow64GetThreadContext, Wow64SetThreadContext,
    WriteProcessMemory, CONTEXT, DEBUG_EVENT, WOW64_CONTEXT, WOW64_CONTEXT_ALL,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::ProcessStatus::GetMappedFileNameW;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, Process32FirstW, Process32NextW,
    Thread32First, Thread32Next, MODULEENTRY32W, PROCESSENTRY32W, TH32CS_SNAPMODULE,
    TH32CS_SNAPMODULE32, TH32CS_SNAPPROCESS, TH32CS_SNAPTHREAD, THREADENTRY32,
};
use windows_sys::Win32::System::Memory::{
    VirtualAllocEx, VirtualFreeEx, VirtualProtectEx, VirtualQueryEx, MEMORY_BASIC_INFORMATION,
    MEM_COMMIT, MEM_IMAGE, MEM_PRIVATE, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE, PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS, PAGE_READONLY,
    PAGE_READWRITE, PAGE_WRITECOPY,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, CreateRemoteThread, DeleteProcThreadAttributeList, GetCurrentProcess,
    GetExitCodeThread, InitializeProcThreadAttributeList, OpenProcess, OpenProcessToken,
    OpenThread, ResumeThread, SuspendThread, TerminateProcess, TerminateThread,
    UpdateProcThreadAttribute, WaitForSingleObject, CREATE_UNICODE_ENVIRONMENT,
    DEBUG_ONLY_THIS_PROCESS, EXTENDED_STARTUPINFO_PRESENT,
    LPTHREAD_START_ROUTINE,
    PROCESS_ALL_ACCESS, PROCESS_INFORMATION, STARTUPINFOEXW, STARTUPINFOW, THREAD_ALL_ACCESS,
    THREAD_QUERY_INFORMATION, THREAD_SUSPEND_RESUME, THREAD_TERMINATE,
};

// PROCESS_CREATE_PROCESS is the minimal right needed to use a process as a
// PROC_THREAD_ATTRIBUTE_PARENT_PROCESS parent.
const PROCESS_CREATE_PROCESS: u32 = 0x0080;
const PROC_THREAD_ATTRIBUTE_PARENT_PROCESS: usize = 0x0002_0000;

#[link(name = "dbghelp")]
extern "system" {
    fn MiniDumpWriteDump(
        hprocess: HANDLE,
        processid: u32,
        hfile: HANDLE,
        dumptype: i32,
        exceptionparam: *const core::ffi::c_void,
        userstreamparam: *const core::ffi::c_void,
        callbackparam: *const core::ffi::c_void,
    ) -> i32;
}

#[link(name = "ntdll")]
extern "system" {
    fn NtQueryInformationProcess(
        process: HANDLE,
        info_class: u32,
        buffer: *mut core::ffi::c_void,
        length: u32,
        return_length: *mut u32,
    ) -> i32;
    fn NtQueryObject(
        handle: HANDLE,
        info_class: u32,
        buffer: *mut core::ffi::c_void,
        length: u32,
        return_length: *mut u32,
    ) -> i32;
    fn NtQueryInformationThread(
        thread: HANDLE,
        info_class: u32,
        buffer: *mut core::ffi::c_void,
        length: u32,
        return_length: *mut u32,
    ) -> i32;
}

pub fn query_object_type_list() -> Result<Vec<u8>> {
    let info_class = 3u32;
    let mut size: u32 = 0;
    let mut probe: u32 = 0;
    let status = unsafe {
        NtQueryObject(
            null_mut(),
            info_class,
            (&mut probe as *mut u32).cast(),
            size_of::<u32>() as u32,
            &mut size,
        )
    };
    if status >= 0 || size == 0 {
        return Err(RdbgError::Platform {
            code: status as u32,
            message: format!("NtQueryObject(ObjectAllTypesInformation) probe status=0x{:08x}", status as u32),
        });
    }
    let mut buffer = vec![0u8; size as usize];
    let pseudo = usize::MAX as HANDLE;
    let status = unsafe {
        NtQueryObject(
            pseudo,
            info_class,
            buffer.as_mut_ptr().cast(),
            size,
            null_mut(),
        )
    };
    if status < 0 {
        return Err(RdbgError::Platform {
            code: status as u32,
            message: format!("NtQueryObject(ObjectAllTypesInformation) status=0x{:08x}", status as u32),
        });
    }
    Ok(buffer)
}

const CONTEXT_AMD64_ALL: u32 = 0x0010_001F;
const PROCESS_BASIC_INFORMATION_CLASS: u32 = 0;
pub const PROCESS_BASIC_INFORMATION_SIZE: usize = 48;
const PBI_PEB_OFFSET: usize = 8;
const PBI_PARENT_PID_OFFSET: usize = 40;

#[repr(C)]
struct ProcessBasicInformation {
    exit_status: i32,
    pad: u32,
    peb_base_address: u64,
    affinity_mask: usize,
    base_priority: i32,
    pad2: u32,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
}

pub fn query_peb(process: HANDLE) -> Result<u64> {
    let mut info: ProcessBasicInformation = unsafe { zeroed() };
    let status = unsafe {
        NtQueryInformationProcess(
            process,
            PROCESS_BASIC_INFORMATION_CLASS,
            (&mut info as *mut ProcessBasicInformation).cast(),
            size_of::<ProcessBasicInformation>() as u32,
            null_mut(),
        )
    };
    if status < 0 {
        return Err(RdbgError::Platform {
            code: status as u32,
            message: format!("NtQueryInformationProcess(ProcessBasicInformation) status=0x{:08x}", status as u32),
        });
    }
    Ok(info.peb_base_address)
}

const PROCESS_WOW64_INFORMATION_CLASS: u32 = 26;

pub fn query_wow64_peb(process: HANDLE) -> Option<u64> {
    let mut peb32: usize = 0;
    let status = unsafe {
        NtQueryInformationProcess(
            process,
            PROCESS_WOW64_INFORMATION_CLASS,
            (&mut peb32 as *mut usize).cast(),
            size_of::<usize>() as u32,
            null_mut(),
        )
    };
    if status >= 0 && peb32 != 0 {
        Some(peb32 as u64)
    } else {
        None
    }
}

pub fn query_process_basic_information(process: HANDLE) -> Result<[u8; PROCESS_BASIC_INFORMATION_SIZE]> {
    let mut info: ProcessBasicInformation = unsafe { zeroed() };
    let status = unsafe {
        NtQueryInformationProcess(
            process,
            PROCESS_BASIC_INFORMATION_CLASS,
            (&mut info as *mut ProcessBasicInformation).cast(),
            size_of::<ProcessBasicInformation>() as u32,
            null_mut(),
        )
    };
    if status < 0 {
        return Err(RdbgError::Platform {
            code: status as u32,
            message: format!("NtQueryInformationProcess(ProcessBasicInformation) status=0x{:08x}", status as u32),
        });
    }
    let mut bytes = [0u8; PROCESS_BASIC_INFORMATION_SIZE];
    bytes[..4].copy_from_slice(&info.exit_status.to_le_bytes());
    bytes[PBI_PEB_OFFSET..PBI_PEB_OFFSET + 8].copy_from_slice(&info.peb_base_address.to_le_bytes());
    bytes[16..24].copy_from_slice(&info.affinity_mask.to_le_bytes());
    bytes[24..28].copy_from_slice(&info.base_priority.to_le_bytes());
    bytes[32..40].copy_from_slice(&info.unique_process_id.to_le_bytes());
    bytes[PBI_PARENT_PID_OFFSET..PBI_PARENT_PID_OFFSET + 8]
        .copy_from_slice(&info.inherited_from_unique_process_id.to_le_bytes());
    Ok(bytes)
}

pub fn spoof_parent_process_id(pbi: &mut [u8; PROCESS_BASIC_INFORMATION_SIZE], parent_pid: u32) {
    pbi[PBI_PARENT_PID_OFFSET..PBI_PARENT_PID_OFFSET + 8]
        .copy_from_slice(&(parent_pid as usize).to_le_bytes());
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessEntry {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
}

pub fn list_processes() -> Result<Vec<ProcessEntry>> {
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE {
        return Err(last_os_error("CreateToolhelp32Snapshot(processes)"));
    }
    let mut entry: PROCESSENTRY32W = unsafe { zeroed() };
    entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
    let mut out = Vec::new();
    if unsafe { Process32FirstW(snap, &mut entry) } == TRUE {
        loop {
            out.push(ProcessEntry {
                pid: entry.th32ProcessID,
                parent_pid: entry.th32ParentProcessID,
                name: utf16_z_to_string(&entry.szExeFile),
            });
            if unsafe { Process32NextW(snap, &mut entry) } == FALSE {
                break;
            }
        }
    }
    close_handle(snap);
    Ok(out)
}

pub fn find_process_id_by_name(name: &str) -> Option<u32> {
    list_processes()
        .ok()?
        .into_iter()
        .find(|entry| entry.name.eq_ignore_ascii_case(name))
        .map(|entry| entry.pid)
}

#[repr(C, align(16))]
struct AlignedContext(CONTEXT);

pub fn last_os_error(context: &str) -> RdbgError {
    let code = unsafe { GetLastError() };
    RdbgError::Platform {
        code,
        message: format!("{context} (win32={code})"),
    }
}

pub fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

pub fn close_handle(h: HANDLE) {
    if !h.is_null() && h != INVALID_HANDLE_VALUE {
        unsafe {
            CloseHandle(h);
        }
    }
}

pub fn enable_debug_privilege() -> Result<()> {
    let mut token: HANDLE = null_mut();
    let ok = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    };
    if ok == 0 {
        return Err(last_os_error("OpenProcessToken"));
    }
    let mut tp: TOKEN_PRIVILEGES = unsafe { zeroed() };
    tp.PrivilegeCount = 1;
    let name = to_wide_null("SeDebugPrivilege");
    let ok = unsafe { LookupPrivilegeValueW(null(), name.as_ptr(), &mut tp.Privileges[0].Luid) };
    if ok == 0 {
        close_handle(token);
        return Err(last_os_error("LookupPrivilegeValueW"));
    }
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    let ok = unsafe {
        AdjustTokenPrivileges(token, FALSE, &tp, 0, null_mut(), null_mut())
    };
    let code = unsafe { GetLastError() };
    close_handle(token);
    if ok == 0 || code != 0 {
        return Err(last_os_error("AdjustTokenPrivileges"));
    }
    Ok(())
}

pub fn open_process(pid: u32) -> Result<HANDLE> {
    let h = unsafe { OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid) };
    if h.is_null() {
        return Err(last_os_error("OpenProcess"));
    }
    Ok(h)
}

/// Creates the debuggee with an extended startup-info attribute so its real
/// parent is another process (Explorer by default), not the debugger itself.
/// Debugging still belongs to rdbg through DEBUG_ONLY_THIS_PROCESS.
fn create_process_spoofed_parent(
    cmd_w: &mut [u16],
    flags: u32,
    env_ptr: *const core::ffi::c_void,
    parent_pid: u32,
) -> Option<PROCESS_INFORMATION> {
    // The debug port comes from the creating process (rdbg), while the process
    // parent comes from the specified parent handle. Console targets need their
    // own visible console because the spoofed parent (Explorer) has none.
    const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
    let launch_flags = flags | EXTENDED_STARTUPINFO_PRESENT | CREATE_NEW_CONSOLE;
    let parent = unsafe { OpenProcess(PROCESS_CREATE_PROCESS, FALSE, parent_pid) };
    if parent.is_null() {
        return None;
    }
    let mut size = 0usize;
    unsafe {
        InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut size);
    }
    if size == 0 {
        close_handle(parent);
        return None;
    }
    let mut buffer = vec![0u8; size];
    let list = buffer.as_mut_ptr() as *mut _;
    let initialized = unsafe { InitializeProcThreadAttributeList(list, 1, 0, &mut size) } != 0;
    if !initialized {
        close_handle(parent);
        return None;
    }
    let attribute_ok = unsafe {
        UpdateProcThreadAttribute(
            list,
            0,
            PROC_THREAD_ATTRIBUTE_PARENT_PROCESS,
            &parent as *const HANDLE as *const _,
            size_of::<HANDLE>(),
            null_mut(),
            null_mut(),
        )
    } != 0;
    let mut created: Option<PROCESS_INFORMATION> = None;
    if attribute_ok {
        let mut six: STARTUPINFOEXW = unsafe { zeroed() };
        six.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        six.lpAttributeList = list;
        let mut pi: PROCESS_INFORMATION = unsafe { zeroed() };
        let ok = unsafe {
            CreateProcessW(
                null(),
                cmd_w.as_mut_ptr(),
                null(),
                null(),
                FALSE,
                launch_flags,
                env_ptr,
                null(),
                &six.StartupInfo,
                &mut pi,
            )
        };
        if ok != 0 {
            created = Some(pi);
        }
    }
    unsafe {
        DeleteProcThreadAttributeList(list);
    }
    close_handle(parent);
    created
}

pub fn create_debug_process(
    exe_path: &str,
    args: &str,
    env_block: Option<&[u16]>,
) -> Result<(HANDLE, HANDLE, u32, u32)> {
    let (tx, rx) = mpsc::channel();
    let msg = DebugDriverMsg::Create {
        exe_path: exe_path.to_string(),
        args: args.to_string(),
        env: env_block.map(|block| block.to_vec()),
        reply: tx,
    };
    driver_sender().send(msg).map_err(|_| driver_error())?;
    let created = rx.recv().map_err(|_| driver_error())??;
    Ok((created.0, created.1, created.2, created.3))
}

fn create_debug_process_direct(
    exe_path: &str,
    args: &str,
    env_block: Option<&[u16]>,
) -> Result<(HANDLE, HANDLE, u32, u32)> {
    let cmd = if args.trim().is_empty() {
        format!("\"{exe_path}\"")
    } else {
        format!("\"{exe_path}\" {args}")
    };
    let mut cmd_w = to_wide_null(&cmd);
    let mut flags = DEBUG_ONLY_THIS_PROCESS;
    let env_ptr = match env_block {
        Some(block) => {
            flags |= CREATE_UNICODE_ENVIRONMENT;
            block.as_ptr() as *const _
        }
        None => null(),
    };

    // Launch under Explorer when available so the debuggee is not a child of
    // the debugger. Fall back to a normal launch if the attribute cannot apply.
    let pi = if std::env::var_os("RDBG_NO_SPOOF_PARENT").is_some() {
        None
    } else {
        find_process_id_by_name("explorer.exe").and_then(|parent_pid| {
            create_process_spoofed_parent(&mut cmd_w, flags, env_ptr, parent_pid)
        })
    };
    let pi = match pi {
        Some(pi) => pi,
        None => {
            let mut si: STARTUPINFOW = unsafe { zeroed() };
            si.cb = size_of::<STARTUPINFOW>() as u32;
            let mut pi: PROCESS_INFORMATION = unsafe { zeroed() };
            let ok = unsafe {
                CreateProcessW(
                    null(),
                    cmd_w.as_mut_ptr(),
                    null(),
                    null(),
                    FALSE,
                    flags,
                    env_ptr,
                    null(),
                    &si,
                    &mut pi,
                )
            };
            if ok == 0 {
                return Err(last_os_error("CreateProcessW"));
            }
            pi
        }
    };
    Ok((pi.hProcess, pi.hThread, pi.dwProcessId, pi.dwThreadId))
}

pub fn debug_attach(pid: u32) -> Result<()> {
    let (tx, rx) = mpsc::channel();
    driver_sender()
        .send(DebugDriverMsg::Attach { pid, reply: tx })
        .map_err(|_| driver_error())?;
    rx.recv().map_err(|_| driver_error())?
}

fn debug_attach_direct(pid: u32) -> Result<()> {
    let ok = unsafe { DebugActiveProcess(pid) };
    if ok == 0 {
        return Err(last_os_error("DebugActiveProcess"));
    }
    Ok(())
}

pub fn debug_detach(pid: u32) -> Result<()> {
    let (tx, rx) = mpsc::channel();
    driver_sender()
        .send(DebugDriverMsg::Detach { pid, reply: tx })
        .map_err(|_| driver_error())?;
    rx.recv().map_err(|_| driver_error())?
}

fn debug_detach_direct(pid: u32) -> Result<()> {
    let ok = unsafe { DebugActiveProcessStop(pid) };
    if ok == 0 {
        return Err(last_os_error("DebugActiveProcessStop"));
    }
    Ok(())
}

pub fn terminate_process(process: HANDLE, exit_code: u32) -> Result<()> {
    let ok = unsafe { TerminateProcess(process, exit_code) };
    if ok == 0 {
        return Err(last_os_error("TerminateProcess"));
    }
    Ok(())
}

pub fn wait_debug_event(pid: u32, timeout_ms: u32) -> Option<DEBUG_EVENT> {
    let (tx, rx) = mpsc::channel();
    driver_sender()
        .send(DebugDriverMsg::Wait {
            pid,
            timeout_ms,
            reply: tx,
        })
        .ok()?;
    let event = rx.recv().ok()??;
    Some(event.0)
}

pub fn continue_debug_event(pid: u32, tid: u32, status: i32) -> Result<()> {
    let (tx, rx) = mpsc::channel();
    driver_sender()
        .send(DebugDriverMsg::Continue {
            pid,
            tid,
            status,
            reply: tx,
        })
        .map_err(|_| driver_error())?;
    rx.recv().map_err(|_| driver_error())?
}

/// Win32 requires `WaitForDebugEventEx` / `ContinueDebugEvent` (and the create
/// or attach call that binds the debuggee) to run on the same thread. All those
/// calls are marshaled to one dedicated driver thread so any rdbg thread (UI
/// worker, MCP server, console) can drive a session safely.
struct SendDebugEvent(DEBUG_EVENT);
unsafe impl Send for SendDebugEvent {}

struct SendProcess(HANDLE, HANDLE, u32, u32);
unsafe impl Send for SendProcess {}

enum DebugDriverMsg {
    Create {
        exe_path: String,
        args: String,
        env: Option<Vec<u16>>,
        reply: Sender<Result<SendProcess>>,
    },
    Attach {
        pid: u32,
        reply: Sender<Result<()>>,
    },
    Detach {
        pid: u32,
        reply: Sender<Result<()>>,
    },
    Wait {
        pid: u32,
        timeout_ms: u32,
        reply: Sender<Option<SendDebugEvent>>,
    },
    Continue {
        pid: u32,
        tid: u32,
        status: i32,
        reply: Sender<Result<()>>,
    },
}

fn driver_error() -> RdbgError {
    RdbgError::Platform {
        code: 0,
        message: String::from("debug driver thread is unavailable"),
    }
}

fn driver_sender() -> &'static Sender<DebugDriverMsg> {
    static DRIVER: OnceLock<Sender<DebugDriverMsg>> = OnceLock::new();
    DRIVER.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<DebugDriverMsg>();
        let _ = std::thread::Builder::new()
            .name(String::from("rdbg-debug-driver"))
            .spawn(move || debug_driver_loop(rx));
        tx
    })
}

struct DriverWaiter {
    pid: u32,
    deadline: Option<std::time::Instant>,
    reply: Sender<Option<SendDebugEvent>>,
}

fn debug_driver_loop(rx: Receiver<DebugDriverMsg>) {
    let mut waiters: Vec<DriverWaiter> = Vec::new();
    let mut pending: HashMap<u32, std::collections::VecDeque<SendDebugEvent>> = HashMap::new();
    loop {
        loop {
            match rx.try_recv() {
                Ok(msg) => handle_driver_msg(msg, &mut waiters, &mut pending),
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => return,
            }
        }
        expire_waiters(&mut waiters);
        if waiters.is_empty() {
            match rx.recv() {
                Ok(msg) => handle_driver_msg(msg, &mut waiters, &mut pending),
                Err(_) => return,
            }
            continue;
        }
        let now = std::time::Instant::now();
        let mut slice_ms = 10u32;
        let mut immediate = false;
        for waiter in &waiters {
            if let Some(deadline) = waiter.deadline {
                let remaining = deadline.saturating_duration_since(now);
                if remaining.is_zero() {
                    immediate = true;
                } else {
                    let ms = remaining.as_millis().min(u32::MAX as u128) as u32;
                    slice_ms = slice_ms.min(ms.max(1));
                }
            }
        }
        if immediate {
            slice_ms = 0;
        }
        let mut ev: DEBUG_EVENT = unsafe { zeroed() };
        let ok = unsafe { WaitForDebugEventEx(&mut ev, slice_ms) };
        if ok != 0 {
            deliver_event(SendDebugEvent(ev), &mut waiters, &mut pending);
        }
    }
}

fn handle_driver_msg(
    msg: DebugDriverMsg,
    waiters: &mut Vec<DriverWaiter>,
    pending: &mut HashMap<u32, std::collections::VecDeque<SendDebugEvent>>,
) {
    match msg {
        DebugDriverMsg::Create {
            exe_path,
            args,
            env,
            reply,
        } => {
            let result = create_debug_process_direct(&exe_path, &args, env.as_deref())
                .map(|(process, thread, pid, tid)| SendProcess(process, thread, pid, tid));
            let _ = reply.send(result);
        }
        DebugDriverMsg::Attach { pid, reply } => {
            let _ = reply.send(debug_attach_direct(pid));
        }
        DebugDriverMsg::Detach { pid, reply } => {
            let _ = reply.send(debug_detach_direct(pid));
        }
        DebugDriverMsg::Wait {
            pid,
            timeout_ms,
            reply,
        } => {
            if let Some(queue) = pending.get_mut(&pid) {
                if let Some(ev) = queue.pop_front() {
                    let _ = reply.send(Some(ev));
                    return;
                }
            }
            let deadline = if timeout_ms == u32::MAX {
                None
            } else {
                Some(std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms as u64))
            };
            waiters.push(DriverWaiter {
                pid,
                deadline,
                reply,
            });
        }
        DebugDriverMsg::Continue {
            pid,
            tid,
            status,
            reply,
        } => {
            let ok = unsafe { ContinueDebugEvent(pid, tid, status) };
            let _ = reply.send(if ok == 0 {
                Err(last_os_error("ContinueDebugEvent"))
            } else {
                Ok(())
            });
        }
    }
}

fn deliver_event(
    event: SendDebugEvent,
    waiters: &mut Vec<DriverWaiter>,
    pending: &mut HashMap<u32, std::collections::VecDeque<SendDebugEvent>>,
) {
    let pid = event.0.dwProcessId;
    if let Some(index) = waiters.iter().position(|waiter| waiter.pid == pid) {
        let waiter = waiters.remove(index);
        let _ = waiter.reply.send(Some(event));
    } else {
        pending.entry(pid).or_default().push_back(event);
    }
}

fn expire_waiters(waiters: &mut Vec<DriverWaiter>) {
    let now = std::time::Instant::now();
    let mut index = 0;
    while index < waiters.len() {
        let expired = waiters[index]
            .deadline
            .map(|deadline| now >= deadline)
            .unwrap_or(false);
        if expired {
            let waiter = waiters.remove(index);
            let _ = waiter.reply.send(None);
        } else {
            index += 1;
        }
    }
}

pub fn read_memory(process: HANDLE, address: Address, buf: &mut [u8]) -> Result<usize> {
    let mut read = 0usize;
    let ok = unsafe {
        ReadProcessMemory(
            process,
            address as *const _,
            buf.as_mut_ptr() as *mut _,
            buf.len(),
            &mut read,
        )
    };
    if ok == 0 && read == 0 {
        return Err(last_os_error("ReadProcessMemory"));
    }
    Ok(read)
}

pub fn write_memory(process: HANDLE, address: Address, data: &[u8]) -> Result<usize> {
    let mut written = 0usize;
    let ok = unsafe {
        WriteProcessMemory(
            process,
            address as *mut _,
            data.as_ptr() as *const _,
            data.len(),
            &mut written,
        )
    };
    if ok == 0 {
        return Err(last_os_error("WriteProcessMemory"));
    }
    unsafe {
        FlushInstructionCache(process, address as *const _, data.len());
    }
    Ok(written)
}

pub fn protect_memory(process: HANDLE, address: Address, size: usize, new_prot: u32) -> Result<u32> {
    let mut old_prot = 0u32;
    let ok = unsafe { VirtualProtectEx(process, address as *mut _, size, new_prot, &mut old_prot) };
    if ok == 0 {
        return Err(last_os_error("VirtualProtectEx"));
    }
    Ok(old_prot)
}

pub fn query_page_protect(process: HANDLE, address: Address) -> Result<u32> {
    let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { zeroed() };
    let ret = unsafe {
        VirtualQueryEx(
            process,
            address as *const _,
            &mut mbi,
            size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    if ret == 0 {
        return Err(last_os_error("VirtualQueryEx"));
    }
    Ok(mbi.Protect)
}

pub fn write_memory_forced(process: HANDLE, address: Address, data: &[u8]) -> Result<usize> {
    let old = protect_memory(process, address, data.len(), PAGE_EXECUTE_READWRITE).ok();
    let res = write_memory(process, address, data);
    if let Some(prev) = old {
        let _ = protect_memory(process, address, data.len(), prev);
    }
    res
}

pub fn query_regions(process: HANDLE) -> Result<Vec<MemoryRegion>> {
    let mut regions = Vec::new();
    let mut addr: usize = 0;
    let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { zeroed() };
    let mut device_cache: HashMap<String, String> = HashMap::new();

    loop {
        let ret = unsafe {
            VirtualQueryEx(
                process,
                addr as *const _,
                &mut mbi,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if ret == 0 {
            break;
        }
        if mbi.State == MEM_COMMIT && mbi.Protect != PAGE_NOACCESS {
            let base = mbi.BaseAddress as u64;
            let protection = decode_win32_prot(mbi.Protect);
            let allocation_protection = decode_win32_prot(if mbi.AllocationProtect != 0 {
                mbi.AllocationProtect
            } else {
                mbi.Protect
            });
            let label = if mbi.Type == MEM_PRIVATE {
                None
            } else {
                mapped_file_name(process, base, &mut device_cache)
            };
            regions.push(MemoryRegion {
                base,
                size: mbi.RegionSize as u64,
                protection,
                allocation_protection,
                is_private: mbi.Type == MEM_PRIVATE,
                is_image: mbi.Type == MEM_IMAGE,
                label,
            });
        }
        let next = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
        if next <= addr {
            break;
        }
        addr = next;
    }
    Ok(regions)
}

fn mapped_file_name(
    process: HANDLE,
    address: Address,
    device_cache: &mut HashMap<String, String>,
) -> Option<String> {
    let mut buf = [0u16; MAX_PATH as usize * 2];
    let len = unsafe {
        GetMappedFileNameW(
            process,
            address as *const core::ffi::c_void,
            buf.as_mut_ptr(),
            buf.len() as u32,
        )
    };
    if len == 0 || len as usize >= buf.len() {
        return None;
    }
    let raw = String::from_utf16_lossy(&buf[..len as usize]);
    Some(device_to_dos_path(&raw, device_cache))
}

fn device_to_dos_path(path: &str, cache: &mut HashMap<String, String>) -> String {
    let Some(rest) = path.strip_prefix("\\Device\\") else {
        return path.to_string();
    };
    let Some(split) = rest.find('\\') else {
        return path.to_string();
    };
    let prefix = format!("\\Device\\{}", &rest[..split]);
    if let Some(mapped) = cache.get(&prefix) {
        return format!("{mapped}{}", &rest[split..]);
    }
    let mut resolved = prefix.clone();
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let candidate = format!("{drive}{}", &rest[split..]);
        if std::path::Path::new(&candidate).exists() {
            resolved = drive;
            break;
        }
    }
    let result = format!("{resolved}{}", &rest[split..]);
    cache.insert(prefix, resolved);
    result
}

pub fn list_modules(pid: u32) -> Result<Vec<ModuleInfo>> {
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) };
    if snap == INVALID_HANDLE_VALUE {
        return Err(last_os_error("CreateToolhelp32Snapshot(MODULE)"));
    }

    let mut me: MODULEENTRY32W = unsafe { zeroed() };
    me.dwSize = size_of::<MODULEENTRY32W>() as u32;
    let mut modules = Vec::new();

    if unsafe { Module32FirstW(snap, &mut me) } == TRUE {
        loop {
            let name = utf16_z_to_string(&me.szModule);
            let path = utf16_z_to_string(&me.szExePath);
            modules.push(ModuleInfo {
                name,
                path,
                base: me.modBaseAddr as u64,
                size: me.modBaseSize as u64,
                entry_point: 0,
            });
            if unsafe { Module32NextW(snap, &mut me) } == FALSE {
                break;
            }
        }
    }
    close_handle(snap);
    Ok(modules)
}

pub fn list_threads(pid: u32) -> Result<Vec<ThreadInfo>> {
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if snap == INVALID_HANDLE_VALUE {
        return Err(last_os_error("CreateToolhelp32Snapshot(THREAD)"));
    }

    let mut te: THREADENTRY32 = unsafe { zeroed() };
    te.dwSize = size_of::<THREADENTRY32>() as u32;
    let mut threads = Vec::new();

    if unsafe { Thread32First(snap, &mut te) } == TRUE {
        loop {
            if te.th32OwnerProcessID == pid {
                let ip = get_thread_registers(te.th32ThreadID)
                    .map(|r| r.rip)
                    .unwrap_or(0);
                let suspended = thread_suspend_count(te.th32ThreadID)
                    .map(|count| count > 0)
                    .unwrap_or(false);
                let teb_address = query_thread_teb(te.th32ThreadID).unwrap_or(0);
                threads.push(ThreadInfo {
                    tid: te.th32ThreadID,
                    start_address: 0,
                    teb_address,
                    instruction_pointer: ip,
                    suspended,
                });
            }
            if unsafe { Thread32Next(snap, &mut te) } == FALSE {
                break;
            }
        }
    }
    close_handle(snap);
    Ok(threads)
}

pub fn get_thread_context(tid: u32) -> Result<CONTEXT> {
    let th = unsafe { OpenThread(THREAD_ALL_ACCESS, FALSE, tid) };
    if th.is_null() {
        return Err(last_os_error("OpenThread"));
    }
    let mut aligned: AlignedContext = unsafe { zeroed() };
    aligned.0.ContextFlags = CONTEXT_AMD64_ALL;
    let ok = unsafe { GetThreadContext(th, &mut aligned.0) };
    close_handle(th);
    if ok == 0 {
        return Err(last_os_error("GetThreadContext"));
    }
    Ok(aligned.0)
}

pub fn set_thread_context(tid: u32, ctx: &CONTEXT) -> Result<()> {
    let th = unsafe { OpenThread(THREAD_ALL_ACCESS, FALSE, tid) };
    if th.is_null() {
        return Err(last_os_error("OpenThread"));
    }
    let aligned = AlignedContext(*ctx);
    let ok = unsafe { SetThreadContext(th, &aligned.0) };
    close_handle(th);
    if ok == 0 {
        return Err(last_os_error("SetThreadContext"));
    }
    Ok(())
}

const X86_CODE_SEGMENT: u16 = 0x23;

fn read_x64_context(thread: HANDLE) -> Option<CONTEXT> {
    let mut aligned: AlignedContext = unsafe { zeroed() };
    aligned.0.ContextFlags = CONTEXT_AMD64_ALL;
    if unsafe { GetThreadContext(thread, &mut aligned.0) } != 0 {
        Some(aligned.0)
    } else {
        None
    }
}

fn wow64_context_to_registers(ctx: &WOW64_CONTEXT) -> RegisterState {
    RegisterState {
        rax: ctx.Eax as u64,
        rbx: ctx.Ebx as u64,
        rcx: ctx.Ecx as u64,
        rdx: ctx.Edx as u64,
        rsi: ctx.Esi as u64,
        rdi: ctx.Edi as u64,
        rbp: ctx.Ebp as u64,
        rsp: ctx.Esp as u64,
        r8: 0,
        r9: 0,
        r10: 0,
        r11: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
        rip: ctx.Eip as u64,
        rflags: ctx.EFlags as u64,
        mxcsr: 0,
    }
}

fn apply_registers_to_wow64_context(regs: &RegisterState, ctx: &mut WOW64_CONTEXT) {
    ctx.Eax = regs.rax as u32;
    ctx.Ebx = regs.rbx as u32;
    ctx.Ecx = regs.rcx as u32;
    ctx.Edx = regs.rdx as u32;
    ctx.Esi = regs.rsi as u32;
    ctx.Edi = regs.rdi as u32;
    ctx.Ebp = regs.rbp as u32;
    ctx.Esp = regs.rsp as u32;
    ctx.Eip = regs.rip as u32;
    ctx.EFlags = regs.rflags as u32;
}

fn read_wow64_context(thread: HANDLE) -> Option<WOW64_CONTEXT> {
    let mut ctx: WOW64_CONTEXT = unsafe { zeroed() };
    ctx.ContextFlags = WOW64_CONTEXT_ALL;
    if unsafe { Wow64GetThreadContext(thread, &mut ctx) } != 0 {
        Some(ctx)
    } else {
        None
    }
}

/// A WOW64 process has both 64-bit and 32-bit threads/contexts. The x64
/// context tells which mode the thread is currently executing in (CS=0x33 is
/// 64-bit, CS=0x23 is 32-bit); use WOW64 context only in 32-bit mode.
pub fn get_thread_registers(tid: u32) -> Result<RegisterState> {
    let th = open_thread_for(tid, THREAD_ALL_ACCESS)?;
    let x64 = read_x64_context(th);
    if let Some(ctx) = x64 {
        if ctx.SegCs == X86_CODE_SEGMENT {
            if let Some(wow) = read_wow64_context(th) {
                close_handle(th);
                return Ok(wow64_context_to_registers(&wow));
            }
        }
        close_handle(th);
        return Ok(context_to_registers(&ctx));
    }
    if let Some(wow) = read_wow64_context(th) {
        close_handle(th);
        return Ok(wow64_context_to_registers(&wow));
    }
    let err = last_os_error("GetThreadContext");
    close_handle(th);
    Err(err)
}

pub fn set_thread_registers(tid: u32, regs: &RegisterState) -> Result<()> {
    let th = open_thread_for(tid, THREAD_ALL_ACCESS)?;
    let x64 = read_x64_context(th);
    if x64.map(|ctx| ctx.SegCs == X86_CODE_SEGMENT).unwrap_or(true) {
        if let Some(mut ctx) = read_wow64_context(th) {
            apply_registers_to_wow64_context(regs, &mut ctx);
            let ok = unsafe { Wow64SetThreadContext(th, &ctx) };
            let err = (ok == 0).then(|| last_os_error("Wow64SetThreadContext"));
            close_handle(th);
            return err.map_or(Ok(()), Err);
        }
    }
    let Some(mut ctx) = x64 else {
        let err = last_os_error("GetThreadContext");
        close_handle(th);
        return Err(err);
    };
    apply_registers_to_context(regs, &mut ctx);
    let ok = unsafe { SetThreadContext(th, &ctx) };
    let err = (ok == 0).then(|| last_os_error("SetThreadContext"));
    close_handle(th);
    err.map_or(Ok(()), Err)
}

pub fn write_minidump(process: HANDLE, pid: u32, out_path: &Path, full_memory: bool) -> Result<()> {
    let path_w = to_wide_null(&out_path.to_string_lossy());
    let file = unsafe {
        CreateFileW(
            path_w.as_ptr(),
            GENERIC_WRITE,
            FILE_SHARE_READ,
            null(),
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if file == INVALID_HANDLE_VALUE {
        return Err(last_os_error("CreateFileW(minidump)"));
    }
    let dump_type = if full_memory {
        MiniDumpWithFullMemory
    } else {
        MiniDumpNormal
    };
    let ok = unsafe { MiniDumpWriteDump(process, pid, file, dump_type, null(), null(), null()) };
    close_handle(file);
    if ok == 0 {
        return Err(last_os_error("MiniDumpWriteDump"));
    }
    Ok(())
}

pub fn path_from_file_handle(h: HANDLE) -> Option<String> {
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return None;
    }
    let mut buf = vec![0u16; MAX_PATH as usize * 2];
    let len = unsafe { GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, 0) };
    if len == 0 || (len as usize) >= buf.len() {
        return None;
    }
    let s = String::from_utf16_lossy(&buf[..len as usize]);
    Some(s.strip_prefix(r"\\?\").unwrap_or(&s).to_string())
}

fn context_to_registers(ctx: &CONTEXT) -> RegisterState {
    RegisterState {
        rax: ctx.Rax,
        rbx: ctx.Rbx,
        rcx: ctx.Rcx,
        rdx: ctx.Rdx,
        rsi: ctx.Rsi,
        rdi: ctx.Rdi,
        rbp: ctx.Rbp,
        rsp: ctx.Rsp,
        r8: ctx.R8,
        r9: ctx.R9,
        r10: ctx.R10,
        r11: ctx.R11,
        r12: ctx.R12,
        r13: ctx.R13,
        r14: ctx.R14,
        r15: ctx.R15,
        rip: ctx.Rip,
        rflags: ctx.EFlags as u64,
        mxcsr: ctx.MxCsr,
    }
}

fn apply_registers_to_context(regs: &RegisterState, ctx: &mut CONTEXT) {
    ctx.Rax = regs.rax;
    ctx.Rbx = regs.rbx;
    ctx.Rcx = regs.rcx;
    ctx.Rdx = regs.rdx;
    ctx.Rsi = regs.rsi;
    ctx.Rdi = regs.rdi;
    ctx.Rbp = regs.rbp;
    ctx.Rsp = regs.rsp;
    ctx.R8 = regs.r8;
    ctx.R9 = regs.r9;
    ctx.R10 = regs.r10;
    ctx.R11 = regs.r11;
    ctx.R12 = regs.r12;
    ctx.R13 = regs.r13;
    ctx.R14 = regs.r14;
    ctx.R15 = regs.r15;
    ctx.Rip = regs.rip;
    ctx.EFlags = regs.rflags as u32;
    ctx.MxCsr = regs.mxcsr;
}

fn decode_win32_prot(protect: u32) -> MemoryProtection {
    let base = protect & 0xFF;
    MemoryProtection {
        read: matches!(
            base,
            PAGE_READONLY
                | PAGE_READWRITE
                | PAGE_WRITECOPY
                | PAGE_EXECUTE_READ
                | PAGE_EXECUTE_READWRITE
                | PAGE_EXECUTE_WRITECOPY
        ),
        write: matches!(
            base,
            PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
        ),
        execute: matches!(
            base,
            PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
        ),
        guard: (protect & PAGE_GUARD) != 0,
    }
}

pub fn suspend_thread(tid: u32) -> Result<u32> {
    let handle = open_thread_for(tid, THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION)?;
    let previous = unsafe { SuspendThread(handle) };
    close_handle(handle);
    if previous == u32::MAX {
        return Err(last_os_error("SuspendThread"));
    }
    Ok(previous)
}

pub fn resume_thread(tid: u32) -> Result<u32> {
    let handle = open_thread_for(tid, THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION)?;
    let previous = unsafe { ResumeThread(handle) };
    close_handle(handle);
    if previous == u32::MAX {
        return Err(last_os_error("ResumeThread"));
    }
    Ok(previous)
}

pub fn terminate_thread(tid: u32, exit_code: u32) -> Result<()> {
    let handle = open_thread_for(tid, THREAD_TERMINATE)?;
    let ok = unsafe { TerminateThread(handle, exit_code) };
    close_handle(handle);
    if ok == FALSE {
        return Err(last_os_error("TerminateThread"));
    }
    Ok(())
}

pub fn query_thread_teb(tid: u32) -> Option<Address> {
    let handle = open_thread_for(tid, THREAD_QUERY_INFORMATION).ok()?;
    let mut info = [0u8; 48];
    let status = unsafe {
        NtQueryInformationThread(
            handle,
            0,
            info.as_mut_ptr().cast(),
            info.len() as u32,
            null_mut(),
        )
    };
    close_handle(handle);
    if status < 0 {
        return None;
    }
    let teb = u64::from_le_bytes([
        info[8], info[9], info[10], info[11], info[12], info[13], info[14], info[15],
    ]);
    (teb != 0).then_some(teb)
}

fn open_thread_for(tid: u32, access: u32) -> Result<HANDLE> {
    let handle = unsafe { OpenThread(access, FALSE, tid) };
    if handle.is_null() {
        return Err(last_os_error("OpenThread"));
    }
    Ok(handle)
}

fn thread_suspend_count(tid: u32) -> Option<u32> {
    let handle = open_thread_for(tid, THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION).ok()?;
    let previous = unsafe { SuspendThread(handle) };
    if previous != u32::MAX {
        unsafe { ResumeThread(handle) };
    }
    close_handle(handle);
    (previous != u32::MAX).then_some(previous)
}

pub fn kernel_export_address(export: &str) -> Result<u64> {
    let module_name = to_wide_null("kernel32.dll");
    let module = unsafe { GetModuleHandleW(module_name.as_ptr()) };
    if module.is_null() {
        return Err(last_os_error("GetModuleHandleW(kernel32)"));
    }
    let export_name = std::ffi::CString::new(export)
        .map_err(|_| RdbgError::InvalidFormat("invalid export name".into()))?;
    let proc = unsafe { GetProcAddress(module, export_name.as_ptr().cast()) };
    if proc.is_none() {
        return Err(last_os_error("GetProcAddress"));
    }
    Ok(proc.map(|f| f as usize as u64).unwrap_or(0))
}

pub fn remote_alloc(process: HANDLE, size: usize) -> Result<u64> {
    let ptr = unsafe {
        VirtualAllocEx(
            process,
            null(),
            size.max(1),
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    };
    if ptr.is_null() {
        return Err(last_os_error("VirtualAllocEx"));
    }
    Ok(ptr as u64)
}

pub fn remote_free(process: HANDLE, address: u64) {
    unsafe {
        VirtualFreeEx(process, address as *mut core::ffi::c_void, 0, MEM_RELEASE);
    }
}

fn remote_thread_start(address: u64) -> LPTHREAD_START_ROUTINE {
    if address == 0 {
        return None;
    }
    Some(unsafe { std::mem::transmute::<u64, unsafe extern "system" fn(*mut core::ffi::c_void) -> u32>(address) })
}

pub fn remote_create_thread(process: HANDLE, start: u64, param: u64) -> Result<HANDLE> {
    let handle = unsafe {
        CreateRemoteThread(
            process,
            null(),
            0,
            remote_thread_start(start),
            param as *const core::ffi::c_void,
            0,
            null_mut(),
        )
    };
    if handle.is_null() {
        return Err(last_os_error("CreateRemoteThread"));
    }
    Ok(handle)
}

pub fn wait_remote_thread(handle: HANDLE, timeout_ms: u32) -> bool {
    unsafe { WaitForSingleObject(handle, timeout_ms) == 0 }
}

pub fn remote_thread_exit_code(handle: HANDLE) -> Result<u32> {
    let mut code: u32 = 0;
    let ok = unsafe { GetExitCodeThread(handle, &mut code) };
    if ok == FALSE {
        return Err(last_os_error("GetExitCodeThread"));
    }
    Ok(code)
}

pub fn debug_break_process(process: HANDLE) -> Result<()> {
    let ok = unsafe { DebugBreakProcess(process) };
    if ok == FALSE {
        return Err(last_os_error("DebugBreakProcess"));
    }
    Ok(())
}

fn utf16_z_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}
