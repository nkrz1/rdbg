use std::env;
use std::mem::{size_of, zeroed};
use std::path::Path;

use rdbg_core::{Address, ModuleInfo, Result};
use windows_sys::Win32::Foundation::{HANDLE, HWND};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetForegroundWindow, GetGUIThreadInfo, GetWindowTextW, GetWindowThreadProcessId, GUITHREADINFO,
};

use crate::breakpoints::BreakpointManager;
use crate::ffi;
use crate::guards::resolve_module_export;

#[derive(Debug, Clone)]
pub struct MessageBoxHook {
    pub api: String,
    pub address: Address,
    pub breakpoint_id: u32,
}

#[derive(Debug, Clone)]
pub struct InputFocusState {
    pub target_pid: u32,
    pub foreground_hwnd: usize,
    pub foreground_belongs_to_target: bool,
    pub foreground_title: String,
    pub focus_hwnd: usize,
    pub active_hwnd: usize,
    pub gui_flags: u32,
}

pub fn install_messagebox_tracer(
    process: HANDLE,
    modules: &[ModuleInfo],
    breakpoints: &mut BreakpointManager,
) -> Result<Vec<MessageBoxHook>> {
    const APIS: &[&str] = &[
        "MessageBoxA",
        "MessageBoxW",
        "MessageBoxExA",
        "MessageBoxExW",
    ];
    let mut hooks = Vec::new();
    for &api in APIS {
        if let Some(addr) = resolve_module_export(modules, "user32.dll", api) {
            let bp_id = breakpoints.add_software(process, addr)?;
            hooks.push(MessageBoxHook {
                api: api.to_string(),
                address: addr,
                breakpoint_id: bp_id,
            });
        }
    }
    Ok(hooks)
}

pub fn inspect_input_state(target_pid: u32, active_tid: u32) -> InputFocusState {
    let fg: HWND = unsafe { GetForegroundWindow() };
    let mut fg_pid = 0u32;
    unsafe {
        GetWindowThreadProcessId(fg, &mut fg_pid);
    }
    let foreground_title = read_window_title(fg);

    let mut gui: GUITHREADINFO = unsafe { zeroed() };
    gui.cbSize = size_of::<GUITHREADINFO>() as u32;
    let has_gui = unsafe { GetGUIThreadInfo(active_tid, &mut gui) } != 0;

    InputFocusState {
        target_pid,
        foreground_hwnd: fg as usize,
        foreground_belongs_to_target: fg_pid == target_pid,
        foreground_title,
        focus_hwnd: if has_gui { gui.hwndFocus as usize } else { 0 },
        active_hwnd: if has_gui { gui.hwndActive as usize } else { 0 },
        gui_flags: if has_gui { gui.flags } else { 0 },
    }
}

pub fn build_sslkeylogfile_env(log_path: &Path) -> Vec<u16> {
    let mut block = Vec::new();
    let target_val = log_path.to_string_lossy().to_string();
    let mut has_key = false;

    for (k, v) in env::vars() {
        if k.eq_ignore_ascii_case("SSLKEYLOGFILE") {
            has_key = true;
            push_env_entry(&mut block, "SSLKEYLOGFILE", &target_val);
        } else {
            push_env_entry(&mut block, &k, &v);
        }
    }
    if !has_key {
        push_env_entry(&mut block, "SSLKEYLOGFILE", &target_val);
    }
    block.push(0);
    block
}

fn push_env_entry(block: &mut Vec<u16>, key: &str, val: &str) {
    let line = format!("{key}={val}");
    block.extend(ffi::to_wide_null(&line));
}

fn read_window_title(hwnd: HWND) -> String {
    if hwnd.is_null() {
        return String::new();
    }
    let mut buf = [0u16; 256];
    let len = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    if len <= 0 {
        return String::new();
    }
    String::from_utf16_lossy(&buf[..len as usize])
}
