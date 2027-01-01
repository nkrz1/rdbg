use std::ffi::c_void;

pub const STOP_ADDRESS: i32 = 0;
pub const STOP_BUDGET: i32 = 1;
pub const STOP_FAULT: i32 = 2;
pub const STOP_MEMORY: i32 = 3;
pub const STOP_NULL_RIP: i32 = 4;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuState {
    pub gpr: [u64; 16],
    pub rip: u64,
    pub rflags: u64,
    pub fs_base: u64,
    pub gs_base: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct RunResult2 {
    pub ok: i32,
    pub reason: i32,
    pub executed: u64,
    pub cpu: CpuState,
    pub fault_address: u64,
    pub fault_is_write: i32,
}

pub type ReadFn = unsafe extern "C" fn(*mut c_void, u64, *mut c_void, usize) -> bool;
pub type WriteFn = unsafe extern "C" fn(*mut c_void, u64, *const c_void, usize) -> bool;
pub type StepFn = unsafe extern "C" fn(*mut c_void, u64, *const u8, u8, u32);

extern "C" {
    pub fn x64emu_run_memory(
        read_fn: ReadFn,
        write_fn: WriteFn,
        step_fn: Option<StepFn>,
        user: *mut c_void,
        initial: *const CpuState,
        stop_address: u64,
        max_instructions: usize,
    ) -> RunResult2;
}
