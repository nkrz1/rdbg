pub type Address = u64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    X86,
    X64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryProtection {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
    pub guard: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryRegion {
    pub base: Address,
    pub size: u64,
    pub protection: MemoryProtection,
    pub is_private: bool,
    pub label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleInfo {
    pub name: String,
    pub path: String,
    pub base: Address,
    pub size: u64,
    pub entry_point: Address,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadInfo {
    pub tid: u32,
    pub start_address: Address,
    pub teb_address: Address,
    pub instruction_pointer: Address,
    pub suspended: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RegisterState {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub rsp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub rflags: u64,
    pub mxcsr: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BreakpointKind {
    Software,
    Hardware { slot: u8, size: u8 },
    Memory { size: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Breakpoint {
    pub id: u32,
    pub address: Address,
    pub kind: BreakpointKind,
    pub enabled: bool,
    pub hit_count: u64,
    pub condition: Option<String>,
    pub original_byte: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchRecord {
    pub module: String,
    pub rva: u64,
    pub original: Vec<u8>,
    pub patched: Vec<u8>,
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopReason {
    InitialBreak,
    Breakpoint(u32),
    SingleStep,
    Exception { code: u32, first_chance: bool },
    DllLoad(String),
    DllUnload(String),
    ThreadCreate(u32),
    ThreadExit(u32),
    DebugString(String),
    ProcessExit(u32),
    UserPause,
}
