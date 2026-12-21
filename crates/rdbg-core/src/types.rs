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
    pub allocation_protection: MemoryProtection,
    pub is_private: bool,
    pub is_image: bool,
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
    pub skip_count: u32,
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

#[cfg(test)]
mod tests {
    use super::{
        Arch, Breakpoint, BreakpointKind, MemoryProtection, MemoryRegion, ModuleInfo, PatchRecord,
        RegisterState, StopReason, ThreadInfo,
    };

    #[test]
    fn register_state_default_is_all_zero() {
        let regs = RegisterState::default();
        assert_eq!(regs.rax, 0);
        assert_eq!(regs.rbx, 0);
        assert_eq!(regs.rcx, 0);
        assert_eq!(regs.rdx, 0);
        assert_eq!(regs.rsp, 0);
        assert_eq!(regs.rbp, 0);
        assert_eq!(regs.rip, 0);
        assert_eq!(regs.r15, 0);
        assert_eq!(regs.rflags, 0);
        assert_eq!(regs.mxcsr, 0);
    }

    #[test]
    fn register_state_equality_compares_fields() {
        let a = RegisterState::default();
        let mut b = RegisterState::default();
        assert_eq!(a, b);
        b.rip = 0x1400_0000;
        assert_ne!(a, b);
    }

    #[test]
    fn arch_variants_are_distinct_and_copyable() {
        let arch = Arch::X64;
        let copy = arch;
        assert_eq!(arch, copy);
        assert_ne!(Arch::X86, Arch::X64);
    }

    #[test]
    fn memory_protection_compares_all_flags() {
        let rwx = MemoryProtection {
            read: true,
            write: true,
            execute: true,
            guard: false,
        };
        let rx = MemoryProtection {
            read: true,
            write: false,
            execute: true,
            guard: false,
        };
        assert_ne!(rwx, rx);
    }

    #[test]
    fn memory_region_clones_label() {
        let protection = MemoryProtection {
            read: true,
            write: false,
            execute: true,
            guard: false,
        };
        let region = MemoryRegion {
            base: 0x1000,
            size: 0x2000,
            protection,
            allocation_protection: protection,
            is_private: true,
            is_image: false,
            label: Some("code".into()),
        };
        let copy = region.clone();
        assert_eq!(copy, region);
        assert_eq!(copy.label.as_deref(), Some("code"));
    }

    #[test]
    fn module_and_thread_info_compare_fields() {
        let module = ModuleInfo {
            name: "app.exe".into(),
            path: "C:\\app.exe".into(),
            base: 0x14000_0000,
            size: 0x1000,
            entry_point: 0x14000_1000,
        };
        assert_eq!(module.clone(), module);
        let thread = ThreadInfo {
            tid: 42,
            start_address: 0x14000_1000,
            teb_address: 0x7ff0,
            instruction_pointer: 0x14000_1010,
            suspended: false,
        };
        assert_eq!(thread.clone(), thread);
    }

    #[test]
    fn breakpoint_kinds_compare_payload() {
        assert_eq!(BreakpointKind::Software, BreakpointKind::Software);
        assert_ne!(
            BreakpointKind::Hardware { slot: 0, size: 1 },
            BreakpointKind::Hardware { slot: 1, size: 1 }
        );
        assert_ne!(
            BreakpointKind::Memory { size: 4 },
            BreakpointKind::Memory { size: 8 }
        );
    }

    #[test]
    fn breakpoint_holds_condition_and_original_byte() {
        let bp = Breakpoint {
            id: 1,
            address: 0x14000_1000,
            kind: BreakpointKind::Software,
            enabled: true,
            hit_count: 3,
            skip_count: 0,
            condition: Some("rax == 1".into()),
            original_byte: Some(0xCC),
        };
        assert_eq!(bp.condition.as_deref(), Some("rax == 1"));
        assert_eq!(bp.original_byte, Some(0xCC));
        assert_eq!(bp.clone(), bp);
    }

    #[test]
    fn patch_record_stores_original_and_patched_bytes() {
        let record = PatchRecord {
            module: "app.exe".into(),
            rva: 0x1000,
            original: vec![0x90],
            patched: vec![0xCC],
            description: Some("nop to int3".into()),
        };
        assert_eq!(record.original, vec![0x90]);
        assert_eq!(record.patched, vec![0xCC]);
        assert_eq!(record.clone(), record);
    }

    #[test]
    fn stop_reason_variants_compare() {
        assert_eq!(StopReason::Breakpoint(1), StopReason::Breakpoint(1));
        assert_ne!(StopReason::Breakpoint(1), StopReason::Breakpoint(2));
        assert_ne!(StopReason::InitialBreak, StopReason::SingleStep);
        assert_ne!(
            StopReason::Exception {
                code: 0xC000_0005,
                first_chance: true
            },
            StopReason::Exception {
                code: 0xC000_0005,
                first_chance: false
            }
        );
        assert_eq!(StopReason::DllLoad("a.dll".into()), StopReason::DllLoad("a.dll".into()));
        assert_eq!(StopReason::ThreadCreate(1), StopReason::ThreadCreate(1));
        assert_eq!(StopReason::DebugString("hi".into()), StopReason::DebugString("hi".into()));
        assert_eq!(StopReason::ProcessExit(0), StopReason::ProcessExit(0));
        assert_eq!(StopReason::UserPause, StopReason::UserPause);
    }
}
