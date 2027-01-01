mod sys;

use std::collections::HashMap;
use std::ffi::c_void;

use rdbg_core::{Address, MemorySource, RdbgError, Result};

pub use sys::CpuState;

pub const PAGE_SIZE: usize = 4096;
pub const MAX_TRACE_LIMIT: usize = 20_000;
pub const MAX_INSTRUCTIONS_LIMIT: u64 = 50_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    Address,
    Budget,
    Fault,
    Memory,
    NullRip,
    Edited,
}

impl StopReason {
    pub fn from_code(code: i32) -> Option<Self> {
        match code {
            sys::STOP_ADDRESS => Some(Self::Address),
            sys::STOP_BUDGET => Some(Self::Budget),
            sys::STOP_FAULT => Some(Self::Fault),
            sys::STOP_MEMORY => Some(Self::Memory),
            sys::STOP_NULL_RIP => Some(Self::NullRip),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Address => "ADDRESS",
            Self::Budget => "BUDGET",
            Self::Fault => "FAULT",
            Self::Memory => "MEMORY",
            Self::NullRip => "NULL_RIP",
            Self::Edited => "EDITED",
        }
    }

    pub fn is_failure(self) -> bool {
        matches!(self, Self::Fault | Self::Memory | Self::NullRip)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmulationStep {
    pub rip: Address,
    pub bytes: Vec<u8>,
    pub insn_type: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryWrite {
    pub address: Address,
    pub bytes: Vec<u8>,
    pub after_step: u64,
}

#[derive(Debug, Clone)]
pub struct EmulationConfig {
    pub start: Address,
    pub stop: Address,
    pub max_instructions: u64,
    pub trace_enabled: bool,
    pub trace_limit: usize,
    pub initial: CpuState,
}

impl Default for EmulationConfig {
    fn default() -> Self {
        Self {
            start: 0,
            stop: 0,
            max_instructions: 100_000,
            trace_enabled: true,
            trace_limit: 2_000,
            initial: CpuState::default(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct EmulationResult {
    pub stop_reason: StopReason,
    pub executed: u64,
    pub initial: CpuState,
    pub cpu: CpuState,
    pub fault_address: Option<Address>,
    pub fault_is_write: bool,
    pub trace: Vec<EmulationStep>,
    pub writes: Vec<MemoryWrite>,
    pub fault_bytes: Vec<u8>,
    pub start: Address,
    pub stop: Address,
}

#[derive(Clone)]
struct Overlay {
    pages: HashMap<Address, Box<[u8; PAGE_SIZE]>>,
    writes: Vec<MemoryWrite>,
}

impl Overlay {
    fn new() -> Self {
        Self {
            pages: HashMap::new(),
            writes: Vec::new(),
        }
    }

    fn read_page(&mut self, page_base: Address, source: &dyn MemorySource) -> &mut [u8; PAGE_SIZE] {
        self.pages.entry(page_base).or_insert_with(|| {
            let mut page = Box::new([0u8; PAGE_SIZE]);
            if let Ok(n) = source.read_bytes(page_base, &mut page[..]) {
                let filled = n.min(PAGE_SIZE);
                if filled < PAGE_SIZE {
                    for byte in &mut page[filled..] {
                        *byte = 0;
                    }
                }
            }
            page
        })
    }
}

#[derive(Clone)]
pub struct EmulationState {
    initial: CpuState,
    cpu: CpuState,
    start: Address,
    stop: Address,
    executed: u64,
    trace_enabled: bool,
    trace_limit: usize,
    trace: Vec<EmulationStep>,
    overlay: Overlay,
}

impl EmulationState {
    pub fn new(
        initial: CpuState,
        start: Address,
        stop: Address,
        trace_enabled: bool,
        trace_limit: usize,
    ) -> Self {
        let mut cpu = initial;
        cpu.rip = start;
        Self {
            initial,
            cpu,
            start,
            stop,
            executed: 0,
            trace_enabled,
            trace_limit: trace_limit.min(MAX_TRACE_LIMIT),
            trace: Vec::new(),
            overlay: Overlay::new(),
        }
    }

    pub fn run(
        &mut self,
        source: &dyn MemorySource,
        max_instructions: u64,
    ) -> Result<EmulationResult> {
        let max = max_instructions
            .min(MAX_INSTRUCTIONS_LIMIT)
            .min(usize::MAX as u64) as usize;
        let mut ctx = EmuContext { source, state: self };
        let user = &mut ctx as *mut EmuContext<'_> as *mut c_void;
        let initial_ptr = &ctx.state.cpu as *const CpuState;
        let stop = ctx.state.stop;
        let raw = unsafe {
            sys::x64emu_run_memory(
                read_callback,
                write_callback,
                Some(step_callback),
                user,
                initial_ptr,
                stop,
                max,
            )
        };
        let stop_reason = StopReason::from_code(raw.reason).ok_or_else(|| {
            RdbgError::Unsupported(format!("unknown emulator stop reason {}", raw.reason))
        })?;
        let fault_address = (stop_reason == StopReason::Memory).then_some(raw.fault_address);
        ctx.state.cpu = raw.cpu;
        let mut fault_bytes = Vec::new();
        if stop_reason.is_failure() {
            let mut buf = [0u8; 15];
            if ctx.read(raw.cpu.rip, &mut buf) {
                fault_bytes = buf.to_vec();
            }
        }
        Ok(EmulationResult {
            stop_reason,
            executed: ctx.state.executed,
            initial: ctx.state.initial,
            cpu: raw.cpu,
            fault_address,
            fault_is_write: raw.fault_is_write != 0,
            trace: ctx.state.trace.clone(),
            writes: ctx.state.overlay.writes.clone(),
            fault_bytes,
            start: ctx.state.start,
            stop: ctx.state.stop,
        })
    }

    pub fn step(&mut self, source: &dyn MemorySource) -> Result<EmulationResult> {
        self.run(source, 1)
    }

    pub fn cpu(&self) -> CpuState {
        self.cpu
    }

    pub fn executed(&self) -> u64 {
        self.executed
    }

    pub fn set_register(&mut self, name: &str, value: u64) -> Result<()> {
        let lower = name.trim().to_ascii_lowercase();
        let index = match lower.as_str() {
            "rax" => Some(0),
            "rcx" => Some(1),
            "rdx" => Some(2),
            "rbx" => Some(3),
            "rsp" => Some(4),
            "rbp" => Some(5),
            "rsi" => Some(6),
            "rdi" => Some(7),
            "r8" => Some(8),
            "r9" => Some(9),
            "r10" => Some(10),
            "r11" => Some(11),
            "r12" => Some(12),
            "r13" => Some(13),
            "r14" => Some(14),
            "r15" => Some(15),
            _ => None,
        };
        if let Some(index) = index {
            self.cpu.gpr[index] = value;
            return Ok(());
        }
        match lower.as_str() {
            "rip" => self.cpu.rip = value,
            "rflags" | "eflags" => self.cpu.rflags = value,
            "fs_base" => self.cpu.fs_base = value,
            "gs_base" => self.cpu.gs_base = value,
            _ => {
                return Err(RdbgError::Unsupported(format!(
                    "unknown register: {name}"
                )))
            }
        }
        Ok(())
    }

    pub fn snapshot(&self, stop_reason: StopReason) -> EmulationResult {
        EmulationResult {
            stop_reason,
            executed: self.executed,
            initial: self.initial,
            cpu: self.cpu,
            fault_address: None,
            fault_is_write: false,
            trace: self.trace.clone(),
            writes: self.overlay.writes.clone(),
            fault_bytes: Vec::new(),
            start: self.start,
            stop: self.stop,
        }
    }
}

struct EmuContext<'a> {
    source: &'a dyn MemorySource,
    state: &'a mut EmulationState,
}

impl<'a> EmuContext<'a> {
    fn read(&self, address: Address, out: &mut [u8]) -> bool {
        let mut pos = 0usize;
        while pos < out.len() {
            let current = address.wrapping_add(pos as u64);
            let page_base = current & !(PAGE_SIZE as u64 - 1);
            let offset = (current - page_base) as usize;
            let chunk = (out.len() - pos).min(PAGE_SIZE - offset);
            if let Some(page) = self.state.overlay.pages.get(&page_base) {
                out[pos..pos + chunk].copy_from_slice(&page[offset..offset + chunk]);
            } else {
                match self.source.read_bytes(current, &mut out[pos..pos + chunk]) {
                    Ok(0) | Err(_) => return false,
                    Ok(n) if n == chunk => {}
                    Ok(n) => {
                        for byte in &mut out[pos + n..pos + chunk] {
                            *byte = 0;
                        }
                    }
                }
            }
            pos += chunk;
        }
        true
    }

    fn write(&mut self, address: Address, data: &[u8]) -> bool {
        let mut pos = 0usize;
        while pos < data.len() {
            let current = address.wrapping_add(pos as u64);
            let page_base = current & !(PAGE_SIZE as u64 - 1);
            let offset = (current - page_base) as usize;
            let chunk = (data.len() - pos).min(PAGE_SIZE - offset);
            let source = self.source;
            let page = self.state.overlay.read_page(page_base, source);
            page[offset..offset + chunk].copy_from_slice(&data[pos..pos + chunk]);
            pos += chunk;
        }
        self.state.overlay.writes.push(MemoryWrite {
            address,
            bytes: data.to_vec(),
            after_step: self.state.executed,
        });
        true
    }

    fn on_step(&mut self, rip: Address, bytes: &[u8], insn_type: u32) {
        self.state.executed = self.state.executed.saturating_add(1);
        if self.state.trace_enabled && self.state.trace.len() < self.state.trace_limit {
            self.state.trace.push(EmulationStep {
                rip,
                bytes: bytes.to_vec(),
                insn_type,
            });
        }
    }
}

unsafe extern "C" fn read_callback(
    user: *mut c_void,
    address: u64,
    buffer: *mut c_void,
    length: usize,
) -> bool {
    if user.is_null() || length > isize::MAX as usize {
        return false;
    }
    if buffer.is_null() {
        return length == 0;
    }
    let ctx = &*(user as *const EmuContext<'_>);
    let out = std::slice::from_raw_parts_mut(buffer as *mut u8, length);
    ctx.read(address, out)
}

unsafe extern "C" fn write_callback(
    user: *mut c_void,
    address: u64,
    buffer: *const c_void,
    length: usize,
) -> bool {
    if user.is_null() || length > isize::MAX as usize {
        return false;
    }
    if buffer.is_null() {
        return length == 0;
    }
    let ctx = &mut *(user as *mut EmuContext<'_>);
    let data = std::slice::from_raw_parts(buffer as *const u8, length);
    ctx.write(address, data)
}

unsafe extern "C" fn step_callback(
    user: *mut c_void,
    rip: u64,
    bytes: *const u8,
    length: u8,
    insn_type: u32,
) {
    if user.is_null() {
        return;
    }
    let ctx = &mut *(user as *mut EmuContext<'_>);
    let slice = if bytes.is_null() || length == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(bytes, length as usize)
    };
    ctx.on_step(rip, slice, insn_type);
}

pub fn emulate(source: &dyn MemorySource, config: &EmulationConfig) -> Result<EmulationResult> {
    let mut state = EmulationState::new(
        config.initial,
        config.start,
        config.stop,
        config.trace_enabled,
        config.trace_limit,
    );
    state.run(source, config.max_instructions)
}

pub fn cpu_state_from_registers(regs: &rdbg_core::RegisterState) -> CpuState {
    let mut state = CpuState::default();
    state.gpr[0] = regs.rax;
    state.gpr[1] = regs.rcx;
    state.gpr[2] = regs.rdx;
    state.gpr[3] = regs.rbx;
    state.gpr[4] = regs.rsp;
    state.gpr[5] = regs.rbp;
    state.gpr[6] = regs.rsi;
    state.gpr[7] = regs.rdi;
    state.gpr[8] = regs.r8;
    state.gpr[9] = regs.r9;
    state.gpr[10] = regs.r10;
    state.gpr[11] = regs.r11;
    state.gpr[12] = regs.r12;
    state.gpr[13] = regs.r13;
    state.gpr[14] = regs.r14;
    state.gpr[15] = regs.r15;
    state.rip = regs.rip;
    state.rflags = regs.rflags;
    state
}

pub const REGISTER_NAMES: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12",
    "r13", "r14", "r15",
];

fn format_bytes_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn format_emulation_failure(
    result: &EmulationResult,
    instruction_text: Option<&str>,
) -> Option<String> {
    let rip = result.cpu.rip;
    let bytes = format_bytes_hex(&result.fault_bytes);
    let instruction = match (bytes.is_empty(), instruction_text) {
        (true, _) => String::new(),
        (false, Some(text)) if !text.is_empty() => format!(" [{bytes}] ({text})"),
        (false, _) => format!(" [{bytes}]"),
    };
    match result.stop_reason {
        StopReason::Fault => Some(format!(
            "Emulation failed: instruction not supported by x64emu or invalid at 0x{rip:x}{instruction}"
        )),
        StopReason::Memory => Some(format!(
            "Emulation failed: memory {} refused at 0x{:x} while executing 0x{rip:x}{instruction}",
            if result.fault_is_write { "write" } else { "read" },
            result.fault_address.unwrap_or(0)
        )),
        StopReason::NullRip => Some(String::from(
            "Emulation failed: RIP is 0 (call or jump to address 0)",
        )),
        StopReason::Address | StopReason::Budget | StopReason::Edited => None,
    }
}

pub fn format_emulation_report(result: &EmulationResult, trace_limit: usize) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push(format!(
        "emulate start=0x{:x} stop={} max_reached_or_executed={} stop={} at rip=0x{:x}",
        result.start,
        if result.stop == 0 {
            String::from("-")
        } else {
            format!("0x{:x}", result.stop)
        },
        result.executed,
        result.stop_reason.label(),
        result.cpu.rip
    ));
    if let Some(addr) = result.fault_address {
        lines.push(format!(
            "memory fault at 0x{addr:x} during {}",
            if result.fault_is_write { "write" } else { "read" }
        ));
    }
    lines.push(format!(
        "registers rip=0x{:x} rsp=0x{:x} rbp=0x{:x} rax=0x{:x} rbx=0x{:x} rcx=0x{:x} rdx=0x{:x} rsi=0x{:x} rdi=0x{:x}",
        result.cpu.rip,
        result.cpu.gpr[4],
        result.cpu.gpr[5],
        result.cpu.gpr[0],
        result.cpu.gpr[3],
        result.cpu.gpr[1],
        result.cpu.gpr[2],
        result.cpu.gpr[6],
        result.cpu.gpr[7]
    ));
    lines.push(format!(
        "r8=0x{:x} r9=0x{:x} r10=0x{:x} r11=0x{:x} r12=0x{:x} r13=0x{:x} r14=0x{:x} r15=0x{:x} rflags=0x{:x}",
        result.cpu.gpr[8],
        result.cpu.gpr[9],
        result.cpu.gpr[10],
        result.cpu.gpr[11],
        result.cpu.gpr[12],
        result.cpu.gpr[13],
        result.cpu.gpr[14],
        result.cpu.gpr[15],
        result.cpu.rflags
    ));
    lines.push(format!(
        "memory writes: {}",
        result.writes.len()
    ));
    for write in result.writes.iter().take(200) {
        let hex: String = write
            .bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" ");
        lines.push(format!(
            "  0x{:x} ({} bytes, after step {}): {}",
            write.address,
            write.bytes.len(),
            write.after_step,
            hex
        ));
    }
    if result.writes.len() > 200 {
        lines.push(format!("  ... {} more writes", result.writes.len() - 200));
    }
    if result.trace.is_empty() {
        lines.push(String::from("trace: (empty)"));
    } else {
        lines.push(format!("trace: {} instructions", result.trace.len()));
        let shown = result.trace.iter().take(trace_limit);
        for (idx, step) in shown.enumerate() {
            let hex: String = step
                .bytes
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ");
            lines.push(format!(
                "  #{idx} 0x{:x}  {:<28} type={}",
                step.rip, hex, step.insn_type
            ));
        }
        if trace_limit < result.trace.len() {
            lines.push(format!(
                "  ... {} more instructions (use trace_limit)",
                result.trace.len() - trace_limit
            ));
        }
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use rdbg_core::{MemoryProtection, MemoryRegion};

    struct Blob {
        base: Address,
        bytes: Vec<u8>,
    }

    impl MemorySource for Blob {
        fn read_bytes(&self, address: Address, buf: &mut [u8]) -> Result<usize> {
            if address < self.base {
                return Ok(0);
            }
            let off = (address - self.base) as usize;
            if off >= self.bytes.len() {
                return Ok(0);
            }
            let n = (self.bytes.len() - off).min(buf.len());
            buf[..n].copy_from_slice(&self.bytes[off..off + n]);
            Ok(n)
        }

        fn regions(&self) -> Result<Vec<MemoryRegion>> {
            let protection = MemoryProtection {
                read: true,
                write: true,
                execute: true,
                guard: false,
            };
            Ok(vec![MemoryRegion {
                base: self.base,
                size: self.bytes.len() as u64,
                protection,
                allocation_protection: protection,
                is_private: false,
                is_image: true,
                label: None,
            }])
        }
    }

    fn blob(code: &[u8]) -> Blob {
        Blob {
            base: 0x1000_0000,
            bytes: code.to_vec(),
        }
    }

    #[test]
    fn stop_address_stops_before_executing_it() {
        // mov eax, 1 ; mov ebx, 2 ; nop
        let mem = blob(&[0xb8, 1, 0, 0, 0, 0xbb, 2, 0, 0, 0, 0x90]);
        let mut config = EmulationConfig::default();
        config.start = 0x1000_0000;
        config.stop = 0x1000_000a;
        let result = emulate(&mem, &config).unwrap();
        assert_eq!(result.stop_reason, StopReason::Address);
        assert_eq!(result.executed, 2);
        assert_eq!(result.cpu.gpr[0], 1);
        assert_eq!(result.cpu.gpr[3], 2);
        assert_eq!(result.cpu.rip, 0x1000_000a);
    }

    #[test]
    fn budget_stops_after_max_instructions() {
        // nop ; nop ; nop
        let mem = blob(&[0x90, 0x90, 0x90]);
        let mut config = EmulationConfig::default();
        config.start = 0x1000_0000;
        config.max_instructions = 2;
        let result = emulate(&mem, &config).unwrap();
        assert_eq!(result.stop_reason, StopReason::Budget);
        assert_eq!(result.executed, 2);
        assert_eq!(result.cpu.rip, 0x1000_0002);
    }

    #[test]
    fn memory_writes_stay_in_local_overlay() {
        // mov qword ptr [rsp], 0x1122334455667788 ; nop
        let mem = blob(&[
            0x48, 0xb8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x50,
        ]);
        let mut config = EmulationConfig::default();
        config.start = 0x1000_0000;
        config.max_instructions = 2;
        config.initial.gpr[4] = 0x2000_0008;
        let result = emulate(&mem, &config).unwrap();
        assert_eq!(result.stop_reason, StopReason::Budget);
        assert_eq!(result.writes.len(), 1);
        assert_eq!(result.writes[0].address, 0x2000_0000);
        assert_eq!(
            result.writes[0].bytes,
            vec![0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11]
        );
    }

    #[test]
    fn unreadable_memory_reports_memory_stop() {
        // mov rax, [rsp] with rsp pointing at unmapped memory
        let mem = blob(&[0x48, 0x8b, 0x04, 0x24]);
        let mut config = EmulationConfig::default();
        config.start = 0x1000_0000;
        config.initial.gpr[4] = 0x3000_0000;
        let result = emulate(&mem, &config).unwrap();
        assert_eq!(result.stop_reason, StopReason::Memory);
        assert_eq!(result.fault_address, Some(0x3000_0000));
        assert!(!result.fault_is_write);
    }

    #[test]
    fn trace_records_steps_up_to_limit() {
        // nop ; nop ; nop ; nop
        let mem = blob(&[0x90, 0x90, 0x90, 0x90]);
        let mut config = EmulationConfig::default();
        config.start = 0x1000_0000;
        config.max_instructions = 4;
        config.trace_limit = 2;
        let result = emulate(&mem, &config).unwrap();
        assert_eq!(result.trace.len(), 2);
        assert_eq!(result.trace[0].rip, 0x1000_0000);
        assert_eq!(result.trace[1].bytes, vec![0x90]);
    }

    #[test]
    fn cpu_state_maps_register_state_fields() {
        let mut regs = rdbg_core::RegisterState::default();
        regs.rax = 1;
        regs.rsp = 4;
        regs.r15 = 15;
        regs.rip = 0x1000;
        regs.rflags = 0x202;
        let state = cpu_state_from_registers(&regs);
        assert_eq!(state.gpr[0], 1);
        assert_eq!(state.gpr[4], 4);
        assert_eq!(state.gpr[15], 15);
        assert_eq!(state.rip, 0x1000);
        assert_eq!(state.rflags, 0x202);
    }

    #[test]
    fn stepping_keeps_overlay_and_registers_between_steps() {
        // mov eax, 0x11223344 ; push rax ; pop rbx
        let mem = blob(&[0xb8, 0x44, 0x33, 0x22, 0x11, 0x50, 0x5b]);
        let mut initial = CpuState::default();
        initial.gpr[4] = 0x2000_0000;
        let mut state = EmulationState::new(initial, 0x1000_0000, 0, true, 100);
        let first = state.step(&mem).unwrap();
        assert_eq!(first.executed, 1);
        assert_eq!(first.cpu.gpr[0], 0x1122_3344);
        assert_eq!(first.cpu.rip, 0x1000_0005);
        assert_eq!(first.trace.len(), 1);
        let second = state.step(&mem).unwrap();
        assert_eq!(second.executed, 2);
        assert_eq!(second.cpu.rip, 0x1000_0006);
        assert_eq!(second.cpu.gpr[4], 0x1FFF_FFF8);
        assert_eq!(second.writes.len(), 1);
        assert_eq!(second.trace.len(), 2);
        let third = state.step(&mem).unwrap();
        assert_eq!(third.executed, 3);
        assert_eq!(third.cpu.gpr[3], 0x1122_3344);
        assert_eq!(third.cpu.gpr[4], 0x2000_0000);
        assert_eq!(third.trace.len(), 3);
    }

    #[test]
    fn set_register_changes_value_used_by_next_step() {
        // add rax, 1 ; add rax, 1
        let mem = blob(&[0x48, 0x83, 0xc0, 0x01, 0x48, 0x83, 0xc0, 0x01]);
        let mut state = EmulationState::new(CpuState::default(), 0x1000_0000, 0, true, 100);
        let first = state.step(&mem).unwrap();
        assert_eq!(first.cpu.gpr[0], 1);
        state.set_register("rax", 0x100).unwrap();
        state.set_register("RIP", 0x1000_0000).unwrap();
        let snapshot = state.snapshot(StopReason::Edited);
        assert_eq!(snapshot.cpu.gpr[0], 0x100);
        assert_eq!(snapshot.cpu.rip, 0x1000_0000);
        let second = state.step(&mem).unwrap();
        assert_eq!(second.cpu.gpr[0], 0x101);
        assert_eq!(second.executed, 2);
    }

    #[test]
    fn set_register_rejects_unknown_name() {
        let mut state = EmulationState::new(CpuState::default(), 0x1000_0000, 0, true, 100);
        let err = state.set_register("eax", 1).unwrap_err();
        assert!(err.to_string().contains("unknown register: eax"));
    }

    #[test]
    fn stepping_stops_at_stop_address_without_progress() {
        let mem = blob(&[0x90, 0x90]);
        let mut state = EmulationState::new(CpuState::default(), 0x1000_0000, 0x1000_0000, true, 10);
        let result = state.step(&mem).unwrap();
        assert_eq!(result.stop_reason, StopReason::Address);
        assert_eq!(result.executed, 0);
        assert_eq!(state.cpu().rip, 0x1000_0000);
    }

    #[test]
    fn failure_message_describes_unsupported_instruction() {
        // ud2 is not handled by the emulator
        let mem = blob(&[0x0f, 0x0b]);
        let mut config = EmulationConfig::default();
        config.start = 0x1000_0000;
        let result = emulate(&mem, &config).unwrap();
        let message = format_emulation_failure(&result, Some("ud2")).unwrap();
        assert!(message.contains("Emulation failed"), "{message}");
        assert!(message.contains("0x10000000"), "{message}");
        assert!(message.contains("0f 0b"), "{message}");
        assert!(message.contains("ud2"), "{message}");
    }

    #[test]
    fn failure_message_is_none_for_budget_and_address() {
        let mem = blob(&[0x90, 0x90]);
        let mut config = EmulationConfig::default();
        config.start = 0x1000_0000;
        config.max_instructions = 1;
        let result = emulate(&mem, &config).unwrap();
        assert!(format_emulation_failure(&result, None).is_none());
        config.max_instructions = 10;
        config.stop = 0x1000_0002;
        let result = emulate(&mem, &config).unwrap();
        assert_eq!(result.stop_reason, StopReason::Address);
        assert!(format_emulation_failure(&result, None).is_none());
    }

    #[test]
    fn report_contains_stop_reason_and_trace_count() {
        let mem = blob(&[0x90, 0x90]);
        let mut config = EmulationConfig::default();
        config.start = 0x1000_0000;
        config.max_instructions = 1;
        let result = emulate(&mem, &config).unwrap();
        let lines = format_emulation_report(&result, 10);
        assert!(lines[0].contains("stop=BUDGET"));
        assert!(lines.iter().any(|l| l.contains("trace: 1 instructions")));
    }
}
