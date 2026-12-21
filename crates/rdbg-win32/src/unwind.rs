use rdbg_core::{Address, MemorySource, RegisterState};

use rdbg_pe::PeRuntimeFunction;

const UNW_FLAG_EHANDLER: u8 = 0x1;
const UNW_FLAG_UHANDLER: u8 = 0x2;
const UNW_FLAG_CHAININFO: u8 = 0x4;
const MAX_UNWIND_DEPTH: usize = 8;
const MAX_SCOPE_ENTRIES: u32 = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnwindOutcome {
    pub registers: RegisterState,
    pub via: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnwindHeader {
    pub version: u8,
    pub flags: u8,
    pub prolog_size: u8,
    pub code_count: u8,
    pub frame_reg: u8,
    pub frame_offset: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SehHandler {
    pub function: Address,
    pub handler: Address,
    pub scope_begin: Option<Address>,
    pub scope_end: Option<Address>,
    pub jump_target: Option<Address>,
}

fn read_bytes_at(mem: &dyn MemorySource, address: Address, len: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; len];
    let mut filled = 0usize;
    while filled < len {
        let n = mem
            .read_bytes(address.checked_add(filled as u64)?, &mut buf[filled..])
            .ok()?;
        if n == 0 {
            return None;
        }
        filled += n;
    }
    Some(buf)
}

fn read_u32(mem: &dyn MemorySource, address: Address) -> Option<u32> {
    let b = read_bytes_at(mem, address, 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64(mem: &dyn MemorySource, address: Address) -> Option<u64> {
    let b = read_bytes_at(mem, address, 8)?;
    Some(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

pub fn parse_unwind_header(bytes: &[u8]) -> Option<UnwindHeader> {
    if bytes.len() < 4 {
        return None;
    }
    let version = bytes[0] & 0x7;
    if version != 1 && version != 2 {
        return None;
    }
    Some(UnwindHeader {
        version,
        flags: bytes[0] >> 3,
        prolog_size: bytes[1],
        code_count: bytes[2],
        frame_reg: bytes[3] & 0xF,
        frame_offset: bytes[3] >> 4,
    })
}

pub fn read_reg(regs: &RegisterState, index: u8) -> Option<u64> {
    Some(match index {
        0 => regs.rax,
        1 => regs.rcx,
        2 => regs.rdx,
        3 => regs.rbx,
        4 => regs.rsp,
        5 => regs.rbp,
        6 => regs.rsi,
        7 => regs.rdi,
        8 => regs.r8,
        9 => regs.r9,
        10 => regs.r10,
        11 => regs.r11,
        12 => regs.r12,
        13 => regs.r13,
        14 => regs.r14,
        15 => regs.r15,
        _ => return None,
    })
}

pub fn write_reg(regs: &mut RegisterState, index: u8, value: u64) -> bool {
    match index {
        0 => regs.rax = value,
        1 => regs.rcx = value,
        2 => regs.rdx = value,
        3 => regs.rbx = value,
        4 => regs.rsp = value,
        5 => regs.rbp = value,
        6 => regs.rsi = value,
        7 => regs.rdi = value,
        8 => regs.r8 = value,
        9 => regs.r9 = value,
        10 => regs.r10 = value,
        11 => regs.r11 = value,
        12 => regs.r12 = value,
        13 => regs.r13 = value,
        14 => regs.r14 = value,
        15 => regs.r15 = value,
        _ => return false,
    }
    true
}

fn slot_u32(codes: &[u8], next_slot: usize) -> Option<u32> {
    let off = next_slot * 2;
    let b = codes.get(off..off + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn slot_u16(codes: &[u8], next_slot: usize) -> Option<u16> {
    let off = next_slot * 2;
    let b = codes.get(off..off + 2)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn extra_slots(op: u8, op_info: u8) -> usize {
    match op {
        1 => {
            if op_info == 0 {
                1
            } else {
                2
            }
        }
        4 | 8 => 1,
        5 | 9 => 2,
        _ => 0,
    }
}

fn apply_unwind_codes(
    mem: &dyn MemorySource,
    codes: &[u8],
    header: &UnwindHeader,
    regs: &mut RegisterState,
    prolog_limit: Option<u16>,
) -> Option<bool> {
    let mut machframe = false;
    let mut slot = 0usize;
    while slot < header.code_count as usize {
        let off = slot * 2;
        let code_offset = *codes.get(off)?;
        let info = *codes.get(off + 1)?;
        let op = info & 0xF;
        let op_info = info >> 4;
        let next = slot + 1;
        if let Some(limit) = prolog_limit {
            if code_offset as u16 > limit {
                slot += 1 + extra_slots(op, op_info);
                continue;
            }
        }
        match op {
            0 => {
                let value = read_u64(mem, regs.rsp)?;
                write_reg(regs, op_info, value);
                regs.rsp = regs.rsp.wrapping_add(8);
            }
            1 => {
                let size = if op_info == 0 {
                    slot_u16(codes, next)? as u64 * 8
                } else {
                    slot_u32(codes, next)? as u64
                };
                regs.rsp = regs.rsp.wrapping_add(size);
            }
            2 => {
                regs.rsp = regs.rsp.wrapping_add(op_info as u64 * 8 + 8);
            }
            3 => {}
            4 => {
                let frame_off = slot_u16(codes, next)? as u64 * 8;
                let value = read_u64(mem, regs.rsp.wrapping_add(frame_off))?;
                write_reg(regs, op_info, value);
            }
            5 => {
                let frame_off = slot_u32(codes, next)? as u64;
                let value = read_u64(mem, regs.rsp.wrapping_add(frame_off))?;
                write_reg(regs, op_info, value);
            }
            8 | 9 => {}
            10 => {
                if op_info == 1 {
                    regs.rsp = regs.rsp.wrapping_add(8);
                }
                let rip = read_u64(mem, regs.rsp)?;
                let new_rsp = read_u64(mem, regs.rsp.wrapping_add(24))?;
                regs.rip = rip;
                regs.rsp = new_rsp;
                machframe = true;
            }
            _ => {}
        }
        slot += 1 + extra_slots(op, op_info);
    }
    Some(machframe)
}

fn unwind_by_rva(
    mem: &dyn MemorySource,
    module_base: Address,
    module_size: u64,
    unwind_rva: u32,
    regs: &mut RegisterState,
    depth: usize,
    visited: &mut Vec<u32>,
    prolog_limit: Option<u16>,
) -> Option<(bool, Option<u32>)> {
    if depth >= MAX_UNWIND_DEPTH || visited.contains(&unwind_rva) {
        return None;
    }
    if unwind_rva == 0 || unwind_rva as u64 >= module_size {
        return None;
    }
    let info_addr = module_base.checked_add(unwind_rva as u64)?;
    let bytes = read_bytes_at(mem, info_addr, 4)?;
    let header = parse_unwind_header(&bytes)?;
    let codes_len = (header.code_count as usize + 1) * 2;
    if unwind_rva as u64 + 4 + codes_len as u64 > module_size {
        return None;
    }
    let codes = read_bytes_at(mem, info_addr.checked_add(4)?, codes_len)?;
    visited.push(unwind_rva);
    if header.frame_reg != 0 && prolog_limit.is_none() {
        let fp = read_reg(regs, header.frame_reg)?;
        regs.rsp = fp.wrapping_sub(header.frame_offset as u64 * 16);
    }
    let machframe = apply_unwind_codes(mem, &codes, &header, regs, prolog_limit)?;
    let tail_rva = 4 + (((header.code_count as usize + 1) & !1) * 2) as u64;
    if unwind_rva as u64 + tail_rva + 12 > module_size {
        return None;
    }
    if header.flags & UNW_FLAG_CHAININFO != 0 {
        let begin_rva = read_u32(mem, info_addr.checked_add(tail_rva)?)?;
        let end_rva = read_u32(mem, info_addr.checked_add(tail_rva + 4)?)?;
        let chained_rva = read_u32(mem, info_addr.checked_add(tail_rva + 8)?)?;
        if begin_rva >= end_rva || end_rva as u64 > module_size {
            return None;
        }
        if chained_rva == 0 || chained_rva as u64 >= module_size {
            return None;
        }
        let (chain_mach, _) = unwind_by_rva(
            mem,
            module_base,
            module_size,
            chained_rva,
            regs,
            depth + 1,
            visited,
            None,
        )?;
        return Some((machframe || chain_mach, None));
    }
    let handler_rva = if header.flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER) != 0 {
        read_u32(mem, info_addr.checked_add(tail_rva)?).filter(|rva| {
            *rva != 0 && *rva as u64 <= module_size
        })
    } else {
        None
    };
    Some((machframe, handler_rva))
}

fn find_runtime_function(
    funcs: &[PeRuntimeFunction],
    rva: u32,
) -> Option<&PeRuntimeFunction> {
    funcs
        .iter()
        .find(|f| rva >= f.begin_rva && rva < f.end_rva)
        .or_else(|| {
            let index = funcs.partition_point(|f| f.begin_rva <= rva);
            index
                .checked_sub(1)
                .and_then(|i| funcs.get(i))
                .filter(|f| rva >= f.begin_rva && rva < f.end_rva)
        })
}

/// Decode the remaining epilogue starting at RIP (pops, `add rsp`, `lea rsp`,
/// `mov rsp, rbp`, then `ret`). Returns the caller context when RIP is inside
/// a recognizable epilogue.
fn emulate_epilogue(mem: &dyn MemorySource, regs: &RegisterState) -> Option<RegisterState> {
    let mut out = regs.clone();
    let mut pc = regs.rip;
    let mut total = 0usize;
    for _ in 0..16 {
        let b = read_bytes_at(mem, pc, 7)?;
        let consumed = match b[0] {
            0x58..=0x5F => {
                let value = read_u64(mem, out.rsp)?;
                if !write_reg(&mut out, b[0] - 0x58, value) {
                    return None;
                }
                out.rsp = out.rsp.wrapping_add(8);
                1
            }
            0x41 if (0x58..=0x5F).contains(&b[1]) => {
                let value = read_u64(mem, out.rsp)?;
                if !write_reg(&mut out, 8 + (b[1] - 0x58), value) {
                    return None;
                }
                out.rsp = out.rsp.wrapping_add(8);
                2
            }
            0x48 if b[1] == 0x83 && b[2] == 0xC4 => {
                out.rsp = out.rsp.wrapping_add(b[3] as u64);
                4
            }
            0x48 if b[1] == 0x81 && b[2] == 0xC4 => {
                let imm = u32::from_le_bytes([b[3], b[4], b[5], b[6]]);
                out.rsp = out.rsp.wrapping_add(imm as u64);
                7
            }
            0x48 if b[1] == 0x8D && b[2] == 0x65 => {
                out.rsp = out.rbp.wrapping_add((b[3] as i8) as i64 as u64);
                4
            }
            0x48 if b[1] == 0x8D && b[2] == 0xA5 => {
                let disp = u32::from_le_bytes([b[3], b[4], b[5], b[6]]) as i32 as i64 as u64;
                out.rsp = out.rbp.wrapping_add(disp);
                7
            }
            0x48 if b[1] == 0x89 && b[2] == 0xEC => {
                out.rsp = out.rbp;
                3
            }
            0xC3 => {
                out.rip = read_u64(mem, out.rsp)?;
                out.rsp = out.rsp.wrapping_add(8);
                return Some(out);
            }
            0xC2 => {
                let imm = u16::from_le_bytes([b[1], b[2]]) as u64;
                out.rip = read_u64(mem, out.rsp)?;
                out.rsp = out.rsp.wrapping_add(8 + imm);
                return Some(out);
            }
            _ => return None,
        };
        pc = pc.wrapping_add(consumed as u64);
        total += consumed;
        if total > 32 {
            return None;
        }
    }
    None
}

pub fn unwind_frame(
    mem: &dyn MemorySource,
    module_base: Address,
    module_size: u64,
    funcs: &[PeRuntimeFunction],
    regs: &RegisterState,
) -> Option<UnwindOutcome> {
    let rva = regs.rip.checked_sub(module_base)?;
    if funcs.is_empty() || rva >= module_size {
        let mut caller = regs.clone();
        caller.rip = read_u64(mem, caller.rsp)?;
        caller.rsp = caller.rsp.wrapping_add(8);
        return Some(UnwindOutcome {
            registers: caller,
            via: "leaf",
        });
    }
    let Some(rf) = find_runtime_function(funcs, rva as u32) else {
        let mut caller = regs.clone();
        caller.rip = read_u64(mem, caller.rsp)?;
        caller.rsp = caller.rsp.wrapping_add(8);
        return Some(UnwindOutcome {
            registers: caller,
            via: "leaf",
        });
    };
    let code_offset = rva.saturating_sub(rf.begin_rva as u64);
    let prolog_size = if rf.unwind_rva == 0 {
        0u16
    } else {
        let info_addr = module_base.checked_add(rf.unwind_rva as u64)?;
        read_bytes_at(mem, info_addr, 4)
            .and_then(|bytes| parse_unwind_header(&bytes))
            .map(|h| h.prolog_size as u16)
            .unwrap_or(0u16)
    };
    if code_offset >= prolog_size as u64 {
        if let Some(caller) = emulate_epilogue(mem, regs) {
            return Some(UnwindOutcome {
                registers: caller,
                via: "epilogue",
            });
        }
    }
    let prolog_limit = if code_offset < prolog_size as u64 {
        Some(code_offset as u16)
    } else {
        None
    };
    let mut caller = regs.clone();
    let (machframe, _) = if rf.unwind_rva == 0 {
        (false, None)
    } else {
        let mut visited = Vec::new();
        unwind_by_rva(
            mem,
            module_base,
            module_size,
            rf.unwind_rva,
            &mut caller,
            0,
            &mut visited,
            prolog_limit,
        )?
    };
    if !machframe {
        caller.rip = read_u64(mem, caller.rsp)?;
        caller.rsp = caller.rsp.wrapping_add(8);
    }
    Some(UnwindOutcome {
        registers: caller,
        via: "unwind",
    })
}

fn seh_handlers_for_function(
    mem: &dyn MemorySource,
    module_base: Address,
    module_size: u64,
    rf: &PeRuntimeFunction,
    pc_filter: Option<Address>,
) -> Vec<SehHandler> {
    let mut out = Vec::new();
    if rf.unwind_rva == 0 {
        return out;
    }
    let Some(info_addr) = module_base.checked_add(rf.unwind_rva as u64) else {
        return out;
    };
    let Some(bytes) = read_bytes_at(mem, info_addr, 4) else {
        return out;
    };
    let Some(header) = parse_unwind_header(&bytes) else {
        return out;
    };
    if header.flags & UNW_FLAG_CHAININFO != 0
        || header.flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER) == 0
    {
        return out;
    }
    let tail_rva = 4 + (((header.code_count as usize + 1) & !1) * 2) as u64;
    if rf.unwind_rva as u64 + tail_rva + 12 > module_size {
        return out;
    }
    let Some(handler_rva) = read_u32(mem, info_addr.wrapping_add(tail_rva)) else {
        return out;
    };
    if handler_rva == 0 || handler_rva as u64 >= module_size {
        return out;
    }
    let handler_addr = module_base.wrapping_add(handler_rva as u64);
    let function = module_base.wrapping_add(rf.begin_rva as u64);
    let scope_addr = match info_addr.checked_add(tail_rva + 4) {
        Some(addr) => addr,
        None => return out,
    };
    let mut scoped = false;
    if let Some(count) = read_u32(mem, scope_addr) {
        if count > 0 && count <= MAX_SCOPE_ENTRIES {
            let table_len = 4usize.saturating_add(count as usize * 16);
            if let Some(table) = read_bytes_at(mem, scope_addr, table_len) {
                let mut entries = Vec::with_capacity(count as usize);
                let mut all_valid = true;
                for i in 0..count as usize {
                    let off = 4 + i * 16;
                    let begin = u32::from_le_bytes([
                        table[off],
                        table[off + 1],
                        table[off + 2],
                        table[off + 3],
                    ]);
                    let end = u32::from_le_bytes([
                        table[off + 4],
                        table[off + 5],
                        table[off + 6],
                        table[off + 7],
                    ]);
                    let filter = u32::from_le_bytes([
                        table[off + 8],
                        table[off + 9],
                        table[off + 10],
                        table[off + 11],
                    ]);
                    let jump = u32::from_le_bytes([
                        table[off + 12],
                        table[off + 13],
                        table[off + 14],
                        table[off + 15],
                    ]);
                    let filter_ok = filter == 0
                        || (filter > 1 && (filter as u64) < module_size)
                        || filter == u32::MAX;
                    if begin < rf.begin_rva
                        || end > rf.end_rva
                        || end <= begin
                        || !filter_ok
                        || (jump as u64) > module_size
                    {
                        all_valid = false;
                        break;
                    }
                    entries.push((begin, end, filter, jump));
                }
                if all_valid && !entries.is_empty() {
                    for (begin, end, filter, jump) in entries {
                        let begin_addr = module_base.wrapping_add(begin as u64);
                        let end_addr = module_base.wrapping_add(end as u64);
                        if let Some(pc) = pc_filter {
                            if pc < begin_addr || pc >= end_addr {
                                continue;
                            }
                        }
                        let target = if filter != 0 {
                            module_base.wrapping_add(filter as u64)
                        } else {
                            handler_addr
                        };
                        out.push(SehHandler {
                            function,
                            handler: target,
                            scope_begin: Some(begin_addr),
                            scope_end: Some(end_addr),
                            jump_target: (jump != 0)
                                .then(|| module_base.wrapping_add(jump as u64)),
                        });
                    }
                    scoped = true;
                }
            }
        }
    }
    if !scoped {
        out.push(SehHandler {
            function,
            handler: handler_addr,
            scope_begin: None,
            scope_end: None,
            jump_target: None,
        });
    }
    out
}

pub fn module_seh_handlers(
    mem: &dyn MemorySource,
    module_base: Address,
    module_size: u64,
    funcs: &[PeRuntimeFunction],
) -> Vec<SehHandler> {
    let mut out = Vec::new();
    for rf in funcs {
        out.extend(seh_handlers_for_function(
            mem, module_base, module_size, rf, None,
        ));
    }
    out
}

/// Returns only the exception handlers active at the given program counter.
pub fn module_seh_handlers_for_pc(
    mem: &dyn MemorySource,
    module_base: Address,
    module_size: u64,
    funcs: &[PeRuntimeFunction],
    pc: Address,
) -> Vec<SehHandler> {
    let Some(rva) = pc.checked_sub(module_base) else {
        return Vec::new();
    };
    let Some(rf) = find_runtime_function(funcs, rva as u32) else {
        return Vec::new();
    };
    seh_handlers_for_function(mem, module_base, module_size, rf, Some(pc))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rdbg_core::{MemoryProtection, MemoryRegion, RdbgError, Result};

    struct TestMem {
        base: Address,
        data: Vec<u8>,
    }

    impl TestMem {
        fn new(base: Address, size: usize) -> Self {
            Self {
                base,
                data: vec![0u8; size],
            }
        }

        fn write(&mut self, addr: Address, bytes: &[u8]) {
            let off = (addr - self.base) as usize;
            self.data[off..off + bytes.len()].copy_from_slice(bytes);
        }

        fn write_u32(&mut self, addr: Address, value: u32) {
            self.write(addr, &value.to_le_bytes());
        }

        fn write_u64(&mut self, addr: Address, value: u64) {
            self.write(addr, &value.to_le_bytes());
        }
    }

    impl MemorySource for TestMem {
        fn read_bytes(&self, address: Address, buf: &mut [u8]) -> Result<usize> {
            let Some(off) = address.checked_sub(self.base) else {
                return Err(RdbgError::InvalidAddress(address));
            };
            let off = off as usize;
            if off >= self.data.len() {
                return Ok(0);
            }
            let n = (self.data.len() - off).min(buf.len());
            buf[..n].copy_from_slice(&self.data[off..off + n]);
            Ok(n)
        }

        fn regions(&self) -> Result<Vec<MemoryRegion>> {
            let protection = MemoryProtection {
                read: true,
                write: true,
                execute: false,
                guard: false,
            };
            Ok(vec![MemoryRegion {
                base: self.base,
                size: self.data.len() as u64,
                protection,
                allocation_protection: protection,
                is_private: true,
                is_image: false,
                label: None,
            }])
        }
    }

    fn image_base() -> Address {
        0x1_4000_0000
    }

    fn rf(begin_rva: u32, end_rva: u32, unwind_rva: u32) -> PeRuntimeFunction {
        PeRuntimeFunction {
            begin_rva,
            end_rva,
            unwind_rva,
        }
    }

    #[test]
    fn parses_unwind_header() {
        let header = parse_unwind_header(&[0x09, 0x10, 0x05, 0x2A]).unwrap();
        assert_eq!(header.version, 1);
        assert_eq!(header.flags, 1);
        assert_eq!(header.prolog_size, 0x10);
        assert_eq!(header.code_count, 5);
        assert_eq!(header.frame_reg, 0xA);
        assert_eq!(header.frame_offset, 2);
        assert!(parse_unwind_header(&[0x00, 0, 0, 0]).is_none());
        assert!(parse_unwind_header(&[0x01]).is_none());
    }

    #[test]
    fn register_index_roundtrip() {
        let mut regs = RegisterState::default();
        for index in 0..16u8 {
            assert!(write_reg(&mut regs, index, 0x100 + index as u64));
            assert_eq!(read_reg(&regs, index), Some(0x100 + index as u64));
        }
        assert!(!write_reg(&mut regs, 16, 0));
        assert_eq!(read_reg(&regs, 16), None);
    }

    #[test]
    fn unwind_push_and_alloc_small() {
        let base = image_base();
        let mut mem = TestMem::new(base, 0x10000);
        let unwind_addr = base + 0x2000;
        // version 1, flags 0, prolog 0x10, 2 codes, no frame register.
        mem.write(unwind_addr, &[0x01, 0x10, 0x02, 0x00]);
        // code 0: UWOP_ALLOC_SMALL size 0x20 (op_info 3, op 2) at offset 0x10
        // code 1: UWOP_PUSH_NONVOL rbx (op_info 3, op 0) at offset 0x08
        mem.write(unwind_addr + 4, &[0x10, 0x32, 0x08, 0x30]);

        let r0 = base + 0x8000;
        let return_addr = base + 0x1000;
        let saved_rbx = 0xDEAD_BEEF_CAFE_0001u64;
        mem.write_u64(r0 - 8, saved_rbx);
        mem.write_u64(r0, return_addr);

        let mut regs = RegisterState {
            rip: base + 0x1050,
            rsp: r0 - 0x28,
            rbx: 0,
            ..Default::default()
        };
        let funcs = vec![rf(0x1000, 0x1100, 0x2000)];
        let out = unwind_frame(&mem, base, 0x5000, &funcs, &regs).unwrap();
        assert_eq!(out.via, "unwind");
        assert_eq!(out.registers.rip, return_addr);
        assert_eq!(out.registers.rsp, r0 + 8);
        assert_eq!(out.registers.rbx, saved_rbx);
    }

    #[test]
    fn unwind_restores_saved_nonvolatile_from_stack() {
        let base = image_base();
        let mut mem = TestMem::new(base, 0x10000);
        let unwind_addr = base + 0x2100;
        mem.write(unwind_addr, &[0x01, 0x20, 0x05, 0x00]);
        // slot 0: UWOP_SAVE_NONVOL rsi (op_info 6, op 4)
        // slot 1: saved offset 4 * 8 = 0x20
        // slot 2: UWOP_ALLOC_LARGE op_info 1 (op 1), slots 3-4: u32 0x100
        mem.write(
            unwind_addr + 4,
            &[0x14, 0x64, 0x04, 0x00, 0x1C, 0x11, 0x00, 0x01, 0x00, 0x00],
        );
        let body_rsp = base + 0x9000;
        let saved_rsi = 0x1122_3344_5566_7788u64;
        mem.write_u64(body_rsp + 0x20, saved_rsi);
        mem.write_u64(body_rsp + 0x100, base + 0x1200);
        let regs = RegisterState {
            rip: base + 0x1060,
            rsp: body_rsp,
            ..Default::default()
        };
        let funcs = vec![rf(0x1000, 0x1100, 0x2100)];
        let out = unwind_frame(&mem, base, 0x5000, &funcs, &regs).unwrap();
        assert_eq!(out.registers.rsi, saved_rsi);
        assert_eq!(out.registers.rip, base + 0x1200);
        assert_eq!(out.registers.rsp, body_rsp + 0x108);
    }

    #[test]
    fn unwind_uses_frame_register_to_establish_establisher() {
        let base = image_base();
        let mut mem = TestMem::new(base, 0x10000);
        let unwind_addr = base + 0x2200;
        // version 1, flags 0, prolog 0x10, 0 codes, frame register rbp (5), offset 2 (32 bytes)
        mem.write(unwind_addr, &[0x01, 0x10, 0x00, 0x25]);
        let rbp = base + 0x9000;
        let frame_rsp = rbp - 32;
        mem.write_u64(frame_rsp, base + 0x1300);
        let regs = RegisterState {
            rip: base + 0x1070,
            rsp: 0,
            rbp,
            ..Default::default()
        };
        let funcs = vec![rf(0x1000, 0x1100, 0x2200)];
        let out = unwind_frame(&mem, base, 0x5000, &funcs, &regs).unwrap();
        assert_eq!(out.registers.rip, base + 0x1300);
        assert_eq!(out.registers.rsp, frame_rsp + 8);
    }

    #[test]
    fn unwind_leaf_function_pops_return_address() {
        let base = image_base();
        let mut mem = TestMem::new(base, 0x10000);
        let rsp = base + 0x9000;
        mem.write_u64(rsp, base + 0x1400);
        let regs = RegisterState {
            rip: base + 0x1070,
            rsp,
            ..Default::default()
        };
        let funcs = vec![rf(0x2000, 0x2100, 0x2200)];
        let out = unwind_frame(&mem, base, 0x5000, &funcs, &regs).unwrap();
        assert_eq!(out.via, "leaf");
        assert_eq!(out.registers.rip, base + 0x1400);
        assert_eq!(out.registers.rsp, rsp + 8);
    }

    #[test]
    fn unwind_follows_chained_unwind_info() {
        let base = image_base();
        let mut mem = TestMem::new(base, 0x10000);
        let outer = base + 0x2300;
        let inner = base + 0x2320;
        // outer: chain info, 0 codes; chained runtime function {begin, end, unwind rva}
        mem.write(outer, &[0x01 | (UNW_FLAG_CHAININFO << 3), 0x08, 0x00, 0x00]);
        mem.write_u32(outer + 4, 0x1000);
        mem.write_u32(outer + 8, 0x1100);
        mem.write_u32(outer + 12, (inner - base) as u32);
        // inner: alloc small 8 -> rsp += 0x10? op_info 1 => 1*8+8 = 0x10
        mem.write(inner, &[0x01, 0x08, 0x01, 0x00]);
        mem.write(inner + 4, &[0x08, 0x12]);
        let rsp = base + 0x9000;
        mem.write_u64(rsp + 0x10, base + 0x1500);
        let regs = RegisterState {
            rip: base + 0x10A0,
            rsp,
            ..Default::default()
        };
        let funcs = vec![rf(0x1000, 0x1100, 0x2300)];
        let out = unwind_frame(&mem, base, 0x5000, &funcs, &regs).unwrap();
        assert_eq!(out.registers.rsp, rsp + 0x18);
        assert_eq!(out.registers.rip, base + 0x1500);
    }

    #[test]
    fn unwind_partial_prologue_skips_unexecuted_codes() {
        let base = image_base();
        let mut mem = TestMem::new(base, 0x10000);
        let unwind_addr = base + 0x2400;
        // prolog size 6; codes in reverse order:
        // code 0: ALLOC_SMALL 0x20 at offset 6; code 1: PUSH_NONVOL rbx at offset 2.
        mem.write(unwind_addr, &[0x01, 0x06, 0x02, 0x00]);
        mem.write(unwind_addr + 4, &[0x06, 0x32, 0x02, 0x30]);
        let r0 = base + 0x9000;
        let saved_rbx = 0xABCD_0001_0002_0003u64;
        mem.write_u64(r0 - 8, saved_rbx);
        mem.write_u64(r0, base + 0x1500);
        let funcs = vec![rf(0x1000, 0x1100, 0x2400)];
        // after `push rbx` only (offset 2): rsp = r0 - 8
        let mid = RegisterState {
            rip: base + 0x1002,
            rsp: r0 - 8,
            rbx: 0,
            ..Default::default()
        };
        let out = unwind_frame(&mem, base, 0x2500, &funcs, &mid).unwrap();
        assert_eq!(out.registers.rbx, saved_rbx);
        assert_eq!(out.registers.rip, base + 0x1500);
        assert_eq!(out.registers.rsp, r0 + 8);
        // before the prologue: nothing to undo but the return address is at r0 - 0x28
        mem.write_u64(r0 - 0x28, base + 0x1600);
        let at_entry = RegisterState {
            rip: base + 0x1000,
            rsp: r0 - 0x28,
            rbx: 0x1234,
            ..Default::default()
        };
        let out = unwind_frame(&mem, base, 0x2500, &funcs, &at_entry).unwrap();
        assert_eq!(out.registers.rbx, 0x1234);
        assert_eq!(out.registers.rip, base + 0x1600);
        assert_eq!(out.registers.rsp, r0 - 0x20);
    }

    #[test]
    fn unwind_detects_epilogue_and_mid_epilogue() {
        let base = image_base();
        let mut mem = TestMem::new(base, 0x10000);
        let unwind_addr = base + 0x2410;
        // prolog 6, codes: ALLOC_SMALL 0x20 @6, PUSH_NONVOL rbx @2
        mem.write(unwind_addr, &[0x01, 0x06, 0x02, 0x00]);
        mem.write(unwind_addr + 4, &[0x06, 0x32, 0x02, 0x30]);
        // epilogue at begin+0x20: add rsp,0x20 ; pop rbx ; ret
        mem.write(base + 0x1020, &[0x48, 0x83, 0xC4, 0x20, 0x5B, 0xC3]);
        let saved_rbx = 0xFEED_FACE_CAFE_BEEFu64;
        let ret_addr = base + 0x1700;
        // at epilogue start rsp points to the 0x20-byte local area; the saved
        // rbx sits just above it, then the return address.
        mem.write_u64(base + 0x9030, saved_rbx);
        mem.write_u64(base + 0x9038, ret_addr);
        let funcs = vec![rf(0x1000, 0x1100, 0x2410)];
        let at_epi = RegisterState {
            rip: base + 0x1020,
            rsp: base + 0x9010,
            rbx: 0,
            ..Default::default()
        };
        let out = unwind_frame(&mem, base, 0x2500, &funcs, &at_epi).unwrap();
        assert_eq!(out.via, "epilogue");
        assert_eq!(out.registers.rbx, saved_rbx);
        assert_eq!(out.registers.rip, ret_addr);
        assert_eq!(out.registers.rsp, base + 0x9040);
        // mid-epilogue: after `add rsp,0x20`, at the `pop rbx`
        let mid_epi = RegisterState {
            rip: base + 0x1024,
            rsp: base + 0x9030,
            rbx: 0,
            ..Default::default()
        };
        let out = unwind_frame(&mem, base, 0x2500, &funcs, &mid_epi).unwrap();
        assert_eq!(out.via, "epilogue");
        assert_eq!(out.registers.rbx, saved_rbx);
        assert_eq!(out.registers.rip, ret_addr);
        assert_eq!(out.registers.rsp, base + 0x9040);
    }

    #[test]
    fn unwind_rejects_out_of_range_or_self_chained_info() {
        let base = image_base();
        let mut mem = TestMem::new(base, 0x10000);
        let outer = base + 0x2300;
        mem.write(outer, &[0x01 | (UNW_FLAG_CHAININFO << 3), 0x08, 0x00, 0x00]);
        // self-chained unwind info must be rejected
        mem.write_u32(outer + 4, 0x1000);
        mem.write_u32(outer + 8, 0x1100);
        mem.write_u32(outer + 12, (outer - base) as u32);
        let rsp = base + 0x9000;
        mem.write_u64(rsp, base + 0x1500);
        let regs = RegisterState {
            rip: base + 0x10A0,
            rsp,
            ..Default::default()
        };
        let funcs = vec![rf(0x1000, 0x1100, 0x2300)];
        assert!(unwind_frame(&mem, base, 0x2500, &funcs, &regs).is_none());
        // chained begin >= end is rejected too
        let mut mem2 = TestMem::new(base, 0x10000);
        mem2.write(outer, &[0x01 | (UNW_FLAG_CHAININFO << 3), 0x08, 0x00, 0x00]);
        mem2.write_u32(outer + 4, 0x1100);
        mem2.write_u32(outer + 8, 0x1000);
        mem2.write_u32(outer + 12, (outer - base + 0x20) as u32);
        mem2.write_u64(rsp, base + 0x1500);
        assert!(unwind_frame(&mem2, base, 0x2500, &funcs, &regs).is_none());
    }

    #[test]
    fn module_seh_handlers_reads_scope_table() {
        let base = image_base();
        let mut mem = TestMem::new(base, 0x10000);
        let unwind = base + 0x2400;
        // version 1, EHANDLER flag, prolog 0x10, 0 codes, no frame
        mem.write(unwind, &[0x01 | (UNW_FLAG_EHANDLER << 3), 0x10, 0x00, 0x00]);
        let handler_rva = 0x3000u32;
        mem.write_u32(unwind + 4, handler_rva);
        // scope table immediately after handler RVA: 1 entry
        let table = unwind + 8;
        mem.write_u32(table, 1);
        mem.write_u32(table + 4, 0x1000);
        mem.write_u32(table + 8, 0x1040);
        mem.write_u32(table + 12, 0x2200);
        mem.write_u32(table + 16, 0x1060);
        let funcs = vec![rf(0x1000, 0x1100, 0x2400)];
        let handlers = module_seh_handlers(&mem, base, 0x5000, &funcs);
        assert_eq!(handlers.len(), 1);
        let h = &handlers[0];
        assert_eq!(h.function, base + 0x1000);
        assert_eq!(h.handler, base + 0x2200);
        assert_eq!(h.scope_begin, Some(base + 0x1000));
        assert_eq!(h.scope_end, Some(base + 0x1040));
        assert_eq!(h.jump_target, Some(base + 0x1060));
    }

    #[test]
    fn module_seh_handlers_for_pc_filters_active_scope() {
        let base = image_base();
        let mut mem = TestMem::new(base, 0x10000);
        let unwind = base + 0x2400;
        mem.write(unwind, &[0x01 | (UNW_FLAG_EHANDLER << 3), 0x10, 0x00, 0x00]);
        mem.write_u32(unwind + 4, 0x3000);
        let table = unwind + 8;
        mem.write_u32(table, 2);
        mem.write_u32(table + 4, 0x1000);
        mem.write_u32(table + 8, 0x1040);
        mem.write_u32(table + 12, 0x2200);
        mem.write_u32(table + 16, 0x1020);
        mem.write_u32(table + 20, 0x1040);
        mem.write_u32(table + 24, 0x1080);
        mem.write_u32(table + 28, 0x2300);
        mem.write_u32(table + 32, 0x1060);
        let funcs = vec![rf(0x1000, 0x1100, 0x2400)];
        let first = module_seh_handlers_for_pc(&mem, base, 0x5000, &funcs, base + 0x1010);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].handler, base + 0x2200);
        let second = module_seh_handlers_for_pc(&mem, base, 0x5000, &funcs, base + 0x1070);
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].handler, base + 0x2300);
        assert!(module_seh_handlers_for_pc(&mem, base, 0x5000, &funcs, base + 0x1200).is_empty());
    }

    #[test]
    fn module_seh_handlers_returns_handler_without_scope_table() {
        let base = image_base();
        let mut mem = TestMem::new(base, 0x10000);
        let unwind = base + 0x2400;
        mem.write(unwind, &[0x01 | (UNW_FLAG_UHANDLER << 3), 0x10, 0x00, 0x00]);
        let handler_rva = 0x3100u32;
        mem.write_u32(unwind + 4, handler_rva);
        mem.write_u32(unwind + 8, 0);
        let funcs = vec![rf(0x1000, 0x1100, 0x2400)];
        let handlers = module_seh_handlers(&mem, base, 0x5000, &funcs);
        assert_eq!(handlers.len(), 1);
        assert_eq!(handlers[0].handler, base + 0x3100);
        assert_eq!(handlers[0].scope_begin, None);
    }
}
