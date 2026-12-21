use std::collections::VecDeque;

use iced_x86::{Decoder, DecoderOptions, FlowControl, Formatter, IntelFormatter, Instruction, OpKind};
use rdbg_core::{Address, Arch, MemorySource, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsnFlow {
    Next,
    UnconditionalBranch,
    ConditionalBranch,
    Call,
    IndirectCall,
    Return,
    Syscall,
    Interrupt,
}

#[derive(Debug, Clone)]
pub struct DecodedInstruction {
    pub address: Address,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub operands: String,
    pub text: String,
    pub flow: InsnFlow,
    pub branch_target: Option<Address>,
    pub memory_refs: Vec<Address>,
    pub immediates: Vec<u64>,
}

pub fn disassemble_slice(
    arch: Arch,
    base: Address,
    bytes: &[u8],
    max_insns: usize,
) -> Vec<DecodedInstruction> {
    let bitness = match arch {
        Arch::X86 => 32,
        Arch::X64 => 64,
    };
    let mut decoder = Decoder::with_ip(bitness, bytes, base, DecoderOptions::NONE);
    let mut formatter = IntelFormatter::new();
    formatter.options_mut().set_uppercase_hex(false);
    formatter.options_mut().set_hex_prefix("0x");
    formatter.options_mut().set_hex_suffix("");

    let mut out = Vec::new();
    let mut insn = Instruction::default();
    let limit = if max_insns == 0 { usize::MAX } else { max_insns };

    while decoder.can_decode() && out.len() < limit {
        decoder.decode_out(&mut insn);
        let offset = (insn.ip() - base) as usize;
        let len = insn.len();
        let raw = bytes.get(offset..offset + len).unwrap_or(&[]).to_vec();

        let mut full_text = String::new();
        formatter.format(&insn, &mut full_text);
        let (mnemonic, operands) = match full_text.split_once(' ') {
            Some((m, ops)) => (m.to_string(), ops.trim().to_string()),
            None => (full_text.clone(), String::new()),
        };

        let (flow, branch_target) = classify_flow(&insn);
        let (memory_refs, immediates) = extract_operands(&insn);

        out.push(DecodedInstruction {
            address: insn.ip(),
            bytes: raw,
            mnemonic,
            operands,
            text: full_text,
            flow,
            branch_target,
            memory_refs,
            immediates,
        });
    }

    out
}

pub fn disassemble_from(
    source: &dyn MemorySource,
    arch: Arch,
    address: Address,
    byte_len: usize,
    max_insns: usize,
) -> Result<Vec<DecodedInstruction>> {
    let bytes = source.read_exact(address, byte_len)?;
    Ok(disassemble_slice(arch, address, &bytes, max_insns))
}

pub fn disassemble_around(
    source: &dyn MemorySource,
    arch: Arch,
    section_base: Address,
    section_len: u64,
    anchor: Address,
    before_bytes: u64,
    after_bytes: u64,
    max_before: usize,
    max_after: usize,
) -> Result<Vec<DecodedInstruction>> {
    let start = section_base.max(anchor.saturating_sub(before_bytes));
    let section_end = section_base.saturating_add(section_len);
    let end = section_end
        .min(anchor.saturating_add(after_bytes))
        .max(anchor.saturating_add(1));
    let anchor_safe = anchor.saturating_add(1);
    if anchor < start || anchor_safe > end {
        return disassemble_from(source, arch, anchor, after_bytes.min(0x1000) as usize, max_after);
    }
    let bytes = source.read_exact(start, (end - start) as usize)?;
    let anchor_off = (anchor - start) as usize;
    let mut candidates: Vec<usize> = Vec::new();
    if start == section_base {
        candidates.push(0);
    }
    for (off, &byte) in bytes.iter().enumerate().take(anchor_off) {
        if byte == 0xCC {
            candidates.push(off);
        } else if matches!(byte, 0xC3 | 0xCB) && off + 1 < anchor_off {
            candidates.push(off + 1);
        }
    }
    candidates.sort_unstable();
    candidates.dedup();
    for candidate in candidates {
        if let Some(chosen) = chain_start_offset(arch, &bytes, start, candidate, anchor, max_before)
        {
            let max_insns = max_before.saturating_add(max_after).max(1);
            return Ok(disassemble_slice(
                arch,
                start + chosen as u64,
                &bytes[chosen..],
                max_insns,
            ));
        }
    }
    Ok(disassemble_slice(
        arch,
        anchor,
        &bytes[anchor_off..],
        max_after.max(1),
    ))
}

fn chain_start_offset(
    arch: Arch,
    bytes: &[u8],
    base: Address,
    start_off: usize,
    anchor: Address,
    max_before: usize,
) -> Option<usize> {
    let bitness = match arch {
        Arch::X86 => 32,
        Arch::X64 => 64,
    };
    let mut decoder = Decoder::with_ip(
        bitness,
        &bytes[start_off..],
        base + start_off as u64,
        DecoderOptions::NONE,
    );
    let mut ring: VecDeque<Address> = VecDeque::new();
    let mut insn = Instruction::default();
    while decoder.can_decode() {
        decoder.decode_out(&mut insn);
        if insn.is_invalid() {
            return None;
        }
        let ip = insn.ip();
        if ip == anchor {
            let chosen = ring.front().copied().unwrap_or(ip);
            return Some(chosen.checked_sub(base)? as usize);
        }
        if ip > anchor {
            return None;
        }
        ring.push_back(ip);
        while ring.len() > max_before.max(1) {
            ring.pop_front();
        }
    }
    None
}

fn classify_flow(insn: &Instruction) -> (InsnFlow, Option<Address>) {
    match insn.flow_control() {
        FlowControl::Next => (InsnFlow::Next, None),
        FlowControl::UnconditionalBranch => {
            (InsnFlow::UnconditionalBranch, direct_target(insn))
        }
        FlowControl::ConditionalBranch => {
            (InsnFlow::ConditionalBranch, direct_target(insn))
        }
        FlowControl::Call => (InsnFlow::Call, direct_target(insn)),
        FlowControl::IndirectCall => (InsnFlow::IndirectCall, rip_rel_target(insn)),
        FlowControl::IndirectBranch => (InsnFlow::UnconditionalBranch, rip_rel_target(insn)),
        FlowControl::Return => (InsnFlow::Return, None),
        FlowControl::Interrupt => {
            if matches!(
                insn.mnemonic(),
                iced_x86::Mnemonic::Syscall | iced_x86::Mnemonic::Sysenter
            ) {
                (InsnFlow::Syscall, None)
            } else {
                (InsnFlow::Interrupt, None)
            }
        }
        FlowControl::Exception | FlowControl::XbeginXabortXend => (InsnFlow::Next, None),
    }
}

fn direct_target(insn: &Instruction) -> Option<Address> {
    if insn.op_count() == 0 {
        return None;
    }
    match insn.op_kind(0) {
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
            Some(insn.near_branch_target())
        }
        _ => None,
    }
}

fn rip_rel_target(insn: &Instruction) -> Option<Address> {
    if insn.is_ip_rel_memory_operand() {
        Some(insn.ip_rel_memory_address())
    } else {
        None
    }
}

fn extract_operands(insn: &Instruction) -> (Vec<Address>, Vec<u64>) {
    let mut mem_refs = Vec::new();
    let mut imms = Vec::new();
    if insn.is_ip_rel_memory_operand() {
        mem_refs.push(insn.ip_rel_memory_address());
    }
    for i in 0..insn.op_count() {
        match insn.op_kind(i) {
            OpKind::Immediate8
            | OpKind::Immediate8_2nd
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64 => imms.push(insn.immediate(i)),
            OpKind::Memory if insn.memory_base() == iced_x86::Register::None => {
                let disp = insn.memory_displacement64();
                if disp != 0 {
                    mem_refs.push(disp);
                }
            }
            _ => {}
        }
    }
    (mem_refs, imms)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rdbg_core::{MemoryProtection, MemoryRegion, RdbgError};

    struct Blob {
        base: Address,
        bytes: Vec<u8>,
    }

    impl Blob {
        fn new(base: Address, bytes: &[u8]) -> Self {
            Self {
                base,
                bytes: bytes.to_vec(),
            }
        }
    }

    impl MemorySource for Blob {
        fn read_bytes(&self, address: Address, buf: &mut [u8]) -> Result<usize> {
            let Some(off) = address.checked_sub(self.base) else {
                return Err(RdbgError::InvalidAddress(address));
            };
            let off = off as usize;
            if off >= self.bytes.len() {
                return Err(RdbgError::InvalidAddress(address));
            }
            let n = (self.bytes.len() - off).min(buf.len());
            buf[..n].copy_from_slice(&self.bytes[off..off + n]);
            Ok(n)
        }

        fn regions(&self) -> Result<Vec<MemoryRegion>> {
            let protection = MemoryProtection {
                read: true,
                write: false,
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

    struct FailingSource;

    impl MemorySource for FailingSource {
        fn read_bytes(&self, address: Address, _buf: &mut [u8]) -> Result<usize> {
            Err(RdbgError::InvalidAddress(address))
        }

        fn regions(&self) -> Result<Vec<MemoryRegion>> {
            Ok(Vec::new())
        }
    }

    #[test]
    fn decodes_nop_and_ret_with_fields() {
        let insns = disassemble_slice(Arch::X64, 0x1000, &[0x90, 0xC3], 0);
        assert_eq!(insns.len(), 2);
        assert_eq!(insns[0].address, 0x1000);
        assert_eq!(insns[0].bytes, vec![0x90]);
        assert_eq!(insns[0].mnemonic, "nop");
        assert_eq!(insns[0].operands, "");
        assert_eq!(insns[0].flow, InsnFlow::Next);
        assert_eq!(insns[1].address, 0x1001);
        assert_eq!(insns[1].flow, InsnFlow::Return);
        assert_eq!(insns[1].branch_target, None);
    }

    #[test]
    fn max_insns_limits_decoding_and_zero_means_all() {
        let bytes = [0x90, 0x90, 0x90, 0xC3];
        assert_eq!(disassemble_slice(Arch::X64, 0x1000, &bytes, 2).len(), 2);
        assert_eq!(disassemble_slice(Arch::X64, 0x1000, &bytes, 0).len(), 4);
    }

    #[test]
    fn splits_mnemonic_and_operands() {
        let insns = disassemble_slice(Arch::X64, 0x1000, &[0x31, 0xC0], 0);
        assert_eq!(insns[0].mnemonic, "xor");
        assert_eq!(insns[0].operands, "eax,eax");
        assert!(insns[0].text.starts_with("xor "));
    }

    #[test]
    fn classifies_conditional_branch_and_target() {
        let insns = disassemble_slice(Arch::X64, 0x1000, &[0x74, 0x05], 0);
        assert_eq!(insns[0].flow, InsnFlow::ConditionalBranch);
        assert_eq!(insns[0].branch_target, Some(0x1007));
    }

    #[test]
    fn classifies_unconditional_jump_and_target() {
        let insns = disassemble_slice(Arch::X64, 0x1000, &[0xEB, 0x02], 0);
        assert_eq!(insns[0].flow, InsnFlow::UnconditionalBranch);
        assert_eq!(insns[0].branch_target, Some(0x1004));
    }

    #[test]
    fn classifies_direct_call_and_target() {
        let insns = disassemble_slice(Arch::X64, 0x1000, &[0xE8, 0x05, 0, 0, 0], 0);
        assert_eq!(insns[0].mnemonic, "call");
        assert_eq!(insns[0].flow, InsnFlow::Call);
        assert_eq!(insns[0].branch_target, Some(0x100A));
    }

    #[test]
    fn classifies_indirect_register_call_without_target() {
        let insns = disassemble_slice(Arch::X64, 0x1000, &[0xFF, 0xD0], 0);
        assert_eq!(insns[0].flow, InsnFlow::IndirectCall);
        assert_eq!(insns[0].branch_target, None);
    }

    #[test]
    fn classifies_indirect_memory_call_with_rip_relative_target() {
        let insns = disassemble_slice(Arch::X64, 0x1000, &[0xFF, 0x15, 0x10, 0, 0, 0], 0);
        assert_eq!(insns[0].flow, InsnFlow::IndirectCall);
        assert_eq!(insns[0].branch_target, Some(0x1016));
        assert!(insns[0].memory_refs.contains(&0x1016));
    }

    #[test]
    fn classifies_indirect_jump_as_unconditional_without_target() {
        let insns = disassemble_slice(Arch::X64, 0x1000, &[0xFF, 0xE0], 0);
        assert_eq!(insns[0].mnemonic, "jmp");
        assert_eq!(insns[0].flow, InsnFlow::UnconditionalBranch);
        assert_eq!(insns[0].branch_target, None);
    }

    #[test]
    fn decodes_syscall_mnemonic() {
        let insns = disassemble_slice(Arch::X64, 0x1000, &[0x0F, 0x05], 0);
        assert_eq!(insns[0].mnemonic, "syscall");
        assert_eq!(insns[0].bytes, vec![0x0F, 0x05]);
    }

    #[test]
    fn classifies_int_instruction_as_interrupt() {
        let insns = disassemble_slice(Arch::X86, 0x1000, &[0xCD, 0x80], 0);
        assert_eq!(insns[0].mnemonic, "int");
        assert_eq!(insns[0].flow, InsnFlow::Interrupt);
    }

    #[test]
    fn classifies_int3_as_interrupt() {
        let insns = disassemble_slice(Arch::X64, 0x1000, &[0xCC], 0);
        assert_eq!(insns[0].flow, InsnFlow::Interrupt);
    }

    #[test]
    fn extracts_rip_relative_memory_reference() {
        let insns = disassemble_slice(
            Arch::X64,
            0x1000,
            &[0x48, 0x8D, 0x05, 0x10, 0, 0, 0],
            0,
        );
        assert_eq!(insns[0].mnemonic, "lea");
        assert_eq!(insns[0].flow, InsnFlow::Next);
        assert_eq!(insns[0].memory_refs, vec![0x1017]);
    }

    #[test]
    fn extracts_immediate_operands() {
        let insns = disassemble_slice(Arch::X64, 0x1000, &[0xB8, 0x78, 0x56, 0x34, 0x12], 0);
        assert_eq!(insns[0].mnemonic, "mov");
        assert_eq!(insns[0].immediates, vec![0x12345678]);
    }

    #[test]
    fn x86_and_x64_decode_same_bytes_differently() {
        let bytes = [0x48, 0x89, 0xC8];
        let x64 = disassemble_slice(Arch::X64, 0x1000, &bytes, 0);
        let x86 = disassemble_slice(Arch::X86, 0x1000, &bytes, 0);
        assert_eq!(x64.len(), 1);
        assert_eq!(x64[0].mnemonic, "mov");
        assert_eq!(x86.len(), 2);
        assert_eq!(x86[0].mnemonic, "dec");
    }

    #[test]
    fn x86_branch_target_is_32_bit_address() {
        let insns = disassemble_slice(Arch::X86, 0x1000, &[0xE8, 0x05, 0, 0, 0], 0);
        assert_eq!(insns[0].flow, InsnFlow::Call);
        assert_eq!(insns[0].branch_target, Some(0x100A));
    }

    #[test]
    fn disassemble_from_reads_source_bytes() {
        let blob = Blob::new(0x2000, &[0x59, 0xC3, 0x90]);
        let insns = disassemble_from(&blob, Arch::X64, 0x2000, 2, 10).unwrap();
        assert_eq!(insns.len(), 2);
        assert_eq!(insns[0].mnemonic, "pop");
        assert_eq!(insns[1].flow, InsnFlow::Return);
    }

    #[test]
    fn disassemble_from_errors_on_unreadable_address() {
        let blob = Blob::new(0x2000, &[0x90]);
        let err = disassemble_from(&blob, Arch::X64, 0x3000, 4, 10).unwrap_err();
        assert!(matches!(err, RdbgError::InvalidAddress(0x3000)));
    }

    #[test]
    fn disassemble_from_propagates_source_error() {
        assert!(disassemble_from(&FailingSource, Arch::X64, 0x1000, 4, 10).is_err());
    }

    #[test]
    fn disassemble_around_aligns_after_return_boundary() {
        let blob = Blob::new(0x1000, &[0x31, 0xC0, 0xC3, 0x59, 0xC3]);
        let insns = disassemble_around(&blob, Arch::X64, 0x1000, 5, 0x1003, 3, 3, 1, 3).unwrap();
        assert_eq!(insns.len(), 3);
        assert_eq!(insns[0].address, 0x1002);
        assert_eq!(insns[0].flow, InsnFlow::Return);
        assert_eq!(insns[1].address, 0x1003);
        assert_eq!(insns[1].mnemonic, "pop");
        assert_eq!(insns[2].flow, InsnFlow::Return);
    }

    #[test]
    fn disassemble_around_starts_after_int3_padding() {
        let blob = Blob::new(0x1000, &[0xC3, 0xCC, 0x31, 0xC0, 0xC3]);
        let insns = disassemble_around(&blob, Arch::X64, 0x1000, 5, 0x1004, 3, 1, 3, 2).unwrap();
        assert_eq!(insns.len(), 3);
        assert_eq!(insns[0].address, 0x1001);
        assert_eq!(insns[0].flow, InsnFlow::Interrupt);
        assert_eq!(insns[1].mnemonic, "xor");
        assert_eq!(insns[2].address, 0x1004);
        assert_eq!(insns[2].flow, InsnFlow::Return);
    }

    #[test]
    fn disassemble_around_stays_inside_section_bounds() {
        let blob = Blob::new(0x1000, &[0x90, 0x90, 0x90, 0xC3]);
        let insns = disassemble_around(&blob, Arch::X64, 0x1000, 4, 0x1001, 10, 100, 100, 100).unwrap();
        assert_eq!(insns.len(), 4);
        assert!(insns.iter().all(|i| i.address >= 0x1000 && i.address < 0x1004));
        assert_eq!(insns.last().map(|i| i.flow), Some(InsnFlow::Return));
    }

    #[test]
    fn disassemble_around_anchor_at_section_base() {
        let blob = Blob::new(0x1000, &[0x90, 0xC3, 0x90]);
        let insns = disassemble_around(&blob, Arch::X64, 0x1000, 3, 0x1000, 4, 2, 4, 2).unwrap();
        assert_eq!(insns[0].address, 0x1000);
        assert_eq!(insns[0].mnemonic, "nop");
        assert_eq!(insns[1].flow, InsnFlow::Return);
    }

    #[test]
    fn disassemble_around_falls_back_when_anchor_before_section() {
        let blob = Blob::new(0x0FFE, &[0x90, 0x90, 0x90, 0xC3]);
        let insns = disassemble_around(&blob, Arch::X64, 0x1000, 2, 0x0FFE, 4, 2, 4, 1).unwrap();
        assert_eq!(insns.len(), 1);
        assert_eq!(insns[0].address, 0x0FFE);
    }
}
