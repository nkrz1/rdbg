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
