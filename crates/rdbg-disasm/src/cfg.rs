use std::collections::{BTreeMap, BTreeSet, VecDeque};

use rdbg_core::{Address, Arch, MemorySource, Result};

use crate::disasm::{disassemble_from, DecodedInstruction, InsnFlow};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CfgEdge {
    Fallthrough(Address),
    Jump(Address),
    TrueBranch(Address),
    FalseBranch(Address),
}

#[derive(Debug, Clone)]
pub struct BasicBlock {
    pub start: Address,
    pub end: Address,
    pub instructions: Vec<DecodedInstruction>,
    pub edges: Vec<CfgEdge>,
}

#[derive(Debug, Clone)]
pub struct ControlFlowGraph {
    pub entry: Address,
    pub blocks: BTreeMap<Address, BasicBlock>,
}

pub fn build_cfg(
    source: &dyn MemorySource,
    arch: Arch,
    entry: Address,
    window_bytes: usize,
) -> Result<ControlFlowGraph> {
    let mut queue = VecDeque::new();
    let mut visited = BTreeSet::new();
    let mut blocks: BTreeMap<Address, BasicBlock> = BTreeMap::new();

    queue.push_back(entry);

    while let Some(block_start) = queue.pop_front() {
        if !visited.insert(block_start) {
            continue;
        }
        if let Some((&existing_start, _)) = blocks
            .range(..block_start)
            .next_back()
            .filter(|(_, b)| block_start > b.start && block_start < b.end)
        {
            if let Some(mut existing) = blocks.remove(&existing_start) {
                if let Some(split_idx) = existing
                    .instructions
                    .iter()
                    .position(|i| i.address == block_start)
                {
                    let tail_insns = existing.instructions.split_off(split_idx);
                    let tail_edges = std::mem::take(&mut existing.edges);
                    let tail_end = existing.end;
                    existing.end = block_start;
                    existing.edges.push(CfgEdge::Fallthrough(block_start));
                    blocks.insert(existing_start, existing);
                    blocks.insert(
                        block_start,
                        BasicBlock {
                            start: block_start,
                            end: tail_end,
                            instructions: tail_insns,
                            edges: tail_edges,
                        },
                    );
                    continue;
                }
                blocks.insert(existing_start, existing);
            }
        }
        let Ok(insns) = disassemble_from(source, arch, block_start, window_bytes.min(4096), 256)
        else {
            continue;
        };
        if insns.is_empty() {
            continue;
        }

        let mut block_insns = Vec::new();
        let mut edges = Vec::new();

        for insn in insns {
            if !block_insns.is_empty() && blocks.contains_key(&insn.address) {
                edges.push(CfgEdge::Fallthrough(insn.address));
                break;
            }
            let next_ip = insn.address + insn.bytes.len() as u64;
            let flow = insn.flow;
            let target = insn.branch_target;
            block_insns.push(insn);

            match flow {
                InsnFlow::UnconditionalBranch => {
                    if let Some(t) = target {
                        edges.push(CfgEdge::Jump(t));
                        queue.push_back(t);
                    }
                    break;
                }
                InsnFlow::ConditionalBranch => {
                    if let Some(t) = target {
                        edges.push(CfgEdge::TrueBranch(t));
                        queue.push_back(t);
                    }
                    edges.push(CfgEdge::FalseBranch(next_ip));
                    queue.push_back(next_ip);
                    break;
                }
                InsnFlow::Return => break,
                _ => {}
            }
        }

        let end = block_insns
            .last()
            .map(|i| i.address + i.bytes.len() as u64)
            .unwrap_or(block_start);

        blocks.insert(
            block_start,
            BasicBlock {
                start: block_start,
                end,
                instructions: block_insns,
                edges,
            },
        );
    }

    Ok(ControlFlowGraph { entry, blocks })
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

    struct EmptySource;

    impl MemorySource for EmptySource {
        fn read_bytes(&self, address: Address, _buf: &mut [u8]) -> Result<usize> {
            Err(RdbgError::InvalidAddress(address))
        }

        fn regions(&self) -> Result<Vec<MemoryRegion>> {
            Ok(Vec::new())
        }
    }

    #[test]
    fn builds_single_block_for_return() {
        let blob = Blob::new(0x1000, &[0xC3]);
        let cfg = build_cfg(&blob, Arch::X64, 0x1000, 64).unwrap();
        assert_eq!(cfg.entry, 0x1000);
        assert_eq!(cfg.blocks.len(), 1);
        let block = cfg.blocks.get(&0x1000).unwrap();
        assert_eq!(block.start, 0x1000);
        assert_eq!(block.end, 0x1001);
        assert_eq!(block.instructions.len(), 1);
        assert!(block.edges.is_empty());
    }

    #[test]
    fn unconditional_jump_creates_jump_edge_and_target_block() {
        let blob = Blob::new(0x1000, &[0xEB, 0x02, 0x90, 0x90, 0x31, 0xC0, 0xC3]);
        let cfg = build_cfg(&blob, Arch::X64, 0x1000, 64).unwrap();
        assert_eq!(cfg.blocks.len(), 2);
        let block = cfg.blocks.get(&0x1000).unwrap();
        assert_eq!(block.edges, vec![CfgEdge::Jump(0x1004)]);
        assert_eq!(block.end, 0x1002);
        let target = cfg.blocks.get(&0x1004).unwrap();
        assert_eq!(target.instructions.len(), 2);
        assert_eq!(target.end, 0x1007);
    }

    #[test]
    fn conditional_branch_creates_true_and_false_edges() {
        let blob = Blob::new(0x1000, &[0x74, 0x02, 0x90, 0x90, 0xC3]);
        let cfg = build_cfg(&blob, Arch::X64, 0x1000, 64).unwrap();
        assert_eq!(cfg.blocks.len(), 3);
        let entry = cfg.blocks.get(&0x1000).unwrap();
        assert_eq!(
            entry.edges,
            vec![CfgEdge::TrueBranch(0x1004), CfgEdge::FalseBranch(0x1002)]
        );
        assert_eq!(entry.instructions.len(), 1);
        assert!(cfg.blocks.contains_key(&0x1004));
        let fallthrough = cfg.blocks.get(&0x1002).unwrap();
        assert_eq!(fallthrough.instructions.len(), 2);
        assert_eq!(fallthrough.end, 0x1004);
        assert_eq!(fallthrough.edges, vec![CfgEdge::Fallthrough(0x1004)]);
    }

    #[test]
    fn loop_back_edge_points_to_block_start() {
        let blob = Blob::new(0x1000, &[0x90, 0x75, 0xFD, 0xC3]);
        let cfg = build_cfg(&blob, Arch::X64, 0x1000, 64).unwrap();
        assert_eq!(cfg.blocks.len(), 2);
        let loop_block = cfg.blocks.get(&0x1000).unwrap();
        assert_eq!(
            loop_block.edges,
            vec![CfgEdge::TrueBranch(0x1000), CfgEdge::FalseBranch(0x1003)]
        );
        assert!(cfg.blocks.contains_key(&0x1003));
    }

    #[test]
    fn direct_call_stays_in_same_block_until_return() {
        let blob = Blob::new(0x1000, &[0xE8, 0, 0, 0, 0, 0xC3]);
        let cfg = build_cfg(&blob, Arch::X64, 0x1000, 64).unwrap();
        assert_eq!(cfg.blocks.len(), 1);
        let block = cfg.blocks.get(&0x1000).unwrap();
        assert_eq!(block.instructions.len(), 2);
        assert_eq!(block.instructions[0].flow, InsnFlow::Call);
        assert_eq!(block.instructions[1].flow, InsnFlow::Return);
        assert_eq!(block.end, 0x1006);
        assert!(block.edges.is_empty());
    }

    #[test]
    fn indirect_jump_without_target_ends_block_without_edges() {
        let blob = Blob::new(0x1000, &[0xFF, 0xE0, 0x90]);
        let cfg = build_cfg(&blob, Arch::X64, 0x1000, 64).unwrap();
        assert_eq!(cfg.blocks.len(), 1);
        let block = cfg.blocks.get(&0x1000).unwrap();
        assert_eq!(block.instructions.len(), 1);
        assert_eq!(block.end, 0x1002);
        assert!(block.edges.is_empty());
    }

    #[test]
    fn unreadable_entry_yields_empty_graph() {
        let cfg = build_cfg(&EmptySource, Arch::X64, 0x1000, 64).unwrap();
        assert_eq!(cfg.entry, 0x1000);
        assert!(cfg.blocks.is_empty());
    }

    #[test]
    fn zero_window_yields_empty_graph() {
        let blob = Blob::new(0x1000, &[0xC3]);
        let cfg = build_cfg(&blob, Arch::X64, 0x1000, 0).unwrap();
        assert!(cfg.blocks.is_empty());
    }

    #[test]
    fn x86_cfg_builds_blocks() {
        let blob = Blob::new(0x1000, &[0x74, 0x02, 0x90, 0x90, 0xC3]);
        let cfg = build_cfg(&blob, Arch::X86, 0x1000, 64).unwrap();
        assert_eq!(cfg.blocks.len(), 3);
        assert_eq!(
            cfg.blocks.get(&0x1000).unwrap().edges,
            vec![CfgEdge::TrueBranch(0x1004), CfgEdge::FalseBranch(0x1002)]
        );
    }
}
