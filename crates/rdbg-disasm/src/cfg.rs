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
    let mut blocks = BTreeMap::new();

    queue.push_back(entry);

    while let Some(block_start) = queue.pop_front() {
        if !visited.insert(block_start) {
            continue;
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
