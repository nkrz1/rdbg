use rdbg_core::Address;

use crate::disasm::{DecodedInstruction, InsnFlow};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XrefKind {
    Call,
    Jump,
    DataRef,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Xref {
    pub from: Address,
    pub to: Address,
    pub kind: XrefKind,
}

pub fn collect_xrefs(insns: &[DecodedInstruction]) -> Vec<Xref> {
    let mut xrefs = Vec::new();
    for insn in insns {
        if let Some(target) = insn.branch_target {
            let kind = match insn.flow {
                InsnFlow::Call | InsnFlow::IndirectCall => XrefKind::Call,
                _ => XrefKind::Jump,
            };
            xrefs.push(Xref {
                from: insn.address,
                to: target,
                kind,
            });
        }
        for &mem in &insn.memory_refs {
            xrefs.push(Xref {
                from: insn.address,
                to: mem,
                kind: XrefKind::DataRef,
            });
        }
    }
    xrefs
}

pub fn xrefs_to(xrefs: &[Xref], target: Address) -> Vec<Xref> {
    xrefs.iter().copied().filter(|x| x.to == target).collect()
}
