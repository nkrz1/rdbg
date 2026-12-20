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

#[cfg(test)]
mod tests {
    use super::*;

    fn insn(
        address: Address,
        flow: InsnFlow,
        branch_target: Option<Address>,
        memory_refs: Vec<Address>,
    ) -> DecodedInstruction {
        DecodedInstruction {
            address,
            bytes: vec![0x90],
            mnemonic: String::new(),
            operands: String::new(),
            text: String::new(),
            flow,
            branch_target,
            memory_refs,
            immediates: Vec::new(),
        }
    }

    #[test]
    fn direct_call_produces_call_xref() {
        let insns = [insn(0x1000, InsnFlow::Call, Some(0x2000), Vec::new())];
        assert_eq!(
            collect_xrefs(&insns),
            vec![Xref {
                from: 0x1000,
                to: 0x2000,
                kind: XrefKind::Call,
            }]
        );
    }

    #[test]
    fn indirect_call_produces_call_xref() {
        let insns = [insn(0x1000, InsnFlow::IndirectCall, Some(0x2000), Vec::new())];
        let xrefs = collect_xrefs(&insns);
        assert_eq!(xrefs.len(), 1);
        assert_eq!(xrefs[0].kind, XrefKind::Call);
    }

    #[test]
    fn jump_produces_jump_xref() {
        let insns = [insn(0x1000, InsnFlow::UnconditionalBranch, Some(0x2000), Vec::new())];
        let xrefs = collect_xrefs(&insns);
        assert_eq!(xrefs[0].kind, XrefKind::Jump);
    }

    #[test]
    fn conditional_branch_produces_jump_xref() {
        let insns = [insn(0x1000, InsnFlow::ConditionalBranch, Some(0x2000), Vec::new())];
        let xrefs = collect_xrefs(&insns);
        assert_eq!(xrefs[0].kind, XrefKind::Jump);
    }

    #[test]
    fn memory_refs_produce_data_refs() {
        let insns = [insn(0x1000, InsnFlow::Next, None, vec![0x3000, 0x3010])];
        assert_eq!(
            collect_xrefs(&insns),
            vec![
                Xref {
                    from: 0x1000,
                    to: 0x3000,
                    kind: XrefKind::DataRef,
                },
                Xref {
                    from: 0x1000,
                    to: 0x3010,
                    kind: XrefKind::DataRef,
                },
            ]
        );
    }

    #[test]
    fn branch_and_memory_refs_are_both_emitted() {
        let insns = [insn(0x1000, InsnFlow::Call, Some(0x2000), vec![0x2000])];
        let xrefs = collect_xrefs(&insns);
        assert_eq!(xrefs.len(), 2);
        assert_eq!(xrefs[0].kind, XrefKind::Call);
        assert_eq!(xrefs[1].kind, XrefKind::DataRef);
        assert_eq!(xrefs[0].to, xrefs[1].to);
    }

    #[test]
    fn instructions_without_targets_emit_nothing() {
        let insns = [
            insn(0x1000, InsnFlow::Return, None, Vec::new()),
            insn(0x1001, InsnFlow::Next, None, Vec::new()),
        ];
        assert!(collect_xrefs(&insns).is_empty());
    }

    #[test]
    fn xrefs_to_filters_exact_target() {
        let insns = [
            insn(0x1000, InsnFlow::Call, Some(0x2000), Vec::new()),
            insn(0x1010, InsnFlow::UnconditionalBranch, Some(0x2000), Vec::new()),
            insn(0x1020, InsnFlow::Call, Some(0x3000), Vec::new()),
        ];
        let xrefs = collect_xrefs(&insns);
        let hits = xrefs_to(&xrefs, 0x2000);
        assert_eq!(hits.len(), 2);
        assert!(hits.iter().all(|x| x.to == 0x2000));
        assert_eq!(hits[0].from, 0x1000);
        assert_eq!(hits[1].from, 0x1010);
    }

    #[test]
    fn xrefs_to_unknown_target_is_empty() {
        let insns = [insn(0x1000, InsnFlow::Call, Some(0x2000), Vec::new())];
        let xrefs = collect_xrefs(&insns);
        assert!(xrefs_to(&xrefs, 0x9999).is_empty());
        assert!(xrefs_to(&[], 0x2000).is_empty());
    }
}
