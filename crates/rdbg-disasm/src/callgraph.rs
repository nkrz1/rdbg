use std::collections::BTreeMap;

use rdbg_core::Address;

use crate::disasm::{DecodedInstruction, InsnFlow};

#[derive(Debug, Clone)]
pub struct CallGraphNode {
    pub address: Address,
    pub name: String,
    pub callers: Vec<Address>,
    pub callees: Vec<Address>,
}

#[derive(Debug, Clone, Default)]
pub struct CallGraph {
    pub nodes: BTreeMap<Address, CallGraphNode>,
}

pub fn build_call_graph(
    insns: &[DecodedInstruction],
    seed_functions: &[(Address, String)],
) -> CallGraph {
    let mut graph = CallGraph::default();
    for (addr, name) in seed_functions {
        graph.nodes.entry(*addr).or_insert_with(|| CallGraphNode {
            address: *addr,
            name: name.clone(),
            callers: Vec::new(),
            callees: Vec::new(),
        });
    }

    for insn in insns {
        if insn.flow == InsnFlow::Call {
            let next_ip = insn.address + insn.bytes.len() as u64;
            if let Some(target) = insn.branch_target {
                if target == next_ip {
                    continue;
                }
                graph.nodes.entry(target).or_insert_with(|| CallGraphNode {
                    address: target,
                    name: format!("sub_{target:x}"),
                    callers: Vec::new(),
                    callees: Vec::new(),
                });
            }
        }
    }

    let func_starts: Vec<Address> = graph.nodes.keys().copied().collect();
    for insn in insns {
        if insn.flow != InsnFlow::Call {
            continue;
        }
        let next_ip = insn.address + insn.bytes.len() as u64;
        let Some(target) = insn.branch_target else {
            continue;
        };
        if target == next_ip {
            continue;
        }
        let caller = match func_starts.binary_search(&insn.address) {
            Ok(idx) => func_starts[idx],
            Err(0) => continue,
            Err(idx) => func_starts[idx - 1],
        };

        if let Some(c_node) = graph.nodes.get_mut(&caller) {
            if !c_node.callees.contains(&target) {
                c_node.callees.push(target);
            }
        }
        if let Some(t_node) = graph.nodes.get_mut(&target) {
            if !t_node.callers.contains(&caller) {
                t_node.callers.push(caller);
            }
        }
    }

    graph
}

#[cfg(test)]
mod tests {
    use super::*;

    fn insn(address: Address, flow: InsnFlow, branch_target: Option<Address>) -> DecodedInstruction {
        DecodedInstruction {
            address,
            bytes: vec![0x90],
            mnemonic: String::new(),
            operands: String::new(),
            text: String::new(),
            flow,
            branch_target,
            memory_refs: Vec::new(),
            immediates: Vec::new(),
        }
    }

    #[test]
    fn seeds_create_named_nodes() {
        let graph = build_call_graph(&[], &[(0x1000, "main".into()), (0x2000, "helper".into())]);
        assert_eq!(graph.nodes.len(), 2);
        assert_eq!(graph.nodes.get(&0x1000).unwrap().name, "main");
        assert_eq!(graph.nodes.get(&0x2000).unwrap().name, "helper");
        assert!(graph.nodes.get(&0x1000).unwrap().callees.is_empty());
    }

    #[test]
    fn call_creates_target_node_with_default_name() {
        let insns = [insn(0x1000, InsnFlow::Call, Some(0x2000))];
        let graph = build_call_graph(&insns, &[(0x1000, "main".into())]);
        assert_eq!(graph.nodes.get(&0x2000).unwrap().name, "sub_2000");
    }

    #[test]
    fn call_links_callee_and_caller() {
        let insns = [insn(0x1000, InsnFlow::Call, Some(0x2000))];
        let graph = build_call_graph(&insns, &[(0x1000, "main".into())]);
        let main = graph.nodes.get(&0x1000).unwrap();
        assert_eq!(main.callees, vec![0x2000]);
        let callee = graph.nodes.get(&0x2000).unwrap();
        assert_eq!(callee.callers, vec![0x1000]);
    }

    #[test]
    fn multiple_calls_are_deduplicated() {
        let insns = [
            insn(0x1000, InsnFlow::Call, Some(0x2000)),
            insn(0x1010, InsnFlow::Call, Some(0x2000)),
        ];
        let graph = build_call_graph(&insns, &[(0x1000, "main".into())]);
        assert_eq!(graph.nodes.get(&0x1000).unwrap().callees, vec![0x2000]);
        assert_eq!(graph.nodes.get(&0x2000).unwrap().callers, vec![0x1000]);
    }

    #[test]
    fn caller_is_nearest_preceding_function_start() {
        let insns = [
            insn(0x1010, InsnFlow::Call, Some(0x3000)),
            insn(0x2050, InsnFlow::Call, Some(0x3000)),
        ];
        let graph = build_call_graph(
            &insns,
            &[(0x1000, "first".into()), (0x2000, "second".into())],
        );
        assert_eq!(graph.nodes.get(&0x1000).unwrap().callees, vec![0x3000]);
        assert_eq!(graph.nodes.get(&0x2000).unwrap().callees, vec![0x3000]);
        assert_eq!(graph.nodes.get(&0x3000).unwrap().callers, vec![0x1000, 0x2000]);
    }

    #[test]
    fn call_before_first_function_is_ignored() {
        let insns = [insn(0x0500, InsnFlow::Call, Some(0x3000))];
        let graph = build_call_graph(&insns, &[(0x1000, "main".into())]);
        assert!(graph.nodes.get(&0x1000).unwrap().callees.is_empty());
        assert!(graph.nodes.get(&0x3000).unwrap().callers.is_empty());
    }

    #[test]
    fn indirect_calls_are_ignored() {
        let insns = [
            insn(0x1000, InsnFlow::IndirectCall, Some(0x2000)),
            insn(0x1010, InsnFlow::IndirectCall, None),
        ];
        let graph = build_call_graph(&insns, &[(0x1000, "main".into())]);
        assert_eq!(graph.nodes.len(), 1);
        assert!(graph.nodes.get(&0x1000).unwrap().callees.is_empty());
    }

    #[test]
    fn call_without_target_creates_nothing() {
        let insns = [insn(0x1000, InsnFlow::Call, None)];
        let graph = build_call_graph(&insns, &[(0x1000, "main".into())]);
        assert_eq!(graph.nodes.len(), 1);
        assert!(graph.nodes.get(&0x1000).unwrap().callees.is_empty());
    }

    #[test]
    fn seeded_target_keeps_its_name() {
        let insns = [insn(0x1000, InsnFlow::Call, Some(0x2000))];
        let graph = build_call_graph(
            &insns,
            &[(0x1000, "main".into()), (0x2000, "target".into())],
        );
        assert_eq!(graph.nodes.get(&0x2000).unwrap().name, "target");
    }

    #[test]
    fn empty_inputs_produce_empty_graph() {
        let graph = build_call_graph(&[], &[]);
        assert!(graph.nodes.is_empty());
    }
}
