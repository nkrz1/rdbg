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
            if let Some(target) = insn.branch_target {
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
        let Some(target) = insn.branch_target else {
            continue;
        };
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
