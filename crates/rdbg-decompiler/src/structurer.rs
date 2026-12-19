use std::collections::BTreeSet;

use rdbg_core::Address;

use crate::ir::{IrExpr, IrFunction, IrStmt};

#[derive(Debug, Clone)]
pub enum StructuredNode {
    Seq(Vec<StructuredNode>),
    Stmts(Vec<IrStmt>),
    IfElse {
        cond: IrExpr,
        then_body: Box<StructuredNode>,
        else_body: Option<Box<StructuredNode>>,
    },
    Goto(Address),
}

pub fn structure_function(func: &IrFunction) -> StructuredNode {
    let mut visited = BTreeSet::new();
    structure_block(func, func.entry, &mut visited)
}

fn structure_block(
    func: &IrFunction,
    addr: Address,
    visited: &mut BTreeSet<Address>,
) -> StructuredNode {
    if !visited.insert(addr) {
        return StructuredNode::Goto(addr);
    }
    let Some(block) = func.blocks.get(&addr) else {
        return StructuredNode::Goto(addr);
    };

    let mut plain = Vec::new();
    let mut branch: Option<(Option<IrExpr>, Address, Option<Address>)> = None;

    for stmt in &block.stmts {
        match stmt {
            IrStmt::Branch {
                cond,
                target,
                fallthrough,
            } => {
                branch = Some((cond.clone(), *target, *fallthrough));
            }
            other => plain.push(other.clone()),
        }
    }

    let mut nodes = Vec::new();
    if !plain.is_empty() {
        nodes.push(StructuredNode::Stmts(plain));
    }

    if let Some((cond_opt, target, fallthrough)) = branch {
        match (cond_opt, fallthrough) {
            (Some(cond), Some(ft)) => {
                let then_body = Box::new(structure_block(func, target, visited));
                let else_body = Some(Box::new(structure_block(func, ft, visited)));
                nodes.push(StructuredNode::IfElse {
                    cond,
                    then_body,
                    else_body,
                });
            }
            (None, _) => {
                nodes.push(structure_block(func, target, visited));
            }
            (Some(cond), None) => {
                let then_body = Box::new(structure_block(func, target, visited));
                nodes.push(StructuredNode::IfElse {
                    cond,
                    then_body,
                    else_body: None,
                });
            }
        }
    }

    if nodes.len() == 1 {
        nodes.into_iter().next().unwrap()
    } else {
        StructuredNode::Seq(nodes)
    }
}
