use std::collections::BTreeMap;

use rdbg_disasm::{BasicBlock, ControlFlowGraph, DecodedInstruction, InsnFlow};

use crate::ir::{BinOp, CondKind, IrBlock, IrExpr, IrFunction, IrStmt, UnOp};

pub fn lift_cfg(cfg: &ControlFlowGraph, name: &str) -> IrFunction {
    let mut blocks = BTreeMap::new();
    for (&addr, bb) in &cfg.blocks {
        blocks.insert(addr, lift_block(bb));
    }
    IrFunction {
        entry: cfg.entry,
        name: name.to_string(),
        blocks,
    }
}

fn lift_block(bb: &BasicBlock) -> IrBlock {
    let mut stmts = Vec::new();
    let mut last_cmp: Option<(IrExpr, IrExpr)> = None;

    for insn in &bb.instructions {
        let lifted = lift_instruction(insn, &mut last_cmp);
        stmts.extend(lifted);
    }

    IrBlock {
        address: bb.start,
        stmts,
    }
}

fn lift_instruction(
    insn: &DecodedInstruction,
    last_cmp: &mut Option<(IrExpr, IrExpr)>,
) -> Vec<IrStmt> {
    let ops = split_operands(&insn.operands);
    let m = insn.mnemonic.as_str();

    match insn.flow {
        InsnFlow::Return => return vec![IrStmt::Return(Some(IrExpr::Reg("rax".into())))],
        InsnFlow::Call | InsnFlow::IndirectCall => {
            let target = insn
                .branch_target
                .map(|a| format!("sub_{a:x}"))
                .unwrap_or_else(|| insn.operands.clone());
            let args = vec![
                IrExpr::Reg("rcx".into()),
                IrExpr::Reg("rdx".into()),
                IrExpr::Reg("r8".into()),
                IrExpr::Reg("r9".into()),
            ];
            return vec![IrStmt::Assign {
                dst: IrExpr::Reg("rax".into()),
                src: IrExpr::Call { target, args },
            }];
        }
        InsnFlow::UnconditionalBranch => {
            if let Some(target) = insn.branch_target {
                return vec![IrStmt::Branch {
                    cond: None,
                    target,
                    fallthrough: None,
                }];
            }
        }
        InsnFlow::ConditionalBranch => {
            if let Some(target) = insn.branch_target {
                let cond_kind = mnemonic_to_cond(m);
                let (lhs, rhs) = last_cmp
                    .take()
                    .unwrap_or_else(|| (IrExpr::Reg("flags".into()), IrExpr::Imm(0)));
                let fallthrough = Some(insn.address + insn.bytes.len() as u64);
                return vec![IrStmt::Branch {
                    cond: Some(IrExpr::Cmp {
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                        cond: cond_kind,
                    }),
                    target,
                    fallthrough,
                }];
            }
        }
        _ => {}
    }

    match m {
        "nop" | "endbr64" | "endbr32" | "int3" => vec![IrStmt::Nop],
        "mov" | "movzx" | "movsx" | "movsxd" if ops.len() == 2 => {
            vec![assign_or_store(&ops[0], parse_expr(&ops[1]))]
        }
        "lea" if ops.len() == 2 => {
            let expr = parse_lea_expr(&ops[1]);
            vec![assign_or_store(&ops[0], expr)]
        }
        "add" | "sub" | "imul" | "and" | "or" | "xor" | "shl" | "shr" if ops.len() == 2 => {
            let op = match m {
                "add" => BinOp::Add,
                "sub" => BinOp::Sub,
                "imul" => BinOp::Mul,
                "and" => BinOp::And,
                "or" => BinOp::Or,
                "xor" => BinOp::Xor,
                "shl" => BinOp::Shl,
                _ => BinOp::Shr,
            };
            let lhs = parse_expr(&ops[0]);
            let rhs = parse_expr(&ops[1]);
            if op == BinOp::Xor && lhs == rhs {
                return vec![assign_or_store(&ops[0], IrExpr::Imm(0))];
            }
            if op == BinOp::Sub && lhs == rhs {
                return vec![assign_or_store(&ops[0], IrExpr::Imm(0))];
            }
            let combined = IrExpr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
            vec![assign_or_store(&ops[0], combined)]
        }
        "inc" if ops.len() == 1 => {
            let dst = parse_expr(&ops[0]);
            vec![assign_or_store(
                &ops[0],
                IrExpr::Binary {
                    op: BinOp::Add,
                    lhs: Box::new(dst),
                    rhs: Box::new(IrExpr::Imm(1)),
                },
            )]
        }
        "dec" if ops.len() == 1 => {
            let dst = parse_expr(&ops[0]);
            vec![assign_or_store(
                &ops[0],
                IrExpr::Binary {
                    op: BinOp::Sub,
                    lhs: Box::new(dst),
                    rhs: Box::new(IrExpr::Imm(1)),
                },
            )]
        }
        "neg" | "not" if ops.len() == 1 => {
            let op = if m == "neg" { UnOp::Neg } else { UnOp::Not };
            vec![assign_or_store(
                &ops[0],
                IrExpr::Unary {
                    op,
                    expr: Box::new(parse_expr(&ops[0])),
                },
            )]
        }
        "cmp" if ops.len() == 2 => {
            *last_cmp = Some((parse_expr(&ops[0]), parse_expr(&ops[1])));
            vec![IrStmt::Nop]
        }
        "test" if ops.len() == 2 => {
            let a = parse_expr(&ops[0]);
            let b = parse_expr(&ops[1]);
            if a == b {
                *last_cmp = Some((a, IrExpr::Imm(0)));
            } else {
                *last_cmp = Some((
                    IrExpr::Binary {
                        op: BinOp::And,
                        lhs: Box::new(a),
                        rhs: Box::new(b),
                    },
                    IrExpr::Imm(0),
                ));
            }
            vec![IrStmt::Nop]
        }
        "push" | "pop" => vec![IrStmt::Nop],
        _ => vec![IrStmt::Intrinsic(insn.text.clone())],
    }
}

fn assign_or_store(dst_text: &str, src: IrExpr) -> IrStmt {
    match parse_expr(dst_text) {
        IrExpr::Deref { addr, size } => IrStmt::Store {
            addr: *addr,
            value: src,
            size,
        },
        dst => IrStmt::Assign { dst, src },
    }
}

fn split_operands(operands: &str) -> Vec<String> {
    if operands.trim().is_empty() {
        return Vec::new();
    }
    operands.split(',').map(|s| s.trim().to_string()).collect()
}

fn parse_expr(tok: &str) -> IrExpr {
    let t = tok.trim();
    if let Some(val) = parse_imm(t) {
        return IrExpr::Imm(val);
    }
    if let Some(inner) = extract_brackets(t) {
        let size = infer_ptr_size(t);
        return IrExpr::Deref {
            addr: Box::new(parse_addr_expr(inner)),
            size,
        };
    }
    IrExpr::Reg(t.to_string())
}

fn parse_lea_expr(tok: &str) -> IrExpr {
    if let Some(inner) = extract_brackets(tok.trim()) {
        return parse_addr_expr(inner);
    }
    parse_expr(tok)
}

fn extract_brackets(t: &str) -> Option<&str> {
    let start = t.find('[')?;
    let end = t.rfind(']')?;
    (end > start).then(|| &t[start + 1..end])
}

fn infer_ptr_size(t: &str) -> u8 {
    let lower = t.to_ascii_lowercase();
    if lower.starts_with("byte ptr") {
        1
    } else if lower.starts_with("word ptr") {
        2
    } else if lower.starts_with("dword ptr") {
        4
    } else {
        8
    }
}

fn parse_addr_expr(inner: &str) -> IrExpr {
    let cleaned = inner.replace(' ', "");
    if let Some((lhs, rhs)) = cleaned.split_once('+') {
        return IrExpr::Binary {
            op: BinOp::Add,
            lhs: Box::new(parse_expr(lhs)),
            rhs: Box::new(parse_expr(rhs)),
        };
    }
    if let Some((lhs, rhs)) = cleaned.split_once('-') {
        return IrExpr::Binary {
            op: BinOp::Sub,
            lhs: Box::new(parse_expr(lhs)),
            rhs: Box::new(parse_expr(rhs)),
        };
    }
    parse_expr(&cleaned)
}

fn parse_imm(t: &str) -> Option<u64> {
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

fn mnemonic_to_cond(m: &str) -> CondKind {
    match m {
        "je" | "jz" => CondKind::Eq,
        "jne" | "jnz" => CondKind::Ne,
        "jl" | "jnge" => CondKind::Lt,
        "jle" | "jng" => CondKind::Le,
        "jg" | "jnle" => CondKind::Gt,
        "jge" | "jnl" => CondKind::Ge,
        "jb" | "jc" | "jnae" => CondKind::Below,
        "ja" | "jnbe" => CondKind::Above,
        "js" => CondKind::Sign,
        "jns" => CondKind::NotSign,
        _ => CondKind::Ne,
    }
}
