use crate::ir::{BinOp, IrExpr, IrFunction, IrStmt};

pub fn simplify_function(func: &mut IrFunction) {
    for block in func.blocks.values_mut() {
        block.stmts = block
            .stmts
            .drain(..)
            .map(simplify_stmt)
            .filter(|s| !matches!(s, IrStmt::Nop))
            .collect();
    }
}

fn simplify_stmt(stmt: IrStmt) -> IrStmt {
    match stmt {
        IrStmt::Assign { dst, src } => IrStmt::Assign {
            dst: simplify_expr(dst),
            src: simplify_expr(src),
        },
        IrStmt::Store { addr, value, size } => IrStmt::Store {
            addr: simplify_expr(addr),
            value: simplify_expr(value),
            size,
        },
        IrStmt::Branch {
            cond,
            target,
            fallthrough,
        } => IrStmt::Branch {
            cond: cond.map(simplify_expr),
            target,
            fallthrough,
        },
        IrStmt::Return(expr) => IrStmt::Return(expr.map(simplify_expr)),
        other => other,
    }
}

fn simplify_expr(expr: IrExpr) -> IrExpr {
    match expr {
        IrExpr::Binary { op, lhs, rhs } => {
            let l = simplify_expr(*lhs);
            let r = simplify_expr(*rhs);
            match (op, &l, &r) {
                (BinOp::Add, _, IrExpr::Imm(0)) => l,
                (BinOp::Add, IrExpr::Imm(0), _) => r,
                (BinOp::Sub, _, IrExpr::Imm(0)) => l,
                (BinOp::Mul, _, IrExpr::Imm(1)) => l,
                (BinOp::Add, IrExpr::Imm(a), IrExpr::Imm(b)) => IrExpr::Imm(a.wrapping_add(*b)),
                (BinOp::Sub, IrExpr::Imm(a), IrExpr::Imm(b)) => IrExpr::Imm(a.wrapping_sub(*b)),
                (BinOp::Xor, IrExpr::Imm(a), IrExpr::Imm(b)) => IrExpr::Imm(a ^ b),
                _ => IrExpr::Binary {
                    op,
                    lhs: Box::new(l),
                    rhs: Box::new(r),
                },
            }
        }
        IrExpr::Deref { addr, size } => IrExpr::Deref {
            addr: Box::new(simplify_expr(*addr)),
            size,
        },
        IrExpr::Cmp { lhs, rhs, cond } => IrExpr::Cmp {
            lhs: Box::new(simplify_expr(*lhs)),
            rhs: Box::new(simplify_expr(*rhs)),
            cond,
        },
        other => other,
    }
}
