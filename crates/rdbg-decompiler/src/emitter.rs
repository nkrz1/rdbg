use crate::ir::{BinOp, CondKind, IrExpr, IrStmt, UnOp};
use crate::structurer::StructuredNode;

pub fn emit_c(name: &str, root: &StructuredNode) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "int64_t {name}(int64_t rcx, int64_t rdx, int64_t r8, int64_t r9) {{\n"
    ));
    emit_node(root, 1, &mut out);
    out.push_str("}\n");
    out
}

fn emit_node(node: &StructuredNode, indent: usize, out: &mut String) {
    let pad = "    ".repeat(indent);
    match node {
        StructuredNode::Seq(items) => {
            for item in items {
                emit_node(item, indent, out);
            }
        }
        StructuredNode::Stmts(stmts) => {
            for stmt in stmts {
                if let Some(line) = format_stmt(stmt) {
                    out.push_str(&format!("{pad}{line}\n"));
                }
            }
        }
        StructuredNode::IfElse {
            cond,
            then_body,
            else_body,
        } => {
            out.push_str(&format!("{pad}if ({}) {{\n", format_expr(cond)));
            emit_node(then_body, indent + 1, out);
            if let Some(eb) = else_body {
                out.push_str(&format!("{pad}}} else {{\n"));
                emit_node(eb, indent + 1, out);
            }
            out.push_str(&format!("{pad}}}\n"));
        }
        StructuredNode::Goto(addr) => {
            out.push_str(&format!("{pad}goto loc_{addr:x};\n"));
        }
    }
}

fn format_stmt(stmt: &IrStmt) -> Option<String> {
    match stmt {
        IrStmt::Assign { dst, src } => Some(format!("{} = {};", format_expr(dst), format_expr(src))),
        IrStmt::Store { addr, value, size } => {
            let ty = size_to_c_type(*size);
            Some(format!("*({ty}*)({}) = {};", format_expr(addr), format_expr(value)))
        }
        IrStmt::Call { target, args } => {
            let arg_list: Vec<String> = args.iter().map(format_expr).collect();
            Some(format!("{target}({});", arg_list.join(", ")))
        }
        IrStmt::Return(Some(expr)) => Some(format!("return {};", format_expr(expr))),
        IrStmt::Return(None) => Some("return;".into()),
        IrStmt::Intrinsic(text) => Some(format!("__asm(\"{text}\");")),
        IrStmt::Branch { .. } | IrStmt::Nop => None,
    }
}

fn format_expr(expr: &IrExpr) -> String {
    match expr {
        IrExpr::Reg(r) => r.clone(),
        IrExpr::Imm(v) => {
            if *v < 10 {
                format!("{v}")
            } else {
                format!("0x{v:x}")
            }
        }
        IrExpr::Deref { addr, size } => {
            let ty = size_to_c_type(*size);
            format!("*({ty}*)({})", format_expr(addr))
        }
        IrExpr::Binary { op, lhs, rhs } => {
            let op_str = match op {
                BinOp::Add => "+",
                BinOp::Sub => "-",
                BinOp::Mul => "*",
                BinOp::And => "&",
                BinOp::Or => "|",
                BinOp::Xor => "^",
                BinOp::Shl => "<<",
                BinOp::Shr => ">>",
            };
            format!("({} {op_str} {})", format_expr(lhs), format_expr(rhs))
        }
        IrExpr::Unary { op, expr } => {
            let op_str = match op {
                UnOp::Neg => "-",
                UnOp::Not => "~",
            };
            format!("{op_str}{}", format_expr(expr))
        }
        IrExpr::Call { target, args } => {
            let arg_list: Vec<String> = args.iter().map(format_expr).collect();
            format!("{target}({})", arg_list.join(", "))
        }
        IrExpr::Cmp { lhs, rhs, cond } => {
            let c_str = match cond {
                CondKind::Eq => "==",
                CondKind::Ne => "!=",
                CondKind::Lt => "<",
                CondKind::Le => "<=",
                CondKind::Gt => ">",
                CondKind::Ge => ">=",
                CondKind::Below => "< /*u*/",
                CondKind::Above => "> /*u*/",
                CondKind::Sign => "< 0",
                CondKind::NotSign => ">= 0",
            };
            if matches!(cond, CondKind::Sign | CondKind::NotSign) {
                format!("({} {c_str})", format_expr(lhs))
            } else {
                format!("({} {c_str} {})", format_expr(lhs), format_expr(rhs))
            }
        }
    }
}

fn size_to_c_type(size: u8) -> &'static str {
    match size {
        1 => "uint8_t",
        2 => "uint16_t",
        4 => "uint32_t",
        _ => "uint64_t",
    }
}
