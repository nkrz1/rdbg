use std::collections::BTreeMap;

use rdbg_core::Address;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    And,
    Or,
    Xor,
    Shl,
    Shr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnOp {
    Neg,
    Not,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CondKind {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Below,
    Above,
    Sign,
    NotSign,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IrExpr {
    Reg(String),
    Imm(u64),
    Deref { addr: Box<IrExpr>, size: u8 },
    Binary { op: BinOp, lhs: Box<IrExpr>, rhs: Box<IrExpr> },
    Unary { op: UnOp, expr: Box<IrExpr> },
    Call { target: String, args: Vec<IrExpr> },
    Cmp { lhs: Box<IrExpr>, rhs: Box<IrExpr>, cond: CondKind },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IrStmt {
    Assign { dst: IrExpr, src: IrExpr },
    Store { addr: IrExpr, value: IrExpr, size: u8 },
    Call { target: String, args: Vec<IrExpr> },
    Branch { cond: Option<IrExpr>, target: Address, fallthrough: Option<Address> },
    Return(Option<IrExpr>),
    Intrinsic(String),
    Nop,
}

#[derive(Debug, Clone)]
pub struct IrBlock {
    pub address: Address,
    pub stmts: Vec<IrStmt>,
}

#[derive(Debug, Clone)]
pub struct IrFunction {
    pub entry: Address,
    pub name: String,
    pub blocks: BTreeMap<Address, IrBlock>,
}
