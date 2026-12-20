use rdbg_core::{Arch, RdbgError, Result};

use iced_x86::code_asm::*;
use iced_x86::{Decoder, DecoderOptions, Encoder, Register};

#[derive(Clone, Copy)]
enum Gpr {
    Rax,
    Rcx,
    Rdx,
    Rbx,
    Rsp,
    Rbp,
    Rsi,
    Rdi,
    R8,
    R9,
    R10,
    R11,
    R12,
    R13,
    R14,
    R15,
}

#[derive(Clone, Copy)]
enum Segment {
    Es,
    Cs,
    Ss,
    Ds,
    Fs,
    Gs,
}

#[derive(Clone, Copy)]
enum Operand {
    Reg(Gpr, u8),
    Imm(i64),
    Mem {
        segment: Option<Segment>,
        base: Option<Gpr>,
        disp: i64,
        width: Option<u8>,
    },
}

fn reg64(r: Gpr) -> AsmRegister64 {
    match r {
        Gpr::Rax => rax,
        Gpr::Rcx => rcx,
        Gpr::Rdx => rdx,
        Gpr::Rbx => rbx,
        Gpr::Rsp => rsp,
        Gpr::Rbp => rbp,
        Gpr::Rsi => rsi,
        Gpr::Rdi => rdi,
        Gpr::R8 => r8,
        Gpr::R9 => r9,
        Gpr::R10 => r10,
        Gpr::R11 => r11,
        Gpr::R12 => r12,
        Gpr::R13 => r13,
        Gpr::R14 => r14,
        Gpr::R15 => r15,
    }
}

fn reg32(r: Gpr) -> AsmRegister32 {
    match r {
        Gpr::Rax => eax,
        Gpr::Rcx => ecx,
        Gpr::Rdx => edx,
        Gpr::Rbx => ebx,
        Gpr::Rsp => esp,
        Gpr::Rbp => ebp,
        Gpr::Rsi => esi,
        Gpr::Rdi => edi,
        Gpr::R8 => r8d,
        Gpr::R9 => r9d,
        Gpr::R10 => r10d,
        Gpr::R11 => r11d,
        Gpr::R12 => r12d,
        Gpr::R13 => r13d,
        Gpr::R14 => r14d,
        Gpr::R15 => r15d,
    }
}

fn reg16(r: Gpr) -> AsmRegister16 {
    match r {
        Gpr::Rax => ax,
        Gpr::Rcx => cx,
        Gpr::Rdx => dx,
        Gpr::Rbx => bx,
        Gpr::Rsp => sp,
        Gpr::Rbp => bp,
        Gpr::Rsi => si,
        Gpr::Rdi => di,
        Gpr::R8 => r8w,
        Gpr::R9 => r9w,
        Gpr::R10 => r10w,
        Gpr::R11 => r11w,
        Gpr::R12 => r12w,
        Gpr::R13 => r13w,
        Gpr::R14 => r14w,
        Gpr::R15 => r15w,
    }
}

fn reg8(r: Gpr) -> AsmRegister8 {
    match r {
        Gpr::Rax => al,
        Gpr::Rcx => cl,
        Gpr::Rdx => dl,
        Gpr::Rbx => bl,
        Gpr::Rsp => spl,
        Gpr::Rbp => bpl,
        Gpr::Rsi => sil,
        Gpr::Rdi => dil,
        Gpr::R8 => r8b,
        Gpr::R9 => r9b,
        Gpr::R10 => r10b,
        Gpr::R11 => r11b,
        Gpr::R12 => r12b,
        Gpr::R13 => r13b,
        Gpr::R14 => r14b,
        Gpr::R15 => r15b,
    }
}

fn raw_mem_addr(base: Option<Gpr>, disp: i64, segment: Option<Segment>) -> AsmMemoryOperand {
    let addr: AsmMemoryOperand = match base {
        Some(gpr) => reg64(gpr) + disp,
        None => disp.into(),
    };
    match segment {
        Some(Segment::Es) => addr.es(),
        Some(Segment::Cs) => addr.cs(),
        Some(Segment::Ss) => addr.ss(),
        Some(Segment::Ds) => addr.ds(),
        Some(Segment::Fs) => addr.fs(),
        Some(Segment::Gs) => addr.gs(),
        None => addr,
    }
}

fn mem_addr(base: Option<Gpr>, disp: i64, width: u8, segment: Option<Segment>) -> AsmMemoryOperand {
    let addr = raw_mem_addr(base, disp, segment);
    match width {
        1 => byte_ptr(addr),
        2 => word_ptr(addr),
        4 => dword_ptr(addr),
        _ => qword_ptr(addr),
    }
}

fn parse_register(name: &str) -> Option<(Gpr, u8)> {
    let lower = name.trim().to_ascii_lowercase();
    let gpr = match lower.as_str() {
        "rax" | "eax" | "ax" | "al" => Gpr::Rax,
        "rcx" | "ecx" | "cx" | "cl" => Gpr::Rcx,
        "rdx" | "edx" | "dx" | "dl" => Gpr::Rdx,
        "rbx" | "ebx" | "bx" | "bl" => Gpr::Rbx,
        "rsp" | "esp" | "sp" | "spl" => Gpr::Rsp,
        "rbp" | "ebp" | "bp" | "bpl" => Gpr::Rbp,
        "rsi" | "esi" | "si" | "sil" => Gpr::Rsi,
        "rdi" | "edi" | "di" | "dil" => Gpr::Rdi,
        "r8" | "r8d" | "r8w" | "r8b" => Gpr::R8,
        "r9" | "r9d" | "r9w" | "r9b" => Gpr::R9,
        "r10" | "r10d" | "r10w" | "r10b" => Gpr::R10,
        "r11" | "r11d" | "r11w" | "r11b" => Gpr::R11,
        "r12" | "r12d" | "r12w" | "r12b" => Gpr::R12,
        "r13" | "r13d" | "r13w" | "r13b" => Gpr::R13,
        "r14" | "r14d" | "r14w" | "r14b" => Gpr::R14,
        "r15" | "r15d" | "r15w" | "r15b" => Gpr::R15,
        _ => return None,
    };
    let width = if lower.starts_with('r') && lower.len() >= 2 && lower.as_bytes()[1].is_ascii_digit() {
        match lower.chars().last()? {
            'd' => 4,
            'w' => 2,
            'b' => 1,
            _ => 8,
        }
    } else {
        match lower.chars().next()? {
            'r' => 8,
            'e' => 4,
            _ if lower.ends_with('l') => 1,
            _ => 2,
        }
    };
    Some((gpr, width))
}

fn parse_number(text: &str) -> Option<i64> {
    let lower = text.trim().to_ascii_lowercase();
    if let Some(hex) = lower.strip_prefix("0x") {
        return u64::from_str_radix(hex, 16).ok().map(|v| v as i64);
    }
    if let Some(hex) = lower.strip_prefix("-0x") {
        return u64::from_str_radix(hex, 16).ok().map(|v| -(v as i64));
    }
    if let Some(hex) = lower.strip_suffix('h') {
        return u64::from_str_radix(hex, 16).ok().map(|v| v as i64);
    }
    lower.parse::<i64>().ok()
}

fn parse_segment_prefix(lower: &str) -> Option<(Segment, usize)> {
    for (prefix, segment) in [
        ("es:", Segment::Es),
        ("cs:", Segment::Cs),
        ("ss:", Segment::Ss),
        ("ds:", Segment::Ds),
        ("fs:", Segment::Fs),
        ("gs:", Segment::Gs),
    ] {
        if lower.starts_with(prefix) {
            return Some((segment, prefix.len()));
        }
    }
    None
}

fn parse_operand(token: &str) -> std::result::Result<Operand, String> {
    let mut text = token.trim().to_string();
    let mut width: Option<u8> = None;
    let mut segment: Option<Segment> = None;
    for prefix in ["short ", "near ", "far "] {
        let lower = text.to_ascii_lowercase();
        if lower.starts_with(prefix) {
            text = text[prefix.len()..].trim().to_string();
        }
    }
    loop {
        let lower = text.to_ascii_lowercase();
        if let Some((seg, len)) = parse_segment_prefix(&lower) {
            segment = Some(seg);
            text = text[len..].trim().to_string();
            continue;
        }
        if width.is_none() {
            let mut matched = false;
            for (prefix, w) in [
                ("byte ptr", 1u8),
                ("word ptr", 2),
                ("dword ptr", 4),
                ("qword ptr", 8),
                ("byte", 1),
                ("word", 2),
                ("dword", 4),
                ("qword", 8),
            ] {
                if lower.starts_with(prefix) {
                    width = Some(w);
                    text = text[prefix.len()..].trim().to_string();
                    matched = true;
                    break;
                }
            }
            if matched {
                continue;
            }
        }
        break;
    }
    if text.starts_with('[') && text.ends_with(']') {
        let inner = text[1..text.len() - 1].trim();
        if inner.contains('*') {
            return Err(String::from("index/scale memory operands are not supported"));
        }
        let mut base_end = inner.len();
        let mut offset = 0i64;
        for (idx, chr) in inner.char_indices() {
            if idx > 0 && (chr == '+' || chr == '-') {
                base_end = idx;
                let rest = inner[idx..].trim();
                offset = if let Some(num) = rest.strip_prefix('+') {
                    parse_number(num).ok_or_else(|| String::from("invalid displacement"))?
                } else if let Some(num) = rest.strip_prefix('-') {
                    -parse_number(num).ok_or_else(|| String::from("invalid displacement"))?
                } else {
                    0
                };
                break;
            }
        }
        let base_text = inner[..base_end].trim();
        let (base, mut disp) = if base_text.is_empty() {
            (None, 0)
        } else if let Some((gpr, _)) = parse_register(base_text) {
            (Some(gpr), 0)
        } else if let Some(value) = parse_number(base_text) {
            (None, value)
        } else {
            return Err(format!("unsupported memory base '{base_text}'"));
        };
        disp += offset;
        return Ok(Operand::Mem { segment, base, disp, width });
    }
    if let Some((gpr, reg_width)) = parse_register(&text) {
        return Ok(Operand::Reg(gpr, reg_width));
    }
    if let Some(value) = parse_number(&text) {
        return Ok(Operand::Imm(value));
    }
    Err(format!("invalid operand '{token}'"))
}

fn split_operands(rest: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    for (idx, chr) in rest.char_indices() {
        match chr {
            '[' => depth += 1,
            ']' => depth -= 1,
            ',' if depth == 0 => {
                parts.push(rest[start..idx].trim());
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = rest[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

macro_rules! alu_call {
    ($asm:expr, $mn:expr, $lhs:expr, $rhs:expr) => {
        match $mn {
            "add" => $asm.add($lhs, $rhs),
            "sub" => $asm.sub($lhs, $rhs),
            "xor" => $asm.xor($lhs, $rhs),
            "and" => $asm.and($lhs, $rhs),
            "or" => $asm.or($lhs, $rhs),
            "cmp" => $asm.cmp($lhs, $rhs),
            "adc" => $asm.adc($lhs, $rhs),
            "sbb" => $asm.sbb($lhs, $rhs),
            _ => return Err(format!("unsupported instruction '{}'", $mn)),
        }
    };
}

fn encode_two(
    asm: &mut CodeAssembler,
    mnemonic: &str,
    ops: &[Operand],
) -> std::result::Result<(), String> {
    let (op0, op1) = match ops {
        [a, b] => (*a, *b),
        _ => return Err(format!("'{mnemonic}' expects 2 operands")),
    };
    if mnemonic == "lea" {
        if let (Operand::Reg(g, w), Operand::Mem { base, disp, segment, .. }) = (op0, op1) {
            let addr = raw_mem_addr(base, disp, segment);
            let result = match w {
                2 => asm.lea(reg16(g), addr),
                4 => asm.lea(reg32(g), addr),
                _ => asm.lea(reg64(g), addr),
            };
            return result.map_err(|e| e.to_string());
        }
        return Err(String::from("lea expects reg, [mem]"));
    }
    if mnemonic == "test" {
        return match (op0, op1) {
            (Operand::Reg(g0, w0), Operand::Reg(g1, w1)) if w0 == w1 => match w0 {
                1 => asm.test(reg8(g0), reg8(g1)),
                2 => asm.test(reg16(g0), reg16(g1)),
                4 => asm.test(reg32(g0), reg32(g1)),
                8 => asm.test(reg64(g0), reg64(g1)),
                _ => return Err(String::from("invalid register width")),
            },
            (Operand::Reg(g, w), Operand::Imm(imm)) => match w {
                1 => asm.test(reg8(g), imm as u32),
                2 => asm.test(reg16(g), imm as i32),
                4 => asm.test(reg32(g), imm as i32),
                8 => asm.test(reg64(g), imm as i32),
                _ => return Err(String::from("invalid register width")),
            },
            (Operand::Mem { base, disp, width, segment }, Operand::Reg(g, w)) => {
                let mw = width.unwrap_or(w);
                match mw {
                    1 => asm.test(mem_addr(base, disp, 1, segment), reg8(g)),
                    2 => asm.test(mem_addr(base, disp, 2, segment), reg16(g)),
                    4 => asm.test(mem_addr(base, disp, 4, segment), reg32(g)),
                    8 => asm.test(mem_addr(base, disp, 8, segment), reg64(g)),
                    _ => return Err(String::from("invalid memory width")),
                }
            }
            (Operand::Mem { base, disp, width, segment }, Operand::Imm(imm)) => {
                let mw = width.ok_or_else(|| String::from("memory operand needs a size"))?;
                match mw {
                    1 => asm.test(mem_addr(base, disp, 1, segment), imm as u32),
                    2 => asm.test(mem_addr(base, disp, 2, segment), imm as i32),
                    4 => asm.test(mem_addr(base, disp, 4, segment), imm as i32),
                    8 => asm.test(mem_addr(base, disp, 8, segment), imm as i32),
                    _ => return Err(String::from("invalid memory width")),
                }
            }
            _ => return Err(String::from("unsupported operand combination for test")),
        }
        .map_err(|e| e.to_string());
    }
    match (op0, op1) {
        (Operand::Reg(g0, w0), Operand::Reg(g1, w1)) if w0 == w1 => match w0 {
            1 => {
                if mnemonic == "mov" {
                    asm.mov(reg8(g0), reg8(g1))
                } else {
                    alu_call!(asm, mnemonic, reg8(g0), reg8(g1))
                }
            }
            2 => {
                if mnemonic == "mov" {
                    asm.mov(reg16(g0), reg16(g1))
                } else {
                    alu_call!(asm, mnemonic, reg16(g0), reg16(g1))
                }
            }
            4 => {
                if mnemonic == "mov" {
                    asm.mov(reg32(g0), reg32(g1))
                } else {
                    alu_call!(asm, mnemonic, reg32(g0), reg32(g1))
                }
            }
            8 => {
                if mnemonic == "mov" {
                    asm.mov(reg64(g0), reg64(g1))
                } else {
                    alu_call!(asm, mnemonic, reg64(g0), reg64(g1))
                }
            }
            _ => return Err(String::from("invalid register width")),
        }
        .map_err(|e| e.to_string()),
        (Operand::Reg(g, w), Operand::Imm(imm)) => match w {
            1 => {
                if mnemonic == "mov" {
                    asm.mov(reg8(g), imm as u32)
                } else {
                    alu_call!(asm, mnemonic, reg8(g), imm as u32)
                }
            }
            2 => {
                if mnemonic == "mov" {
                    asm.mov(reg16(g), imm as i32)
                } else {
                    alu_call!(asm, mnemonic, reg16(g), imm as i32)
                }
            }
            4 => {
                if mnemonic == "mov" {
                    asm.mov(reg32(g), imm as i32)
                } else {
                    alu_call!(asm, mnemonic, reg32(g), imm as i32)
                }
            }
            8 => {
                if mnemonic == "mov" {
                    asm.mov(reg64(g), imm)
                } else {
                    alu_call!(asm, mnemonic, reg64(g), imm as i32)
                }
            }
            _ => return Err(String::from("invalid register width")),
        }
        .map_err(|e| e.to_string()),
        (Operand::Reg(g, w), Operand::Mem { base, disp, segment, .. }) => match w {
            1 => {
                if mnemonic == "mov" {
                    asm.mov(reg8(g), mem_addr(base, disp, 1, segment))
                } else {
                    alu_call!(asm, mnemonic, reg8(g), mem_addr(base, disp, 1, segment))
                }
            }
            2 => {
                if mnemonic == "mov" {
                    asm.mov(reg16(g), mem_addr(base, disp, 2, segment))
                } else {
                    alu_call!(asm, mnemonic, reg16(g), mem_addr(base, disp, 2, segment))
                }
            }
            4 => {
                if mnemonic == "mov" {
                    asm.mov(reg32(g), mem_addr(base, disp, 4, segment))
                } else {
                    alu_call!(asm, mnemonic, reg32(g), mem_addr(base, disp, 4, segment))
                }
            }
            8 => {
                if mnemonic == "mov" {
                    asm.mov(reg64(g), mem_addr(base, disp, 8, segment))
                } else {
                    alu_call!(asm, mnemonic, reg64(g), mem_addr(base, disp, 8, segment))
                }
            }
            _ => return Err(String::from("invalid register width")),
        }
        .map_err(|e| e.to_string()),
        (Operand::Mem { base, disp, width, segment }, Operand::Reg(g, w)) => {
            let mw = width.unwrap_or(w);
            match mw {
                1 => {
                    if mnemonic == "mov" {
                        asm.mov(mem_addr(base, disp, 1, segment), reg8(g))
                    } else {
                        alu_call!(asm, mnemonic, mem_addr(base, disp, 1, segment), reg8(g))
                    }
                }
                2 => {
                    if mnemonic == "mov" {
                        asm.mov(mem_addr(base, disp, 2, segment), reg16(g))
                    } else {
                        alu_call!(asm, mnemonic, mem_addr(base, disp, 2, segment), reg16(g))
                    }
                }
                4 => {
                    if mnemonic == "mov" {
                        asm.mov(mem_addr(base, disp, 4, segment), reg32(g))
                    } else {
                        alu_call!(asm, mnemonic, mem_addr(base, disp, 4, segment), reg32(g))
                    }
                }
                8 => {
                    if mnemonic == "mov" {
                        asm.mov(mem_addr(base, disp, 8, segment), reg64(g))
                    } else {
                        alu_call!(asm, mnemonic, mem_addr(base, disp, 8, segment), reg64(g))
                    }
                }
                _ => return Err(String::from("invalid memory width")),
            }
            .map_err(|e| e.to_string())
        }
        (Operand::Mem { base, disp, width, segment }, Operand::Imm(imm)) => {
            let mw = width.ok_or_else(|| String::from("memory operand needs a size, e.g. dword ptr [rax]"))?;
            match mw {
                1 => {
                    if mnemonic == "mov" {
                        asm.mov(mem_addr(base, disp, 1, segment), imm as u32)
                    } else {
                        alu_call!(asm, mnemonic, mem_addr(base, disp, 1, segment), imm as u32)
                    }
                }
                2 => {
                    if mnemonic == "mov" {
                        asm.mov(mem_addr(base, disp, 2, segment), imm as i32)
                    } else {
                        alu_call!(asm, mnemonic, mem_addr(base, disp, 2, segment), imm as i32)
                    }
                }
                4 => {
                    if mnemonic == "mov" {
                        asm.mov(mem_addr(base, disp, 4, segment), imm as i32)
                    } else {
                        alu_call!(asm, mnemonic, mem_addr(base, disp, 4, segment), imm as i32)
                    }
                }
                8 => {
                    if mnemonic == "mov" {
                        asm.mov(mem_addr(base, disp, 8, segment), imm as i32)
                    } else {
                        alu_call!(asm, mnemonic, mem_addr(base, disp, 8, segment), imm as i32)
                    }
                }
                _ => return Err(String::from("invalid memory width")),
            }
            .map_err(|e| e.to_string())
        }
        _ => Err(String::from("unsupported operand combination")),
    }
}

fn encode_unary(
    asm: &mut CodeAssembler,
    mnemonic: &str,
    ops: &[Operand],
) -> std::result::Result<(), String> {
    let op = match ops {
        [op] => *op,
        _ => return Err(format!("'{mnemonic}' expects 1 operand")),
    };
    macro_rules! unary_call {
        ($arg:expr) => {
            match mnemonic {
                "inc" => asm.inc($arg),
                "dec" => asm.dec($arg),
                "neg" => asm.neg($arg),
                "not" => asm.not($arg),
                _ => return Err(format!("unsupported instruction '{mnemonic}'")),
            }
        };
    }
    match op {
        Operand::Reg(g, w) => match w {
            1 => unary_call!(reg8(g)),
            2 => unary_call!(reg16(g)),
            4 => unary_call!(reg32(g)),
            8 => unary_call!(reg64(g)),
            _ => return Err(String::from("invalid register width")),
        }
        .map_err(|e| e.to_string()),
        Operand::Mem { base, disp, width, segment } => {
            let mw = width.ok_or_else(|| String::from("memory operand needs a size, e.g. qword ptr [rax]"))?;
            match mw {
                1 => unary_call!(mem_addr(base, disp, 1, segment)),
                2 => unary_call!(mem_addr(base, disp, 2, segment)),
                4 => unary_call!(mem_addr(base, disp, 4, segment)),
                8 => unary_call!(mem_addr(base, disp, 8, segment)),
                _ => return Err(String::from("invalid memory width")),
            }
            .map_err(|e| e.to_string())
        }
        _ => Err(String::from("unsupported operand")),
    }
}

fn encode_single(asm: &mut CodeAssembler, mnemonic: &str, ops: &[Operand]) -> std::result::Result<(), String> {
    let op = match ops {
        [op] => *op,
        _ => return Err(format!("'{mnemonic}' expects 1 operand")),
    };
    if mnemonic == "push" || mnemonic == "pop" {
        let result = match op {
            Operand::Reg(g, w) => match w {
                2 => {
                    if mnemonic == "push" {
                        asm.push(reg16(g))
                    } else {
                        asm.pop(reg16(g))
                    }
                }
                4 => {
                    if mnemonic == "push" {
                        asm.push(reg32(g))
                    } else {
                        asm.pop(reg32(g))
                    }
                }
                _ => {
                    if mnemonic == "push" {
                        asm.push(reg64(g))
                    } else {
                        asm.pop(reg64(g))
                    }
                }
            },
            Operand::Imm(imm) if mnemonic == "push" => asm.push(imm as i32),
            _ => return Err(format!("unsupported '{mnemonic}' operand")),
        };
        return result.map_err(|e| e.to_string());
    }
    if mnemonic == "jmp" || mnemonic == "call" {
        let result = match op {
            Operand::Reg(g, _) => {
                if mnemonic == "jmp" {
                    asm.jmp(reg64(g))
                } else {
                    asm.call(reg64(g))
                }
            }
            _ => return Err(String::from("only register targets are supported for jmp/call")),
        };
        return result.map_err(|e| e.to_string());
    }
    Err(format!("unsupported instruction '{mnemonic}'"))
}

fn condition_code(mnemonic: &str) -> Option<u8> {
    let code = match mnemonic {
        "jo" => 0x0,
        "jno" => 0x1,
        "jb" | "jc" | "jnae" => 0x2,
        "jae" | "jnb" | "jnc" => 0x3,
        "je" | "jz" => 0x4,
        "jne" | "jnz" => 0x5,
        "jbe" | "jna" => 0x6,
        "ja" | "jnbe" => 0x7,
        "js" => 0x8,
        "jns" => 0x9,
        "jp" | "jpe" => 0xA,
        "jnp" | "jpo" => 0xB,
        "jl" | "jnge" => 0xC,
        "jge" | "jnl" => 0xD,
        "jle" | "jng" => 0xE,
        "jg" | "jnle" => 0xF,
        _ => return None,
    };
    Some(code)
}

fn encode_direct_branch(
    mnemonic: &str,
    addr: u64,
    operands: &[Operand],
) -> Result<Option<Vec<u8>>> {
    let target = match operands {
        [Operand::Imm(target)] => *target,
        _ => return Ok(None),
    };
    if mnemonic == "jmp" {
        let rel8 = target - (addr.wrapping_add(2) as i64);
        if (-128..=127).contains(&rel8) {
            return Ok(Some(vec![0xEB, rel8 as u8]));
        }
        let rel32 = target - (addr.wrapping_add(5) as i64);
        if !(-0x8000_0000..=0x7FFF_FFFF).contains(&rel32) {
            return Err(RdbgError::InvalidFormat(String::from("jump target out of range")));
        }
        let mut out = vec![0xE9];
        out.extend_from_slice(&(rel32 as i32).to_le_bytes());
        return Ok(Some(out));
    }
    if mnemonic == "call" {
        let rel32 = target - (addr.wrapping_add(5) as i64);
        if !(-0x8000_0000..=0x7FFF_FFFF).contains(&rel32) {
            return Err(RdbgError::InvalidFormat(String::from("call target out of range")));
        }
        let mut out = vec![0xE8];
        out.extend_from_slice(&(rel32 as i32).to_le_bytes());
        return Ok(Some(out));
    }
    if let Some(cond) = condition_code(mnemonic) {
        let rel8 = target - (addr.wrapping_add(2) as i64);
        if (-128..=127).contains(&rel8) {
            return Ok(Some(vec![0x70 + cond, rel8 as u8]));
        }
        let rel32 = target - (addr.wrapping_add(6) as i64);
        if !(-0x8000_0000..=0x7FFF_FFFF).contains(&rel32) {
            return Err(RdbgError::InvalidFormat(String::from("branch target out of range")));
        }
        let mut out = vec![0x0F, 0x80 + cond];
        out.extend_from_slice(&(rel32 as i32).to_le_bytes());
        return Ok(Some(out));
    }
    Ok(None)
}

fn encode_instruction(
    bitness: u32,
    mnemonic: &str,
    operands: &[Operand],
    addr: u64,
) -> Result<Vec<u8>> {
    let mut asm = CodeAssembler::new(bitness)
        .map_err(|e| RdbgError::InvalidFormat(e.to_string()))?;
    let outcome: std::result::Result<(), String> = match mnemonic {
        "nop" => asm.nop().map_err(|e| e.to_string()),
        "ret" | "retn" | "retq" => asm.ret().map_err(|e| e.to_string()),
        "leave" => asm.leave().map_err(|e| e.to_string()),
        "int3" => asm.int3().map_err(|e| e.to_string()),
        "syscall" => asm.syscall().map_err(|e| e.to_string()),
        "pause" => asm.pause().map_err(|e| e.to_string()),
        "hlt" => asm.hlt().map_err(|e| e.to_string()),
        "cqo" => asm.cqo().map_err(|e| e.to_string()),
        "cdqe" => asm.cdqe().map_err(|e| e.to_string()),
        "ud2" => asm.ud2().map_err(|e| e.to_string()),
        "mov" | "add" | "sub" | "xor" | "and" | "or" | "cmp" | "test" | "adc" | "sbb" | "lea" => {
            encode_two(&mut asm, mnemonic, operands)
        }
        "inc" | "dec" | "neg" | "not" => encode_unary(&mut asm, mnemonic, operands),
        "push" | "pop" | "jmp" | "call" => encode_single(&mut asm, mnemonic, operands),
        _ => Err(format!("unsupported instruction '{mnemonic}'")),
    };
    outcome.map_err(RdbgError::InvalidFormat)?;
    asm.assemble(addr)
        .map_err(|e| RdbgError::InvalidFormat(e.to_string()))
}

fn absolute_mem_target(operands: &[Operand]) -> Option<usize> {
    operands.iter().position(|op| match op {
        Operand::Mem {
            base: None,
            segment: None,
            disp,
            ..
        } => *disp > i32::MAX as i64 || *disp < i32::MIN as i64,
        _ => false,
    })
}

fn encode_absolute_via_rip(
    bitness: u32,
    mnemonic: &str,
    operands: &[Operand],
    target_index: usize,
    addr: u64,
) -> Result<Vec<u8>> {
    let absolute_count = operands
        .iter()
        .filter(|op| matches!(op, Operand::Mem { base: None, segment: None, disp, .. } if *disp > i32::MAX as i64 || *disp < i32::MIN as i64))
        .count();
    if absolute_count != 1 {
        return Err(RdbgError::InvalidFormat(String::from(
            "only one 64-bit absolute memory operand is supported per instruction",
        )));
    }
    let target = match operands[target_index] {
        Operand::Mem { disp, .. } => disp,
        _ => return Err(RdbgError::InvalidFormat(String::from("invalid memory operand"))),
    };
    let placeholder: Vec<Operand> = operands
        .iter()
        .enumerate()
        .map(|(idx, op)| match op {
            Operand::Mem {
                base: None,
                segment: None,
                width,
                ..
            } if idx == target_index => Operand::Mem {
                segment: None,
                base: None,
                disp: 0x1000,
                width: *width,
            },
            other => *other,
        })
        .collect();
    let preliminary = encode_instruction(bitness, mnemonic, &placeholder, addr)?;
    let mut decoder = Decoder::with_ip(bitness, &preliminary, addr, DecoderOptions::NONE);
    let mut instruction = decoder.decode();
    if instruction.len() != preliminary.len() {
        return Err(RdbgError::InvalidFormat(String::from(
            "failed to decode assembled instruction for absolute address rewrite",
        )));
    }
    instruction.set_memory_base(Register::RIP);
    instruction.set_memory_index(Register::None);
    instruction.set_memory_displacement64(target as u64);
    instruction.set_ip(addr);
    let mut encoder = Encoder::new(bitness);
    let encoded_len = encoder.encode(&instruction, addr).map_err(|e| {
        RdbgError::InvalidFormat(format!(
            "absolute address 0x{target:x} is out of RIP-relative range from 0x{addr:x} ({e}); load the address in a register first"
        ))
    })?;
    let bytes = encoder.take_buffer();
    if bytes.len() != encoded_len {
        return Err(RdbgError::InvalidFormat(String::from(
            "RIP-relative encoding produced an invalid length",
        )));
    }
    Ok(bytes)
}

pub fn assemble_instruction(arch: Arch, addr: u64, text: &str) -> Result<Vec<u8>> {
    let bitness = match arch {
        Arch::X86 => 32,
        Arch::X64 => 64,
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(RdbgError::InvalidFormat(String::from("empty instruction")));
    }
    let (mnemonic, rest) = match trimmed.split_once(char::is_whitespace) {
        Some((m, r)) => (m.to_ascii_lowercase(), r.trim()),
        None => (trimmed.to_ascii_lowercase(), ""),
    };
    let operand_texts = split_operands(rest);
    let mut operands = Vec::with_capacity(operand_texts.len());
    for part in operand_texts {
        operands.push(parse_operand(part).map_err(RdbgError::InvalidFormat)?);
    }
    if let Some(bytes) = encode_direct_branch(&mnemonic, addr, &operands)? {
        return Ok(bytes);
    }
    if bitness == 64 {
        if let Some(target_index) = absolute_mem_target(&operands) {
            return encode_absolute_via_rip(bitness, &mnemonic, &operands, target_index, addr);
        }
    }
    encode_instruction(bitness, &mnemonic, &operands, addr)
}

pub fn assemble_instruction_keep_size(
    arch: Arch,
    addr: u64,
    text: &str,
    original_len: usize,
    keep_size: bool,
    fill_nops: bool,
) -> Result<Vec<u8>> {
    let mut bytes = assemble_instruction(arch, addr, text)?;
    if original_len > 0 && (keep_size || fill_nops) {
        if bytes.len() > original_len && keep_size {
            return Err(RdbgError::InvalidFormat(format!(
                "instruction is {} bytes, larger than original {} bytes",
                bytes.len(),
                original_len
            )));
        }
        if bytes.len() < original_len {
            bytes.resize(original_len, 0x90);
        }
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assembles_simple_instructions() {
        let bytes = assemble_instruction(Arch::X64, 0x14000_1000, "nop").unwrap();
        assert_eq!(bytes, vec![0x90]);
        let mov = assemble_instruction(Arch::X64, 0x14000_1000, "mov rax, 1").unwrap();
        assert_eq!(mov, vec![0x48, 0xB8, 1, 0, 0, 0, 0, 0, 0, 0]);
        let mov_r8d = assemble_instruction(Arch::X64, 0x14000_1000, "mov r8d, 0x11620").unwrap();
        assert_eq!(mov_r8d, vec![0x41, 0xB8, 0x20, 0x16, 0x01, 0x00]);
        let mem = assemble_instruction(Arch::X64, 0x14000_1000, "mov [rsp+0x20], rax").unwrap();
        assert_eq!(mem, vec![0x48, 0x89, 0x44, 0x24, 0x20]);
        let gs_mov = assemble_instruction(Arch::X64, 0x14000_1000, "mov rcx, gs:[0x60]").unwrap();
        assert_eq!(gs_mov, vec![0x65, 0x48, 0x8B, 0x0C, 0x25, 0x60, 0x00, 0x00, 0x00]);
        let abs = assemble_instruction(Arch::X64, 0x14000_1000, "mov rcx, [0x60]").unwrap();
        assert_eq!(abs, vec![0x48, 0x8B, 0x0C, 0x25, 0x60, 0x00, 0x00, 0x00]);
        let fs_mov = assemble_instruction(Arch::X64, 0x14000_1000, "mov eax, fs:[0x30]").unwrap();
        assert_eq!(fs_mov, vec![0x64, 0xA1, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn assembles_high_absolute_address_as_rip_relative() {
        let addr = 0x7ff8_83ae_af2d;
        let target = 0x7ff8_83bc_20b0;
        let bytes = assemble_instruction(
            Arch::X64,
            addr,
            "mov dword ptr [0x7ff883bc20b0], 2",
        )
        .unwrap();
        let mut decoder = Decoder::with_ip(64, &bytes, addr, DecoderOptions::NONE);
        let insn = decoder.decode();
        assert_eq!(insn.memory_base(), Register::RIP);
        assert_eq!(insn.ip_rel_memory_address(), target);
        assert_eq!(insn.len(), bytes.len());
    }

    #[test]
    fn rejects_out_of_range_absolute_address() {
        let err = assemble_instruction(Arch::X64, 0x1000, "mov dword ptr [0x7ff883bc20b0], 2");
        assert!(err.is_err());
        let message = err.unwrap_err().to_string();
        assert!(message.contains("RIP-relative range"), "{message}");
    }

    #[test]
    fn assembles_direct_branches() {
        let short = assemble_instruction(Arch::X64, 0x14000_1000, "jmp short 0x140001008")
            .unwrap();
        assert_eq!(short, vec![0xEB, 0x06]);
        let call = assemble_instruction(Arch::X64, 0x14000_1000, "call 0x140001010").unwrap();
        assert_eq!(call, vec![0xE8, 0x0B, 0x00, 0x00, 0x00]);
        let je = assemble_instruction(Arch::X64, 0x14000_1000, "je 0x140001008").unwrap();
        assert_eq!(je, vec![0x74, 0x06]);
    }

    #[test]
    fn rejects_invalid_instruction() {
        assert!(assemble_instruction(Arch::X64, 0x1000, "not_an_instruction").is_err());
        assert!(assemble_instruction(Arch::X64, 0x1000, " ").is_err());
    }

    #[test]
    fn keep_size_pads_and_rejects_too_long() {
        let padded =
            assemble_instruction_keep_size(Arch::X64, 0x1000, "nop", 4, true, false).unwrap();
        assert_eq!(padded, vec![0x90, 0x90, 0x90, 0x90]);
        let filled =
            assemble_instruction_keep_size(Arch::X64, 0x1000, "nop", 4, false, true).unwrap();
        assert_eq!(filled, vec![0x90, 0x90, 0x90, 0x90]);
        assert!(
            assemble_instruction_keep_size(Arch::X64, 0x1000, "mov rax, 1", 2, true, false)
                .is_err()
        );
        let jmp_short = assemble_instruction_keep_size(
            Arch::X64,
            0x1000,
            "jmp short 0x1004",
            5,
            false,
            true,
        )
        .unwrap();
        assert_eq!(jmp_short, vec![0xEB, 0x02, 0x90, 0x90, 0x90]);
        let jmp_long_kept = assemble_instruction_keep_size(
            Arch::X64,
            0x1000,
            "jmp 0x2000",
            5,
            true,
            true,
        )
        .unwrap();
        assert_eq!(jmp_long_kept.len(), 5);
        assert!(
            assemble_instruction_keep_size(Arch::X64, 0x1000, "jmp 0x2000", 2, true, true)
                .is_err()
        );
    }
}
