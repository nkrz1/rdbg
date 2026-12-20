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
        index: Option<Gpr>,
        scale: u8,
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

fn raw_mem_addr(
    base: Option<Gpr>,
    index: Option<Gpr>,
    scale: u8,
    disp: i64,
    segment: Option<Segment>,
) -> AsmMemoryOperand {
    let addr: AsmMemoryOperand = match (base, index) {
        (Some(gpr), Some(idx)) => reg64(gpr) + reg64(idx) * scale as u32 + disp,
        (Some(gpr), None) => reg64(gpr) + disp,
        (None, Some(idx)) => reg64(idx) * scale as u32 + disp,
        (None, None) => disp.into(),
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

fn mem_addr(
    base: Option<Gpr>,
    index: Option<Gpr>,
    scale: u8,
    disp: i64,
    width: u8,
    segment: Option<Segment>,
) -> AsmMemoryOperand {
    let addr = raw_mem_addr(base, index, scale, disp, segment);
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

fn split_memory_terms(inner: &str) -> Vec<(bool, &str)> {
    let mut terms = Vec::new();
    let mut start = 0usize;
    let mut positive = true;
    for (idx, chr) in inner.char_indices() {
        if idx > 0 && (chr == '+' || chr == '-') {
            let term = inner[start..idx].trim();
            if !term.is_empty() {
                terms.push((positive, term));
            }
            positive = chr == '+';
            start = idx + 1;
        }
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        terms.push((positive, tail));
    }
    terms
}

fn parse_memory_operand(
    inner: &str,
    segment: Option<Segment>,
    width: Option<u8>,
) -> std::result::Result<Operand, String> {
    let mut base = None;
    let mut index = None;
    let mut scale = 1u8;
    let mut disp = 0i64;
    for (positive, term) in split_memory_terms(inner) {
        let lower = term.to_ascii_lowercase();
        if lower.contains('*') {
            let (reg_text, scale_text) = lower
                .split_once('*')
                .ok_or_else(|| String::from("invalid index/scale term"))?;
            if !positive {
                return Err(String::from("index/scale term cannot be negative"));
            }
            let (gpr, reg_width) = parse_register(reg_text.trim())
                .ok_or_else(|| format!("invalid index register '{reg_text}'"))?;
            if reg_width != 8 {
                return Err(String::from("index register must be 64-bit"));
            }
            let parsed_scale = parse_number(scale_text.trim())
                .ok_or_else(|| format!("invalid scale '{scale_text}'"))?;
            if !matches!(parsed_scale, 1 | 2 | 4 | 8) {
                return Err(String::from("scale must be 1, 2, 4 or 8"));
            }
            if index.is_some() {
                return Err(String::from("only one index register is supported"));
            }
            index = Some(gpr);
            scale = parsed_scale as u8;
            continue;
        }
        if let Some((gpr, reg_width)) = parse_register(&lower) {
            if base.is_none() {
                if !positive {
                    return Err(String::from("base register cannot be negative"));
                }
                base = Some(gpr);
            } else if index.is_none() {
                if !positive {
                    return Err(String::from("index register cannot be negative"));
                }
                if reg_width != 8 {
                    return Err(String::from("index register must be 64-bit"));
                }
                index = Some(gpr);
                scale = 1;
            } else {
                return Err(String::from("too many registers in memory operand"));
            }
            continue;
        }
        if let Some(value) = parse_number(&lower) {
            disp = if positive {
                disp.saturating_add(value)
            } else {
                disp.saturating_sub(value)
            };
            continue;
        }
        return Err(format!("unsupported memory term '{term}'"));
    }
    if base.is_none() && index.is_none() && disp == 0 {
        return Err(String::from("empty memory operand"));
    }
    Ok(Operand::Mem {
        segment,
        base,
        index,
        scale,
        disp,
        width,
    })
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
        return parse_memory_operand(inner, segment, width);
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
        if let (Operand::Reg(g, w), Operand::Mem { base, index, scale, disp, segment, .. }) = (op0, op1) {
            let addr = raw_mem_addr(base, index, scale, disp, segment);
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
            (Operand::Mem { base, index, scale, disp, width, segment }, Operand::Reg(g, w)) => {
                let mw = width.unwrap_or(w);
                match mw {
                    1 => asm.test(mem_addr(base, index, scale, disp, 1, segment), reg8(g)),
                    2 => asm.test(mem_addr(base, index, scale, disp, 2, segment), reg16(g)),
                    4 => asm.test(mem_addr(base, index, scale, disp, 4, segment), reg32(g)),
                    8 => asm.test(mem_addr(base, index, scale, disp, 8, segment), reg64(g)),
                    _ => return Err(String::from("invalid memory width")),
                }
            }
            (Operand::Mem { base, index, scale, disp, width, segment }, Operand::Imm(imm)) => {
                let mw = width.ok_or_else(|| String::from("memory operand needs a size"))?;
                match mw {
                    1 => asm.test(mem_addr(base, index, scale, disp, 1, segment), imm as u32),
                    2 => asm.test(mem_addr(base, index, scale, disp, 2, segment), imm as i32),
                    4 => asm.test(mem_addr(base, index, scale, disp, 4, segment), imm as i32),
                    8 => asm.test(mem_addr(base, index, scale, disp, 8, segment), imm as i32),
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
        (Operand::Reg(g, w), Operand::Mem { base, index, scale, disp, segment, .. }) => match w {
            1 => {
                if mnemonic == "mov" {
                    asm.mov(reg8(g), mem_addr(base, index, scale, disp, 1, segment))
                } else {
                    alu_call!(asm, mnemonic, reg8(g), mem_addr(base, index, scale, disp, 1, segment))
                }
            }
            2 => {
                if mnemonic == "mov" {
                    asm.mov(reg16(g), mem_addr(base, index, scale, disp, 2, segment))
                } else {
                    alu_call!(asm, mnemonic, reg16(g), mem_addr(base, index, scale, disp, 2, segment))
                }
            }
            4 => {
                if mnemonic == "mov" {
                    asm.mov(reg32(g), mem_addr(base, index, scale, disp, 4, segment))
                } else {
                    alu_call!(asm, mnemonic, reg32(g), mem_addr(base, index, scale, disp, 4, segment))
                }
            }
            8 => {
                if mnemonic == "mov" {
                    asm.mov(reg64(g), mem_addr(base, index, scale, disp, 8, segment))
                } else {
                    alu_call!(asm, mnemonic, reg64(g), mem_addr(base, index, scale, disp, 8, segment))
                }
            }
            _ => return Err(String::from("invalid register width")),
        }
        .map_err(|e| e.to_string()),
        (Operand::Mem { base, index, scale, disp, width, segment }, Operand::Reg(g, w)) => {
            let mw = width.unwrap_or(w);
            match mw {
                1 => {
                    if mnemonic == "mov" {
                        asm.mov(mem_addr(base, index, scale, disp, 1, segment), reg8(g))
                    } else {
                        alu_call!(asm, mnemonic, mem_addr(base, index, scale, disp, 1, segment), reg8(g))
                    }
                }
                2 => {
                    if mnemonic == "mov" {
                        asm.mov(mem_addr(base, index, scale, disp, 2, segment), reg16(g))
                    } else {
                        alu_call!(asm, mnemonic, mem_addr(base, index, scale, disp, 2, segment), reg16(g))
                    }
                }
                4 => {
                    if mnemonic == "mov" {
                        asm.mov(mem_addr(base, index, scale, disp, 4, segment), reg32(g))
                    } else {
                        alu_call!(asm, mnemonic, mem_addr(base, index, scale, disp, 4, segment), reg32(g))
                    }
                }
                8 => {
                    if mnemonic == "mov" {
                        asm.mov(mem_addr(base, index, scale, disp, 8, segment), reg64(g))
                    } else {
                        alu_call!(asm, mnemonic, mem_addr(base, index, scale, disp, 8, segment), reg64(g))
                    }
                }
                _ => return Err(String::from("invalid memory width")),
            }
            .map_err(|e| e.to_string())
        }
        (Operand::Mem { base, index, scale, disp, width, segment }, Operand::Imm(imm)) => {
            let mw = width.ok_or_else(|| String::from("memory operand needs a size, e.g. dword ptr [rax]"))?;
            match mw {
                1 => {
                    if mnemonic == "mov" {
                        asm.mov(mem_addr(base, index, scale, disp, 1, segment), imm as u32)
                    } else {
                        alu_call!(asm, mnemonic, mem_addr(base, index, scale, disp, 1, segment), imm as u32)
                    }
                }
                2 => {
                    if mnemonic == "mov" {
                        asm.mov(mem_addr(base, index, scale, disp, 2, segment), imm as i32)
                    } else {
                        alu_call!(asm, mnemonic, mem_addr(base, index, scale, disp, 2, segment), imm as i32)
                    }
                }
                4 => {
                    if mnemonic == "mov" {
                        asm.mov(mem_addr(base, index, scale, disp, 4, segment), imm as i32)
                    } else {
                        alu_call!(asm, mnemonic, mem_addr(base, index, scale, disp, 4, segment), imm as i32)
                    }
                }
                8 => {
                    if mnemonic == "mov" {
                        asm.mov(mem_addr(base, index, scale, disp, 8, segment), imm as i32)
                    } else {
                        alu_call!(asm, mnemonic, mem_addr(base, index, scale, disp, 8, segment), imm as i32)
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
                "div" => asm.div($arg),
                "idiv" => asm.idiv($arg),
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
        Operand::Mem { base, index, scale, disp, width, segment } => {
            let mw = width.ok_or_else(|| String::from("memory operand needs a size, e.g. qword ptr [rax]"))?;
            match mw {
                1 => unary_call!(mem_addr(base, index, scale, disp, 1, segment)),
                2 => unary_call!(mem_addr(base, index, scale, disp, 2, segment)),
                4 => unary_call!(mem_addr(base, index, scale, disp, 4, segment)),
                8 => unary_call!(mem_addr(base, index, scale, disp, 8, segment)),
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
            Operand::Mem { base, index, scale, disp, width, segment } => {
                let mw = width.ok_or_else(|| String::from("memory operand needs a size, e.g. qword ptr [rax]"))?;
                if !matches!(mw, 2 | 4 | 8) {
                    return Err(String::from("unsupported memory width"));
                }
                if mnemonic == "push" {
                    asm.push(mem_addr(base, index, scale, disp, mw, segment))
                } else {
                    asm.pop(mem_addr(base, index, scale, disp, mw, segment))
                }
            }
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
            Operand::Mem { base, index, scale, disp, width, segment } => {
                let mw = width.unwrap_or(8);
                if mw != 8 {
                    return Err(String::from("jmp/call memory operand must be qword ptr"));
                }
                if mnemonic == "jmp" {
                    asm.jmp(mem_addr(base, index, scale, disp, 8, segment))
                } else {
                    asm.call(mem_addr(base, index, scale, disp, 8, segment))
                }
            }
            _ => return Err(String::from("unsupported jmp/call operand")),
        };
        return result.map_err(|e| e.to_string());
    }
    if mnemonic == "int" {
        return match op {
            Operand::Imm(imm) => asm.int(imm as u32).map_err(|e| e.to_string()),
            _ => Err(String::from("int expects an immediate")),
        };
    }
    if mnemonic == "nop" {
        return match op {
            Operand::Mem { base, index, scale, disp, width, segment } => {
                let mw = width.unwrap_or(4);
                asm.nop_1(mem_addr(base, index, scale, disp, mw, segment))
                    .map_err(|e| e.to_string())
            }
            _ => Err(String::from("nop expects a memory operand")),
        };
    }
    Err(format!("unsupported instruction '{mnemonic}'"))
}

fn canonical_condition(suffix: &str) -> Option<&'static str> {
    let cond = match suffix {
        "o" => "o",
        "no" => "no",
        "b" | "c" | "nae" => "b",
        "ae" | "nb" | "nc" => "ae",
        "be" | "na" => "be",
        "a" | "nbe" => "a",
        "s" => "s",
        "ns" => "ns",
        "p" | "pe" => "p",
        "np" | "po" => "np",
        "l" | "nge" => "l",
        "ge" | "nl" => "ge",
        "le" | "ng" => "le",
        "g" | "nle" => "g",
        "e" | "z" => "e",
        "ne" | "nz" => "ne",
        _ => return None,
    };
    Some(cond)
}

macro_rules! cmov_call {
    ($asm:expr, $cond:expr, $dst:expr, $src:expr) => {
        match $cond {
            "o" => $asm.cmovo($dst, $src),
            "no" => $asm.cmovno($dst, $src),
            "b" => $asm.cmovb($dst, $src),
            "ae" => $asm.cmovae($dst, $src),
            "be" => $asm.cmovbe($dst, $src),
            "a" => $asm.cmova($dst, $src),
            "s" => $asm.cmovs($dst, $src),
            "ns" => $asm.cmovns($dst, $src),
            "p" => $asm.cmovp($dst, $src),
            "np" => $asm.cmovnp($dst, $src),
            "l" => $asm.cmovl($dst, $src),
            "ge" => $asm.cmovge($dst, $src),
            "le" => $asm.cmovle($dst, $src),
            "g" => $asm.cmovg($dst, $src),
            "e" => $asm.cmove($dst, $src),
            "ne" => $asm.cmovne($dst, $src),
            _ => return Err(format!("unsupported condition '{}", $cond)),
        }
    };
}

macro_rules! set_call {
    ($asm:expr, $cond:expr, $dst:expr) => {
        match $cond {
            "o" => $asm.seto($dst),
            "no" => $asm.setno($dst),
            "b" => $asm.setb($dst),
            "ae" => $asm.setae($dst),
            "be" => $asm.setbe($dst),
            "a" => $asm.seta($dst),
            "s" => $asm.sets($dst),
            "ns" => $asm.setns($dst),
            "p" => $asm.setp($dst),
            "np" => $asm.setnp($dst),
            "l" => $asm.setl($dst),
            "ge" => $asm.setge($dst),
            "le" => $asm.setle($dst),
            "g" => $asm.setg($dst),
            "e" => $asm.sete($dst),
            "ne" => $asm.setne($dst),
            _ => return Err(format!("unsupported condition '{}", $cond)),
        }
    };
}

macro_rules! shift_call {
    ($asm:expr, $mn:expr, $dst:expr, $count:expr) => {
        match $mn {
            "shl" | "sal" => $asm.shl($dst, $count),
            "shr" => $asm.shr($dst, $count),
            "sar" => $asm.sar($dst, $count),
            "rol" => $asm.rol($dst, $count),
            "ror" => $asm.ror($dst, $count),
            "rcl" => $asm.rcl($dst, $count),
            "rcr" => $asm.rcr($dst, $count),
            _ => return Err(format!("unsupported instruction '{}", $mn)),
        }
    };
}

macro_rules! movx_call {
    ($asm:expr, $mn:expr, $dst:expr, $src:expr) => {
        if $mn == "movzx" {
            $asm.movzx($dst, $src)
        } else {
            $asm.movsx($dst, $src)
        }
    };
}

fn shift_operand(
    asm: &mut CodeAssembler,
    mnemonic: &str,
    dst: Operand,
    count: Operand,
) -> std::result::Result<(), String> {
    macro_rules! with_count {
        ($dst:expr) => {
            match count {
                Operand::Imm(imm) => shift_call!(asm, mnemonic, $dst, imm as i32),
                Operand::Reg(g, 1) if matches!(g, Gpr::Rcx) => {
                    shift_call!(asm, mnemonic, $dst, cl)
                }
                Operand::Reg(_, _) => {
                    return Err(String::from("shift count must be an immediate or cl"));
                }
                _ => return Err(String::from("invalid shift count")),
            }
        };
    }
    match dst {
        Operand::Reg(g, w) => match w {
            1 => with_count!(reg8(g)),
            2 => with_count!(reg16(g)),
            4 => with_count!(reg32(g)),
            8 => with_count!(reg64(g)),
            _ => return Err(String::from("invalid register width")),
        },
        Operand::Mem { base, index, scale, disp, width, segment } => {
            let mw = width.ok_or_else(|| String::from("memory operand needs a size, e.g. dword ptr [rax]"))?;
            match mw {
                1 => with_count!(mem_addr(base, index, scale, disp, 1, segment)),
                2 => with_count!(mem_addr(base, index, scale, disp, 2, segment)),
                4 => with_count!(mem_addr(base, index, scale, disp, 4, segment)),
                8 => with_count!(mem_addr(base, index, scale, disp, 8, segment)),
                _ => return Err(String::from("invalid memory width")),
            }
        }
        _ => return Err(String::from("unsupported shift destination")),
    }
    .map_err(|e| e.to_string())
}

fn encode_shift(
    asm: &mut CodeAssembler,
    mnemonic: &str,
    ops: &[Operand],
) -> std::result::Result<(), String> {
    match ops {
        [dst, count] => shift_operand(asm, mnemonic, *dst, *count),
        _ => Err(format!("'{mnemonic}' expects 2 operands")),
    }
}

fn encode_imul(
    asm: &mut CodeAssembler,
    ops: &[Operand],
) -> std::result::Result<(), String> {
    let (op0, op1, op2) = (ops.first().copied(), ops.get(1).copied(), ops.get(2).copied());
    let result = match (op0, op1, op2) {
        (Some(Operand::Reg(g, w)), None, None) => match w {
            2 => asm.imul(reg16(g)),
            4 => asm.imul(reg32(g)),
            8 => asm.imul(reg64(g)),
            _ => return Err(String::from("imul expects 16/32/64-bit operand")),
        },
        (
            Some(Operand::Mem { base, index, scale, disp, width, segment }),
            None,
            None,
        ) => {
            let mw = width
                .ok_or_else(|| String::from("memory operand needs a size, e.g. qword ptr [rax]"))?;
            match mw {
                2 => asm.imul(mem_addr(base, index, scale, disp, 2, segment)),
                4 => asm.imul(mem_addr(base, index, scale, disp, 4, segment)),
                8 => asm.imul(mem_addr(base, index, scale, disp, 8, segment)),
                _ => return Err(String::from("imul expects 16/32/64-bit operand")),
            }
        }
        (Some(Operand::Reg(g, w)), Some(Operand::Reg(g1, w1)), None) if w == w1 => match w {
            2 => asm.imul_2(reg16(g), reg16(g1)),
            4 => asm.imul_2(reg32(g), reg32(g1)),
            8 => asm.imul_2(reg64(g), reg64(g1)),
            _ => return Err(String::from("imul expects 16/32/64-bit operands")),
        },
        (
            Some(Operand::Reg(g, w)),
            Some(Operand::Mem { base, index, scale, disp, width, segment }),
            None,
        ) => {
            let mw = width.unwrap_or(w);
            if mw != w {
                return Err(String::from("imul operands must have the same width"));
            }
            match w {
                2 => asm.imul_2(reg16(g), mem_addr(base, index, scale, disp, 2, segment)),
                4 => asm.imul_2(reg32(g), mem_addr(base, index, scale, disp, 4, segment)),
                8 => asm.imul_2(reg64(g), mem_addr(base, index, scale, disp, 8, segment)),
                _ => return Err(String::from("imul expects 16/32/64-bit operands")),
            }
        }
        (
            Some(Operand::Reg(g, w)),
            Some(Operand::Reg(g1, w1)),
            Some(Operand::Imm(imm)),
        ) if w == w1 => match w {
            2 => asm.imul_3(reg16(g), reg16(g1), imm as i32),
            4 => asm.imul_3(reg32(g), reg32(g1), imm as i32),
            8 => asm.imul_3(reg64(g), reg64(g1), imm as i32),
            _ => return Err(String::from("imul expects 16/32/64-bit operands")),
        },
        (
            Some(Operand::Reg(g, w)),
            Some(Operand::Mem { base, index, scale, disp, width, segment }),
            Some(Operand::Imm(imm)),
        ) => {
            let mw = width.unwrap_or(w);
            if mw != w {
                return Err(String::from("imul operands must have the same width"));
            }
            match w {
                2 => asm.imul_3(
                    reg16(g),
                    mem_addr(base, index, scale, disp, 2, segment),
                    imm as i32,
                ),
                4 => asm.imul_3(
                    reg32(g),
                    mem_addr(base, index, scale, disp, 4, segment),
                    imm as i32,
                ),
                8 => asm.imul_3(
                    reg64(g),
                    mem_addr(base, index, scale, disp, 8, segment),
                    imm as i32,
                ),
                _ => return Err(String::from("imul expects 16/32/64-bit operands")),
            }
        }
        _ => return Err(String::from("unsupported imul operands")),
    };
    result.map_err(|e| e.to_string())
}

fn encode_movx(
    asm: &mut CodeAssembler,
    mnemonic: &str,
    ops: &[Operand],
) -> std::result::Result<(), String> {
    let (op0, op1, op2) = (ops.first().copied(), ops.get(1).copied(), ops.get(2).copied());
    let (Some(Operand::Reg(dst, dw)), Some(src), None) = (op0, op1, op2) else {
        return Err(format!("{mnemonic} expects reg, reg/mem"));
    };
    if mnemonic == "movsxd" {
        if dw != 8 {
            return Err(String::from("movsxd expects a 64-bit destination"));
        }
        let result = match src {
            Operand::Reg(g, 4) => asm.movsxd(reg64(dst), reg32(g)),
            Operand::Mem { base, index, scale, disp, width, segment }
                if width.unwrap_or(4) == 4 =>
            {
                asm.movsxd(reg64(dst), mem_addr(base, index, scale, disp, 4, segment))
            }
            _ => return Err(String::from("movsxd source must be 32-bit")),
        };
        return result.map_err(|e| e.to_string());
    }
    if !matches!(dw, 2 | 4 | 8) {
        return Err(format!("{mnemonic} destination must be 16/32/64-bit"));
    }
    let sw = match src {
        Operand::Reg(_, w) => w,
        Operand::Mem { width, .. } => width.unwrap_or(1),
        _ => return Err(format!("{mnemonic} source must be reg/mem")),
    };
    if !matches!(sw, 1 | 2) || sw >= dw {
        return Err(format!("{mnemonic} source must be smaller than destination"));
    }
    let result = match src {
        Operand::Reg(g, _) => match (dw, sw) {
            (2, 1) => movx_call!(asm, mnemonic, reg16(dst), reg8(g)),
            (4, 1) => movx_call!(asm, mnemonic, reg32(dst), reg8(g)),
            (4, 2) => movx_call!(asm, mnemonic, reg32(dst), reg16(g)),
            (8, 1) => movx_call!(asm, mnemonic, reg64(dst), reg8(g)),
            (8, 2) => movx_call!(asm, mnemonic, reg64(dst), reg16(g)),
            _ => return Err(format!("{mnemonic} operands are invalid")),
        },
        Operand::Mem { base, index, scale, disp, width, segment }
            if width.unwrap_or(sw) == sw =>
        {
            let mem = mem_addr(base, index, scale, disp, sw, segment);
            match (dw, sw) {
                (2, 1) => movx_call!(asm, mnemonic, reg16(dst), mem),
                (4, 1) => movx_call!(asm, mnemonic, reg32(dst), mem),
                (4, 2) => movx_call!(asm, mnemonic, reg32(dst), mem),
                (8, 1) => movx_call!(asm, mnemonic, reg64(dst), mem),
                (8, 2) => movx_call!(asm, mnemonic, reg64(dst), mem),
                _ => return Err(format!("{mnemonic} operands are invalid")),
            }
        }
        _ => return Err(format!("{mnemonic} source width mismatch")),
    };
    result.map_err(|e| e.to_string())
}

fn encode_xchg(
    asm: &mut CodeAssembler,
    ops: &[Operand],
) -> std::result::Result<(), String> {
    let (op0, op1, op2) = (ops.first().copied(), ops.get(1).copied(), ops.get(2).copied());
    let (Some(a), Some(b), None) = (op0, op1, op2) else {
        return Err(String::from("xchg expects 2 operands"));
    };
    let result = match (a, b) {
        (Operand::Reg(g0, w0), Operand::Reg(g1, w1)) if w0 == w1 => match w0 {
            1 => asm.xchg(reg8(g0), reg8(g1)),
            2 => asm.xchg(reg16(g0), reg16(g1)),
            4 => asm.xchg(reg32(g0), reg32(g1)),
            8 => asm.xchg(reg64(g0), reg64(g1)),
            _ => return Err(String::from("invalid register width")),
        },
        (Operand::Mem { .. }, _) | (_, Operand::Mem { .. }) => {
            return Err(String::from("xchg with memory operand is not supported; use registers"));
        }
        _ => return Err(String::from("unsupported xchg operands")),
    };
    result.map_err(|e| e.to_string())
}

fn encode_cmov(
    asm: &mut CodeAssembler,
    mnemonic: &str,
    ops: &[Operand],
) -> std::result::Result<(), String> {
    let suffix = &mnemonic[4..];
    let cond =
        canonical_condition(suffix).ok_or_else(|| format!("unsupported instruction '{mnemonic}'"))?;
    let (op0, op1, op2) = (ops.first().copied(), ops.get(1).copied(), ops.get(2).copied());
    let (Some(Operand::Reg(dst, dw)), Some(src), None) = (op0, op1, op2) else {
        return Err(format!("{mnemonic} expects reg, reg/mem"));
    };
    if !matches!(dw, 2 | 4 | 8) {
        return Err(String::from("cmov destination must be 16/32/64-bit"));
    }
    let result = match src {
        Operand::Reg(g, w) if w == dw => match dw {
            2 => cmov_call!(asm, cond, reg16(dst), reg16(g)),
            4 => cmov_call!(asm, cond, reg32(dst), reg32(g)),
            8 => cmov_call!(asm, cond, reg64(dst), reg64(g)),
            _ => return Err(String::from("cmov operands are invalid")),
        },
        Operand::Reg(_, _) => return Err(String::from("cmov operands must have the same width")),
        Operand::Mem { base, index, scale, disp, width, segment }
            if width.unwrap_or(dw) == dw =>
        {
            match dw {
                2 => cmov_call!(
                    asm,
                    cond,
                    reg16(dst),
                    mem_addr(base, index, scale, disp, 2, segment)
                ),
                4 => cmov_call!(
                    asm,
                    cond,
                    reg32(dst),
                    mem_addr(base, index, scale, disp, 4, segment)
                ),
                8 => cmov_call!(
                    asm,
                    cond,
                    reg64(dst),
                    mem_addr(base, index, scale, disp, 8, segment)
                ),
                _ => return Err(String::from("cmov operands are invalid")),
            }
        }
        _ => return Err(String::from("cmov operand width mismatch")),
    };
    result.map_err(|e| e.to_string())
}

fn encode_setcc(
    asm: &mut CodeAssembler,
    mnemonic: &str,
    ops: &[Operand],
) -> std::result::Result<(), String> {
    let suffix = &mnemonic[3..];
    let cond =
        canonical_condition(suffix).ok_or_else(|| format!("unsupported instruction '{mnemonic}'"))?;
    let (op0, op1) = (ops.first().copied(), ops.get(1).copied());
    let (Some(op), None) = (op0, op1) else {
        return Err(format!("{mnemonic} expects 1 operand"));
    };
    let result = match op {
        Operand::Reg(g, 1) => set_call!(asm, cond, reg8(g)),
        Operand::Reg(_, _) => return Err(String::from("setcc expects an 8-bit register")),
        Operand::Mem { base, index, scale, disp, width, segment } => {
            let mw = width.unwrap_or(1);
            if mw != 1 {
                return Err(String::from("setcc memory operand must be byte ptr"));
            }
            set_call!(
                asm,
                cond,
                mem_addr(base, index, scale, disp, 1, segment)
            )
        }
        _ => return Err(String::from("unsupported setcc operand")),
    };
    result.map_err(|e| e.to_string())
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
        "nop" => {
            if operands.is_empty() {
                asm.nop().map_err(|e| e.to_string())
            } else {
                encode_single(&mut asm, mnemonic, operands)
            }
        }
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
        "inc" | "dec" | "neg" | "not" | "div" | "idiv" => {
            encode_unary(&mut asm, mnemonic, operands)
        }
        "push" | "pop" | "jmp" | "call" | "int" => encode_single(&mut asm, mnemonic, operands),
        "shl" | "sal" | "shr" | "sar" | "rol" | "ror" | "rcl" | "rcr" => {
            encode_shift(&mut asm, mnemonic, operands)
        }
        "imul" => encode_imul(&mut asm, operands),
        "movzx" | "movsx" | "movsxd" => encode_movx(&mut asm, mnemonic, operands),
        "xchg" => encode_xchg(&mut asm, operands),
        _ if mnemonic.starts_with("cmov") => encode_cmov(&mut asm, mnemonic, operands),
        _ if mnemonic.starts_with("set") => encode_setcc(&mut asm, mnemonic, operands),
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
                index: None,
                scale: 1,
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

pub fn describe_encoded_instruction(arch: Arch, addr: u64, bytes: &[u8]) -> String {
    let Some(decoded) = crate::disasm::disassemble_slice(arch, addr, bytes, 1)
        .into_iter()
        .next()
    else {
        return String::new();
    };
    match decoded.memory_refs.first() {
        Some(target) => format!("{}  ; -> 0x{target:x}", decoded.text),
        None => decoded.text,
    }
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
    fn assembles_indexed_memory_operands() {
        let base = assemble_instruction(Arch::X64, 0x1000, "mov rax, [rbx+rcx*4+0x10]").unwrap();
        let mut decoder = Decoder::with_ip(64, &base, 0x1000, DecoderOptions::NONE);
        let insn = decoder.decode();
        assert_eq!(insn.memory_base(), Register::RBX);
        assert_eq!(insn.memory_index(), Register::RCX);
        assert_eq!(insn.memory_index_scale(), 4);
        assert_eq!(insn.memory_displacement64(), 0x10);
        let scaled = assemble_instruction(Arch::X64, 0x1000, "mov eax, [rcx*8-0x20]").unwrap();
        let mut decoder = Decoder::with_ip(64, &scaled, 0x1000, DecoderOptions::NONE);
        let insn = decoder.decode();
        assert_eq!(insn.memory_base(), Register::None);
        assert_eq!(insn.memory_index(), Register::RCX);
        assert_eq!(insn.memory_index_scale(), 8);
        assert!(
            assemble_instruction(Arch::X64, 0x1000, "mov rax, [rbx+rcx*3]").is_err()
        );
        assert!(
            assemble_instruction(Arch::X64, 0x1000, "mov rax, [rbx+ecx*4]").is_err()
        );
    }

    #[test]
    fn assembles_extended_instruction_set() {
        for (text, expected) in [
            ("shl rax, 3", vec![0x48, 0xC1, 0xE0, 0x03]),
            ("shr eax, cl", vec![0xD3, 0xE8]),
            ("sar rbx, 1", vec![0x48, 0xD1, 0xFB]),
            ("rol al, 2", vec![0xC0, 0xC0, 0x02]),
            ("imul eax, ecx", vec![0x0F, 0xAF, 0xC1]),
            ("imul rax, rbx, 5", vec![0x48, 0x6B, 0xC3, 0x05]),
            ("div rcx", vec![0x48, 0xF7, 0xF1]),
            ("idiv ecx", vec![0xF7, 0xF9]),
            ("movzx eax, bl", vec![0x0F, 0xB6, 0xC3]),
            ("movsx rax, cl", vec![0x48, 0x0F, 0xBE, 0xC1]),
            ("movsxd rax, ecx", vec![0x48, 0x63, 0xC1]),
            ("xchg rax, rcx", vec![0x48, 0x87, 0xC8]),
            ("cmovne rax, rbx", vec![0x48, 0x0F, 0x45, 0xC3]),
            ("sete al", vec![0x0F, 0x94, 0xC0]),
            ("push qword ptr [rax]", vec![0xFF, 0x30]),
            ("pop qword ptr [rax]", vec![0x8F, 0x00]),
            ("jmp qword ptr [rax]", vec![0xFF, 0x20]),
            ("call qword ptr [rax]", vec![0xFF, 0x10]),
            ("int 0x2e", vec![0xCD, 0x2E]),
            ("nop dword ptr [rax]", vec![0x0F, 0x1F, 0x00]),
        ] {
            let bytes = assemble_instruction(Arch::X64, 0x1000, text)
                .unwrap_or_else(|e| panic!("{text}: {e}"));
            assert_eq!(bytes, expected, "{text}");
        }
        assert!(assemble_instruction(Arch::X64, 0x1000, "xchg rax, [rbx]").is_err());
    }

    #[test]
    fn describe_encoding_shows_rip_target() {
        let addr = 0x7ff8_83ae_af2d;
        let bytes = assemble_instruction(
            Arch::X64,
            addr,
            "mov dword ptr [0x7ff883bc20b0], 2",
        )
        .unwrap();
        let preview = describe_encoded_instruction(Arch::X64, addr, &bytes);
        assert!(preview.contains("mov dword ptr"), "{preview}");
        assert!(preview.contains("0x7ff883bc20b0"), "{preview}");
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
