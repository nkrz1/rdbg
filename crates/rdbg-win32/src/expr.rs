use rdbg_core::{Address, MemorySource, RdbgError, RegisterState, Result};

fn parse_sized_deref(expr: &str) -> Option<(usize, &str)> {
    let lower = expr.to_ascii_lowercase();
    for (prefix, width) in [
        ("byte", 1usize),
        ("word", 2),
        ("dword", 4),
        ("qword", 8),
    ] {
        if let Some(rest) = lower.strip_prefix(prefix) {
            let rest = rest.trim_start();
            if rest.starts_with('[') {
                let start = expr.len() - rest.len();
                return Some((width, &expr[start..]));
            }
        }
    }
    None
}

fn eval_deref(inner: &str, width: usize, regs: &RegisterState, mem: Option<&dyn MemorySource>) -> Result<u64> {
    let addr = eval_sum(inner, regs)?;
    let source = mem.ok_or_else(|| RdbgError::Unsupported("no memory source for deref".into()))?;
    let mut bytes = [0u8; 8];
    let n = source.read_bytes(addr, &mut bytes[..width])?;
    if n < width {
        return Err(RdbgError::InvalidAddress(addr));
    }
    Ok(u64::from_le_bytes(bytes) & (if width == 8 { u64::MAX } else { (1u64 << (width * 8)) - 1 }))
}

pub fn eval_expression(
    expr: &str,
    regs: &RegisterState,
    mem: Option<&dyn MemorySource>,
) -> Result<u64> {
    let trimmed = expr.trim();
    if let Some((width, rest)) = parse_sized_deref(trimmed) {
        if let Some(inner) = rest.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            return eval_deref(inner, width, regs, mem);
        }
    }
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return eval_deref(inner, 8, regs, mem);
    }
    eval_sum(trimmed, regs)
}

fn split_top_level<'a>(expr: &'a str, needle: &str) -> Option<(&'a str, &'a str)> {
    let bytes = expr.as_bytes();
    let needle = needle.as_bytes();
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut i = 0usize;
    while i + needle.len() <= bytes.len() {
        match bytes[i] {
            b'(' => paren += 1,
            b')' => paren -= 1,
            b'[' => bracket += 1,
            b']' => bracket -= 1,
            _ => {}
        }
        if paren == 0 && bracket == 0 && &bytes[i..i + needle.len()] == needle {
            return Some((&expr[..i], &expr[i + needle.len()..]));
        }
        i += 1;
    }
    None
}

fn strip_outer_parens(mut expr: &str) -> &str {
    loop {
        let trimmed = expr.trim();
        if !(trimmed.starts_with('(') && trimmed.ends_with(')')) {
            return trimmed;
        }
        let mut depth = 0i32;
        let mut closes_at_end = false;
        for (i, ch) in trimmed.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        closes_at_end = i + ch.len_utf8() == trimmed.len();
                        break;
                    }
                }
                _ => {}
            }
        }
        if !closes_at_end {
            return trimmed;
        }
        expr = &trimmed[1..trimmed.len() - 1];
    }
}

fn eval_condition_or(
    expr: &str,
    regs: &RegisterState,
    mem: Option<&dyn MemorySource>,
    hit_count: u64,
) -> Result<bool> {
    if let Some((lhs, rhs)) = split_top_level(expr, "||") {
        return Ok(
            eval_condition_or(lhs, regs, mem, hit_count)?
                || eval_condition_or(rhs, regs, mem, hit_count)?,
        );
    }
    eval_condition_and(expr, regs, mem, hit_count)
}

fn eval_condition_and(
    expr: &str,
    regs: &RegisterState,
    mem: Option<&dyn MemorySource>,
    hit_count: u64,
) -> Result<bool> {
    if let Some((lhs, rhs)) = split_top_level(expr, "&&") {
        return Ok(
            eval_condition_or(lhs, regs, mem, hit_count)?
                && eval_condition_or(rhs, regs, mem, hit_count)?,
        );
    }
    eval_condition_atom(expr, regs, mem, hit_count)
}

fn eval_condition_atom(
    expr: &str,
    regs: &RegisterState,
    mem: Option<&dyn MemorySource>,
    hit_count: u64,
) -> Result<bool> {
    let trimmed = strip_outer_parens(expr);
    if let Some(rest) = trimmed.strip_prefix('!') {
        if !rest.starts_with('=') {
            return Ok(!eval_condition_atom(rest, regs, mem, hit_count)?);
        }
    }
    const OPS: &[&str] = &["==", "!=", "<=", ">=", "<", ">"];
    for &op in OPS {
        if let Some((lhs, rhs)) = split_top_level(trimmed, op) {
            let lval = eval_cond_side(lhs, regs, mem, hit_count)?;
            let rval = eval_cond_side(rhs, regs, mem, hit_count)?;
            return Ok(match op {
                "==" => lval == rval,
                "!=" => lval != rval,
                "<=" => lval <= rval,
                ">=" => lval >= rval,
                "<" => lval < rval,
                ">" => lval > rval,
                _ => false,
            });
        }
    }
    Ok(eval_cond_side(trimmed, regs, mem, hit_count)? != 0)
}

pub fn eval_condition(
    cond: &str,
    regs: &RegisterState,
    mem: Option<&dyn MemorySource>,
    hit_count: u64,
) -> Result<bool> {
    let trimmed = cond.trim();
    if trimmed.is_empty() {
        return Ok(true);
    }
    eval_condition_or(trimmed, regs, mem, hit_count)
}

fn eval_cond_side(
    expr: &str,
    regs: &RegisterState,
    mem: Option<&dyn MemorySource>,
    hit_count: u64,
) -> Result<u64> {
    let lower = expr.trim().to_ascii_lowercase();
    if matches!(lower.as_str(), "hit" | "hits" | "hit_count") {
        return Ok(hit_count);
    }
    eval_expression(expr, regs, mem)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rdbg_core::{MemoryProtection, MemoryRegion};

    struct MemStub(Vec<u8>);

    impl MemorySource for MemStub {
        fn read_bytes(&self, address: Address, buf: &mut [u8]) -> Result<usize> {
            let off = address.checked_sub(0x1000).unwrap_or(usize::MAX as u64) as usize;
            if off >= self.0.len() {
                return Ok(0);
            }
            let n = (self.0.len() - off).min(buf.len());
            buf[..n].copy_from_slice(&self.0[off..off + n]);
            Ok(n)
        }

        fn regions(&self) -> Result<Vec<MemoryRegion>> {
            let protection = MemoryProtection {
                read: true,
                write: false,
                execute: false,
                guard: false,
            };
            Ok(vec![MemoryRegion {
                base: 0x1000,
                size: self.0.len() as u64,
                protection,
                allocation_protection: protection,
                is_private: true,
                is_image: false,
                label: None,
            }])
        }
    }

    #[test]
    fn evaluates_registers_arithmetic_and_deref() {
        let regs = RegisterState {
            rax: 0x10,
            rsp: 0x1000,
            mxcsr: 0x1F80,
            ..Default::default()
        };
        let mut bytes = vec![0u8; 16];
        bytes[8..16].copy_from_slice(&0xDEAD_BEEF_u64.to_le_bytes());
        let mem = MemStub(bytes);

        assert_eq!(eval_expression("rax + 0x20", &regs, None).unwrap(), 0x30);
        assert_eq!(eval_expression("mxcsr", &regs, None).unwrap(), 0x1F80);
        assert_eq!(eval_expression("[rsp+8]", &regs, Some(&mem)).unwrap(), 0xDEAD_BEEF);
    }

    #[test]
    fn evaluates_breakpoint_conditions_and_hits() {
        let regs = RegisterState {
            rcx: 5,
            rdx: 0,
            ..Default::default()
        };
        assert!(eval_condition("rcx == 5", &regs, None, 1).unwrap());
        assert!(!eval_condition("rcx != 5", &regs, None, 1).unwrap());
        assert!(eval_condition("rcx > 3", &regs, None, 1).unwrap());
        assert!(eval_condition("hits >= 4", &regs, None, 4).unwrap());
        assert!(!eval_condition("hit == 2", &regs, None, 1).unwrap());
        assert!(!eval_condition("rdx", &regs, None, 1).unwrap());
        assert!(eval_condition("rcx", &regs, None, 1).unwrap());
        assert!(eval_condition("rcx == 5 && hits >= 2", &regs, None, 2).unwrap());
        assert!(!eval_condition("rcx == 4 && hits >= 2", &regs, None, 2).unwrap());
        assert!(eval_condition("rcx == 4 || rcx == 5", &regs, None, 1).unwrap());
        assert!(eval_condition("!(rcx == 4)", &regs, None, 1).unwrap());
        assert!(!eval_condition("!(rcx == 5)", &regs, None, 1).unwrap());
    }

    #[test]
    fn evaluates_sized_memory_deref_in_conditions() {
        let regs = RegisterState {
            rsp: 0x1000,
            ..Default::default()
        };
        let bytes = vec![0xEE, 0x00, 0x00, 0x00, 0x34, 0x12, 0x00, 0x00];
        let mem = MemStub(bytes);
        assert_eq!(
            eval_expression("byte [rsp]", &regs, Some(&mem)).unwrap(),
            0xEE
        );
        assert_eq!(
            eval_expression("word [rsp]", &regs, Some(&mem)).unwrap(),
            0x00EE
        );
        assert_eq!(
            eval_expression("dword [rsp+4]", &regs, Some(&mem)).unwrap(),
            0x1234
        );
        assert!(eval_condition(
            "byte [rsp] == 0xee && dword [rsp+4] == 0x1234",
            &regs,
            Some(&mem),
            1
        )
        .unwrap());
    }
}

#[cfg(test)]
mod extended_tests {
    use super::*;
    use rdbg_core::{MemoryProtection, MemoryRegion};

    struct SparseMem {
        base: Address,
        data: Vec<u8>,
    }

    impl MemorySource for SparseMem {
        fn read_bytes(&self, address: Address, buf: &mut [u8]) -> Result<usize> {
            let Some(off) = address.checked_sub(self.base).map(|v| v as usize) else {
                return Ok(0);
            };
            if off >= self.data.len() {
                return Ok(0);
            }
            let n = (self.data.len() - off).min(buf.len());
            buf[..n].copy_from_slice(&self.data[off..off + n]);
            Ok(n)
        }

        fn regions(&self) -> Result<Vec<MemoryRegion>> {
            let protection = MemoryProtection {
                read: true,
                write: false,
                execute: false,
                guard: false,
            };
            Ok(vec![MemoryRegion {
                base: self.base,
                size: self.data.len() as u64,
                protection,
                allocation_protection: protection,
                is_private: true,
                is_image: false,
                label: None,
            }])
        }
    }

    fn sample_regs() -> RegisterState {
        RegisterState {
            rax: 0x100,
            rbx: 0x20,
            rcx: 0x30,
            rdx: 0x40,
            rsi: 0x50,
            rdi: 0x60,
            rbp: 0x70,
            rsp: 0x8000,
            r8: 0x80,
            r9: 0x90,
            r10: 0xA0,
            r11: 0xB0,
            r12: 0xC0,
            r13: 0xD0,
            r14: 0xE0,
            r15: 0xF0,
            rip: 0x1234,
            rflags: 0x246,
            mxcsr: 0x1F80,
        }
    }

    #[test]
    fn eval_expression_reads_all_register_aliases() {
        let regs = sample_regs();
        for (name, expected) in [
            ("rax", 0x100),
            ("eax", 0x100),
            ("rbx", 0x20),
            ("ecx", 0x30),
            ("edx", 0x40),
            ("esi", 0x50),
            ("edi", 0x60),
            ("ebp", 0x70),
            ("esp", 0x8000),
            ("r8", 0x80),
            ("r15", 0xF0),
            ("rip", 0x1234),
            ("eip", 0x1234),
            ("pc", 0x1234),
            ("rflags", 0x246),
            ("eflags", 0x246),
            ("mxcsr", 0x1F80),
        ] {
            assert_eq!(eval_expression(name, &regs, None).unwrap(), expected, "{name}");
        }
    }

    #[test]
    fn eval_expression_register_lookup_is_case_insensitive() {
        let regs = sample_regs();
        assert_eq!(eval_expression("RAX", &regs, None).unwrap(), 0x100);
        assert_eq!(eval_expression("Rip", &regs, None).unwrap(), 0x1234);
        assert_eq!(eval_expression("MXCSR", &regs, None).unwrap(), 0x1F80);
    }

    #[test]
    fn eval_expression_parses_hex_and_decimal_literals() {
        let regs = RegisterState::default();
        assert_eq!(eval_expression("0x10", &regs, None).unwrap(), 0x10);
        assert_eq!(eval_expression("0XFF", &regs, None).unwrap(), 0xFF);
        assert_eq!(eval_expression("42", &regs, None).unwrap(), 42);
        assert_eq!(eval_expression(" 0xDEADBEEF ", &regs, None).unwrap(), 0xDEADBEEF);
    }

    #[test]
    fn eval_expression_handles_whitespace_and_both_operators() {
        let regs = sample_regs();
        assert_eq!(eval_expression("rsp + 0x10", &regs, None).unwrap(), 0x8010);
        assert_eq!(eval_expression(" rsp+ 0x10 ", &regs, None).unwrap(), 0x8010);
        assert_eq!(eval_expression("rsp - 0x10", &regs, None).unwrap(), 0x7FF0);
        assert_eq!(eval_expression("rax + rbx", &regs, None).unwrap(), 0x120);
        assert_eq!(eval_expression("0x100-0x20", &regs, None).unwrap(), 0xE0);
    }

    #[test]
    fn eval_expression_subtraction_wraps_around_zero() {
        let regs = RegisterState::default();
        assert_eq!(eval_expression("0 - 1", &regs, None).unwrap(), u64::MAX);
    }

    #[test]
    fn eval_expression_rejects_invalid_tokens() {
        let regs = RegisterState::default();
        assert!(matches!(
            eval_expression("notareg", &regs, None),
            Err(RdbgError::InvalidFormat(_))
        ));
        assert!(matches!(
            eval_expression("0xZZ", &regs, None),
            Err(RdbgError::InvalidFormat(_))
        ));
        assert!(matches!(
            eval_expression("", &regs, None),
            Err(RdbgError::InvalidFormat(_))
        ));
    }

    #[test]
    fn eval_expression_deref_requires_memory_source() {
        let regs = RegisterState {
            rsp: 0x1000,
            ..Default::default()
        };
        assert!(matches!(
            eval_expression("[rsp]", &regs, None),
            Err(RdbgError::Unsupported(_))
        ));
    }

    #[test]
    fn eval_expression_deref_reads_little_endian_u64() {
        let regs = RegisterState {
            rsp: 0x1000,
            ..Default::default()
        };
        let mut data = vec![0u8; 16];
        data[..8].copy_from_slice(&0x1122_3344_5566_7788_u64.to_le_bytes());
        let mem = SparseMem {
            base: 0x1000,
            data,
        };
        assert_eq!(
            eval_expression("[rsp]", &regs, Some(&mem)).unwrap(),
            0x1122_3344_5566_7788
        );
    }

    #[test]
    fn eval_expression_deref_with_register_offset() {
        let regs = RegisterState {
            rbx: 0x1000,
            ..Default::default()
        };
        let mut data = vec![0u8; 16];
        data[4..12].copy_from_slice(&0xCAFE_u64.to_le_bytes());
        let mem = SparseMem {
            base: 0x1000,
            data,
        };
        assert_eq!(eval_expression("[rbx+4]", &regs, Some(&mem)).unwrap(), 0xCAFE);
    }

    #[test]
    fn eval_expression_deref_out_of_range_fails() {
        let regs = RegisterState {
            rsp: 0x1000,
            ..Default::default()
        };
        let mem = SparseMem {
            base: 0x1000,
            data: vec![0u8; 4],
        };
        assert!(matches!(
            eval_expression("[rsp]", &regs, Some(&mem)),
            Err(RdbgError::InvalidAddress(_))
        ));
    }

    #[test]
    fn eval_condition_empty_is_true() {
        let regs = RegisterState::default();
        assert!(eval_condition("", &regs, None, 0).unwrap());
        assert!(eval_condition("   ", &regs, None, 0).unwrap());
    }

    #[test]
    fn eval_condition_supports_all_comparison_operators() {
        let regs = RegisterState {
            rcx: 10,
            ..Default::default()
        };
        assert!(eval_condition("rcx == 10", &regs, None, 0).unwrap());
        assert!(!eval_condition("rcx == 11", &regs, None, 0).unwrap());
        assert!(eval_condition("rcx != 11", &regs, None, 0).unwrap());
        assert!(eval_condition("rcx <= 10", &regs, None, 0).unwrap());
        assert!(!eval_condition("rcx <= 9", &regs, None, 0).unwrap());
        assert!(eval_condition("rcx >= 10", &regs, None, 0).unwrap());
        assert!(!eval_condition("rcx >= 11", &regs, None, 0).unwrap());
        assert!(eval_condition("rcx < 11", &regs, None, 0).unwrap());
        assert!(!eval_condition("rcx < 10", &regs, None, 0).unwrap());
        assert!(eval_condition("rcx > 9", &regs, None, 0).unwrap());
        assert!(!eval_condition("rcx > 10", &regs, None, 0).unwrap());
    }

    #[test]
    fn eval_condition_accepts_hit_aliases() {
        let regs = RegisterState::default();
        assert!(eval_condition("hit == 3", &regs, None, 3).unwrap());
        assert!(eval_condition("hits != 2", &regs, None, 3).unwrap());
        assert!(eval_condition("hit_count >= 3", &regs, None, 3).unwrap());
        assert!(!eval_condition("hits > 3", &regs, None, 3).unwrap());
    }

    #[test]
    fn eval_condition_bare_value_is_truthy() {
        let regs = RegisterState {
            rax: 1,
            rbx: 0,
            ..Default::default()
        };
        assert!(eval_condition("rax", &regs, None, 0).unwrap());
        assert!(!eval_condition("rbx", &regs, None, 0).unwrap());
        assert!(eval_condition("0x1", &regs, None, 0).unwrap());
        assert!(!eval_condition("0x0", &regs, None, 0).unwrap());
    }

    #[test]
    fn eval_condition_accepts_arithmetic_operands() {
        let regs = RegisterState {
            rsp: 0x1000,
            ..Default::default()
        };
        assert!(eval_condition("rsp + 0x10 == 0x1010", &regs, None, 0).unwrap());
        assert!(eval_condition("rsp - 0x10 == 0xFF0", &regs, None, 0).unwrap());
    }

    #[test]
    fn eval_condition_propagates_expression_errors() {
        let regs = RegisterState::default();
        assert!(eval_condition("unknown == 1", &regs, None, 0).is_err());
        assert!(eval_condition("rax == 0xZZ", &regs, None, 0).is_err());
    }

    #[test]
    fn eval_condition_can_dereference_memory() {
        let regs = RegisterState {
            rsp: 0x2000,
            ..Default::default()
        };
        let mut data = vec![0u8; 8];
        data.copy_from_slice(&7u64.to_le_bytes());
        let mem = SparseMem {
            base: 0x2000,
            data,
        };
        assert!(eval_condition("[rsp] == 7", &regs, Some(&mem), 0).unwrap());
        assert!(!eval_condition("[rsp] == 8", &regs, Some(&mem), 0).unwrap());
    }
}

fn eval_sum(expr: &str, regs: &RegisterState) -> Result<u64> {
    let compact = expr.replace(' ', "");
    if let Some((lhs, rhs)) = compact.split_once('+') {
        return Ok(eval_atom(lhs, regs)?.wrapping_add(eval_atom(rhs, regs)?));
    }
    if let Some((lhs, rhs)) = compact.split_once('-') {
        return Ok(eval_atom(lhs, regs)?.wrapping_sub(eval_atom(rhs, regs)?));
    }
    eval_atom(&compact, regs)
}

fn eval_atom(tok: &str, regs: &RegisterState) -> Result<u64> {
    let lower = tok.to_ascii_lowercase();
    if let Some(val) = lookup_reg(&lower, regs) {
        return Ok(val);
    }
    if let Some(hex) = lower.strip_prefix("0x") {
        return u64::from_str_radix(hex, 16)
            .map_err(|_| RdbgError::InvalidFormat(format!("invalid hex '{tok}'")));
    }
    tok.parse::<u64>()
        .map_err(|_| RdbgError::InvalidFormat(format!("unknown expression '{tok}'")))
}

fn lookup_reg(name: &str, r: &RegisterState) -> Option<Address> {
    match name {
        "rax" | "eax" => Some(r.rax),
        "rbx" | "ebx" => Some(r.rbx),
        "rcx" | "ecx" => Some(r.rcx),
        "rdx" | "edx" => Some(r.rdx),
        "rsi" | "esi" => Some(r.rsi),
        "rdi" | "edi" => Some(r.rdi),
        "rbp" | "ebp" => Some(r.rbp),
        "rsp" | "esp" => Some(r.rsp),
        "r8" => Some(r.r8),
        "r9" => Some(r.r9),
        "r10" => Some(r.r10),
        "r11" => Some(r.r11),
        "r12" => Some(r.r12),
        "r13" => Some(r.r13),
        "r14" => Some(r.r14),
        "r15" => Some(r.r15),
        "rip" | "eip" | "pc" => Some(r.rip),
        "rflags" | "eflags" => Some(r.rflags),
        "mxcsr" => Some(r.mxcsr as u64),
        _ => None,
    }
}
