use rdbg_core::{Address, MemorySource, RdbgError, RegisterState, Result};

pub fn eval_expression(
    expr: &str,
    regs: &RegisterState,
    mem: Option<&dyn MemorySource>,
) -> Result<u64> {
    let trimmed = expr.trim();
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let addr = eval_sum(inner, regs)?;
        let source = mem.ok_or_else(|| RdbgError::Unsupported("no memory source for deref".into()))?;
        let bytes = source.read_exact(addr, 8)?;
        if bytes.len() < 8 {
            return Err(RdbgError::InvalidAddress(addr));
        }
        return Ok(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]));
    }
    eval_sum(trimmed, regs)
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
    const OPS: &[&str] = &["==", "!=", "<=", ">=", "<", ">"];
    for &op in OPS {
        if let Some((lhs, rhs)) = trimmed.split_once(op) {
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
            Ok(vec![MemoryRegion {
                base: 0x1000,
                size: self.0.len() as u64,
                protection: MemoryProtection {
                    read: true,
                    write: false,
                    execute: false,
                    guard: false,
                },
                is_private: true,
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
