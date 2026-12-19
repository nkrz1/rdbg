pub mod emitter;
pub mod ghidra;
pub mod ir;
pub mod lifter;
pub mod simplify;
pub mod structurer;

use rdbg_core::{Address, Arch, MemorySource, Result};
use rdbg_disasm::build_cfg;

use emitter::emit_c;
use ghidra::decompile_with_ghidra;
use lifter::lift_cfg;
use simplify::simplify_function;
use structurer::structure_function;

#[derive(Debug, Clone)]
pub struct DecompiledFunction {
    pub entry: Address,
    pub name: String,
    pub pseudocode: String,
}

pub fn decompile_function(
    source: &dyn MemorySource,
    arch: Arch,
    entry: Address,
    name: Option<&str>,
) -> Result<DecompiledFunction> {
    let fn_name = name
        .map(str::to_string)
        .unwrap_or_else(|| format!("sub_{entry:x}"));
    let cfg = build_cfg(source, arch, entry, 4096)?;
    let mut ir_fn = lift_cfg(&cfg, &fn_name);
    simplify_function(&mut ir_fn);
    let structured = structure_function(&ir_fn);
    let pseudocode = emit_c(&fn_name, &structured);
    Ok(DecompiledFunction {
        entry,
        name: fn_name,
        pseudocode,
    })
}

pub fn decompile_pseudocode(
    source: &dyn MemorySource,
    arch: Arch,
    entry: Address,
    name: Option<&str>,
    ghidra_target: Option<(&str, Address)>,
) -> Result<String> {
    if let Some((pe_path, pe_addr)) = ghidra_target {
        match decompile_with_ghidra(pe_path, pe_addr) {
            Ok(code) if !code.trim().is_empty() => return Ok(code),
            Ok(_) => {}
            Err(ghidra_err) => {
                if let Ok(func) = decompile_function(source, arch, entry, name) {
                    return Ok(func.pseudocode);
                }
                return Err(ghidra_err);
            }
        }
    }
    decompile_function(source, arch, entry, name).map(|func| func.pseudocode)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rdbg_core::{MemoryProtection, MemoryRegion};

    struct CodeBlob {
        base: Address,
        data: Vec<u8>,
    }

    impl MemorySource for CodeBlob {
        fn read_bytes(&self, address: Address, buf: &mut [u8]) -> Result<usize> {
            let off = address.checked_sub(self.base).unwrap_or(usize::MAX as u64) as usize;
            if off >= self.data.len() {
                return Ok(0);
            }
            let n = (self.data.len() - off).min(buf.len());
            buf[..n].copy_from_slice(&self.data[off..off + n]);
            Ok(n)
        }

        fn regions(&self) -> Result<Vec<MemoryRegion>> {
            Ok(vec![MemoryRegion {
                base: self.base,
                size: self.data.len() as u64,
                protection: MemoryProtection {
                    read: true,
                    write: false,
                    execute: true,
                    guard: false,
                },
                is_private: false,
                label: Some(".text".into()),
            }])
        }
    }

    #[test]
    fn decompiles_branching_x64_function_to_c() {
        let code = vec![
            0x48, 0x85, 0xC9,
            0x74, 0x04,
            0x48, 0x89, 0xC8,
            0xC3,
            0x31, 0xC0,
            0xC3,
        ];
        let blob = CodeBlob {
            base: 0x14000_1000,
            data: code,
        };
        let out = decompile_function(&blob, Arch::X64, 0x14000_1000, Some("check_arg")).unwrap();
        assert!(out.pseudocode.contains("int64_t check_arg("));
        assert!(out.pseudocode.contains("if ((rcx == 0))"));
        assert!(out.pseudocode.contains("rax = rcx;"));
        assert!(out.pseudocode.contains("eax = 0;"));
        assert!(out.pseudocode.contains("return rax;"));
    }
}
