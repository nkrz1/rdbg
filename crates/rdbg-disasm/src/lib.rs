pub mod asm;
pub mod callgraph;
pub mod cfg;
pub mod disasm;
pub mod searchers;
pub mod xrefs;

pub use asm::{assemble_instruction, assemble_instruction_keep_size, describe_encoded_instruction};
pub use callgraph::{build_call_graph, CallGraph, CallGraphNode};
pub use cfg::{build_cfg, BasicBlock, CfgEdge, ControlFlowGraph};
pub use disasm::{
    disassemble_around, disassemble_from, disassemble_slice, DecodedInstruction, InsnFlow,
};
pub use searchers::{
    search_ascii, search_assembly, search_code_refs_in_source, search_hex,
    search_magic, search_rop_gadgets, search_value, search_wide, RopGadget, SearchHit,
};
pub use xrefs::{collect_xrefs, xrefs_to, Xref, XrefKind};

#[cfg(test)]
mod tests {
    use super::*;
    use rdbg_core::{Address, Arch, MemoryProtection, MemoryRegion, MemorySource, Result};

    struct MemBlob {
        base: Address,
        data: Vec<u8>,
    }

    impl MemorySource for MemBlob {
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
            let protection = MemoryProtection {
                read: true,
                write: false,
                execute: true,
                guard: false,
            };
            Ok(vec![MemoryRegion {
                base: self.base,
                size: self.data.len() as u64,
                protection,
                allocation_protection: protection,
                is_private: false,
                is_image: true,
                label: Some(".text".into()),
            }])
        }
    }

    #[test]
    fn disasm_cfg_gadgets_and_searchers_work() {
        let mut data = vec![0x59, 0xC3, 0x31, 0xC0, 0xC3];
        data.extend_from_slice(b"expand 32-byte k");
        let blob = MemBlob {
            base: 0x14000_1000,
            data,
        };

        let insns = disassemble_from(&blob, Arch::X64, 0x14000_1000, 5, 10).unwrap();
        assert_eq!(insns.len(), 4);
        assert_eq!(insns[0].mnemonic, "pop");
        assert_eq!(insns[1].flow, InsnFlow::Return);

        let cfg = build_cfg(&blob, Arch::X64, 0x14000_1000, 64).unwrap();
        assert_eq!(cfg.blocks.len(), 1);

        let gadgets = search_rop_gadgets(&blob, Arch::X64, 3).unwrap();
        assert!(gadgets
            .iter()
            .any(|g| g.address == 0x14000_1000 && g.instructions == vec!["pop rcx", "ret"]));

        let hex_hits = search_hex(&blob, "31 ?? C3").unwrap();
        assert_eq!(hex_hits.len(), 1);
        assert_eq!(hex_hits[0].address, 0x14000_1002);

        let magic_hits = search_magic(&blob).unwrap();
        assert!(magic_hits.iter().any(|h| h.detail == "ChaCha20 Constant"));
    }
}
