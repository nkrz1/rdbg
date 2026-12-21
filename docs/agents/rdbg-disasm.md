# crates/rdbg-disasm

`crates/rdbg-disasm` (depends on `rdbg-core`, `iced-x86` with `code_asm` feature)

- `src/asm.rs`: `assemble_instruction(arch, addr, text)`, `assemble_instruction_keep_size(arch, addr, text, original_len, keep_size, fill_nops)` (text assembler over iced-x86 `CodeAssembler`; common integer x86/x64 instructions with registers 8/16/32/64, immediates and `[reg+disp]`/`[base+index*scale+disp]` (index/scale) /absolute `[disp]` memory operands, shifts/rotates (`shl/sal/shr/sar/rol/ror/rcl/rcr` by imm or `cl`), `imul` 1/2/3 operands, `div/idiv`, `movzx/movsx/movsxd`, `xchg` reg/reg, `cmovcc`/`setcc`, `int N`, multi-byte `nop [mem]`, push/pop/jmp/call with memory operands; `describe_encoded_instruction(arch, addr, bytes)` returns decoded text and RIP-relative target for the Assemble dialog preview with optional `es:`/`cs:`/`ss:`/`ds:`/`fs:`/`gs:` segment overrides; direct `jmp`/`call`/`jcc` to absolute addresses with optional `short`/`near` qualifier via `encode_direct_branch`/`condition_code`; 64-bit absolute memory operands outside i32 (e.g. `mov dword ptr [0x7ff883bc20b0], 2`) are encoded as RIP-relative when target is in range via `encode_absolute_via_rip`/`absolute_mem_target`, otherwise a clear RIP-relative range error is returned)
- `src/disasm.rs`: `disassemble_slice`, `disassemble_from`, `disassemble_around` (window around address with backward instruction-boundary scan), `DecodedInstruction`, `InsnFlow`
- `src/cfg.rs`: `build_cfg`, `ControlFlowGraph`, `BasicBlock`, `CfgEdge`
- `src/callgraph.rs`: `build_call_graph`, `CallGraph`, `CallGraphNode`
- `src/xrefs.rs`: `collect_xrefs`, `xrefs_to`, `Xref`, `XrefKind`
- `src/searchers.rs`: `search_ascii`, `search_wide`, `search_hex`, `search_assembly`, `search_rop_gadgets`, `search_value`, `search_code_refs_in_source`, `search_magic`, `SearchHit`, `RopGadget`
