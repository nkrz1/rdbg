# Architecture

`rdbg` is structured as a Cargo workspace with strict separation between platform-independent analysis crates and the Windows-native debugging engine.

## Design Principles

1. **Static-First & Runtime Parity (`MemorySource`)**: Everything that can be computed statically (PE parsing, disassembly, CFG, call graph, xrefs, decompilation, searchers, strings, IOCs, hex editing, `.1337` patching) is implemented in OS-independent crates over a unified `MemorySource` / `ImageView` abstraction. The exact same analyzers run offline on PE files and online on live `rdbg-win32` process memory (including unpacked or private executable regions).
2. **Engine / Frontend Separation**: All debugging, disassembly, and analysis logic lives in library crates. Frontends (CLI, GUI, or JSON-RPC) consume a unified session/command API.
3. **Reversible State**: Memory patches, breakpoints, and API safety guards track original bytes and metadata so every modification can be cleanly reverted or exported (`.1337`).
4. **Target-Scoped Safety**: Runtime guards (such as shutdown/hard-error API guards) are applied strictly to the selected target process and never modify host-wide system state.
5. **Incremental & Testable**: Static analysis crates (`rdbg-core`, `rdbg-pe`, `rdbg-disasm`, `rdbg-decompiler`) have no OS-process side effects and can be unit-tested on synthetic binaries.

## Crate Responsibilities

### `rdbg-core`
- Canonical `Address` (`u64`), `Arch` (`X86`, `X64`), `RegisterState`, `ThreadInfo`, `ModuleInfo`, `MemoryRegion`.
- `StopReason` enum (events, exceptions, DLL load/unload, thread create/exit, debug strings).
- `Breakpoint` models (Software, Hardware, Memory).
- `PatchRecord` and `.1337` patch representation.
- Unified `Result<T>` and `RdbgError`.

### `rdbg-pe`
- Zero-copy / safe PE32 & PE32+ parsing: DOS/NT headers, sections, data directories.
- Import & Export tables, TLS callbacks, debug directory (PDB/CodeView), resource/version info.
- ASCII & UTF-16LE string extraction with section/VA mapping.
- Heuristic IOC extraction (URLs, IPv4/IPv6, domains, registry paths, file paths).

### `rdbg-disasm`
- x86/x64 instruction decoding (`iced-x86`), operand classification, and formatting.
- Basic block discovery and Control Flow Graph (CFG) construction.
- Function boundary detection, Call Graph, and cross-references (Xrefs).
- Search engine: byte/wildcard hex, ASCII/wide strings, assembly patterns, immediate values, magic constants, and instruction sequences.

### `rdbg-decompiler`
- Drives the native x86/x64 decompiler engine (`decompiler/rdbg_decomp.exe`) through a persistent text-protocol process, with embedded Sleigh languages and no Java or Ghidra installation.
- Builds a flat memory image from `MemorySource` so decompilation works on static PE files and live process memory.
- Parses PDB 7.00 files internally (MSF/DBI/TPI) to load symbols and types.

### `rdbg-win32`
- Dedicated debug loop thread driving `CreateProcessW` / `DebugActiveProcess` and `WaitForDebugEventEx`.
- Thread context read/write (`GetThreadContext` / `SetThreadContext`), single-stepping (`TF`), and memory R/W (`ReadProcessMemory` / `WriteProcessMemory`).
- Breakpoint manager: `INT3` software breakpoints, `DR0`–`DR3` hardware breakpoints, `PAGE_GUARD` memory breakpoints, DLL load & exception filters.
- Execution primitives: Step Into, Step Over, Step Out, Run to Cursor, Until Return, Until Syscall, Run to User Code, and Trace-backed Step Back.
- Minidump writer (`MiniDumpWriteDump`).
- `.1337` patch importer/exporter.
- Per-target API safety guards (Anti-BSOD), Live Injection Monitor, Memory Threats inspector, MessageBox tracer, Input/Focus tracer, and `SSLKEYLOGFILE` session setup.

### `rdbg-cli` and `rdbg-gui`
- Interactive REPL/console and command dispatcher over the engine.
- Future `egui`/`eframe` desktop workbench with docked panels (Disassembly, Decompiler, CFG, Hex, Registers, Stack, Breakpoints, Threads, Modules, Maps, Watch, Coverage, Trace, Console).
