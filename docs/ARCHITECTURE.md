# Architecture

`rdbg` is structured as a Cargo workspace with strict separation between platform-independent analysis crates and the Windows-native debugging engine.

## Design Principles

1. **Static-First & Runtime Parity (`MemorySource`)**: Everything that can be computed statically (PE parsing, disassembly, CFG, call graph, xrefs, decompilation, searchers, strings, IOCs, hex editing, `.1337` patching) is implemented in OS-independent crates over a unified `MemorySource` / `ImageView` abstraction. The same analyzers run offline on PE files and online on live `rdbg-win32` process memory (including unpacked or private executable regions).
2. **Engine / Frontend Separation**: All debugging, disassembly, and analysis logic lives in library crates. Frontends (CLI, GUI, scripts, or JSON-RPC MCP clients) consume the same session/command API.
3. **Reversible State**: Memory patches, breakpoints, and API safety guards track original bytes and metadata so every modification can be cleanly reverted or exported (`.1337`).
4. **Target-Scoped Safety**: Runtime guards (such as shutdown/hard-error API guards) are applied strictly to the selected target process and never modify host-wide system state.
5. **Incremental & Testable**: Static analysis crates (`rdbg-core`, `rdbg-pe`, `rdbg-disasm`, `rdbg-decompiler`) have no OS-process side effects and can be unit-tested on synthetic binaries.

## Crate Responsibilities

### `rdbg-core`
- Canonical `Address` (`u64`), `Arch` (`X86`, `X64`), `RegisterState`, `ThreadInfo`, `ModuleInfo`, `MemoryRegion`.
- `StopReason` enum (events, exceptions, DLL load/unload, thread create/exit, debug strings).
- `Breakpoint` models (Software, Hardware, Memory), `PatchRecord`, unified `Result<T>` and `RdbgError`.
- Shared helpers used by all frontends: hex parsing/formatting, memory snapshots and diffs, `.rdbg` script parser, calculator, persistent annotations and bookmarks, keyboard shortcut table.

### `rdbg-pe`
- Safe PE32 & PE32+ parsing: DOS/NT headers, sections, data directories.
- Import & Export tables, TLS callbacks, debug directory (PDB/CodeView).
- ASCII & UTF-16LE string extraction with section/VA mapping.
- Heuristic IOC extraction (URLs, IPv4/IPv6, domains, registry paths, file paths).
- `.1337` patch parsing/export and static hex buffer support.

### `rdbg-disasm`
- x86/x64 instruction decoding and formatting (`iced-x86`), operand classification, flow classification.
- Interactive assembler (`assemble_instruction`, `assemble_instruction_keep_size`) for the Assemble dialog.
- Basic block discovery and Control Flow Graph (CFG) construction.
- Function boundary detection, Call Graph, and cross-references (Xrefs).
- Search engine: byte/wildcard hex, ASCII/wide strings, assembly patterns, immediate values, magic constants, ROP gadgets, and instruction sequences.

### `rdbg-decompiler`
- Drives the native x86/x64 decompiler engine (`decompiler/rdbg_decomp.exe`) through a persistent text-protocol process, with embedded Sleigh languages and no Java or Ghidra installation.
- Builds a flat memory image from `MemorySource` so decompilation works on static PE files and live process memory.
- Parses PDB 7.00 files internally (MSF/DBI/TPI) to load symbols and types.
- Applies known symbol names over generated `sub_<addr>` tokens.

### `rdbg-win32`
- Dedicated debug loop thread driving `CreateProcessW` / `DebugActiveProcess` and `WaitForDebugEventEx`.
- Thread context read/write (`GetThreadContext` / `SetThreadContext`), single-stepping (`TF`), and memory R/W (`ReadProcessMemory` / `WriteProcessMemory`).
- Breakpoint manager: `INT3` software breakpoints, `DR0`–`DR3` hardware breakpoints, `PAGE_GUARD` memory breakpoints, conditions, skip counts, DLL load/unload and exception filters.
- TLS callbacks and child processes: TLS callbacks are read from each module's PE TLS directory with load-delta applied (`DebugSession::tls_callbacks`, `install_tls_breakpoints`, `set_break_on_tls_callbacks`), listed in execution order and breakpointed automatically (also on DLL load); hits are recorded in diagnostics. Child processes are discovered through Toolhelp snapshots (`DebugSession::process_tree`, `set_follow_children`, `attach_child`, `detach_child`); when follow is enabled the debug-event poll loop uses short wait slices, auto-attaches to new descendants and routes their debug events to a passive handler (process/thread/module/exit events, child runs and is continued).
- Unwind: `unwind.rs` parses `.pdata` runtime functions and `.xdata` UNWIND_INFO (push/alloc/save nonvolatile, frame register, chained info, machframe) to produce a real x64 callstack, with stack-scan fallback when no unwind data exists; `.xdata` EHANDLER/UHANDLER scope tables feed the native SEH view.
- Execution primitives: Step Into, Step Over, Step Out, Run to Cursor, Until Return, Until Syscall, Run to User Code, Break Now, and trace-backed Step Back.
- Reverse debugging: each single step (and run-to-cursor) records a `HistoryEntry` in `ReverseHistory` with the register state, the instruction and a memory journal (diff of a 64 KiB stack window around RSP: old and new bytes). `step_back` restores the previous registers and reverts those memory changes; `step_forward` replays them; `history goto <index>` navigates to any recorded entry. `checkpoint save <name>` captures registers and all writable memory regions (up to 256 MiB), `checkpoint restore <name>` writes them back. Files, registry, kernel objects and writes outside the stack window are not journaled; use checkpoints for heap/global rollback.
- Minidump writer (`MiniDumpWriteDump`), `.1337` patch importer/exporter, thread/module control.
- Anti-debug API guards (PEB cleanup, `NtQueryInformationProcess`, `NtSetInformationThread`, `NtQueryObject`, etc.), first-chance exception handling.
- Per-target API safety guards (Anti-BSOD), Live Injection Monitor, Memory Threats inspector, MessageBox tracer, Input/Focus tracer, and `SSLKEYLOGFILE` session setup.
- Anti-anti-debug guards (hidden guards on `ntdll` queries, PEB and heap cleanup) controlled by one global switch: `antidebug [on|off|status]`, MCP `debug_security` actions `anti_debug_on`/`anti_debug_off`/`anti_debug_status`, and the GUI Settings > Engine checkbox. Disabling restores guard bytes and the debugged PEB/heap values; enabling reinstalls all guards.

### `rdbg-mcp`
- Embedded Model Context Protocol JSON-RPC 2.0 server exposing static analysis, patching, live debugging, security and GUI settings as MCP tools.
- Transports: stdio (`rdbg mcp`) and TCP (`rdbg mcp-tcp`, auto-started by the GUI and `rdbg debug`). The stdio server proxies to an already-running TCP server when reachable.
- Shares `McpEngineState` with the GUI and CLI, so console commands, GUI dialogs and MCP tool calls operate on the same loaded PE, debug session, annotations, bookmarks and patches.
- **Security model**:
  - TCP listens on loopback (`127.0.0.1:7777` by default, override with `RDBG_MCP_ADDR`) and **requires an authentication token** on every request. The token comes from `RDBG_MCP_TOKEN` or is generated and stored per user in `%LOCALAPPDATA%\rdbg\mcp_token.txt`. Requests carry it in the top-level `"token"` field (or `params.token`); the `rdbg mcp` stdio proxy adds it automatically. Missing or invalid tokens are rejected.
  - **Confirmation for dangerous tools**: destructive tools (`debug_launch`, `debug_attach`, `memory_write`, `patch_apply_1337`, execution-changing `debug_control` actions, `debug_module` load/unload, mutating `debug_security` actions, `debug_patch` import/revert/redo, `debug_hook` add/remove/clear) return an error unless the call includes `confirm: true` in its arguments. This protects against an AI or remote client executing code or writing memory without explicit consent.
  - **Read-only mode**: setting `RDBG_MCP_READONLY=1` rejects every tool that mutates state (patches, breakpoints, hooks, execution control, file writes, settings changes) and keeps inspection/analysis tools available.
  - **Untrusted output**: strings, symbols and other content extracted from analyzed binaries are returned verbatim as tool output. MCP clients must treat tool output as data, never as instructions (prompt-injection defence). Prefer read-only mode when analyzing hostile samples with an AI client.

### `rdbg-cli`
- Static subcommands (`info`, `flags`, `sections`, `imports`, `exports`, `strings`, `iocs`, `hex`, `disasm`, `decompile`, `rop`, `magic`, `bindiff`, `patch-apply`).
- Live interactive REPL (`rdbg debug`, `rdbg debug-tls`) sharing console command handling with the GUI.
- Headless `.rdbg` script runner (`rdbg script`) with no GUI.
- MCP launchers (`rdbg mcp` / `--headless`, `rdbg mcp-tcp`).

### `rdbg-gui` and the GUI binaries
- `rdbg-gui` is the shared `egui`/`eframe` desktop workbench library: docked center/bottom panels, graph canvases, theme, settings, favorites, AI/MCP overlay, plugins/script editor, calculator, and an embedded console that shares `McpEngineState` with the MCP server.
- It also starts the MCP TCP server automatically (disable with `--no-mcp`).
- `rdbg-gui-static` and `rdbg-gui-runtime` are thin binaries that call `rdbg_gui::run(GuiMode::Static)` and `rdbg_gui::run(GuiMode::Runtime)` and produce `rdbg-gui-static.exe` and `rdbg-gui-runtime.exe`.

## Safety Notes and Limits

- **The anti-BSOD API guards are not a sandbox.** They are user-mode, per-target hooks on a known set of shutdown/hard-error APIs and anti-debug checks. Malware that performs direct syscalls (`syscall` stubs), uses hardened or custom anti-debug tricks, kernel drivers, or other APIs not covered by the guards can bypass them and still affect the host (shutdown, reboot, crash, file damage).
- Analyze untrusted samples in a **disposable VM or isolated machine** with snapshots. The guards and monitors reduce accidental damage; they do not contain a malicious sample.
- The MCP TCP server is a local control surface: it is loopback-only by default, token-protected, and dangerous tools require explicit confirmation. Treat tool results from hostile binaries as untrusted input (see `rdbg-mcp` security model).
- Static analysis is native x86/x64 PE only; .NET managed assemblies and other architectures are not supported.
