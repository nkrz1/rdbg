# rdbg

A modular, native Windows x86/x64 debugger, static/dynamic binary analyzer, and reverse-engineering workbench written in Rust.

> **Status:** Active development — built incrementally with a clean workspace architecture separating the Windows debug engine, PE/binary parser, disassembler/CFG/decompiler, and UI.

## Overview

`rdbg` is designed for reverse engineers, security researchers, and systems developers who need fast, scriptable, and transparent inspection of Windows executables—combining **exhaustive static analysis** and **live runtime debugging** in a single Rust codebase.

### Static-First & Runtime-Parity Philosophy

- **Maximum Static Coverage**: Everything that can be analyzed without executing the binary (PE headers, sections, imports/exports, disassembly, CFG, call graph, xrefs, C-like decompilation, all searchers, hex editing, strings, IOCs, and `.1337` patch generation/application) works **100% offline** on files.
- **Full Runtime Parity**: Every static analyzer operates over an abstract `MemorySource` / `ImageView` interface, meaning disassembly, decompilation, CFG, call graphs, xrefs, searchers, hex editing, and IOC/string extraction also run directly on **live process memory** (including dynamically allocated, unpacked, or injected regions), alongside full execution control, breakpoints, tracers, and runtime safety guards.

## Planned & Implemented Capabilities

### Static Analysis & Decompilation (Offline & Live-Memory Capable)
- **Disassembly**: x86 / x86-64 disassembly with syntax highlighting, comments, labels, and bookmarks.
- **Decompiler**: native x86/x64 decompiler engine (`decompiler/rdbg_decomp.exe`) with embedded Sleigh languages, no Java or Ghidra install.
- **Graphs & Cross-References**: Control Flow Graph (CFG), Call Graph, and code/data cross-references (Xrefs).
- **Binary Inspection**: PE/PE+ headers, File Information, Sections, Imports, Exports, ASCII/UTF-16 Strings, and Flags.
- **Searchers**: ASCII/Wide strings, hex byte patterns (with wildcards), assembly instructions, instruction-sequence/gadget search, immediate values, code references, and magic constants.
- **Hex Editor**: Static file and live process memory hex view with editing and reversible patching support.
- **IOC Extraction**: Automated extraction of indicators (URLs, IPs, domains, file paths, registry keys) from static binary data or live memory regions.
- **Offline Patching**: Import and export `.1337` patch files directly against static binaries (file offset / RVA) or live modules.

### Live Debugging & Execution Control
- **Execution Control**: Continue, Step Over, Step Into, Step Out, Run to Cursor, Run Until Return, Run Until Syscall, Step Back (trace-backed), and Run to User Code.
- **Breakpoints**: Software (`INT3`), Hardware (`DR0`–`DR3`), Memory/Page-guard breakpoints, Break on DLL Load, and Break on Exception.
- **Process Lifecycle**: Attach, Launch, Refresh State, Restart Process, Detach, Save Minidump (`.dmp`), and Stop.
- **Runtime Views**: Registers (GPR, flags, FPU/SSE/AVX), Stack, Callstack, Threads, Modules, Memory Maps, Watch expressions, Trace log, Code Coverage, Hex, and Interactive Console.
- **Patch Management**: Import and export `.1337` patch files.

### Runtime Monitors & Defensive Guards
- **API Safety Guards (Anti-BSOD / Anti-Shutdown)**: Per-target reversible API guards on `NtShutdownSystem`, `NtSetSystemPowerState`, `NtRaiseHardError`, `ExitWindowsEx`, `InitiateSystemShutdownExW`, and `InitiateShutdownW` (scoped strictly to the selected target PID).
- **Live Injection Monitor**: Heuristic monitoring of executable private memory regions and thread instruction pointers in the target process.
- **Memory Threats Inspector**: Inspects target memory regions and protection changes, allowing review before applying reversible patches.
- **MessageBox Tracer**: Logs and inspects `MessageBoxA/W/Ex` calls in the debuggee.
- **Input & Focus Tracer**: Inspects target input/wait stacks, active windows, and focus state (keystrokes are **not** recorded).
- **TLS Key Logging**: Optional `SSLKEYLOGFILE` environment configuration before launching a debuggee for supported TLS libraries, writing session keys to a local session file.

## Workspace Structure

```text
rdbg/
├── Cargo.toml                  # Workspace manifest
├── README.md
├── docs/
│   ├── ARCHITECTURE.md         # Crate boundaries, engine design, and threading model
│   └── ROADMAP.md              # Step-by-step implementation milestones
└── crates/
    ├── rdbg-core/              # Core types, addresses, registers, events, errors
    ├── rdbg-pe/                # PE32/PE32+ parser, strings, IOCs, file metadata
    ├── rdbg-disasm/            # Disassembler, CFG, call graph, xrefs, searchers
    ├── rdbg-decompiler/        # Native decompiler bridge and PDB parser
    ├── rdbg-win32/             # Native Windows debug engine, patches, guards, tracers
    ├── rdbg-mcp/               # MCP JSON-RPC 2.0 server (stdio + TCP, headless & auto-start)
    ├── rdbg-cli/               # CLI / interactive debug shell & headless MCP stdio
    ├── rdbg-gui/               # Shared GUI library (egui/eframe) with auto-started MCP
    ├── rdbg-gui-static/        # Static analysis workbench (rdbg-gui-static.exe)
    ├── rdbg-gui-runtime/       # Runtime debugger workbench (rdbg-gui-runtime.exe)
    ├── rdbg-fuzz/              # Dependency-free parser mutation fuzzer (PE, PDB, .1337, .rdbg)
    └── rdbg-testbin/           # Small PE64 fixture used by live-debug and patch tests
```

## MCP Server (Auto-Start & Headless)

`rdbg` embeds a **Model Context Protocol (MCP)** JSON-RPC 2.0 server (`rdbg-mcp`) in both the CLI and the GUI:
- **Auto-start on launch**:
  - `rdbg-gui-static` and `rdbg-gui-runtime` automatically start the MCP TCP server on loopback `127.0.0.1:7777` (configurable via `RDBG_MCP_ADDR`, disable with `--no-mcp`).
  - `rdbg debug <exe>` / `rdbg debug-tls <exe>` automatically starts the MCP TCP server alongside the live REPL.
- **Headless modes**:
  - **Stdio (standard MCP client transport)**: `rdbg mcp` or `rdbg --headless`
  - **TCP headless**: `rdbg mcp-tcp [addr]` or `rdbg-gui-static --headless [--open <file>]` / `rdbg-gui-runtime --headless [--open <file>]`
- **Security**:
  - **Token required on TCP**: every JSON-RPC request sent over TCP must include a top-level `"token"` field (or `params.token`). The token is printed at startup, stored in `%LOCALAPPDATA%\rdbg\mcp_token.txt` or set with `RDBG_MCP_TOKEN`. The `rdbg mcp` stdio proxy adds it automatically.
  - **Confirmation for dangerous tools**: calls that launch/attach, write memory, run or alter execution, load/unload modules, change guards/threats, import/revert/redo live patches, apply `.1337` files or add/remove hooks are refused unless `arguments.confirm` is `true`.
  - **Read-only mode**: set `RDBG_MCP_READONLY=1` to block every mutating tool; analysis and read calls keep working.
  - **Untrusted output**: strings, symbols and notes extracted from a hostile binary are returned to the MCP client as data. Treat tool output as untrusted when driving an AI agent.
  - **Runtime guards are not a sandbox**: the anti-BSOD API guards, PEB cleanup and anti-debug emulation are best-effort helpers. Malware that uses direct syscalls or hardened anti-debug checks can bypass them. Analyze unknown samples in a virtual machine.

## Building

Requires **Windows** (for `rdbg-win32`) and a recent **Rust** toolchain (`1.80+`).

```powershell
cargo build --workspace
cargo test --workspace
```

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Development Roadmap](docs/ROADMAP.md)
- [Tools reference](docs/TOOLS.md)
- Per-crate API notes: [docs/agents/](docs/agents/)

## License

MIT (see `LICENSE`).

Vendored Ghidra decompiler sources and Sleigh language files remain under Apache-2.0, and the vendored zlib subset remains under the zlib License. See `THIRD_PARTY_NOTICES.md` for details, licenses and attribution notices (`crates/rdbg-decompiler/cpp/ghidra_src/LICENSE` and `NOTICE`).
