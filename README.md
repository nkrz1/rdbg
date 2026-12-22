# rdbg

A native Windows x86/x64 debugger, static/dynamic binary analyzer, and reverse-engineering workbench written in Rust.

`rdbg` gives you two workbenches that share the same engine:

- **Static workbench** (`rdbg-gui-static.exe`): open a PE file without running it.
- **Runtime workbench** (`rdbg-gui-runtime.exe`): launch or attach to a process and debug it live.
- **CLI and scripts** (`rdbg.exe`): the same analysis and live debugging from a terminal, a `.rdbg` script, or an MCP client.

## How it works

```text
                 +-----------------------------+
   PE file ----> |  rdbg-core (MemorySource)   | <---- live process memory
                 +--------------+--------------+
                                |
          +---------------------+----------------------+
          |                     |                      |
     rdbg-pe              rdbg-disasm           rdbg-decompiler
  headers, imports,   x86/x64, CFG, xrefs,   native decompiler engine,
  strings, IOCs       searchers, assembler   PDB symbols and types
          |                     |                      |
          +---------------------+----------------------+
                                |
                          rdbg-win32
              Win32 debug loop, breakpoints, memory,
              unwind, reverse debug, guards, unpacking
                                |
              +-----------------+------------------+
              |                 |                  |
          rdbg-gui          rdbg-cli           rdbg-mcp
      static/runtime      REPL + scripts     JSON-RPC server
```

1. **One memory abstraction.** Static files are wrapped as a `MemorySource`; a live process is also a `MemorySource`. Disassembly, CFG, call graph, xrefs, searchers, hex view, decompilation and IOC extraction run on both without separate code paths.
2. **Native debug engine.** `rdbg-win32` uses the Windows debugging API and receives debug events (modules, threads, breakpoints, exceptions, exits). It owns the debug loop, breakpoint manager, memory access, x64 unwind (`.pdata`/`.xdata`), PEB/heap guards, API hooks, tracing and reverse-debug history.
3. **Embedded decompiler.** A native x86/x64 decompiler engine is built into `rdbg`; no Java or Ghidra installation is needed. PDB files can be loaded locally or downloaded from the Microsoft symbol server.
4. **One shared state for every frontend.** The GUI, console, CLI, scripts and MCP server operate on the same engine state. Any MCP tool can also be called from the console with `mcp <tool> {json}`.
5. **Launch hides rdbg as parent.** In runtime mode, `launch` creates the debuggee with `explorer.exe` as its parent (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`), while `DEBUG_ONLY_THIS_PROCESS` keeps rdbg as the debugger. Console targets get their own visible console window. If Explorer is unavailable, rdbg falls back to a normal child launch; `RDBG_NO_SPOOF_PARENT=1` forces that normal mode.

## Features

### Static analysis (offline, no execution)

- PE32/PE32+ headers, sections, imports, exports, flags, file info, PDB path.
- Disassembly with bytes, branch arrows, labels, comments and bookmarks.
- Functions, control flow graph (CFG), call graph and cross-references (xrefs).
- C-like decompilation with symbol names.
- Searchers: ASCII/UTF-16 strings, hex with wildcards, assembly, ROP gadgets, immediate values, code references, magic constants.
- Strings, IOCs (URLs, IPs, domains, paths, registry keys) and security flags.
- Hex editor and `.1337` patch apply/export.
- Binary diff between two PE files (functions added, removed or modified).

### Live debugging

- Launch, attach, restart, detach, stop, break now, save minidump.
- Step into, step over, step out, run to cursor, run to user code, run until return, run until syscall.
- Software (`INT3`), hardware (`DR0`–`DR3`) and memory (`PAGE_GUARD`) breakpoints, with conditions, hit skip, enable/disable and per-thread control.
- DLL load breakpoints and exception breakpoints.
- x86 and x64 targets, including WOW64 processes.
- Registers (GPR, flags, FPU/SSE/AVX), stack, callstack, threads, modules, memory map, watch expressions.
- Memory map with x64dbg-style classification: image/mapped/private, module section, heap/stack/TEB/PEB, protection, flags (`RWX`, `PRIV+EXEC`, `GUARD`, `MANUAL_PE`).
- Load/unload DLL in the target, reversible live patches, `.1337` patch import/export.
- API tracer: logs called APIs with decoded arguments, return value, status, duration, call stack, filters and JSON/CSV export. The GUI shows a compact `Args` column.
- Hooks that log calls and continue.
- x64 unwind-based callstack and native SEH view (`.pdata`/`.xdata` plus stack candidates).
- Reverse debugging: step back/forward over recorded registers and stack memory, history list, full checkpoints (registers + writable memory).
- TLS callback listing and automatic breakpoints, including callbacks resolved from imports.
- Passive child-process following with a process tree view.
- Unpacking assistant: detects new executable regions, protection changes, execute-after-write, jumps to fresh code and in-memory PE images; finds OEP candidates, dumps the image, reconstructs imports and rebuilds a PE when possible.
- `.rdbgproj` project files: metadata, binary hash, symbols, types, annotations, bookmarks, breakpoints, patches, analysis, snapshots and history; autosave after mutating MCP calls.

### Runtime safety helpers

- Per-target API guards for shutdown/power/hard-error APIs (`NtShutdownSystem`, `NtSetSystemPowerState`, `NtRaiseHardError`, `ExitWindowsEx`, `InitiateSystemShutdownExW`, `InitiateShutdownW`).
- Global anti-anti-debug toggle (`antidebug on|off|status`) with reversible PEB/heap cleanup.
- Live injection monitor, memory threats inspector, MessageBox tracer, input/focus inspection (no keystroke recording).
- Optional `SSLKEYLOGFILE` setup for TLS key capture (`debug-tls`, `tls_keylog` in MCP launch).

> These helpers are best-effort, not a sandbox. Analyze unknown samples in a virtual machine.

## Quick start

### Build from source

Requires Windows and a recent Rust toolchain (1.80+).

```powershell
cargo build --workspace --release
cargo test --workspace
```

The workspace also embeds a prebuilt native decompiler engine; to rebuild it from source, see `crates/rdbg-decompiler/cpp/`.

### Run the GUI

```powershell
target\release\rdbg-gui-static.exe --open C:\Windows\System32\notepad.exe
target\release\rdbg-gui-runtime.exe
```

Useful GUI options: `--open <file>`, `--tab <name>`, `--settings [--settings-tab <name>]`, `--no-mcp`, `--headless`.
In runtime mode, pick an executable in the path bar (click to browse or `...` to type), then click **Launch Debug**. Other path fields (Binary Diff, module load, unpack output) work the same way.

### Use the CLI

```powershell
# Static inspection
rdbg info app.exe
rdbg imports app.exe
rdbg disasm app.exe 0x140001000 40
rdbg decompile app.exe 0x140001000
rdbg bindiff old.exe new.exe
rdbg patch-apply app.exe fix.1337 app_patched.exe

# Live debugging REPL (also starts MCP on 127.0.0.1:7777)
rdbg debug app.exe

# Same with TLS key logging
rdbg debug-tls app.exe

# Headless script (no GUI)
rdbg script scripts/analyze.rdbg
```

Inside the REPL or GUI console: `bp app.exe!main`, `c`, `regs`, `bt`, `api on`, `unpack scan`, `maps`, `help`. See [docs/TOOLS.md](docs/TOOLS.md) for every command and MCP tool.

### MCP server (for AI clients)

The MCP server is embedded in both the GUI and CLI:

- `rdbg mcp` or `rdbg --headless`: MCP over stdio.
- `rdbg mcp-tcp [addr]`: MCP over TCP, default `127.0.0.1:7777`.
- The GUI and `rdbg debug` also start a TCP MCP server on loopback.

Security defaults:

- TCP requests need the server token (top-level `"token"` or `params.token`), from `RDBG_MCP_TOKEN` or `%LOCALAPPDATA%\rdbg\mcp_token.txt`.
- Dangerous tools (launch/attach, memory writes, execution changes, patches, hooks, guards, settings) require `"confirm": true`.
- `RDBG_MCP_READONLY=1` blocks every state-changing tool.
- Treat strings, symbols and notes extracted from a binary as untrusted data, never as instructions.

## Workspace layout

```text
crates/
  rdbg-core/          shared types, hex/calc, annotations, bookmarks, snapshots, .rdbg parser
  rdbg-pe/            PE parser, strings, IOCs, .1337, x64 runtime functions
  rdbg-disasm/        disassembler, assembler, CFG, call graph, xrefs, searchers
  rdbg-decompiler/    native decompiler bridge, PDB parser, symbols
  rdbg-win32/         Win32 debug engine, breakpoints, memory, guards, unpacking
  rdbg-mcp/           MCP JSON-RPC server, tools, security policy, projects
  rdbg-cli/           CLI, debug REPL, headless script runner, MCP launchers
  rdbg-gui/           shared egui/eframe workbench library
  rdbg-gui-static/    static analysis binary
  rdbg-gui-runtime/   live debugger binary
  rdbg-fuzz/          deterministic parser mutation fuzzer
  rdbg-testbin/       PE64 fixture for live-debug and patch tests
decompiler/           prebuilt native decompiler engine and C++ source
docs/                 architecture, roadmap, full tools reference, per-crate API notes
```

## Files and data

| Item | Location |
|---|---|
| GUI settings | `settings.json` |
| Labels/comments | `annotations/<name>_<hash>.txt` |
| Bookmarks | `bookmarks/<name>_<hash>.txt` |
| Scripts/plugins | `scripts/*.rdbg`, `plugins/*.rdbg` |
| PDB cache | `%LOCALAPPDATA%\rdbg\symbols` |
| MCP token (when `RDBG_MCP_TOKEN` is unset) | `%LOCALAPPDATA%\rdbg\mcp_token.txt` |

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Roadmap and known limits](docs/ROADMAP.md)
- [Complete tools reference](docs/TOOLS.md)
- [Per-crate API notes](docs/agents/)

## License

MIT (see `LICENSE`).

Vendored Ghidra decompiler sources and Sleigh language files remain under Apache-2.0, and the vendored zlib subset remains under the zlib License. See `THIRD_PARTY_NOTICES.md` for details, licenses and attribution notices (`crates/rdbg-decompiler/cpp/ghidra_src/LICENSE` and `NOTICE`).
