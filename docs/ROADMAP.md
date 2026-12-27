# Development Roadmap

`rdbg` is built step-by-step in focused milestones. Every feature that can run statically on files is built static-first, and every static analyzer also runs on live process memory via `MemorySource`.

---

## Phase 0 — Project Foundation & Architecture
- [x] Cargo workspace (`rdbg-core`, `rdbg-pe`, `rdbg-disasm`, `rdbg-decompiler`, `rdbg-win32`, `rdbg-cli`)
- [x] [README.md](../README.md), [ARCHITECTURE.md](ARCHITECTURE.md), [ROADMAP.md](ROADMAP.md), [TOOLS.md](TOOLS.md)
- [x] Core data models (`Address`, `Arch`, `RegisterState`, `MemoryRegion`, `ModuleInfo`, `ThreadInfo`, `Breakpoint`, `PatchRecord`, `StopReason`)
- [x] Unified `MemorySource` trait for static + live memory parity

---

## Phase 1 — Static Binary Inspection & Offline Patching (`rdbg-pe`)
- [x] **File Information**: DOS/NT headers, machine/arch, subsystem, entry point, image base, timestamps, Rich header, PDB/Debug info
- [x] **Flags**: PE characteristics, DLL characteristics (ASLR, DEP/NX, CFG, SEH), section flags
- [x] **Sections**: Virtual/raw addresses, sizes, entropy, permissions
- [x] **Imports**: DLLs, functions, ordinals, IAT/ILT RVAs
- [x] **Exports**: Exported functions, ordinals, forwarders, RVAs
- [x] **Strings**: ASCII & Wide (UTF-16LE) extraction with file offset, RVA, and section mapping
- [x] **IOCs**: Native engine string-based extraction (URLs, IPs, domains, file paths, registry keys, emails)
- [x] **Hex Editor (Static)**: Read/edit/patch raw file bytes & RVA-mapped bytes with diff tracking
- [x] **Patch `.1337` (Static)**: Import `.1337` patches against static binaries
- [x] **Patch `.1337` (Static)**: Export `.1337` patches from static edits
- [x] `MemorySource` implementation for static PE images

---

## Phase 2 — Disassembly, Graphs, Xrefs & Searchers (`rdbg-disasm`, Static + Live Memory)
- [x] **Disassembly**: x86 / x86-64 decoding (`iced-x86`), formatting, flow classification
- [x] **Control Flow Graph (CFG)**: Basic block discovery, conditional/unconditional edges
- [x] **Call Graph**: Function discovery, caller/callee edges
- [x] **References (Xrefs)**: Code-to-code, code-to-data, string/import references
- [x] **Searcher — String (ASCII)**: Case-sensitive / insensitive search across sections or live memory
- [x] **Searcher — Wide (UTF-16)**: Wide string search across sections or live memory
- [x] **Searcher — Hex**: Byte pattern search with `??` wildcards
- [x] **Searcher — Assembly**: Instruction/mnemonic pattern search
- [x] **Searcher — ROP Gadgets**: Instruction sequence / gadget finder (`ret` endings)
- [x] **Searcher — Value**: Immediate / numeric / pointer value search (32/64-bit, endianness)
- [x] **Searcher — Code Refs**: Find all instructions referencing a target address/function
- [x] **Searcher — Magic**: Cryptographic & format magic constant scanner (AES, SHA, CRC32, ChaCha20, zlib, etc.)

---

## Phase 3 — Decompiler & PDB (`rdbg-decompiler`, Static + Live Memory)
- [x] **Native Decompiler Engine**: `decompiler/rdbg_decomp.exe` with embedded Sleigh languages, no Java/Ghidra install
- [x] **Memory Image Bridge**: Flat image built from `MemorySource` for static PE files and live memory
- [x] **C-like Pseudocode**: Native engine output with function naming
- [x] **Internal PDB Parser**: MSF/DBI/TPI parsing for symbol names and types

---

## Phase 4 — Native Windows Debug Engine (`rdbg-win32`, Live Runtime)
### Process & State Management
- [x] Launch process (`CreateProcessW` with debug flags)
- [x] Attach to running PID (`DebugActiveProcess`)
- [x] **Refresh state** (re-sync threads, modules, memory maps, registers)
- [x] **Restart (process)**
- [x] **Detach** (`DebugActiveProcessStop`)
- [x] **Save minidump** (`MiniDumpWriteDump` -> `.dmp`)
- [x] **Stop** (terminate debuggee cleanly)

### Execution Control
- [x] **Continue** (`ContinueDebugEvent`)
- [x] **Step Into** (Trap Flag `TF` single-step)
- [x] **Step Over** (step over `CALL` via temporary `INT3`)
- [x] **Step Out** (run to caller return address)
- [x] **Run to cursor** (temporary breakpoint at target address)
- [x] **Until return** (run until next `RET` in current frame)
- [x] **Until syscall** (run/step until `SYSCALL` / `SYSENTER`)
- [x] **Step back** (trace-backed reverse stepping over recorded execution states)
- [x] **Run to user code** (skip system/DLL frames back to user module)

### Breakpoints & Event Filters
- [x] Software breakpoints (`INT3` / `0xCC`) with original byte restore
- [x] Hardware breakpoints (`DR0`–`DR3`, execute/read/write, 1/2/4/8 bytes)
- [x] Memory breakpoints (`PAGE_GUARD` / protection-based)
- [x] Conditional breakpoints & hit counters
- [x] **Break on DLL load** (`LOAD_DLL_DEBUG_EVENT`)
- [x] **Break on exception** (first-chance / second-chance filtering)

### Runtime Inspection Views & Live Patching
- [x] **Registers** (`64-bit` / `32-bit` profile, role tags `R0`/`A0`–`A3`/`SP`/`BP`/`PC`, `mxcsr`, `rflags`, double-click/right-click to edit)
- [x] **Flags** (interactive flag pills: `CF`, `PF`, `AF`, `ZF`, `SF`, `TF`, `IF`, `DF`, `OF`)
- [x] **Stack** (live `RSP`/`ESP` stack view with pointer/symbol annotations & "Show in memory")
- [x] **Callstack** (frame index `#N`, address, `sp`, `module!symbol` / `module+offset` resolution)
- [x] **Threads** (`pid`/`tid`, `status` e.g. `r`/`S`, `current` active flag, `path`, TEB, start address, IP)
- [x] **Modules** (`addr`, `addr_end`, `name`, `file`, filterable list)
- [x] **Maps** (live `VirtualQueryEx` memory map with protection, type, state, filterable)
- [x] **Hex** (address/expression bar `rsp` / `0x401000`, search bar with mode selector, live hex write bar e.g. `9090`)
- [x] **Watch** (expression evaluator at every stop: registers `rax`, memory dereferences `[rsp+8]`, arithmetic)
- [x] **Coverage** (`Start recording` / `Refresh`, function-level hit tracking & call counts)
- [x] **Trace** (`Enable trace` / `Disable`, step/continue instruction recorder)
- [x] **Console** (interactive debugger command console, e.g. `e dbg.trace=true`)
- [x] **Import patch `.1337`** (live module RVA resolution)
- [x] **Export patch `.1337`** (from live memory edits)

---

## Phase 5 — Runtime Safety Guards, Monitors & Tracers (`rdbg-win32`)
- [x] **Anti Blue Screen (Per-Target API Guards)**:
  - [x] Guard `NtShutdownSystem`
  - [x] Guard `NtSetSystemPowerState`
  - [x] Guard `NtRaiseHardError`
  - [x] Guard `ExitWindowsEx`
  - [x] Guard `InitiateSystemShutdownExW`
  - [x] Guard `InitiateShutdownW`
  - [x] JSON status report (`ok`, `applied`, `scope: "selected engine target only"`, `targetPid`, per-API `address`/`applied`/`size`/`reason`)
- [x] **Live Injection Monitor**: Heuristic monitoring of executable private memory (`MEM_PRIVATE` + `PAGE_EXECUTE*`) and thread instruction pointers in the selected target
- [x] **Memory Threats**: Inspect target memory regions and measured protection loops; review candidate before applying a reversible patch
- [x] **MessageBox Tracer**: Hook/trace `MessageBoxA`, `MessageBoxW`, `MessageBoxExA`, `MessageBoxExW` calls in the target
- [x] **Input Tracer**: Inspect target input/wait stacks, active windows, and focus state (**keystrokes are never recorded**)
- [x] **TLS Key Logging**: Enable `SSLKEYLOGFILE` before launching the debuggee so supported TLS libraries write session keys to a local session file
- [x] **Live IOCs**: Run IOC extraction on live/unpacked target memory regions

---

## Phase 6 — Frontend (`rdbg-cli` & `rdbg-gui`)
- [x] **CLI (`rdbg-cli`)**: Full interactive & scriptable command shell for static & live workflows + JSON guard output
- [x] **Desktop GUI (`rdbg-gui` with `egui`/`eframe`)**:
  - [x] Disassembly view + graph/CFG view + Call graph view
  - [x] Decompiler (C-like pseudocode) view synced with Disassembly
  - [x] Hex Editor (static & live)
  - [x] Registers & Flags panel
  - [x] Stack & Callstack panels
  - [x] Breakpoints, Watch, Coverage, Trace panels
  - [x] Maps, Modules, Threads, Strings, Imports, Exports, Sections, File Info panels
  - [x] Searchers panel (String, Wide, Hex, Assembly, ROP gadgets, Value, Code refs, Magic)
  - [x] Security & Monitors panel (Anti-BSOD Guards, Live Injection Monitor, Memory Threats, MessageBox Tracer, Input Tracer, IOCs, TLS Key Logging)
  - [x] Interactive Console

---

## Known limits & future work

This section lists what is **not** done or only partially done today.

### Safety and security
- **Anti-BSOD API guards are not a sandbox.** They are user-mode hooks on a known set of shutdown/hard-error APIs and anti-debug checks. Malware using direct syscalls, hardened or custom anti-debug tricks, kernel drivers, or APIs outside the guarded set can bypass them. Analyze untrusted samples in a disposable VM with snapshots.
- **MCP is a local control surface.** TCP binds loopback only; tool calls work directly with no token or confirmation field. Output extracted from hostile binaries (strings, symbols) reaches MCP clients as untrusted data and must never be treated as instructions by an AI client.
- **Anti-debug guards have one global toggle.** `antidebug [on|off|status]`, MCP `debug_security` actions `anti_debug_on`/`anti_debug_off`/`anti_debug_status`, and GUI Settings > Engine enable or disable all anti-anti-debug guards at once. Disabling restores guard bytes and the debugged PEB/heap values. There is no per-API toggle and no timing-check bypass (RDTSC, `QueryPerformanceCounter`, `GetTickCount`).
- **Parsers are fuzzed with a local mutation harness, not libFuzzer.** `rdbg-fuzz` (`cargo build --release -p rdbg-fuzz`, then `rdbg-fuzz --iterations N`) mutates PE, PDB, `.1337` and `.rdbg` seeds with no external dependency. It already found and fixed an unbounded export-table allocation in `parse_exports` and missing PDB size caps. A `cargo-fuzz`/CI setup is still not in place.

### Debugging engine
- **Reverse debugging is journal-based, not a full time-travel recorder.** `step_back` restores registers plus the recorded stack-window memory diffs (64 KiB around RSP per step). `step_forward` and `history goto` replay recorded registers and memory values; they do not re-execute the instruction. Heap/global writes outside the stack window, files, registry and kernel objects are not rolled back unless you save and restore a `checkpoint`. History is cleared on continue, exceptions, thread switches and restart. Known non-reversible API calls (`WriteFile`, `RegSetValueExW`, `CreateProcessW`, network APIs...) are flagged `[non-reversible: ...]` in `api` trace output. History is capped at 5000 entries.
- **API tracing is user-mode entry/return breakpoint tracing, not an injected DLL monitor.** `apitrace on` hooks the main module's resolved import targets (plus manual `hook` targets) with software breakpoints and installs a temporary return breakpoint to capture RAX, status/error and elapsed time; call stack is captured at entry. Arguments are decoded with a built-in table for common Win32/NT APIs and a generic pointer/string heuristic for others; return status uses NTSTATUS and Win32 error tables plus the TEB last-error value. Calls are capped at 2000; return capture is skipped when the return address already has a breakpoint, hook or guard; functions called inside already-loaded DLLs that are not imported by the main module need a manual hook. Syscalls and unhooked internal calls are not traced.
- **Launch hides the debugger as parent.** `launch` creates the debuggee with the `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` attribute set to `explorer.exe`, so the process tree shows Explorer as the parent instead of rdbg, while the debug port still belongs to rdbg through `DEBUG_ONLY_THIS_PROCESS`. Console targets get `CREATE_NEW_CONSOLE` so their window is visible. If Explorer is unavailable or the attribute cannot be applied, rdbg falls back to a normal child launch; `RDBG_NO_SPOOF_PARENT=1` forces that normal mode. This only changes the process parent, not the token, job or other attributes inherited from Explorer.
- **Child processes are only followed passively.** `process follow on` polls Toolhelp and auto-attaches to descendants of the debuggee; `process tree` shows parent/child lineage and `process attach <pid>` / `detach <pid>` manage individual children. Followed children run independently: their process/thread/module/exit events are pumped and logged, but they have no separate registers, breakpoints or stepping session yet. Grandchildren are tracked through the same polling loop.
- **TLS callback debugging covers loaded modules only.** `tls` lists callbacks in execution order (main module first, then loaded DLLs) with address, `module+rva` and hit count; `tls break on` sets automatic software breakpoints on each callback (also when a DLL loads), `tls bp` installs them now, and a hit stops with a diagnostic entry. Navigation uses the printed address with `disasm`/`goto`. Callback pointers are read from live memory first (so on-the-fly edits and relocated arrays are reflected), with file+relocation-delta fallback; import-IAT callback slots such as `tls_import` resolve through loaded-module exports (forwarders followed). Static-only callbacks of unloaded modules are not listed. 32-bit WOW64 processes are supported: `STATUS_WX86_BREAKPOINT` (0x4000001F) and `STATUS_WX86_SINGLE_STEP` (0x4000001E) are handled like native breakpoints/single-steps, the extra WOW64 loader breakpoint is skipped, and thread contexts are read/written in 32-bit mode (CS=0x23) while 64-bit loader code keeps its x64 context.
- **Unwind is implemented in-process, not via `RtlVirtualUnwind`.** `unwind.rs` parses `.pdata`/`.xdata` itself (x64; x86 still uses stack-scan heuristics) and falls back to stack scanning when a module has no unwind data. Chained unwind info is followed and validated (bounds, no cycles). RIP inside a prologue applies only the unwind codes already executed; RIP inside a common epilogue (`pop`, `add rsp`, `lea rsp`, `mov rsp, rbp`, `ret`) is emulated (via `epilogue`). The SEH tab/command lists only handlers active for the current call stack (x64 `.xdata` functions and matching scope ranges); the raw stack scan is used only as a fallback when no native handler is found (capped at 32 candidates), and x86/WOW64 still relies on that heuristic. Not yet handled: nested exception records, unusual epilogue forms, and resolving SEH filter functions to names.
- **Unpacking assistant is a bounded observer, not a generic unpacker.** `unpack scan` compares memory-map/protection snapshots and memory bytes against a per-session baseline (captured at launch/attach/restart), reports events with evidence and deduplicates them, detects in-memory PE images outside loaded modules, proposes OEP from control transfers or PE entry point, dumps mapped sections, resolves IAT slots against live module exports and rebuilds a PE with a minimal `.idata` when imports resolve. It requires the user to stop/scan at the right times; memory snapshots are capped (256 KiB per region, 16 MiB total), events at 2000, images at 128, dumps at 64 MiB; imports that resolve only to `module+offset` stay unresolved and no full PE reconstruction (relocations, resources, TLS, bound imports) is guaranteed.
- **No kernel debugging**, no time-travel recording/debugging, and no memory rollback on reverse stepping.
- **Native x86/x64 PE only.** No .NET managed assembly analysis, no ARM/ARM64, no ELF/Mach-O.

### Decompiler and symbols
- **Decompiler variable renaming/typing is not applied to the decompiler.** `.rdbgproj` projects store symbols/types/structs as text lists and restore annotations, bookmarks, snapshots, and (with an active debug session) breakpoints and patches; renamed local variables are not merged back into pseudocode.
- **`.rdbgproj` is a deterministic text project file, not a live undo journal.** `project save|load|compare|history|autosave` exists in GUI console, CLI/scripts and MCP; history is a list of timestamped save/autosave entries, snapshots are capped (4 MiB each, 16 MiB total) and patch/breakpoint restore requires a matching active session.
- **PDB types are shown as names, not applied to memory or pseudocode.** Loaded PDB symbols name functions/data, but structure layouts are not rendered in the decompiler view.
- **Native decompiler engine is a C++ helper binary** (`decompiler/rdbg_decomp.exe`) built from vendored Ghidra decompiler sources. It is embedded in the Rust binaries (`include_bytes!`) and extracted to `%TEMP%` on first use, so no external file is needed at runtime; rebuilding it still requires the C++ toolchain script in `crates/rdbg-decompiler/cpp`.

### Frontend / tooling
- **No installer, code signing, or release packaging pipeline.**
- **GUI dialogs and visual layout are not covered by automated UI tests**; only console/dialog logic is unit-tested.
- **MCP transport is newline-delimited JSON-RPC over stdio/TCP**, not the streamable HTTP MCP transport.

---

## Phase 7 — Next Milestones (x64dbg Parity TODO)
- [ ] **Stealth Anti-Anti-Debug (ScyllaHide-style, no `0xCC` in `ntdll`)**: replace `0xCC` API guards on `ntdll` with stealth hooks / hardware-BP or remote trampoline stubs; hide `ProcessDebugFlags` (`31`), `ProcessDebugObjectHandle` (`30`), `GetThreadContext` (`DR0..DR3`), and timing checks (`RDTSC` / `QueryPerformanceCounter`), with per-feature toggles.
- [ ] **Scylla-like IAT Reconstructor & Headerless Dump (`debug_unpack`)**: fall back to launch-time/disk section headers when in-memory PE headers are wiped (`0000`), scan readable memory for resolved IAT pointer tables when `DataDirectory[Import]` is cleared, and follow 1-level IAT trampolines.
- [ ] **Conditional Tracing & Fast `until_syscall` / `run_to_user_code`**: add x64dbg-style conditional trace (`rip in range`, register/memory predicates) and fast loop-bypassing breakpoints instead of 4096-step single-step limits.
- [ ] **Active Multi-Process Debugging & Native x86 Unwind**: allow switching the active debug session (registers, breakpoints, stepping) to followed child PIDs, and implement x86 `EBP` frame + `fs:[0]` SEH chain unwinding.
- [ ] **GUI Disassembly & Struct Inspection**: inline dynamic IAT target annotations in disassembly (`call [addr] -> KERNEL32!WriteFile`) and live Windows struct overlays (`PEB`, `TEB`, `CONTEXT`, `LDR_DATA_TABLE_ENTRY`).
