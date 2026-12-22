# Complete rdbg tools reference

Reference of every command and feature in rdbg: graphical interface (GUI), console, CLI, scripts/plugins and MCP tools.

## 1. The two GUI applications

| Application | Mode | What it does |
|---|---|---|
| `rdbg-gui-static.exe` | Static analysis | Opens a PE file without running it. All analysis tabs, the console and the MCP server. |
| `rdbg-gui-runtime.exe` | Live debugging | Launches or attaches to a process, controls execution, breakpoints, registers, memory, security and console. |

Useful options: `--open <file>`, `--tab <name>`, `--settings [--settings-tab <events|engine|exceptions|disassembler|interface|fonts|shortcuts|theme>]`, `--no-mcp`. The MCP TCP server starts on `127.0.0.1:7777` (variable `RDBG_MCP_ADDR`).

## 2. Interface tabs (main views)

| Tab | Purpose |
|---|---|
| Disassembly | x86/x64 disassembly with addresses, bytes, branch arrows, labels, comments and bookmarks. Right-click: Run to here (F4), Hex edit, Add bookmark, etc. |
| CPU | Registers, flags, stack and instructions around RIP. |
| Functions | List of discovered functions (entry point, exports, call targets). |
| Decompiler | C-like pseudocode from the native engine (embedded Ghidra Sleigh), with symbol names. |
| Control Flow | Control flow graph (blocks and edges), pan and zoom. |
| Call Graph | Call graph starting from a function. |
| References | Cross-references (xrefs) from code and data. |
| SEH | SEH handler candidates found on the live stack. |
| Symbols | Symbols from imports/exports, loaded modules, PDB, labels and comments. |
| Script / Plugins | Edit, run, enable and create `.rdbg` files. |
| Searchers | Search: ASCII, Wide, Hex, Assembly, ROP, Value, CodeRefs, Magic. |
| Hex | Static or live hexadecimal view, hex search, writing, reversible patching, memory snapshots and diff. |
| Imports / Exports / Sections / File Info | PE data: imports, exports, sections (entropy, permissions), headers, flags, PDB. |
| IOCs | Extracted indicators (URL, IP, domain, path, registry). |
| Binary Diff | Compare two PEs: added, removed and modified functions. |
| Security | Anti-BSOD guards, injection monitor, memory threats, MessageBox tracer, input/focus state. |

Bottom panels: Breakpoints, Patches, Watch, Bookmarks, API Calls, Unpack, Coverage, Trace, Maps, Modules, Symbols, Threads, History, Diagnostics, MCP, Console. A center view can also be docked on any side.

## 3. Interface tools

| Tool | Usage |
|---|---|
| Path bar | Pick a PE. In static mode it loads it. In runtime mode it is the launch path. |
| Launch Debug / Continue / Stop | Start, resume or stop debugging. |
| Stepping | Step into, step over, step out, run to cursor, run to user code, break now. |
| Go to (Ctrl+G) | Jump to an address or expression. |
| Calculator (Ctrl+Shift+C) | Hex/decimal/binary/octal converter with arithmetic. |
| Assemble (Space) | Assemble an instruction at the cursor address (optional keep-size, fill with NOPs). |
| Command palette (Ctrl+P / Ctrl+K) | Quick access to all actions. |
| Favorites | Hover menu of favorite tabs, panels, addresses, commands and script actions. |
| Settings | Events, engine (including the global anti-anti-debug toggle), exceptions, disassembler, interface, fonts, shortcuts, theme. |
| PDB | Download from the Microsoft symbol server or load a local PDB. |
| Notifications | Bottom-right messages (info, success, warning, error). |
| AI / MCP overlay | Shows the running MCP tool and locks input while it runs. |

Default shortcuts: F1 help, F2 breakpoint, F3 next breakpoint, F4 run to cursor, F5 decompile, F7/F8/F9 step into/over/continue, Ctrl+F9 until return, X xrefs, G CFG, H hex, M maps, B breakpoints, C CPU, D disassembly, Ctrl+Z/Ctrl+Y undo/redo a patch, Ctrl+D bookmark, `;` comment, `:` label.

## 4. GUI console and CLI REPL

Console commands also work in the `rdbg debug <exe>` REPL.

### File, session, navigation

| Command | Usage |
|---|---|
| `open <path>` | Load a PE for static analysis. |
| `launch <exe> [args...]` | Launch an executable under the debugger. |
| `attach <pid>` | Attach to a running process. |
| `goto 0xADDR` | Move the cursor (default address for disasm, decompile, hex, write...). |
| `tab <name>` / `bottom <panel>` | Change the center tab or bottom panel. |
| `clear` / `cls` | Clear the console. |
| `help` | List help. |
| `settings [events\|engine\|exceptions\|disassembler\|interface\|fonts\|shortcuts\|theme]` | Open preferences. |
| `font [ui_size mono_size [ui_family mono_family]]` | Read or set fonts. |
| `shortcut [list \| set <action> <keys> \| reset]` | Manage keyboard shortcuts. |
| `plugin <name> [action]` / `script <name> [action]` | Run a `.rdbg` plugin or script. |
| `reload` / `sleep <ms>` / `log <text>` | Reload scripts/plugins, wait, write a line. |
| `cmd <command>` | Run a console command. |
| `mcp <tool> [json]` | Call any MCP tool. |

### Execution (runtime)

| Command | Usage |
|---|---|
| `c` / `continue` | Continue execution. |
| `breaknow` / `break` | Pause the process. |
| `si` / `so` / `sout` | Step into, step over, step out. |
| `sb` / `stepback` | Step back one recorded instruction: restores registers and reverts the recorded stack-window memory changes. |
| `sf` / `step-forward` | Step forward along the reverse-debug history. It replays the recorded registers and memory values; it does not re-execute the instruction. |
| `history [list\|clear\|goto <index>]` | List the reverse-debug history (marked `*` at the cursor), clear it, or jump to an entry. |
| `checkpoint [save <name>\|list\|restore <name>\|clear]` / `restore <name>` | Save/restore a full checkpoint: registers plus all writable memory regions. History is cleared when you continue, hit an exception, switch thread, or select another thread. Calls such as `WriteFile`, `RegSetValueExW` or `CreateProcessW` are marked `[non-reversible: ...]` in `api` output because reverse debugging cannot undo them. |
| `tls [list\|break on\|off\|status\|bp]` | List TLS callbacks in execution order (address, `module+rva`, hit count), toggle automatic breakpoints on each callback (`break on/off`), report status, or install them now (`bp`). Breaks also apply when a DLL loads. |
| `process [tree\|follow on\|off\|status\|attach <pid>\|detach <pid>]` | Show the parent/child process tree, toggle automatic attach to child processes of the debuggee, or attach/detach a child explicitly. |
| `untilret` | Run until the current function returns. |
| `untilsyscall` | Run until the next system call. |
| `runtouser` | Run until user code. |
| `runtocursor <addr>` | Run until the address. |
| `setrip <addr>` | Change RIP. |
| `refresh` | Refresh state (registers, modules, threads). |
| `restart` | Restart the process. |
| `detach` / `stop` | Detach / terminate the process. |

### Views and analysis

| Command | Usage |
|---|---|
| `regs [frame]` | Show registers (or those of a callstack frame). |
| `bt` / `stack` | Callstack / stack contents. |
| `modules` / `threads` / `maps` | Loaded modules, threads, memory map (Address, Size, Party IMG/MAP/PRV, Info module!section / mapped path / PEB / Heap / Stack / TEB / Manual PE, Protection, Type, Initial, Flags RWX/PRIV+EXEC/GUARD/MANUAL_PE). |
| `disasm [addr] [n]` | Disassemble n instructions. |
| `decompile [addr]` | Decompile the function. |
| `cfg [addr]` | Build the control flow graph. |
| `callgraph [addr]` | Build the call graph. |
| `refs [addr]` | Cross-references. |
| `functions` | List discovered functions. |
| `symbols` | List symbols (imports/exports, modules, PDB, labels). |
| `info` / `sections` / `imports` / `exports` / `strings [len]` / `iocs` | Static PE inspection. |
| `seh` | SEH handler candidates on the live stack. |
| `eval <expr>` / `e <expr>` | Evaluate a live expression (registers, `[rsp+8]`, `dword [addr]`, `0x10+4`). |
| `e dbg.trace=true\|false`, `e dbg.cov=true\|false` | Enable/disable trace and coverage. |
| `calc <expr>` | Hex/decimal/binary/octal calculator. |
| `search <ascii\|wide\|hex\|asm\|rop\|value\|coderefs\|magic> <query>` | Search the PE or live memory. |
| `hex [addr] [len]` | Hexadecimal dump. |
| `write <hex bytes>` | Write bytes at the cursor address. |
| `bindiff <other_pe>` or `bindiff <old> <new>` | Compare two PEs. |
| `patch1337 <pe> <patch.1337> <out>` | Apply a `.1337` patch to a PE. |
| `iocs-live` | Live memory scan (see also `threats`). |
| `dump <file.dmp>` / `minidump <file.dmp>` | Save a minidump. |
| `pdb [auto\|file.pdb]` | Load the PDB (auto = download). |

### Breakpoints and threads

| Command | Usage |
|---|---|
| `bp <addr\|module!api>` | Software breakpoint (INT3). |
| `bph <addr\|module!api> [slot] [size]` | Hardware breakpoint (DR0-DR3). |
| `bpm <addr\|module!api> [size]` | Memory breakpoint (PAGE_GUARD). |
| `bl` | List breakpoints. |
| `bc [id\|addr]` | Remove one or all breakpoints. |
| `bd <id\|addr>` / `be <id\|addr>` | Disable / enable. |
| `bpc <id\|addr> [expr]` | Condition (e.g. `rax==0`, `[rsp+8]!=0`, `hit==3`). |
| `bpskip <id\|addr> <n>` | Ignore the first n hits. |
| `select <tid>` / `suspend <tid>` / `resume <tid>` / `kill <tid>` | Select, suspend, resume or kill a thread. |
| `loadlib <path.dll>` / `freelib <module>` | Load or unload a DLL in the target. |

### Hooks, patches, notes and monitoring

| Command | Usage |
|---|---|
| `hook <addr\|module!api> [name]` | Place a hook that logs calls (arguments) and continues. |
| `hook list \| hook remove <target\|name> \| hook clear` | Manage hooks. |
| `addr <addr\|module!api>` | Resolve an address or API. |
| `patch [list\|import <f> \|export <f> \|revert [i] \|redo [i]]` | Manage reversible live patches. |
| `guards` / `guards-revert` | Anti-BSOD guards (shutdown, power off, hard error) and removal. |
| `antidebug [on\|off\|status]` | Global anti-anti-debug switch. `off` restores the guarded API bytes and the PEB/heap debug values; `on` reinstalls all guards. |
| `watch [list\|add <expr>\|remove <i>\|clear]` | Watched expressions. |
| `coverage [start\|stop\|clear\|list]` | Code coverage. |
| `trace [on\|off\|clear\|list]` | Instruction trace. |
| `events` / `diagnostics [list\|clear\|<kind>] [text]` | Debug event log. |
| `notify <text>`, `notify push <level> <text>`, `notify list\|clear` | GUI notifications. |
| `snapshot` / `snap [save <name> [addr] [size]\|list\|diff <name>\|remove <name>\|clear]` | Memory snapshots and diff. |
| `apitrace` / `api [on\|off\|clear\|list [filter]\|detail <id>\|export json\|csv [path]\|json\|csv]` | Trace imported API calls: origin DLL, call/caller address, thread, decoded arguments (compact `Args` column in the table and full detail below), return value, status, duration, call stack; filter (`api=`, `dll=`, `tid=`, `arg=`, `status=`, text) and export JSON/CSV. |
| `unpack [scan\|report\|events\|images\|oep\|dump <base> <path>\|imports <base>\|rebuild <base> <path>\|clear]` | Unpacking assistant: detects new executable regions, protection changes, writes followed by execution, control transfers to fresh code, in-memory PE images, OEP candidates; dumps mapped image, reconstructs IAT imports and rebuilds a PE when possible. |
| `project [save [path]\|export [path]\|load <path>\|import <path>\|summary\|compare <a> [b]\|history [path]\|autosave on\|off\|status]` | `.rdbgproj` project files: metadata, binary hash, architecture, symbols, types, annotations, bookmarks, breakpoints, patches, analysis, snapshots, history; autosave after mutating MCP tools. |
| `label [addr [text]]` / `comment [addr [text]]` | Persistent per-target labels and comments. |
| `bookmark` / `bm [list\|<addr> [color] [text]\|remove <addr>\|clear]` | Persistent colored bookmarks. |
| `threats [list\|apply <addr> <hex>\|revert [i]]` | Memory threats and reversible patches. |
| `input` | Inspect target input/focus state. |

## 5. Command line (CLI)

| Command | Usage |
|---|---|
| `rdbg info\|flags\|sections\|imports\|exports\|strings\|iocs\|hex\|disasm\|decompile\|rop\|magic <file>` | Quick static analysis of a PE. |
| `rdbg bindiff <old> <new>` | Diff two PEs. |
| `rdbg patch-apply <pe> <patch.1337> <out>` | Apply a `.1337` patch. |
| `rdbg debug <exe>` | Live debugging REPL; also starts the MCP TCP server. |
| `rdbg debug-tls <exe>` | Same with `SSLKEYLOGFILE` to capture TLS keys. |
| `rdbg mcp` / `rdbg --headless` | MCP stdio server (JSON-RPC). |
| `rdbg mcp-tcp [address]` | Headless MCP TCP server (default `127.0.0.1:7777`). |
| `rdbg script <file.rdbg> [action]` | Run a headless script. |
| `rdbg script list <file.rdbg>` | List a script's metadata and actions. |
| `rdbg script run <file.rdbg> [action]` | Explicit form of script execution. |
| `rdbg script <name> [action]` | Look up `<name>.rdbg` in `scripts/` or `plugins/`. |

## 6. Scripts and plugins (`.rdbg`)

Format: `@name`, `@version`, `@description`, `@disabled`, `@action <label>` blocks and default `@script` block. Files live in `scripts/` and `plugins/`. They accept every console command (section 4) plus:

| Command | Usage |
|---|---|
| `open <path>` / `launch <exe>` / `attach <pid>` | Load, launch or attach. |
| `goto 0xADDR` | Set the cursor for following commands. |
| `search <mode> <query>` | Search (ascii, wide, hex, asm, rop, value, magic, coderefs). |
| `decompile` | Decompile at the cursor. |
| `cmd <command>` | Run a console command. |
| `mcp <tool> [json]` | Call an MCP tool. |
| `plugin` / `script <name> [action]` | Nest another script (max depth 8). |
| `log <text>` / `sleep <ms>` / `help` | Log, wait, help. |
| `script-list <file>` | List a script's actions. |
| `pdb [auto\|file]` | Load the PDB. |
| `tab`, `bottom`, `settings`, `reload`, `favorite` | GUI commands (ignored in headless mode). |

## 7. MCP tools

The MCP server is embedded in the GUI and CLI (`rdbg mcp`, `rdbg mcp-tcp`, `rdbg debug`, GUI auto-start). Every tool can also be called with `mcp <tool> {json}` from the console, CLI and scripts.

### Static analysis

| Tool | Parameters | Role |
|---|---|---|
| `pe_open` | `path` | Load a PE. |
| `pe_info` | `path` | Headers, flags, sections, PDB. |
| `pe_imports` | `path` | Imported DLLs and functions. |
| `pe_exports` | `path`, `limit` | Exported functions. |
| `pe_strings` | `path`, `min_len`, `limit` | ASCII and UTF-16 strings. |
| `pe_iocs` | `path` | Indicators (URL, IP, domain, paths, registry). |
| `pe_bindiff` | `path_a`, `path_b`, `limit` | Function diff between two PEs. |
| `patch_apply_1337` | `pe_path`, `patch_path`, `out_path` | Apply a `.1337` patch to a PE file. |
| `disassemble` | `address`, `count` | Disassemble. |
| `decompile` | `address`, `name` | C-like pseudocode. |
| `cfg` | `address` | Control flow graph. |
| `callgraph` | `address` | Call graph. |
| `references` | `address`, `count` | Cross-references. |
| `functions` | `path` | Discover functions. |
| `seh` | — | Native SEH handlers from `.pdata`/`.xdata` scope tables plus stack-scan candidates. |
| `symbols` | `path` | Symbols, labels and comments. |
| `search` | `mode`, `query` | Search (ascii, wide, hex, asm, rop, value, magic, coderefs). |
| `calc` | `expr` | Hex/decimal/binary/octal calculator. |
| `memory_read` | `address`, `size` | Hex dump (static or live). |
| `memory_write` | `address`, `data` | Write bytes to live memory (tracked patch). |

### Debugging and execution

| Tool | Parameters | Role |
|---|---|---|
| `debug_launch` | `exe_path`, `args`, `tls_keylog` | Launch under the debugger. |
| `debug_attach` | `pid` | Attach to a process. |
| `debug_tls` | `action` | TLS callbacks: list, break_on, break_off, break_status, install. |
| `debug_process` | `action`, `pid` | Processes: tree, list, follow_on, follow_off, follow_status, attach, detach. |
| `debug_control` | `action`, `address`, `index` | continue, break_now, step_into, step_over, step_out, step_back, step_forward, goto_history, until_return, until_syscall, run_to_user_code, run_to_cursor, set_rip, refresh, restart, detach, stop. |
| `debug_history` | `action`, `index` | Reverse-debug history: list, clear, goto. |
| `debug_checkpoint` | `action`, `name` | Checkpoints (registers + writable memory): save, list, restore, clear. |
| `debug_state` | `view`, `frame` | registers, callstack (unwind x64), stack, modules, threads, maps, breakpoints, history, seh, tls, processes. |
| `debug_bp_add` | `address`, `kind`, `slot`, `size`, `condition`, `skip` | Add a breakpoint (software, hardware, memory). |
| `debug_bp_list` | — | List breakpoints. |
| `debug_bp_remove` | `id`, `address` | Remove. |
| `debug_bp_toggle` | `id`, `address`, `enabled`, `condition`, `skip` | Enable, disable, set condition, skip hits. |
| `debug_eval` | `expr` | Evaluate a live expression. |
| `debug_thread` | `action`, `tid` | list, select, suspend, resume, kill. |
| `debug_module` | `action`, `path`, `module` | list, load, unload. |
| `debug_pdb` | `action`, `path`, `pdb_path` | download, load. |
| `debug_minidump` | `out_path`, `full_memory` | Save a minidump. |

### Patches, notes and monitoring

| Tool | Parameters | Role |
|---|---|---|
| `debug_patch` | `action`, `path`, `out_path`, `index` | list, import, export, revert, redo. |
| `debug_annotation` | `action`, `address`, `text` | list, set_label, remove_label, set_comment, remove_comment. |
| `debug_bookmark` | `action`, `address`, `text`, `color` | list, set, remove, clear. |
| `debug_watch` | `action`, `expr`, `index` | list, add, remove, clear. |
| `debug_snapshot` | `action`, `name`, `address`, `size` | save, list, diff, remove, clear. |
| `debug_coverage` | `action` | start, stop, clear, list. |
| `debug_trace` | `action` | enable, disable, clear, list. |
| `debug_api` | `action`, `filter`, `id`, `format`, `path` | API tracing: on, off, clear, list [filter], detail <id>, export json/csv [path], json, csv. |
| `debug_hook` | `action`, `target`, `name` | add, remove, list, clear, resolve. |
| `debug_unpack` | `action`, `base`, `path` | Unpacking assistant: scan, report, events, images, oep, dump, imports, rebuild, clear. |
| `debug_project` | `action`, `path`, `other`, `mode`, `autosave` | `.rdbgproj`: save, export, load, import, summary, compare, history, autosave. |
| `debug_events` | `action`, `kind`, `query`, `limit` | Diagnostic log: list, clear. |
| `debug_notify` | `action`, `message`, `level` | Notifications: push, list, clear. |

### Security and settings

| Tool | Parameters | Role |
|---|---|---|
| `debug_security` | `action`, `address`, `data`, `index` | anti_bsod, revert_anti_bsod, anti_debug_on, anti_debug_off, anti_debug_status, live_injection, memory_threats, threats_list, threats_apply, threats_revert, input_tracer. |
| `debug_fonts` | `action`, `ui_family`, `mono_family`, `ui_size`, `mono_size` | get / set fonts. |
| `debug_shortcuts` | `action`, `shortcut`, `keys` | get / set / reset shortcuts. |

### MCP security

- **Loopback only**: the TCP server binds `127.0.0.1:7777` by default (`RDBG_MCP_ADDR` to change).
- **Token required on TCP**: every TCP request needs the server token in the top-level `"token"` field (or `params.token`). The token comes from `RDBG_MCP_TOKEN`, or is generated once and stored in `%LOCALAPPDATA%\rdbg\mcp_token.txt`. The `rdbg mcp` stdio proxy reads it and adds it automatically. Missing or invalid tokens are rejected.
- **Confirmation for dangerous tools**: destructive calls must include `"confirm": true` in their arguments, otherwise they return an error. This covers `debug_launch`, `debug_attach`, `memory_write`, `patch_apply_1337`, execution-changing `debug_control` actions (anything except `refresh`), `debug_module` load/unload, state-changing `debug_security` actions (`anti_bsod`, `revert_anti_bsod`, `threats_apply`, `threats_revert`), `debug_patch` import/revert/redo, and `debug_hook` add/remove/clear. Local console and script use is trusted and does not need `confirm`.
- **Read-only mode**: set `RDBG_MCP_READONLY=1` to reject every state-changing tool (patches, breakpoints, hooks, execution control, file writes, settings changes) and keep inspection and analysis available.
- **Untrusted output**: strings, symbols and other content extracted from hostile binaries are returned as tool output. Treat that output as data, never as instructions (prompt-injection defence). Prefer read-only mode when analyzing untrusted samples with an AI client, and analyze samples in a disposable VM: the anti-BSOD guards are not a sandbox and can be bypassed by direct syscalls or hardened anti-debug.

## 8. Persistent files

| Item | Location |
|---|---|
| GUI settings | `settings.json` |
| Favorites | project favorites file |
| Labels / comments | `annotations/<name>_<hash>.txt` |
| Bookmarks | `bookmarks/<name>_<hash>.txt` |
| Plugins / scripts | `plugins/*.rdbg`, `scripts/*.rdbg` |
| PDB cache | `%LOCALAPPDATA%\rdbg\symbols` |
| MCP token (when `RDBG_MCP_TOKEN` is not set) | `%LOCALAPPDATA%\rdbg\mcp_token.txt` |
| Native decompiler | `decompiler/rdbg_decomp.exe` |
