# rdbg-emu

Execution emulation bridge to the `cpu-emulator` project (`x64emu`, x64 only).

## Public API

- `emulate(source: &dyn MemorySource, config: &EmulationConfig) -> Result<EmulationResult>`
  runs x64 code on a `MemorySource` (static PE or live process memory) through
  `x64emu_run_memory`. Reads fall back to the source; writes go to a local 4 KiB
  page overlay and never touch the target.
- `EmulationState` keeps registers, overlay pages, trace and writes between
  calls: `run(source, max_instructions)`, `step(source)` (one instruction),
  `cpu()`, `executed()`, `set_register(name, value)` (rax..r15, rip, rflags,
  fs_base, gs_base) and `snapshot(stop_reason)`. `executed` is cumulative
  across steps.
- `EmulationConfig` (`start`, `stop`, `max_instructions`, `trace_enabled`,
  `trace_limit`, `initial: CpuState`). `EmulationResult` gives `stop_reason`
  (`Address`, `Budget`, `Fault`, `Memory`, `NullRip`), `executed`, final `cpu`
  (`gpr[16]`, `rip`, `rflags`, `fs_base`, `gs_base`), `fault_address`,
  `fault_is_write`, `trace: Vec<EmulationStep>` and `writes: Vec<MemoryWrite>`.
- Helpers: `cpu_state_from_registers`, `REGISTER_NAMES`,
  `format_emulation_report`.

## Limits

- x64 only. Only the x64emu instruction subset runs.
- Imports, Windows APIs and syscalls are not emulated: a call into an import or
  unmapped address stops with `Fault` or `Memory`.
- `max_instructions` is capped at `MAX_INSTRUCTIONS_LIMIT` (50,000,000), trace
  at `MAX_TRACE_LIMIT` (20,000 steps).

## Native linking

`emulator/x64emu-lib.lib` and `emulator/x64emu.h` are copied from the
`cpu-emulator` build output (`bin/`). `emulator/link_emulator.rs` is included by
the build scripts of the crates that link the static library (`rdbg-emu`,
`rdbg-mcp`, `rdbg-gui`, `rdbg-cli`, `rdbg-gui-static`, `rdbg-gui-runtime`).
Set `RDBG_EMULATOR_DIR` to use another directory.

## Consumers

- MCP tool `debug_emulate` (`crates/rdbg-mcp/src/tools/dispatch_emulate.rs`):
  `action` = `run` (default), `step` (one instruction, reuses the stored
  `EmulationState` unless `start`/`stop` is given), `set` (`registers` object
  like `{"rax":"0x10"}`, applied before the next step) or `reset`. Result stored in
  `McpEngineState::emulation`, failure message in `emulation_error`, stepping
  state in `emulation_state`.
- GUI tab `Emulate` (`crates/rdbg-gui/src/panels/emulate.rs`): `Emulate`, `Step`,
  `Reset`; registers, writes and trace update after each step. Double-click a
  register value to edit it. Console command:
  `emulate [step|reset] [start] [stop] [max] [trace=off] [limit=N]` and
  `emulate reg <name> <hex_value>`.
- CLI `rdbg emulate <pe> [step|reset] [start] [stop] [max_instructions]` and the
  `emulate` script command.
