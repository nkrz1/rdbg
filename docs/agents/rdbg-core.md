# crates/rdbg-core

`crates/rdbg-core` (no external deps)

- `src/calc.rs`: hex/decimal calculator (`eval_calculator(expr)` recursive-descent parser with dec/0x/0b/0o literals, `+ - * / % & | ^ ~ << >>`, parentheses, unary minus; `calculator_lines(value)` formats hex/dec/signed/binary/octal/little-endian bytes; `format_calculator(expr)`; used by GUI calculator dialog, console `calc`, MCP `calc`, CLI/scripts).
- `src/error.rs`: `RdbgError::Expression(String)` ("invalid expression: ...") for calculator errors.
- `src/annotations.rs`: shared persistent labels/comments (`TargetAnnotations`, `AnnotationKind`, `annotations_path`, `load_annotations_file`, `save_annotations_file`, `format_annotations`, `parse_annotations`; text format `annotations/<name>_<hash>.txt`, methods `load`, `save`, `set`, `remove`, `list_lines`; `target_data_path` shared).
- `src/bookmarks.rs`: persistent colored bookmarks per target (`Bookmark`, `Bookmarks`, `BOOKMARK_COLORS`, `normalize_bookmark_color`, `bookmarks_path` = `bookmarks/<name>_<hash>.txt`, `format_bookmarks`, `parse_bookmarks`, `load_bookmarks_file`, `save_bookmarks_file`, `bookmark_action`; colors yellow/red/orange/green/cyan/blue/purple, methods `load`, `save`, `set`, `remove`, `list_lines`).
- `src/shortcuts.rs`: configurable keyboard shortcuts shared by GUI and MCP (`SHORTCUT_ACTIONS` = id/label/default binding table (incl. `calculator` = Ctrl+Shift+C), `KeyChord`, `parse_key_chord`, `format_key_chord`, `parse_binding_list`, `normalize_shortcut_spec`, `default_shortcut_bindings`, `normalize_shortcut_bindings`; comma-separated alternatives, empty = disabled).
- `src/error.rs`: `RdbgError`, `Result<T>`
- `src/hex.rs`: `parse_hex_u64`, `parse_hex_bytes` (with `HexByteError`), `format_hex_dump` (shared hex helpers, re-exported from crate root)
- `src/memory.rs`: `MemorySource` trait (`read_bytes`, `read_exact`, `regions`)
- `src/snapshot.rs`: memory snapshots and diffs (`MemorySnapshot` capture/diff/end, `MemoryByteDiff`, `format_snapshot_summary`, `format_snapshot_diff`).
- `src/script.rs`: `.rdbg` script/plugin parser shared by GUI and CLI (`RdbgScript`, `RdbgAction`, `parse_rdbg`, `rdbg_source_with_disabled`; re-exported from crate root)
- `src/types.rs`: `Address`, `Arch`, `MemoryProtection`, `MemoryRegion`, `ModuleInfo`, `ThreadInfo`, `RegisterState`, `BreakpointKind`, `Breakpoint` (incl. `condition`, `skip_count` ignored first hits, `original_byte`), `PatchRecord`, `StopReason` (incl. `DllLoad`, `DllUnload`, `ThreadCreate`, `ThreadExit`, `DebugString`)
