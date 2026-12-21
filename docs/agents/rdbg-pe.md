# crates/rdbg-pe

`crates/rdbg-pe` (depends on `rdbg-core`)

- `src/parser.rs`: `PeImage::parse`, `PeImage::raw_bytes`, `PeImage::rva_to_offset`, `PeImage::va_to_offset`, `impl MemorySource for PeImage`, `PeFileInfo` (incl. `pdb_path`, `pdb_guid`, `pdb_age` from the RSDS debug entry, and `tls_callbacks`/`tls_callbacks_rva` from the TLS directory), `PeSection`, `PeImportModule`, `PeImportFunction`, `PeExport`, `PeRuntimeFunction` (x64 `.pdata` RUNTIME_FUNCTION entries: `begin_rva`, `end_rva`, `unwind_rva`, parsed with caps and bounds checks; `discover_pe_functions` adds them with kind `pdata`), `PeImage::runtime_functions`; export table counts clamped to remaining file bytes; import descriptor walk tolerates a zero directory size (bounded descriptors + 100k function budget) for handcrafted PEs; header parsing guards `e_lfanew < 0x40` so tiny/handcrafted PEs never panic
- `src/strings.rs`: `extract_strings(pe, min_len)`, `extract_raw_strings(bytes, min_len)`, `ExtractedString`, `StringEncoding`
- `src/iocs.rs`: `extract_iocs(strings)`, `IocFinding`, `IocKind`
- `src/patch1337.rs`: `parse_1337`, `export_1337`, `StaticHexBuffer`
