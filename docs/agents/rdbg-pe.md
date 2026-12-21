# crates/rdbg-pe

`crates/rdbg-pe` (depends on `rdbg-core`)

- `src/parser.rs`: `PeImage::parse`, `PeImage::raw_bytes`, `PeImage::rva_to_offset`, `PeImage::va_to_offset`, `impl MemorySource for PeImage`, `PeFileInfo` (incl. `pdb_path`, `pdb_guid`, `pdb_age` from the RSDS debug entry), `PeSection`, `PeImportModule`, `PeImportFunction`, `PeExport`, `PeRuntimeFunction` (x64 `.pdata` RUNTIME_FUNCTION entries: `begin_rva`, `end_rva`, `unwind_rva`, parsed with caps and bounds checks; `discover_pe_functions` adds them with kind `pdata`), `PeImage::runtime_functions`; export table counts clamped to remaining file bytes
- `src/strings.rs`: `extract_strings(pe, min_len)`, `extract_raw_strings(bytes, min_len)`, `ExtractedString`, `StringEncoding`
- `src/iocs.rs`: `extract_iocs(strings)`, `IocFinding`, `IocKind`
- `src/patch1337.rs`: `parse_1337`, `export_1337`, `StaticHexBuffer`
