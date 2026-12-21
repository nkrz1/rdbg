# crates/rdbg-testbin

`crates/rdbg-testbin`

- `src/main.rs`: Small PE64 fixture for patch and live-debug tests (`rdbg_add`, `rdbg_checksum` exported symbols, ASCII/wide/IOC strings, patchable marker bytes, `--sleep` mode, a `.CRT$XLB` TLS callback for TLS breakpoint tests, and `--spawn-child` mode that spawns itself with `--sleep` and waits 700 ms for child-follow tests); `build.rs` exports symbols via linker args.
