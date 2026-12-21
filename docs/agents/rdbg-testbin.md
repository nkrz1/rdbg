# crates/rdbg-testbin

`crates/rdbg-testbin`

- `src/main.rs`: Small PE64 fixture for patch and live-debug tests (`rdbg_add`, `rdbg_checksum` exported symbols, ASCII/wide/IOC strings, patchable marker bytes, `--sleep` mode); `build.rs` exports symbols via linker args.
