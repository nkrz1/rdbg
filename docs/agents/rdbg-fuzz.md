# crates/rdbg-fuzz

`crates/rdbg-fuzz`

- `src/main.rs`: dependency-free deterministic mutation fuzzer for parsers (`rdbg-fuzz --iterations N [--rng-seed N] [--seed file] [--kind pe|text|pdb]`, xorshift64 PRNG, built-in PE64/`.1337`/`.rdbg`/PDB seeds, `catch_unwind` panics reported with parser/iteration/repro; fuzzes `PeImage::parse` + strings/IOCs, `parse_1337`, `parse_rdbg`, PDB parser).
