use std::env;
use std::fs;
use std::panic::{self, AssertUnwindSafe};
use std::path::PathBuf;
use std::process;
use std::sync::Mutex;

use rdbg_core::parse_rdbg;
use rdbg_decompiler::pdb::load_pdb_info;
use rdbg_pe::{extract_iocs, extract_strings, parse_1337, PeImage};

const INTERESTING: [u8; 10] = [0x00, 0x01, 0x02, 0x7f, 0x80, 0x81, 0xfe, 0xff, 0x0a, 0x20];
const PDB_MAGIC: &[u8] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";

static LAST_PANIC: Mutex<Option<String>> = Mutex::new(None);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SeedKind {
    Pe,
    Text,
    Pdb,
}

#[derive(Debug, Clone)]
struct Seed {
    kind: SeedKind,
    data: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Parser {
    Pe,
    Patch1337,
    Script,
    Pdb,
}

struct Rng {
    state: u64,
}

impl Rng {
    fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 { 0x9E37_79B9_7F4A_7C15 } else { seed },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as usize
        }
    }

    fn byte(&mut self) -> u8 {
        (self.next_u64() >> 24) as u8
    }
}

#[derive(Default)]
struct Counts {
    pe_ok: usize,
    pe_err: usize,
    patch_ok: usize,
    patch_err: usize,
    script: usize,
    pdb_ok: usize,
    pdb_err: usize,
}

#[derive(Clone)]
struct Failure {
    parser: &'static str,
    iteration: usize,
    rng_seed: u64,
    input: Vec<u8>,
    message: String,
}

struct Config {
    iterations: usize,
    rng_seed: u64,
    extra_seed_files: Vec<PathBuf>,
    kind_filter: Option<SeedKind>,
}

fn parse_config(args: &[String]) -> Config {
    let mut config = Config {
        iterations: 10_000,
        rng_seed: 0x5244_4247_4655_5A5A,
        extra_seed_files: Vec::new(),
        kind_filter: None,
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--iterations" if i + 1 < args.len() => {
                if let Ok(value) = args[i + 1].parse::<usize>() {
                    config.iterations = value;
                }
                i += 2;
            }
            "--rng-seed" if i + 1 < args.len() => {
                if let Ok(value) = args[i + 1].parse::<u64>() {
                    config.rng_seed = value;
                }
                i += 2;
            }
            "--seed" if i + 1 < args.len() => {
                config.extra_seed_files.push(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--kind" if i + 1 < args.len() => {
                config.kind_filter = match args[i + 1].as_str() {
                    "pe" => Some(SeedKind::Pe),
                    "text" => Some(SeedKind::Text),
                    "pdb" => Some(SeedKind::Pdb),
                    _ => None,
                };
                i += 2;
            }
            _ => i += 1,
        }
    }
    config
}

fn build_minimal_pe64() -> Vec<u8> {
    let mut buf = vec![0u8; 0x400];
    buf[0..2].copy_from_slice(b"MZ");
    buf[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    buf[0x80..0x84].copy_from_slice(b"PE\0\0");
    buf[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    buf[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    buf[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes());
    buf[0x96..0x98].copy_from_slice(&0x0022u16.to_le_bytes());
    let opt = 0x98;
    buf[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
    buf[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    buf[opt + 24..opt + 32].copy_from_slice(&0x14000_0000u64.to_le_bytes());
    buf[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes());
    buf[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
    buf[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes());
    buf[opt + 70..opt + 72].copy_from_slice(&0x0140u16.to_le_bytes());
    buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    let sec = opt + 0xF0;
    buf[sec..sec + 5].copy_from_slice(b".text");
    buf[sec + 8..sec + 12].copy_from_slice(&0x100u32.to_le_bytes());
    buf[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    buf[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes());
    buf[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
    buf[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    buf[0x200..0x204].copy_from_slice(&[0x90, 0x90, 0xC3, 0x00]);
    let ioc = b"https://example.org/check\0";
    buf[0x210..0x210 + ioc.len()].copy_from_slice(ioc);
    buf
}

fn build_pdb_seed() -> Vec<u8> {
    let mut buf = vec![0u8; 4096];
    buf[..PDB_MAGIC.len()].copy_from_slice(PDB_MAGIC);
    let header = PDB_MAGIC.len();
    buf[header..header + 4].copy_from_slice(&4096u32.to_le_bytes());
    buf[header + 4..header + 8].copy_from_slice(&1u32.to_le_bytes());
    buf[header + 8..header + 12].copy_from_slice(&4u32.to_le_bytes());
    buf[header + 12..header + 16].copy_from_slice(&0u32.to_le_bytes());
    buf[header + 16..header + 20].copy_from_slice(&0u32.to_le_bytes());
    buf[header + 20..header + 24].copy_from_slice(&2u32.to_le_bytes());
    buf
}

fn classify_seed(data: Vec<u8>) -> Seed {
    let kind = if data.starts_with(PDB_MAGIC) {
        SeedKind::Pdb
    } else if data.starts_with(b"MZ") {
        SeedKind::Pe
    } else {
        SeedKind::Text
    };
    Seed { kind, data }
}

fn builtin_seeds() -> Vec<Seed> {
    let mut seeds = vec![
        Seed {
            kind: SeedKind::Pe,
            data: build_minimal_pe64(),
        },
        Seed {
            kind: SeedKind::Text,
            data: b">sample.exe\n0x1000: 90->cc\n0x1001: 90->90\n# comment\n".to_vec(),
        },
        Seed {
            kind: SeedKind::Text,
            data: b"@name Fuzz\n@version 1.0\n@description demo\n@action Go\nlog hi\n@script\ncalc 0x10+4\n".to_vec(),
        },
        Seed {
            kind: SeedKind::Pdb,
            data: build_pdb_seed(),
        },
    ];
    for candidate in [
        "target/release/rdbg-testbin.exe",
        "target/debug/rdbg-testbin.exe",
    ] {
        if let Ok(bytes) = fs::read(candidate) {
            if bytes.starts_with(b"MZ") {
                seeds.push(Seed {
                    kind: SeedKind::Pe,
                    data: bytes,
                });
                break;
            }
        }
    }
    seeds
}

fn mutate(data: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut out = data.to_vec();
    if out.is_empty() {
        out.push(rng.byte());
    }
    let ops = 1 + rng.below(8);
    for _ in 0..ops {
        match rng.below(7) {
            0 => {
                let i = rng.below(out.len());
                out[i] ^= 1u8 << (rng.below(8) as u32);
            }
            1 => {
                let i = rng.below(out.len());
                out[i] = INTERESTING[rng.below(INTERESTING.len())];
            }
            2 => {
                if out.len() > 1 {
                    let n = rng.below(out.len());
                    out.truncate(n);
                }
            }
            3 => {
                let i = rng.below(out.len() + 1);
                let n = 1 + rng.below(16);
                let chunk: Vec<u8> = (0..n).map(|_| rng.byte()).collect();
                out.splice(i..i, chunk);
            }
            4 => {
                if out.len() > 2 {
                    let i = rng.below(out.len() - 1);
                    let n = (1 + rng.below(16)).min(out.len() - i);
                    out.drain(i..i + n);
                }
            }
            5 => {
                let limit = out.len().min(0x400);
                let i = rng.below(limit);
                let width = (1 + rng.below(4)).min(limit - i);
                let value = match rng.below(3) {
                    0 => 0u32,
                    1 => 0xffff_ffffu32,
                    _ => rng.next_u64() as u32,
                };
                let raw = value.to_le_bytes();
                out[i..i + width].copy_from_slice(&raw[..width]);
            }
            _ => {
                let i = rng.below(out.len());
                out[i] = rng.byte();
            }
        }
        if out.is_empty() {
            out.push(rng.byte());
        }
    }
    out
}

fn take_panic_message() -> String {
    LAST_PANIC
        .lock()
        .ok()
        .and_then(|mut slot| slot.take())
        .unwrap_or_else(|| String::from("panic without message"))
}

fn run_parser(
    failure: &mut Option<Failure>,
    parser: Parser,
    iteration: usize,
    rng_seed: u64,
    input: &[u8],
    body: impl FnOnce(),
) -> bool {
    let outcome = panic::catch_unwind(AssertUnwindSafe(body));
    match outcome {
        Ok(()) => true,
        Err(_) => {
            let message = take_panic_message();
            if failure.is_none() {
                *failure = Some(Failure {
                    parser: parser_name(parser),
                    iteration,
                    rng_seed,
                    input: input.to_vec(),
                    message,
                });
            }
            false
        }
    }
}

fn parser_name(parser: Parser) -> &'static str {
    match parser {
        Parser::Pe => "pe",
        Parser::Patch1337 => "1337",
        Parser::Script => "rdbg-script",
        Parser::Pdb => "pdb",
    }
}

fn maybe_dump_input(parser: &str, input: &[u8]) {
    if env::var("RDBG_FUZZ_DUMP").map(|v| v == "1").unwrap_or(false) {
        let path = env::temp_dir().join(format!("rdbg_fuzz_last_{parser}.bin"));
        let _ = fs::write(path, input);
    }
}

fn exercise_pe(counts: &mut Counts, input: &[u8]) {
    maybe_dump_input("pe", input);
    match PeImage::parse(input.to_vec()) {
        Ok(pe) => {
            counts.pe_ok += 1;
            let strings = extract_strings(&pe, 4);
            let _ = extract_iocs(&strings);
        }
        Err(_) => counts.pe_err += 1,
    }
}

fn exercise_text(counts: &mut Counts, failure: &mut Option<Failure>, iteration: usize, rng_seed: u64, input: &[u8]) {
    let text = String::from_utf8_lossy(input).into_owned();
    maybe_dump_input("1337", input);
    let ok_1337 = run_parser(failure, Parser::Patch1337, iteration, rng_seed, input, || {
        let _ = parse_1337(&text);
    });
    if ok_1337 {
        counts.patch_ok += 1;
    } else {
        counts.patch_err += 1;
    }
    let ok_script = run_parser(failure, Parser::Script, iteration, rng_seed, input, || {
        let _ = parse_rdbg(PathBuf::from("fuzz.rdbg"), text.clone());
    });
    if ok_script {
        counts.script += 1;
    }
}

fn exercise_pdb(counts: &mut Counts, failure: &mut Option<Failure>, iteration: usize, rng_seed: u64, input: &[u8], pdb_path: &PathBuf) {
    maybe_dump_input("pdb", input);
    if fs::write(pdb_path, input).is_err() {
        counts.pdb_err += 1;
        return;
    }
    let path_text = pdb_path.to_string_lossy().into_owned();
    let ok = panic::catch_unwind(AssertUnwindSafe(|| {
        let _ = load_pdb_info(&path_text, 0x1_4000_0000, &[]);
    }))
    .is_ok();
    if ok {
        counts.pdb_ok += 1;
    } else {
        counts.pdb_err += 1;
        let message = take_panic_message();
        if failure.is_none() {
            *failure = Some(Failure {
                parser: parser_name(Parser::Pdb),
                iteration,
                rng_seed,
                input: input.to_vec(),
                message,
            });
        }
    }
}

fn hex_head(bytes: &[u8], limit: usize) -> String {
    bytes
        .iter()
        .take(limit)
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn report_failure(failure: &Failure) {
    let dump_path = env::temp_dir().join(format!("rdbg_fuzz_failure_{}.bin", failure.parser));
    let _ = fs::write(&dump_path, &failure.input);
    eprintln!(
        "PANIC parser={} iteration={} rng_seed=0x{:x} input_len={} message={}",
        failure.parser, failure.iteration, failure.rng_seed, failure.input.len(), failure.message
    );
    eprintln!("head={}", hex_head(&failure.input, 96));
    eprintln!("repro={}", dump_path.display());
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let config = parse_config(&args);
    panic::set_hook(Box::new(|info| {
        let payload = info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| (*s).to_string())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_else(|| String::from("panic"));
        let location = info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()))
            .unwrap_or_else(|| String::from("?"));
        if let Ok(mut slot) = LAST_PANIC.lock() {
            *slot = Some(format!("{payload} at {location}"));
        }
    }));
    let mut seeds = builtin_seeds();
    for path in &config.extra_seed_files {
        match fs::read(path) {
            Ok(bytes) if !bytes.is_empty() => seeds.push(classify_seed(bytes)),
            Ok(_) => eprintln!("ignore empty seed: {}", path.display()),
            Err(e) => eprintln!("cannot read seed {}: {e}", path.display()),
        }
    }
    let filtered: Vec<Seed> = seeds
        .iter()
        .filter(|seed| config.kind_filter.map(|kind| kind == seed.kind).unwrap_or(true))
        .cloned()
        .collect();
    let seeds = if filtered.is_empty() { seeds } else { filtered };
    let pdb_path = env::temp_dir().join(format!("rdbg_fuzz_mutated_{}.pdb", process::id()));
    let mut rng = Rng::new(config.rng_seed);
    let mut counts = Counts::default();
    let mut failure: Option<Failure> = None;
    for iteration in 0..config.iterations {
        let seed = seeds[rng.below(seeds.len())].clone();
        let mutated = mutate(&seed.data, &mut rng);
        let iteration_seed = rng.state;
        match seed.kind {
            SeedKind::Pe => {
                run_parser(&mut failure, Parser::Pe, iteration, iteration_seed, &mutated, || {
                    exercise_pe(&mut counts, &mutated);
                });
            }
            SeedKind::Text => {
                exercise_text(&mut counts, &mut failure, iteration, iteration_seed, &mutated);
            }
            SeedKind::Pdb => {
                exercise_pdb(&mut counts, &mut failure, iteration, iteration_seed, &mutated, &pdb_path);
            }
        }
        if failure.is_some() {
            break;
        }
    }
    let _ = fs::remove_file(&pdb_path);
    if let Some(failure) = failure {
        report_failure(&failure);
        process::exit(2);
    }
    println!(
        "rdbg-fuzz: iterations={} panics=0 rng_seed=0x{:x} pe_ok={} pe_err={} patch_ok={} patch_err={} script={} pdb_ok={} pdb_err={}",
        config.iterations,
        config.rng_seed,
        counts.pe_ok,
        counts.pe_err,
        counts.patch_ok,
        counts.patch_err,
        counts.script,
        counts.pdb_ok,
        counts.pdb_err
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rng_is_deterministic_and_mutations_change_input() {
        let mut a = Rng::new(42);
        let mut b = Rng::new(42);
        assert_eq!(a.next_u64(), b.next_u64());
        let seed = build_minimal_pe64();
        let mutated = mutate(&seed, &mut a);
        assert!(!mutated.is_empty());
        assert_ne!(mutated, seed);
    }

    #[test]
    fn built_in_seeds_include_every_parser_kind() {
        let seeds = builtin_seeds();
        assert!(seeds.iter().any(|s| s.kind == SeedKind::Pe));
        assert!(seeds.iter().any(|s| s.kind == SeedKind::Text));
        assert!(seeds.iter().any(|s| s.kind == SeedKind::Pdb));
    }

    #[test]
    fn minimal_pe_seed_parses() {
        assert!(PeImage::parse(build_minimal_pe64()).is_ok());
    }

    #[test]
    fn parse_config_reads_flags() {
        let config = parse_config(&[
            String::from("--iterations"),
            String::from("77"),
            String::from("--seed"),
            String::from("a.bin"),
        ]);
        assert_eq!(config.iterations, 77);
        assert_eq!(config.extra_seed_files.len(), 1);
    }
}
