use std::sync::atomic::{AtomicU32, Ordering};

static TLS_RUNS: AtomicU32 = AtomicU32::new(0);

extern "system" fn rdbg_tls_callback(_module: *mut u8, reason: u32, _reserved: *mut u8) {
    if reason == 1 {
        TLS_RUNS.fetch_add(1, Ordering::Relaxed);
    }
}

#[used]
#[link_section = ".CRT$XLB"]
static RDBG_TLS_CALLBACK: extern "system" fn(*mut u8, u32, *mut u8) = rdbg_tls_callback;

#[used]
static PATCH_MARKER: [u8; 25] = *b"RDBG_PATCH_ME_0123456789\0";

#[used]
static ASCII_MARKER: &[u8] = b"RDBG_ASCII_MARKER\0";

#[used]
static WIDE_MARKER: [u16; 16] = [
    0x52, 0x44, 0x42, 0x47, 0x5f, 0x57, 0x49, 0x44, 0x45, 0x5f, 0x4d, 0x41, 0x52, 0x4b, 0x45, 0x52,
];

static IOC_STRINGS: [&str; 5] = [
    "http://rdbg.test/check\0",
    "192.0.2.42\0",
    "rdbg.test\0",
    "HKEY_LOCAL_MACHINE\\Software\\RdbgTest\0",
    "C:\\rdbg\\sample\\file.bin\0",
];

#[no_mangle]
pub extern "C" fn rdbg_add(left: i32, right: i32) -> i32 {
    left + right
}

#[no_mangle]
pub extern "C" fn rdbg_checksum(seed: u64) -> u64 {
    let mut value = seed;
    for byte in PATCH_MARKER.iter().chain(ASCII_MARKER.iter()) {
        value = value.rotate_left(5) ^ u64::from(*byte);
    }
    for unit in WIDE_MARKER {
        value = value.rotate_left(3) ^ u64::from(unit);
    }
    for text in IOC_STRINGS {
        for byte in text.bytes() {
            value = value.rotate_left(1) ^ u64::from(byte);
        }
    }
    value
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--sleep") {
        std::thread::sleep(std::time::Duration::from_secs(30));
    }
    if args.iter().any(|a| a == "--spawn-child") {
        if let Ok(exe) = std::env::current_exe() {
            let _ = std::process::Command::new(exe).arg("--sleep").spawn();
        }
        std::thread::sleep(std::time::Duration::from_millis(700));
    }
    let add: extern "C" fn(i32, i32) -> i32 = std::hint::black_box(rdbg_add);
    let checksum_fn: extern "C" fn(u64) -> u64 = std::hint::black_box(rdbg_checksum);
    let checksum = checksum_fn(add(20, 22) as u64);
    println!("RDBG_TESTBIN_OK {checksum:x}");
}
