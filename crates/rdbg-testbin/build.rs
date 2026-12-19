fn main() {
    for symbol in ["rdbg_add", "rdbg_checksum"] {
        println!("cargo:rustc-link-arg-bins=/EXPORT:{symbol}");
    }
}
