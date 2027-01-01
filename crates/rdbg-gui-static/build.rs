include!("../../emulator/link_emulator.rs");

fn main() {
    println!("cargo:rerun-if-changed=../../emulator/link_emulator.rs");
    link_x64emu();
}
