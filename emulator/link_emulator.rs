use std::path::PathBuf;

fn find_emulator_dir() -> Option<PathBuf> {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").ok()?);
    let repo = manifest.parent()?.parent()?;
    let candidates = [
        std::env::var("RDBG_EMULATOR_DIR").ok().map(PathBuf::from),
        Some(repo.join("emulator")),
        Some(PathBuf::from("emulator")),
        Some(PathBuf::from("../cpu-emulator/bin")),
        Some(PathBuf::from("../../cpu-emulator/bin")),
    ];
    candidates
        .into_iter()
        .flatten()
        .find(|dir| dir.join("x64emu-lib.lib").is_file())
}

pub fn link_x64emu() {
    println!("cargo:rerun-if-env-changed=RDBG_EMULATOR_DIR");
    let Some(dir) = find_emulator_dir() else {
        panic!(
            "x64emu-lib.lib not found; set RDBG_EMULATOR_DIR or place it in <repo>/emulator/"
        );
    };
    println!("cargo:rerun-if-changed={}", dir.join("x64emu-lib.lib").display());
    println!("cargo:rustc-link-search=native={}", dir.display());
    println!("cargo:rustc-link-lib=static=x64emu-lib");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-lib=dylib=msvcprt");
    }
}
