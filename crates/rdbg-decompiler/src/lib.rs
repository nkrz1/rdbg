pub mod native;
pub mod pdb;
pub mod symbols;

use rdbg_core::{Address, Arch, MemorySource, Result};

pub fn decompile_pseudocode(
    source: &dyn MemorySource,
    arch: Arch,
    entry: Address,
    name: Option<&str>,
) -> Result<String> {
    native::decompile_with_native(source, arch, entry, name)
}

pub fn decompile_pseudocode_with_symbols(
    source: &dyn MemorySource,
    arch: Arch,
    entry: Address,
    name: Option<&str>,
    symbols: &[(Address, String)],
) -> Result<String> {
    let code = native::decompile_with_native(source, arch, entry, name)?;
    Ok(symbols::apply_symbol_names(&code, symbols))
}
