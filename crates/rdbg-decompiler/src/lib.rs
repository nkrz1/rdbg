pub mod native;
pub mod pdb;

use rdbg_core::{Address, Arch, MemorySource, Result};

pub fn decompile_pseudocode(
    source: &dyn MemorySource,
    arch: Arch,
    entry: Address,
    name: Option<&str>,
) -> Result<String> {
    native::decompile_with_native(source, arch, entry, name)
}
