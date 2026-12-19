use rdbg_core::{Address, MemoryRegion, MemorySource, Result};
use windows_sys::Win32::Foundation::HANDLE;

use crate::ffi;

pub struct ProcessMemory {
    process: HANDLE,
}

impl ProcessMemory {
    pub fn new(process: HANDLE) -> Self {
        Self { process }
    }

    pub fn write_bytes(&self, address: Address, data: &[u8]) -> Result<usize> {
        ffi::write_memory_forced(self.process, address, data)
    }
}

impl MemorySource for ProcessMemory {
    fn read_bytes(&self, address: Address, buf: &mut [u8]) -> Result<usize> {
        ffi::read_memory(self.process, address, buf)
    }

    fn regions(&self) -> Result<Vec<MemoryRegion>> {
        ffi::query_regions(self.process)
    }
}
