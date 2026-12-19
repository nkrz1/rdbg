use crate::{Address, MemoryRegion, Result};

pub trait MemorySource {
    fn read_bytes(&self, address: Address, buf: &mut [u8]) -> Result<usize>;

    fn read_exact(&self, address: Address, len: usize) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; len];
        let read = self.read_bytes(address, &mut buf)?;
        buf.truncate(read);
        Ok(buf)
    }

    fn regions(&self) -> Result<Vec<MemoryRegion>>;
}
