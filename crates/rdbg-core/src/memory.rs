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

#[cfg(test)]
mod tests {
    use super::MemorySource;
    use crate::{Address, MemoryRegion, RdbgError, Result};

    struct ByteSource {
        base: Address,
        bytes: Vec<u8>,
    }

    impl MemorySource for ByteSource {
        fn read_bytes(&self, address: Address, buf: &mut [u8]) -> Result<usize> {
            if address < self.base {
                return Err(RdbgError::InvalidAddress(address));
            }
            let off = (address - self.base) as usize;
            if off >= self.bytes.len() {
                return Ok(0);
            }
            let n = (self.bytes.len() - off).min(buf.len());
            buf[..n].copy_from_slice(&self.bytes[off..off + n]);
            Ok(n)
        }

        fn regions(&self) -> Result<Vec<MemoryRegion>> {
            Ok(Vec::new())
        }
    }

    fn source() -> ByteSource {
        ByteSource {
            base: 0x1000,
            bytes: vec![1, 2, 3, 4, 5],
        }
    }

    #[test]
    fn read_exact_returns_requested_window() {
        assert_eq!(source().read_exact(0x1001, 3).unwrap(), vec![2, 3, 4]);
    }

    #[test]
    fn read_exact_truncates_at_end_of_data() {
        assert_eq!(source().read_exact(0x1003, 10).unwrap(), vec![4, 5]);
    }

    #[test]
    fn read_exact_returns_empty_when_start_is_past_data() {
        assert_eq!(source().read_exact(0x2000, 4).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn read_exact_zero_length_reads_nothing() {
        assert_eq!(source().read_exact(0x1000, 0).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn read_exact_propagates_read_error() {
        let err = source().read_exact(0x10, 2).unwrap_err();
        assert!(matches!(err, RdbgError::InvalidAddress(0x10)));
    }
}
