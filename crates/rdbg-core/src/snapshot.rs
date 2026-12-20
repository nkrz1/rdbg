use crate::{Address, MemorySource, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemorySnapshot {
    pub name: String,
    pub base: Address,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryByteDiff {
    pub address: Address,
    pub before: u8,
    pub after: u8,
}

impl MemorySnapshot {
    pub fn capture(
        source: &dyn MemorySource,
        name: impl Into<String>,
        base: Address,
        size: usize,
    ) -> Result<Self> {
        let bytes = source.read_exact(base, size)?;
        Ok(Self {
            name: name.into(),
            base,
            bytes,
        })
    }

    pub fn end(&self) -> Address {
        self.base.saturating_add(self.bytes.len() as u64)
    }

    pub fn diff_bytes(&self, current: &[u8]) -> Vec<MemoryByteDiff> {
        let len = self.bytes.len().min(current.len());
        self.bytes[..len]
            .iter()
            .zip(current[..len].iter())
            .enumerate()
            .filter(|(_, (before, after))| before != after)
            .map(|(offset, (before, after))| MemoryByteDiff {
                address: self.base.saturating_add(offset as u64),
                before: *before,
                after: *after,
            })
            .collect()
    }

    pub fn diff(&self, source: &dyn MemorySource) -> Result<Vec<MemoryByteDiff>> {
        let current = source.read_exact(self.base, self.bytes.len())?;
        Ok(self.diff_bytes(&current))
    }
}

pub fn format_snapshot_summary(snapshot: &MemorySnapshot) -> String {
    format!(
        "{}  base=0x{:x} size={} bytes",
        snapshot.name,
        snapshot.base,
        snapshot.bytes.len()
    )
}

pub fn format_snapshot_diff(snapshot: &MemorySnapshot, diffs: &[MemoryByteDiff]) -> Vec<String> {
    let mut lines = vec![format!(
        "snapshot {} base=0x{:x} size={} changed={}",
        snapshot.name,
        snapshot.base,
        snapshot.bytes.len(),
        diffs.len()
    )];
    if diffs.is_empty() {
        lines.push(String::from("no changes"));
        return lines;
    }
    for diff in diffs {
        lines.push(format!(
            "0x{:x}: 0x{:02x} -> 0x{:02x}",
            diff.address, diff.before, diff.after
        ));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_diff_reports_changed_bytes() {
        let snapshot = MemorySnapshot {
            name: String::from("s1"),
            base: 0x1000,
            bytes: vec![0x11, 0x22, 0x33, 0x44],
        };
        let diffs = snapshot.diff_bytes(&[0x11, 0x99, 0x33, 0x00]);
        assert_eq!(
            diffs,
            vec![
                MemoryByteDiff {
                    address: 0x1001,
                    before: 0x22,
                    after: 0x99
                },
                MemoryByteDiff {
                    address: 0x1003,
                    before: 0x44,
                    after: 0x00
                }
            ]
        );
        let lines = format_snapshot_diff(&snapshot, &diffs);
        assert!(lines[0].contains("changed=2"));
        assert_eq!(lines[1], "0x1001: 0x22 -> 0x99");
    }

    #[test]
    fn snapshot_diff_handles_equal_memory() {
        let snapshot = MemorySnapshot {
            name: String::from("s2"),
            base: 0x2000,
            bytes: vec![0xAA; 4],
        };
        let diffs = snapshot.diff_bytes(&[0xAA; 4]);
        assert!(diffs.is_empty());
        let lines = format_snapshot_diff(&snapshot, &diffs);
        assert_eq!(lines[1], "no changes");
    }
}
