use std::collections::BTreeMap;

use rdbg_core::{Address, RegisterState};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryChange {
    pub address: Address,
    pub old: Vec<u8>,
    pub new: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryWrite {
    pub address: Address,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct HistoryEntry {
    pub index: usize,
    pub tid: u32,
    pub address: Address,
    pub instruction: String,
    pub registers: RegisterState,
    pub memory: Vec<MemoryChange>,
}

/// Diff two memory windows with the same base address.
/// Contiguous runs of changed bytes become one `MemoryChange`.
pub fn diff_windows(before: &[u8], after: &[u8], base: Address) -> Vec<MemoryChange> {
    let len = before.len().min(after.len());
    let mut changes: Vec<MemoryChange> = Vec::new();
    let mut i = 0usize;
    while i < len {
        if before[i] == after[i] {
            i += 1;
            continue;
        }
        let start = i;
        while i < len && before[i] != after[i] {
            i += 1;
        }
        changes.push(MemoryChange {
            address: base + start as u64,
            old: before[start..i].to_vec(),
            new: after[start..i].to_vec(),
        });
    }
    changes
}

#[derive(Debug)]
pub struct ReverseHistory {
    pub max_entries: usize,
    entries: Vec<HistoryEntry>,
    cursor: usize,
}

impl Default for ReverseHistory {
    fn default() -> Self {
        Self {
            max_entries: 5000,
            entries: Vec::new(),
            cursor: 0,
        }
    }
}

impl ReverseHistory {
    pub fn with_limit(max_entries: usize) -> Self {
        Self {
            max_entries,
            entries: Vec::new(),
            cursor: 0,
        }
    }

    pub fn entries(&self) -> &[HistoryEntry] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn cursor(&self) -> Option<usize> {
        if self.entries.is_empty() {
            None
        } else {
            Some(self.cursor)
        }
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.cursor = 0;
    }

    pub fn record(
        &mut self,
        tid: u32,
        address: Address,
        instruction: String,
        registers: RegisterState,
        memory: Vec<MemoryChange>,
    ) {
        if self.cursor + 1 < self.entries.len() {
            self.entries.truncate(self.cursor + 1);
        }
        if self.max_entries > 0 && self.entries.len() >= self.max_entries {
            let excess = self.entries.len() - self.max_entries + 1;
            self.entries.drain(0..excess);
            for (i, entry) in self.entries.iter_mut().enumerate() {
                entry.index = i;
            }
        }
        let index = self.entries.len();
        self.entries.push(HistoryEntry {
            index,
            tid,
            address,
            instruction,
            registers,
            memory,
        });
        self.cursor = index;
    }

    pub fn plan_back(&mut self) -> Option<(RegisterState, Vec<MemoryWrite>)> {
        if self.entries.is_empty() || self.cursor == 0 {
            return None;
        }
        let entry = &self.entries[self.cursor];
        let writes = entry
            .memory
            .iter()
            .rev()
            .map(|change| MemoryWrite {
                address: change.address,
                bytes: change.old.clone(),
            })
            .collect();
        let registers = self.entries[self.cursor - 1].registers.clone();
        self.cursor -= 1;
        Some((registers, writes))
    }

    pub fn plan_forward(&mut self) -> Option<(RegisterState, Vec<MemoryWrite>)> {
        if self.entries.is_empty() || self.cursor + 1 >= self.entries.len() {
            return None;
        }
        let next = &self.entries[self.cursor + 1];
        let writes = next
            .memory
            .iter()
            .map(|change| MemoryWrite {
                address: change.address,
                bytes: change.new.clone(),
            })
            .collect();
        let registers = next.registers.clone();
        self.cursor += 1;
        Some((registers, writes))
    }

    pub fn plan_goto(&mut self, index: usize) -> Option<(RegisterState, Vec<MemoryWrite>)> {
        if index >= self.entries.len() {
            return None;
        }
        if index == self.cursor {
            return Some((self.entries[index].registers.clone(), Vec::new()));
        }
        let mut writes = Vec::new();
        if index < self.cursor {
            for i in (index + 1..=self.cursor).rev() {
                for change in self.entries[i].memory.iter().rev() {
                    writes.push(MemoryWrite {
                        address: change.address,
                        bytes: change.old.clone(),
                    });
                }
            }
        } else {
            for i in self.cursor + 1..=index {
                for change in &self.entries[i].memory {
                    writes.push(MemoryWrite {
                        address: change.address,
                        bytes: change.new.clone(),
                    });
                }
            }
        }
        let registers = self.entries[index].registers.clone();
        self.cursor = index;
        Some((registers, writes))
    }
}

#[derive(Debug, Clone)]
pub struct TraceEntry {
    pub index: usize,
    pub tid: u32,
    pub address: Address,
    pub instruction: String,
    pub registers: RegisterState,
}

#[derive(Debug, Default)]
pub struct TraceRecorder {
    pub enabled: bool,
    pub max_entries: usize,
    entries: Vec<TraceEntry>,
}

impl TraceRecorder {
    pub fn record(&mut self, tid: u32, address: Address, instruction: String, registers: RegisterState) {
        if !self.enabled {
            return;
        }
        if self.max_entries > 0 && self.entries.len() >= self.max_entries {
            return;
        }
        let index = self.entries.len();
        self.entries.push(TraceEntry {
            index,
            tid,
            address,
            instruction,
            registers,
        });
    }

    pub fn entries(&self) -> &[TraceEntry] {
        &self.entries
    }

    pub fn pop_last(&mut self) -> Option<TraceEntry> {
        self.entries.pop()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

#[derive(Debug, Default)]
pub struct CoverageTracker {
    pub recording: bool,
    hits: BTreeMap<Address, u64>,
}

impl CoverageTracker {
    pub fn record_hit(&mut self, address: Address) {
        if !self.recording {
            return;
        }
        *self.hits.entry(address).or_insert(0) += 1;
    }

    pub fn hits(&self) -> &BTreeMap<Address, u64> {
        &self.hits
    }

    pub fn clear(&mut self) {
        self.hits.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn regs(rip: u64) -> RegisterState {
        RegisterState {
            rip,
            ..Default::default()
        }
    }

    #[test]
    fn diff_windows_groups_changed_runs() {
        let before = [0u8; 8];
        let after = [0, 1, 2, 0, 0, 0, 9, 0];
        let changes = diff_windows(&before, &after, 0x1000);
        assert_eq!(changes.len(), 2);
        assert_eq!(changes[0].address, 0x1001);
        assert_eq!(changes[0].old, vec![0, 0]);
        assert_eq!(changes[0].new, vec![1, 2]);
        assert_eq!(changes[1].address, 0x1006);
        assert_eq!(changes[1].old, vec![0]);
        assert_eq!(changes[1].new, vec![9]);
    }

    #[test]
    fn reverse_history_steps_back_and_forward_with_memory() {
        let mut history = ReverseHistory::default();
        history.record(1, 0x1000, "mov".into(), regs(0x1000), vec![]);
        history.record(
            1,
            0x1005,
            "push".into(),
            regs(0x1005),
            vec![MemoryChange {
                address: 0x2000,
                old: vec![0xaa],
                new: vec![0xbb],
            }],
        );
        assert_eq!(history.cursor(), Some(1));
        let (regs_b, writes_b) = history.plan_back().unwrap();
        assert_eq!(regs_b.rip, 0x1000);
        assert_eq!(writes_b, vec![MemoryWrite { address: 0x2000, bytes: vec![0xaa] }]);
        assert_eq!(history.cursor(), Some(0));
        assert!(history.plan_back().is_none());
        let (regs_f, writes_f) = history.plan_forward().unwrap();
        assert_eq!(regs_f.rip, 0x1005);
        assert_eq!(writes_f, vec![MemoryWrite { address: 0x2000, bytes: vec![0xbb] }]);
        assert_eq!(history.cursor(), Some(1));
        assert!(history.plan_forward().is_none());
    }

    #[test]
    fn reverse_history_truncates_future_on_new_record() {
        let mut history = ReverseHistory::default();
        history.record(1, 0x1000, "a".into(), regs(0x1000), vec![]);
        history.record(1, 0x1001, "b".into(), regs(0x1001), vec![]);
        history.record(1, 0x1002, "c".into(), regs(0x1002), vec![]);
        history.plan_back().unwrap();
        history.plan_back().unwrap();
        history.record(1, 0x2000, "d".into(), regs(0x2000), vec![]);
        assert_eq!(history.len(), 2);
        assert_eq!(history.entries()[1].address, 0x2000);
        assert_eq!(history.cursor(), Some(1));
    }

    #[test]
    fn reverse_history_respects_limit_and_reindexes() {
        let mut history = ReverseHistory::with_limit(2);
        history.record(1, 0x1, "a".into(), regs(0x1), vec![]);
        history.record(1, 0x2, "b".into(), regs(0x2), vec![]);
        history.record(1, 0x3, "c".into(), regs(0x3), vec![]);
        assert_eq!(history.len(), 2);
        assert_eq!(history.entries()[0].address, 0x2);
        assert_eq!(history.entries()[0].index, 0);
        assert_eq!(history.entries()[1].address, 0x3);
        assert_eq!(history.cursor(), Some(1));
    }

    #[test]
    fn reverse_history_goto_replays_memory_across_entries() {
        let mut history = ReverseHistory::default();
        history.record(1, 0x10, "a".into(), regs(0x10), vec![]);
        history.record(
            1,
            0x20,
            "b".into(),
            regs(0x20),
            vec![MemoryChange { address: 0x300, old: vec![1], new: vec![2] }],
        );
        history.record(
            1,
            0x30,
            "c".into(),
            regs(0x30),
            vec![MemoryChange { address: 0x300, old: vec![2], new: vec![3] }],
        );
        let (r, writes) = history.plan_goto(0).unwrap();
        assert_eq!(r.rip, 0x10);
        assert_eq!(
            writes,
            vec![
                MemoryWrite { address: 0x300, bytes: vec![2] },
                MemoryWrite { address: 0x300, bytes: vec![1] },
            ]
        );
        let (r, writes) = history.plan_goto(2).unwrap();
        assert_eq!(r.rip, 0x30);
        assert_eq!(
            writes,
            vec![
                MemoryWrite { address: 0x300, bytes: vec![2] },
                MemoryWrite { address: 0x300, bytes: vec![3] },
            ]
        );
        assert!(history.plan_goto(3).is_none());
    }

    #[test]
    fn trace_recorder_ignores_entries_while_disabled() {
        let mut recorder = TraceRecorder::default();
        recorder.record(1, 0x1000, "nop".into(), regs(0x1000));
        assert!(recorder.entries().is_empty());
    }

    #[test]
    fn trace_recorder_records_indexed_entries_when_enabled() {
        let mut recorder = TraceRecorder {
            enabled: true,
            ..Default::default()
        };
        recorder.record(7, 0x1000, "mov eax, 1".into(), regs(0x1000));
        recorder.record(7, 0x1005, "ret".into(), regs(0x1005));
        let entries = recorder.entries();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].index, 0);
        assert_eq!(entries[0].tid, 7);
        assert_eq!(entries[0].address, 0x1000);
        assert_eq!(entries[0].instruction, "mov eax, 1");
        assert_eq!(entries[0].registers.rip, 0x1000);
        assert_eq!(entries[1].index, 1);
        assert_eq!(entries[1].address, 0x1005);
        assert_eq!(entries[1].instruction, "ret");
    }

    #[test]
    fn trace_recorder_stops_at_max_entries() {
        let mut recorder = TraceRecorder {
            enabled: true,
            max_entries: 2,
            ..Default::default()
        };
        recorder.record(1, 0x1, "a".into(), regs(0x1));
        recorder.record(1, 0x2, "b".into(), regs(0x2));
        recorder.record(1, 0x3, "c".into(), regs(0x3));
        assert_eq!(recorder.entries().len(), 2);
        assert_eq!(recorder.entries()[1].address, 0x2);
    }

    #[test]
    fn trace_recorder_zero_max_entries_means_unlimited() {
        let mut recorder = TraceRecorder {
            enabled: true,
            max_entries: 0,
            ..Default::default()
        };
        for i in 0..5 {
            recorder.record(1, i, "nop".into(), regs(i));
        }
        assert_eq!(recorder.entries().len(), 5);
    }

    #[test]
    fn trace_recorder_pop_last_returns_latest_entry() {
        let mut recorder = TraceRecorder {
            enabled: true,
            ..Default::default()
        };
        recorder.record(1, 0x10, "first".into(), regs(0x10));
        recorder.record(2, 0x20, "second".into(), regs(0x20));
        let popped = recorder.pop_last().unwrap();
        assert_eq!(popped.address, 0x20);
        assert_eq!(popped.index, 1);
        assert_eq!(recorder.entries().len(), 1);
        assert!(recorder.pop_last().is_some());
        assert!(recorder.pop_last().is_none());
    }

    #[test]
    fn trace_recorder_clear_removes_entries_but_keeps_enabled() {
        let mut recorder = TraceRecorder {
            enabled: true,
            ..Default::default()
        };
        recorder.record(1, 0x10, "nop".into(), regs(0x10));
        recorder.clear();
        assert!(recorder.entries().is_empty());
        assert!(recorder.enabled);
        recorder.record(1, 0x20, "nop".into(), regs(0x20));
        assert_eq!(recorder.entries()[0].index, 0);
    }

    #[test]
    fn coverage_tracker_ignores_hits_while_not_recording() {
        let mut tracker = CoverageTracker::default();
        tracker.record_hit(0x1000);
        assert!(tracker.hits().is_empty());
    }

    #[test]
    fn coverage_tracker_counts_hits_per_address() {
        let mut tracker = CoverageTracker {
            recording: true,
            ..Default::default()
        };
        tracker.record_hit(0x1000);
        tracker.record_hit(0x1000);
        tracker.record_hit(0x2000);
        assert_eq!(tracker.hits().get(&0x1000), Some(&2));
        assert_eq!(tracker.hits().get(&0x2000), Some(&1));
        assert_eq!(tracker.hits().len(), 2);
    }

    #[test]
    fn coverage_tracker_clear_removes_hits_but_keeps_recording() {
        let mut tracker = CoverageTracker {
            recording: true,
            ..Default::default()
        };
        tracker.record_hit(0x1000);
        tracker.clear();
        assert!(tracker.hits().is_empty());
        assert!(tracker.recording);
        tracker.record_hit(0x3000);
        assert_eq!(tracker.hits().get(&0x3000), Some(&1));
    }

    #[test]
    fn coverage_tracker_hits_are_ordered_by_address() {
        let mut tracker = CoverageTracker {
            recording: true,
            ..Default::default()
        };
        tracker.record_hit(0x3000);
        tracker.record_hit(0x1000);
        let keys: Vec<Address> = tracker.hits().keys().copied().collect();
        assert_eq!(keys, vec![0x1000, 0x3000]);
    }
}
