use std::collections::BTreeMap;

use rdbg_core::{Address, RegisterState};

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
