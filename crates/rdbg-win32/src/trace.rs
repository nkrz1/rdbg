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
