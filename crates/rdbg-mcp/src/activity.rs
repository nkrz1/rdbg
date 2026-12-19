use std::sync::{Arc, Mutex};
use std::time::Instant;

use serde_json::Value;

const MAX_ENTRIES: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivityStatus {
    Running,
    Done,
    Error,
}

#[derive(Debug, Clone)]
pub struct AiActivity {
    pub sequence: u64,
    pub tool: String,
    pub args_text: String,
    pub status: ActivityStatus,
    pub summary: String,
    pub started_at: Instant,
    pub finished_at: Option<Instant>,
}

#[derive(Debug, Default)]
struct FeedInner {
    next_sequence: u64,
    entries: Vec<AiActivity>,
}

#[derive(Debug, Clone, Default)]
pub struct ActivityFeed {
    inner: Arc<Mutex<FeedInner>>,
}

impl ActivityFeed {
    pub fn begin(&self, tool: &str, args: &Value) -> u64 {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        inner.next_sequence += 1;
        let sequence = inner.next_sequence;
        inner.entries.push(AiActivity {
            sequence,
            tool: tool.to_string(),
            args_text: format_args(args),
            status: ActivityStatus::Running,
            summary: String::new(),
            started_at: Instant::now(),
            finished_at: None,
        });
        if inner.entries.len() > MAX_ENTRIES {
            let excess = inner.entries.len() - MAX_ENTRIES;
            inner.entries.drain(0..excess);
        }
        sequence
    }

    pub fn finish(&self, sequence: u64, is_error: bool, summary: String) {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = inner.entries.iter_mut().find(|e| e.sequence == sequence) {
            entry.status = if is_error {
                ActivityStatus::Error
            } else {
                ActivityStatus::Done
            };
            entry.summary = summary;
            entry.finished_at = Some(Instant::now());
        }
    }

    pub fn entries(&self) -> Vec<AiActivity> {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entries
            .clone()
    }

    pub fn last_sequence(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .next_sequence
    }

    pub fn remove_after(&self, sequence: u64) {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        inner.entries.retain(|entry| entry.sequence <= sequence);
    }

    pub fn is_running(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entries
            .iter()
            .any(|e| e.status == ActivityStatus::Running)
    }
}

pub fn summarize_text(text: &str, max_chars: usize) -> String {
    let joined = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" | ");
    let truncated: String = joined.chars().take(max_chars).collect();
    if joined.chars().count() > max_chars {
        format!("{truncated}...")
    } else {
        truncated
    }
}

fn format_args(args: &Value) -> String {
    match args {
        Value::Object(map) => map
            .iter()
            .map(|(k, v)| format!("{k}={}", format_value(v)))
            .collect::<Vec<_>>()
            .join(", "),
        Value::Null => String::new(),
        other => format_value(other),
    }
}

fn format_value(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}
