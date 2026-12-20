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
    pub started_ms: u64,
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
            started_ms: now_epoch_ms(),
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

pub fn now_epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn begin_starts_running_entry_with_formatted_args() {
        let feed = ActivityFeed::default();
        let seq = feed.begin("pe_info", &json!({"path":"a.exe","limit":5}));
        assert_eq!(seq, 1);
        assert!(feed.is_running());
        let entries = feed.entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].tool, "pe_info");
        assert_eq!(entries[0].status, ActivityStatus::Running);
        assert!(entries[0].finished_at.is_none());
        assert!(entries[0].args_text.contains("path=a.exe"));
        assert!(entries[0].args_text.contains("limit=5"));
    }

    #[test]
    fn begin_handles_null_and_scalar_args() {
        let feed = ActivityFeed::default();
        feed.begin("a", &Value::Null);
        feed.begin("b", &json!("plain"));
        feed.begin("c", &json!([1, 2]));
        let entries = feed.entries();
        assert_eq!(entries[0].args_text, "");
        assert_eq!(entries[1].args_text, "plain");
        assert_eq!(entries[2].args_text, "[1,2]");
    }

    #[test]
    fn finish_marks_done_with_summary() {
        let feed = ActivityFeed::default();
        let seq = feed.begin("disassemble", &json!({}));
        feed.finish(seq, false, "ok".into());
        let entries = feed.entries();
        assert_eq!(entries[0].status, ActivityStatus::Done);
        assert_eq!(entries[0].summary, "ok");
        assert!(entries[0].finished_at.is_some());
        assert!(!feed.is_running());
    }

    #[test]
    fn finish_marks_error() {
        let feed = ActivityFeed::default();
        let seq = feed.begin("cfg", &json!({}));
        feed.finish(seq, true, "failed".into());
        let entries = feed.entries();
        assert_eq!(entries[0].status, ActivityStatus::Error);
        assert_eq!(entries[0].summary, "failed");
        assert!(!feed.is_running());
    }

    #[test]
    fn finish_unknown_sequence_changes_nothing() {
        let feed = ActivityFeed::default();
        feed.begin("x", &json!({}));
        feed.finish(999, false, "nope".into());
        let entries = feed.entries();
        assert_eq!(entries[0].status, ActivityStatus::Running);
        assert!(entries[0].summary.is_empty());
    }

    #[test]
    fn sequence_increments_and_last_sequence_tracks_it() {
        let feed = ActivityFeed::default();
        assert_eq!(feed.last_sequence(), 0);
        assert_eq!(feed.begin("a", &json!({})), 1);
        assert_eq!(feed.begin("b", &json!({})), 2);
        assert_eq!(feed.last_sequence(), 2);
    }

    #[test]
    fn remove_after_keeps_older_entries() {
        let feed = ActivityFeed::default();
        let s1 = feed.begin("a", &json!({}));
        feed.begin("b", &json!({}));
        feed.begin("c", &json!({}));
        feed.remove_after(s1);
        let entries = feed.entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].sequence, s1);
        assert_eq!(feed.last_sequence(), 3);
    }

    #[test]
    fn feed_caps_entries_at_max_limit() {
        let feed = ActivityFeed::default();
        for i in 0..(MAX_ENTRIES + 5) {
            feed.begin("tool", &json!({"i": i}));
        }
        let entries = feed.entries();
        assert_eq!(entries.len(), MAX_ENTRIES);
        assert_eq!(entries[0].sequence, 6);
        assert_eq!(entries[MAX_ENTRIES - 1].sequence, MAX_ENTRIES as u64 + 5);
    }

    #[test]
    fn summarize_joins_non_empty_trimmed_lines() {
        let summary = summarize_text("  line1 \n\n  line2\n", 100);
        assert_eq!(summary, "line1 | line2");
    }

    #[test]
    fn summarize_truncates_and_appends_ellipsis() {
        let summary = summarize_text("abcdef", 3);
        assert_eq!(summary, "abc...");
    }

    #[test]
    fn summarize_exact_limit_has_no_ellipsis() {
        let summary = summarize_text("abc", 3);
        assert_eq!(summary, "abc");
    }

    #[test]
    fn summarize_empty_input_returns_empty() {
        assert_eq!(summarize_text("\n  \n", 10), "");
    }
}
