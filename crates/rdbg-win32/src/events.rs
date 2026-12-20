use std::time::{SystemTime, UNIX_EPOCH};

use rdbg_core::Address;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticKind {
    ProcessCreated,
    ProcessExited,
    ModuleLoaded,
    ModuleUnloaded,
    ThreadCreated,
    ThreadExited,
    SystemBreakpoint,
    Breakpoint,
    Paused,
    Resumed,
    Exception,
    DebugString,
    Step,
    Patch,
}

impl DiagnosticKind {
    pub fn key(self) -> &'static str {
        match self {
            Self::ProcessCreated => "process-created",
            Self::ProcessExited => "process-exited",
            Self::ModuleLoaded => "module-loaded",
            Self::ModuleUnloaded => "module-unloaded",
            Self::ThreadCreated => "thread-created",
            Self::ThreadExited => "thread-exited",
            Self::SystemBreakpoint => "system-breakpoint",
            Self::Breakpoint => "breakpoint",
            Self::Paused => "paused",
            Self::Resumed => "resumed",
            Self::Exception => "exception",
            Self::DebugString => "debug-string",
            Self::Step => "step",
            Self::Patch => "patch",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::ProcessCreated => "process created",
            Self::ProcessExited => "process exited",
            Self::ModuleLoaded => "module loaded",
            Self::ModuleUnloaded => "module unloaded",
            Self::ThreadCreated => "thread created",
            Self::ThreadExited => "thread exited",
            Self::SystemBreakpoint => "system breakpoint",
            Self::Breakpoint => "breakpoint",
            Self::Paused => "paused",
            Self::Resumed => "resumed",
            Self::Exception => "exception",
            Self::DebugString => "debug string",
            Self::Step => "step",
            Self::Patch => "patch",
        }
    }

    pub fn parse(token: &str) -> Option<Self> {
        let normalized = token.trim().to_ascii_lowercase().replace(['_', ' '], "-");
        let kind = match normalized.as_str() {
            "process-created" | "created" | "launch" | "attach" => Self::ProcessCreated,
            "process-exited" | "exited" | "exit" => Self::ProcessExited,
            "module-loaded" | "dll-load" | "dll-loaded" | "load" => Self::ModuleLoaded,
            "module-unloaded" | "dll-unload" | "dll-unloaded" | "unload" => Self::ModuleUnloaded,
            "thread-created" => Self::ThreadCreated,
            "thread-exited" => Self::ThreadExited,
            "system-breakpoint" | "initial-break" | "sysbp" => Self::SystemBreakpoint,
            "breakpoint" | "bp" => Self::Breakpoint,
            "paused" | "pause" => Self::Paused,
            "resumed" | "resume" => Self::Resumed,
            "exception" | "exc" => Self::Exception,
            "debug-string" | "string" => Self::DebugString,
            "step" | "single-step" => Self::Step,
            "patch" => Self::Patch,
            _ => return None,
        };
        Some(kind)
    }

    fn matches_query(self, query: &str) -> bool {
        self.key().contains(query)
            || self.label().contains(query)
            || self.id_prefix().contains(query)
    }

    fn id_prefix(self) -> &'static str {
        match self {
            Self::ProcessCreated => "process-created",
            Self::ProcessExited => "process-exited",
            Self::ModuleLoaded => "module-loaded",
            Self::ModuleUnloaded => "module-unloaded",
            Self::ThreadCreated => "thread-created",
            Self::ThreadExited => "thread-exited",
            Self::SystemBreakpoint => "system-breakpoint",
            Self::Breakpoint => "breakpoint",
            Self::Paused => "paused",
            Self::Resumed => "resumed",
            Self::Exception => "exception",
            Self::DebugString => "debug-string",
            Self::Step => "step",
            Self::Patch => "patch",
        }
    }
}

#[derive(Debug, Clone)]
pub struct DiagnosticEvent {
    pub sequence: u64,
    pub timestamp_ms: u64,
    pub pid: u32,
    pub tid: u32,
    pub kind: DiagnosticKind,
    pub address: Option<Address>,
    pub module: Option<String>,
    pub detail: String,
}

#[derive(Debug)]
pub struct DiagnosticLog {
    events: Vec<DiagnosticEvent>,
    next_sequence: u64,
    cap: usize,
}

impl Default for DiagnosticLog {
    fn default() -> Self {
        Self::new()
    }
}

impl DiagnosticLog {
    pub fn new() -> Self {
        Self {
            events: Vec::new(),
            next_sequence: 1,
            cap: 10000,
        }
    }

    pub fn record(
        &mut self,
        pid: u32,
        tid: u32,
        kind: DiagnosticKind,
        address: Option<Address>,
        module: Option<String>,
        detail: impl Into<String>,
    ) -> u64 {
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1);
        if self.events.len() >= self.cap {
            self.events.remove(0);
        }
        self.events.push(DiagnosticEvent {
            sequence,
            timestamp_ms: now_ms(),
            pid,
            tid,
            kind,
            address,
            module,
            detail: detail.into(),
        });
        sequence
    }

    pub fn events(&self) -> &[DiagnosticEvent] {
        &self.events
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn clear(&mut self) {
        self.events.clear();
        self.next_sequence = 1;
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn filter_events<'a>(
    events: &'a [DiagnosticEvent],
    kind: Option<DiagnosticKind>,
    query: &str,
) -> Vec<&'a DiagnosticEvent> {
    let query = query.trim().to_ascii_lowercase();
    events
        .iter()
        .filter(|ev| kind.map_or(true, |k| ev.kind == k))
        .filter(|ev| {
            query.is_empty()
                || ev.kind.matches_query(&query)
                || ev.detail.to_ascii_lowercase().contains(&query)
                || ev
                    .module
                    .as_deref()
                    .map(|m| m.to_ascii_lowercase().contains(&query))
                    .unwrap_or(false)
                || ev
                    .address
                    .map(|a| format!("{a:x}").contains(&query))
                    .unwrap_or(false)
                || ev.pid.to_string().contains(&query)
                || ev.tid.to_string().contains(&query)
        })
        .collect()
}

pub fn format_event_time(timestamp_ms: u64) -> String {
    let millis = timestamp_ms % 1000;
    let total_seconds = timestamp_ms / 1000;
    let seconds = total_seconds % 60;
    let minutes = (total_seconds / 60) % 60;
    let hours = (total_seconds / 3600) % 24;
    format!("{hours:02}:{minutes:02}:{seconds:02}.{millis:03}")
}

pub fn format_event_line(ev: &DiagnosticEvent) -> String {
    let mut line = format!(
        "#{:<5} {} [{:<17}] pid={} tid={}",
        ev.sequence,
        format_event_time(ev.timestamp_ms),
        ev.kind.key(),
        ev.pid,
        ev.tid
    );
    if let Some(addr) = ev.address {
        line.push_str(&format!(" 0x{addr:016x}"));
    }
    if let Some(module) = &ev.module {
        line.push(' ');
        line.push_str(module);
    }
    if !ev.detail.is_empty() {
        line.push(' ');
        line.push_str(&ev.detail);
    }
    line
}

pub fn format_event_lines(events: &[DiagnosticEvent]) -> Vec<String> {
    events.iter().map(format_event_line).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_assigns_sequence_and_format_contains_fields() {
        let mut log = DiagnosticLog::new();
        log.record(42, 7, DiagnosticKind::ProcessCreated, None, Some("app.exe".into()), "process created");
        let seq = log.record(
            42,
            7,
            DiagnosticKind::ModuleLoaded,
            Some(0x7ff8_0000_0000),
            Some("ntdll.dll".into()),
            "C:\\Windows\\ntdll.dll",
        );
        assert_eq!(seq, 2);
        assert_eq!(log.len(), 2);
        let line = format_event_line(&log.events()[1]);
        assert!(line.contains("module-loaded"));
        assert!(line.contains("pid=42 tid=7"));
        assert!(line.contains("0x00007ff800000000"));
        assert!(line.contains("ntdll.dll"));
    }

    #[test]
    fn filter_matches_kind_and_query() {
        let mut log = DiagnosticLog::new();
        log.record(1, 2, DiagnosticKind::ProcessCreated, None, None, "");
        log.record(1, 2, DiagnosticKind::Breakpoint, Some(0x401000), None, "breakpoint #1");
        let by_kind = filter_events(log.events(), Some(DiagnosticKind::Breakpoint), "");
        assert_eq!(by_kind.len(), 1);
        let by_query = filter_events(log.events(), None, "401000");
        assert_eq!(by_query.len(), 1);
        let empty = filter_events(log.events(), None, "nomatch");
        assert!(empty.is_empty());
    }

    #[test]
    fn parse_accepts_key_and_label_forms() {
        assert_eq!(DiagnosticKind::parse("module-loaded"), Some(DiagnosticKind::ModuleLoaded));
        assert_eq!(DiagnosticKind::parse("Module Loaded"), Some(DiagnosticKind::ModuleLoaded));
        assert_eq!(DiagnosticKind::parse("bp"), Some(DiagnosticKind::Breakpoint));
        assert_eq!(DiagnosticKind::parse("nope"), None);
    }

    #[test]
    fn clear_resets_events_and_sequence() {
        let mut log = DiagnosticLog::new();
        log.record(1, 1, DiagnosticKind::Paused, None, None, "");
        log.clear();
        assert!(log.is_empty());
        assert_eq!(log.record(1, 1, DiagnosticKind::Resumed, None, None, ""), 1);
    }
}
