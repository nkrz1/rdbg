use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rdbg_core::{Result as RdbgResult, StopReason};
use rdbg_mcp::McpEngineState;
use rdbg_win32::{build_sslkeylogfile_env, DebugSession};

use crate::panels::GuiState;

pub(crate) type ControlAction =
    Box<dyn FnOnce(&mut DebugSession) -> RdbgResult<StopReason> + Send + 'static>;
pub(crate) type SessionAction = Box<dyn FnOnce(&mut DebugSession) -> RdbgResult<()> + Send + 'static>;
pub(crate) type ConsoleAction =
    Box<dyn FnOnce(&mut Option<DebugSession>) -> ConsoleOutcome + Send + 'static>;
pub(crate) type McpFollowUp = Box<dyn FnOnce(&mut GuiState, bool, &str) + Send + 'static>;

/// Result of one debugger console command executed on the engine worker.
pub(crate) struct ConsoleOutcome {
    pub lines: Vec<String>,
    pub process_exited: bool,
    pub invalidate_cache: bool,
}

enum EngineJob {
    Launch { path: String, tls_keylog: bool },
    Control { label: String, action: ControlAction },
    Session { label: String, action: SessionAction },
    Console { label: String, action: ConsoleAction },
    Mcp { tool: String, args: serde_json::Value, on_done: McpFollowUp },
    Continue,
    BreakNow,
    Stop,
    Detach,
}

impl EngineJob {
    fn label(&self) -> String {
        match self {
            Self::Launch { .. } => String::from("Launch"),
            Self::Control { label, .. } | Self::Session { label, .. } | Self::Console { label, .. } => {
                label.clone()
            }
            Self::Mcp { tool, .. } => format!("MCP {tool}"),
            Self::Continue => String::from("Continue"),
            Self::BreakNow => String::from("Break now"),
            Self::Stop => String::from("Stop"),
            Self::Detach => String::from("Detach"),
        }
    }

    /// Whether this job holds the shared engine lock for its whole duration.
    /// Launch creates the session without the lock and Continue releases it
    /// between poll slices, so only the other jobs can block UI state reads.
    fn holds_state_lock(&self) -> bool {
        !matches!(self, Self::Launch { .. } | Self::Continue)
    }
}

pub(crate) enum EngineEvent {
    ControlDone {
        label: String,
        result: RdbgResult<StopReason>,
        elapsed_ms: f64,
    },
    SessionDone {
        label: String,
        result: RdbgResult<()>,
        elapsed_ms: f64,
    },
    ConsoleDone {
        outcome: ConsoleOutcome,
    },
    McpDone {
        is_err: bool,
        text: String,
        on_done: McpFollowUp,
    },
    LaunchDone {
        result: std::result::Result<(u32, u64), String>,
        elapsed_ms: f64,
    },
    Continued {
        result: RdbgResult<StopReason>,
        elapsed_ms: f64,
    },
    Stopped {
        elapsed_ms: f64,
    },
    Detached {
        elapsed_ms: f64,
    },
    Log(String),
}

const INTERRUPT_NONE: u8 = 0;
const INTERRUPT_PAUSE: u8 = 1;
const INTERRUPT_STOP: u8 = 2;

/// Handle to the dedicated debug-engine worker thread.
///
/// All debugger operations run on that thread so the egui update loop stays
/// responsive. Jobs submitted from a UI frame are queued and sent by `flush()`
/// at the end of that frame, so the worker never grabs the shared lock while
/// the UI is still reading it. Blocking "continue" polls without holding the
/// shared lock across waits.
pub(crate) struct EngineHandle {
    jobs: Sender<EngineJob>,
    pending: Mutex<Vec<EngineJob>>,
    events: Receiver<EngineEvent>,
    interrupt: Arc<AtomicU8>,
    busy: Arc<AtomicBool>,
    busy_label: Arc<Mutex<Option<String>>>,
    holds_lock: Arc<AtomicUsize>,
}

impl EngineHandle {
    pub(crate) fn spawn(shared: Arc<Mutex<McpEngineState>>) -> Self {
        let (job_tx, job_rx) = mpsc::channel::<EngineJob>();
        let (event_tx, event_rx) = mpsc::channel::<EngineEvent>();
        let interrupt = Arc::new(AtomicU8::new(INTERRUPT_NONE));
        let busy = Arc::new(AtomicBool::new(false));
        let busy_label = Arc::new(Mutex::new(None::<String>));
        let holds_lock = Arc::new(AtomicUsize::new(0));
        let thread_interrupt = Arc::clone(&interrupt);
        let thread_busy = Arc::clone(&busy);
        let thread_label = Arc::clone(&busy_label);
        let thread_holds_lock = Arc::clone(&holds_lock);
        let _ = std::thread::Builder::new()
            .name(String::from("rdbg-engine"))
            .spawn(move || {
                worker_loop(
                    job_rx,
                    event_tx,
                    shared,
                    thread_interrupt,
                    thread_busy,
                    thread_label,
                    thread_holds_lock,
                );
            });
        Self {
            jobs: job_tx,
            pending: Mutex::new(Vec::new()),
            events: event_rx,
            interrupt,
            busy,
            busy_label,
            holds_lock,
        }
    }

    pub(crate) fn is_busy(&self) -> bool {
        self.busy.load(Ordering::SeqCst)
    }

    /// True while the worker runs a job that holds the shared engine lock.
    pub(crate) fn holds_state_lock(&self) -> bool {
        self.holds_lock.load(Ordering::SeqCst) > 0
    }

    pub(crate) fn busy_label(&self) -> Option<String> {
        self.busy_label
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub(crate) fn drain(&self) -> Vec<EngineEvent> {
        self.events.try_iter().collect()
    }

    fn submit(&self, job: EngineJob, allow_while_busy: bool) -> bool {
        let mut pending = self.pending.lock().unwrap_or_else(|p| p.into_inner());
        if !allow_while_busy && (self.is_busy() || !pending.is_empty()) {
            return false;
        }
        if job.holds_state_lock() {
            self.holds_lock.fetch_add(1, Ordering::SeqCst);
        }
        pending.push(job);
        true
    }

    /// Sends all jobs queued during the current UI frame to the worker thread.
    pub(crate) fn flush(&self) {
        let jobs: Vec<EngineJob> = {
            let mut pending = self.pending.lock().unwrap_or_else(|p| p.into_inner());
            std::mem::take(&mut *pending)
        };
        for job in jobs {
            if self.jobs.send(job).is_err() {
                break;
            }
        }
    }

    pub(crate) fn submit_launch(&self, path: String, tls_keylog: bool) -> bool {
        self.submit(EngineJob::Launch { path, tls_keylog }, false)
    }

    pub(crate) fn submit_control(&self, label: &str, action: ControlAction) -> bool {
        self.submit(
            EngineJob::Control {
                label: label.to_string(),
                action,
            },
            false,
        )
    }

    pub(crate) fn submit_session(&self, label: &str, action: SessionAction) -> bool {
        self.submit(
            EngineJob::Session {
                label: label.to_string(),
                action,
            },
            false,
        )
    }

    pub(crate) fn submit_console(&self, label: &str, action: ConsoleAction) -> bool {
        self.submit(
            EngineJob::Console {
                label: label.to_string(),
                action,
            },
            false,
        )
    }

    pub(crate) fn submit_mcp(
        &self,
        tool: &str,
        args: serde_json::Value,
        on_done: McpFollowUp,
    ) -> bool {
        self.submit(
            EngineJob::Mcp {
                tool: tool.to_string(),
                args,
                on_done,
            },
            false,
        )
    }

    pub(crate) fn submit_continue(&self) -> bool {
        self.submit(EngineJob::Continue, false)
    }

    pub(crate) fn submit_break_now(&self) -> bool {
        if self.is_busy() && self.submit_continue_interrupt(INTERRUPT_PAUSE) {
            return true;
        }
        self.submit(EngineJob::BreakNow, false)
    }

    pub(crate) fn submit_stop(&self) -> bool {
        if self.is_busy() {
            self.interrupt.store(INTERRUPT_STOP, Ordering::SeqCst);
        }
        self.submit(EngineJob::Stop, true)
    }

    pub(crate) fn submit_detach(&self) -> bool {
        if self.is_busy() {
            self.interrupt.store(INTERRUPT_STOP, Ordering::SeqCst);
        }
        self.submit(EngineJob::Detach, true)
    }

    fn submit_continue_interrupt(&self, flag: u8) -> bool {
        self.interrupt.store(flag, Ordering::SeqCst);
        true
    }
}

fn lock_shared(shared: &Arc<Mutex<McpEngineState>>) -> std::sync::MutexGuard<'_, McpEngineState> {
    shared.lock().unwrap_or_else(|p| p.into_inner())
}

fn worker_loop(
    jobs: Receiver<EngineJob>,
    events: Sender<EngineEvent>,
    shared: Arc<Mutex<McpEngineState>>,
    interrupt: Arc<AtomicU8>,
    busy: Arc<AtomicBool>,
    busy_label: Arc<Mutex<Option<String>>>,
    holds_lock: Arc<AtomicUsize>,
) {
    while let Ok(job) = jobs.recv() {
        let label = job.label();
        let holds = job.holds_state_lock();
        *busy_label.lock().unwrap_or_else(|p| p.into_inner()) = Some(label.clone());
        busy.store(true, Ordering::SeqCst);
        let started = Instant::now();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            execute_job(job, &shared, &interrupt, started)
        }));
        let produced = match outcome {
            Ok(events) => events,
            Err(payload) => {
                let detail = payload
                    .downcast_ref::<&str>()
                    .map(|s| s.to_string())
                    .or_else(|| payload.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| String::from("unknown panic"));
                vec![EngineEvent::Log(format!(
                    "engine: '{label}' failed with a panic: {detail}; debugger kept alive"
                ))]
            }
        };
        interrupt.store(INTERRUPT_NONE, Ordering::SeqCst);
        if holds {
            holds_lock.fetch_sub(1, Ordering::SeqCst);
        }
        busy.store(false, Ordering::SeqCst);
        *busy_label.lock().unwrap_or_else(|p| p.into_inner()) = None;
        for event in produced {
            if events.send(event).is_err() {
                return;
            }
        }
    }
}

fn execute_job(
    job: EngineJob,
    shared: &Arc<Mutex<McpEngineState>>,
    interrupt: &Arc<AtomicU8>,
    started: Instant,
) -> Vec<EngineEvent> {
    let elapsed_ms = || started.elapsed().as_secs_f64() * 1000.0;
    match job {
        EngineJob::Launch { path, tls_keylog } => {
            let env = tls_keylog
                .then(|| build_sslkeylogfile_env(std::path::Path::new("sslkeylog_session.log")));
            // Launch runs without holding the shared lock so the UI can keep painting.
            let launched = DebugSession::launch(&path, "", env.as_deref()).and_then(|sess| {
                let rip = sess.registers().map(|r| r.rip).unwrap_or(0);
                let pid = sess.pid;
                let mut guard = lock_shared(shared);
                guard.session = Some(sess);
                guard.sync_bookmarks();
                Ok((pid, rip))
            });
            vec![EngineEvent::LaunchDone {
                result: launched.map_err(|e| e.to_string()),
                elapsed_ms: elapsed_ms(),
            }]
        }
        EngineJob::Control { label, action } => {
            let result = {
                let mut guard = lock_shared(shared);
                match guard.session.as_mut() {
                    Some(sess) => action(sess),
                    None => Err(rdbg_core::RdbgError::Unsupported(
                        "no active debug session".into(),
                    )),
                }
            };
            vec![EngineEvent::ControlDone {
                label,
                result,
                elapsed_ms: elapsed_ms(),
            }]
        }
        EngineJob::Session { label, action } => {
            let result = {
                let mut guard = lock_shared(shared);
                match guard.session.as_mut() {
                    Some(sess) => action(sess),
                    None => Err(rdbg_core::RdbgError::Unsupported(
                        "no active debug session".into(),
                    )),
                }
            };
            vec![EngineEvent::SessionDone {
                label,
                result,
                elapsed_ms: elapsed_ms(),
            }]
        }
        EngineJob::Console { action, .. } => {
            let outcome = {
                let mut guard = lock_shared(shared);
                action(&mut guard.session)
            };
            vec![EngineEvent::ConsoleDone { outcome }]
        }
        EngineJob::Mcp {
            tool,
            args,
            on_done,
        } => {
            let result = {
                let mut guard = lock_shared(shared);
                let before = guard.activity.last_sequence();
                let result = rdbg_mcp::call_tool(&mut guard, &tool, &args);
                guard.activity.remove_after(before);
                result
            };
            let is_err = result
                .get("isError")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let text = result
                .pointer("/content/0/text")
                .and_then(|v| v.as_str())
                .unwrap_or("(no output)")
                .to_string();
            vec![EngineEvent::McpDone {
                is_err,
                text,
                on_done,
            }]
        }
        EngineJob::Continue => vec![EngineEvent::Continued {
            result: poll_continue_until_stop(shared, interrupt),
            elapsed_ms: elapsed_ms(),
        }],
        EngineJob::BreakNow => {
            let result = {
                let mut guard = lock_shared(shared);
                match guard.session.as_mut() {
                    Some(sess) => sess.break_now(),
                    None => Err(rdbg_core::RdbgError::Unsupported(
                        "no active debug session".into(),
                    )),
                }
            };
            vec![EngineEvent::ControlDone {
                label: String::from("Break now"),
                result,
                elapsed_ms: elapsed_ms(),
            }]
        }
        EngineJob::Stop => {
            let session = lock_shared(shared).session.take();
            if let Some(sess) = session {
                let _ = sess.stop();
            }
            vec![EngineEvent::Stopped {
                elapsed_ms: elapsed_ms(),
            }]
        }
        EngineJob::Detach => {
            let session = lock_shared(shared).session.take();
            if let Some(sess) = session {
                let _ = sess.detach();
            }
            vec![EngineEvent::Detached {
                elapsed_ms: elapsed_ms(),
            }]
        }
    }
}

fn poll_continue_until_stop(
    shared: &Arc<Mutex<McpEngineState>>,
    interrupt: &Arc<AtomicU8>,
) -> RdbgResult<StopReason> {
    let mut first_slice = true;
    loop {
        let flag = interrupt.load(Ordering::SeqCst);
        let mut guard = lock_shared(shared);
        let Some(sess) = guard.session.as_mut() else {
            return Err(rdbg_core::RdbgError::Unsupported(
                "no active debug session".into(),
            ));
        };
        if !first_slice && !sess.is_polling() {
            // Another thread paused or stopped the debuggee (for example MCP `break_now`).
            interrupt.store(INTERRUPT_NONE, Ordering::SeqCst);
            return Ok(StopReason::UserPause);
        }
        if flag == INTERRUPT_PAUSE {
            let outcome = if sess.is_polling() {
                sess.break_now()
            } else {
                Ok(StopReason::UserPause)
            };
            interrupt.store(INTERRUPT_NONE, Ordering::SeqCst);
            return outcome;
        }
        if flag == INTERRUPT_STOP {
            // Let the queued Stop/Detach job take the session away.
            return Ok(StopReason::UserPause);
        }
        match sess.continue_poll(0) {
            Ok(Some(reason)) => return Ok(reason),
            Ok(None) => {}
            Err(e) => return Err(e),
        }
        first_slice = false;
        drop(guard);
        std::thread::sleep(Duration::from_millis(4));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queued_jobs_run_on_worker_only_after_flush() {
        let shared = Arc::new(Mutex::new(McpEngineState::default()));
        let engine = EngineHandle::spawn(shared);
        assert!(engine.submit_console(
            "console test",
            Box::new(|session| {
                assert!(session.is_none());
                ConsoleOutcome {
                    lines: vec![String::from("line-from-worker")],
                    process_exited: false,
                    invalidate_cache: true,
                }
            }),
        ));
        assert!(engine.holds_state_lock());
        assert!(!engine.is_busy());
        assert!(!engine.submit_console(
            "console second",
            Box::new(|_| ConsoleOutcome {
                lines: Vec::new(),
                process_exited: false,
                invalidate_cache: false,
            }),
        ));
        engine.flush();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut lines = Vec::new();
        let mut invalidate = false;
        while Instant::now() < deadline && lines.is_empty() {
            for event in engine.drain() {
                if let EngineEvent::ConsoleDone { outcome } = event {
                    lines = outcome.lines;
                    invalidate = outcome.invalidate_cache;
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(lines, vec![String::from("line-from-worker")]);
        assert!(invalidate);
        assert!(!engine.holds_state_lock());
        assert!(!engine.is_busy());
    }
}
