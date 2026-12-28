use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rdbg_core::{Result as RdbgResult, StopReason};
use rdbg_mcp::McpEngineState;
use rdbg_win32::{build_sslkeylogfile_env, DebugSession};

pub(crate) type ControlAction =
    Box<dyn FnOnce(&mut DebugSession) -> RdbgResult<StopReason> + Send + 'static>;
pub(crate) type SessionAction = Box<dyn FnOnce(&mut DebugSession) -> RdbgResult<()> + Send + 'static>;

enum EngineJob {
    Launch { path: String, tls_keylog: bool },
    Control { label: String, action: ControlAction },
    Session { label: String, action: SessionAction },
    Continue,
    BreakNow,
    Stop,
    Detach,
}

impl EngineJob {
    fn label(&self) -> &'static str {
        match self {
            Self::Launch { .. } => "Launch",
            Self::Control { .. } => "Control",
            Self::Session { .. } => "Control",
            Self::Continue => "Continue",
            Self::BreakNow => "Break now",
            Self::Stop => "Stop",
            Self::Detach => "Detach",
        }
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
/// All blocking debug operations run on that thread so the egui update loop
/// stays responsive. Blocking "continue" polls without holding the shared lock
/// across waits, so the UI can still read debugger state while the process runs.
pub(crate) struct EngineHandle {
    jobs: Sender<EngineJob>,
    events: Receiver<EngineEvent>,
    interrupt: Arc<AtomicU8>,
    busy: Arc<AtomicBool>,
    busy_label: Arc<Mutex<Option<String>>>,
}

impl EngineHandle {
    pub(crate) fn spawn(shared: Arc<Mutex<McpEngineState>>) -> Self {
        let (job_tx, job_rx) = mpsc::channel::<EngineJob>();
        let (event_tx, event_rx) = mpsc::channel::<EngineEvent>();
        let interrupt = Arc::new(AtomicU8::new(INTERRUPT_NONE));
        let busy = Arc::new(AtomicBool::new(false));
        let busy_label = Arc::new(Mutex::new(None::<String>));
        let thread_interrupt = Arc::clone(&interrupt);
        let thread_busy = Arc::clone(&busy);
        let thread_label = Arc::clone(&busy_label);
        let _ = std::thread::Builder::new()
            .name(String::from("rdbg-engine"))
            .spawn(move || {
                worker_loop(job_rx, event_tx, shared, thread_interrupt, thread_busy, thread_label);
            });
        Self {
            jobs: job_tx,
            events: event_rx,
            interrupt,
            busy,
            busy_label,
        }
    }

    pub(crate) fn is_busy(&self) -> bool {
        self.busy.load(Ordering::SeqCst)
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
        if !allow_while_busy && self.is_busy() {
            return false;
        }
        self.jobs.send(job).is_ok()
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
) {
    while let Ok(job) = jobs.recv() {
        let label = job.label().to_string();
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
