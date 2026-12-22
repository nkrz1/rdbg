pub mod api_trace;
pub mod breakpoints;
pub mod commands;
pub mod console;
pub mod dialog;
pub mod events;
pub mod expr;
pub mod ffi;
pub mod guards;
pub mod memory;
pub mod memory_map;
pub mod monitors;
pub mod session;
pub mod symbol_server;
pub mod trace;
pub mod tracers;
pub mod unpack;
pub mod unwind;

pub use breakpoints::BreakpointManager;
pub use commands::{
    parse_coverage_action, parse_patch_action, parse_trace_action, CoverageAction, PatchAction,
    TraceAction,
};
pub use dialog::{open_file_dialog, save_file_dialog};
pub use expr::{eval_condition, eval_expression};
pub use ffi::enable_debug_privilege;
pub use guards::{
    apply_anti_bsod_guards, format_guard_report_lines, resolve_module_export,
    revert_anti_bsod_guards, AppliedGuard,
};
pub use memory::ProcessMemory;
pub use memory_map::{
    format_memory_map, format_memory_map_header, format_memory_map_row,
    format_memory_map_summary, protection_code, MemoryMapRow, MemoryParty, MemorySection,
};
pub use monitors::{
    apply_reversible_threat_patch, revert_threat_patch, scan_live_injection, scan_live_iocs,
    scan_memory_threats, AppliedThreatPatch, InjectionFinding, MemoryThreatCandidate,
};
pub use api_trace::{
    api_calls_to_csv, api_calls_to_json, decode_return_status, filter_api_call_indices,
    format_api_call_args_compact, format_api_call_detail, format_api_call_line, format_api_calls,
    format_filtered_api_calls, ApiArgument, ApiCall, ApiExportFormat,
};
pub use unpack::{
    format_rebuilt_image, format_unpack_event, format_unpack_events, format_unpack_report,
    write_dump, DetectedImage, ImportSlot, OepCandidate, RebuiltImage, UnpackAssistant, UnpackEvent,
    UnpackEventKind,
};
pub use session::{
    CallstackFrame, DebugSession, FollowedProcess, ProcessNode, TlsCallbackInfo, WatchEntry,
};
pub use trace::{
    CoverageTracker, HistoryEntry, MemoryChange, ReverseHistory, TraceEntry, TraceRecorder,
};
pub use unwind::{
    module_seh_handlers, module_seh_handlers_for_pc, unwind_frame, SehHandler, UnwindOutcome,
};
pub use tracers::{
    build_sslkeylogfile_env, inspect_input_state, install_messagebox_tracer, InputFocusState,
    MessageBoxHook,
};

use rdbg_core::Address;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiGuardStatus {
    pub api: String,
    pub address: Option<Address>,
    pub applied: bool,
    pub size: usize,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiGuardReport {
    pub ok: bool,
    pub target_pid: u32,
    pub scope: String,
    pub applied: usize,
    pub patches: Vec<ApiGuardStatus>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_guard_status_exposes_fields() {
        let status = ApiGuardStatus {
            api: "ExitWindowsEx".into(),
            address: Some(0x1234),
            applied: true,
            size: 3,
            reason: "ok".into(),
        };
        assert_eq!(status.api, "ExitWindowsEx");
        assert_eq!(status.address, Some(0x1234));
        assert!(status.applied);
        assert_eq!(status.size, 3);
    }

    #[test]
    fn api_guard_report_fields_are_public() {
        let report = ApiGuardReport {
            ok: false,
            target_pid: 0,
            scope: String::new(),
            applied: 0,
            patches: Vec::new(),
        };
        assert!(!report.ok);
        assert!(report.patches.is_empty());
        assert_eq!(report.target_pid, 0);
    }
}
