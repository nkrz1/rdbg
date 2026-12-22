pub mod annotations;
pub mod bookmarks;
pub mod calc;
pub mod error;
pub mod hex;
pub mod memory;
pub mod project;
pub mod script;
pub mod shortcuts;
pub mod snapshot;
pub mod types;

pub use annotations::{format_annotations, parse_annotations, AnnotationKind, TargetAnnotations};
pub use bookmarks::{
    bookmark_action, bookmarks_path, format_bookmarks, normalize_bookmark_color, parse_bookmarks,
    Bookmark, Bookmarks, BOOKMARK_COLORS,
};
pub use calc::{calculator_lines, eval_calculator, format_calculator};
pub use error::{RdbgError, Result};
pub use hex::{format_hex_dump, parse_hex_bytes, parse_hex_u64, HexByteError};
pub use memory::MemorySource;
pub use project::{
    compare_projects, format_project, format_project_diff, format_project_summary,
    load_project, parse_project, project_architecture, project_hash, project_path_for,
    save_project, Project, ProjectBreakpoint, ProjectBreakpointKind, ProjectDiff,
    ProjectDiffEntry, ProjectHistoryEntry, ProjectPatch, PROJECT_HEADER,
};
pub use script::{parse_rdbg, rdbg_source_with_disabled, RdbgAction, RdbgScript};
pub use shortcuts::{
    default_shortcut_bindings, format_key_chord, normalize_shortcut_bindings,
    normalize_shortcut_spec, parse_binding_list, parse_key_chord, KeyChord, ShortcutAction,
    SHORTCUT_ACTIONS,
};
pub use snapshot::{
    format_snapshot_diff, format_snapshot_summary, MemoryByteDiff, MemorySnapshot,
};
pub use types::{
    Address, Arch, Breakpoint, BreakpointKind, MemoryProtection, MemoryRegion, ModuleInfo,
    PatchRecord, RegisterState, StopReason, ThreadInfo,
};
