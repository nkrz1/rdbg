#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverageAction {
    Start,
    Stop,
    Clear,
    List,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraceAction {
    Enable,
    Disable,
    Clear,
    List,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchAction {
    List,
    Import,
    Export,
    Revert,
    Redo,
}

pub fn parse_coverage_action(token: Option<&str>) -> Option<CoverageAction> {
    match token.unwrap_or("list").trim().to_ascii_lowercase().as_str() {
        "start" | "on" => Some(CoverageAction::Start),
        "stop" | "off" => Some(CoverageAction::Stop),
        "clear" => Some(CoverageAction::Clear),
        "list" | "" => Some(CoverageAction::List),
        _ => None,
    }
}

pub fn parse_trace_action(token: Option<&str>) -> Option<TraceAction> {
    match token.unwrap_or("list").trim().to_ascii_lowercase().as_str() {
        "enable" | "on" => Some(TraceAction::Enable),
        "disable" | "off" => Some(TraceAction::Disable),
        "clear" => Some(TraceAction::Clear),
        "list" | "" => Some(TraceAction::List),
        _ => None,
    }
}

pub fn parse_patch_action(token: Option<&str>) -> Option<PatchAction> {
    match token.unwrap_or("list").trim().to_ascii_lowercase().as_str() {
        "list" | "" => Some(PatchAction::List),
        "import" => Some(PatchAction::Import),
        "export" => Some(PatchAction::Export),
        "revert" => Some(PatchAction::Revert),
        "redo" | "redo-all" | "redo_all" => Some(PatchAction::Redo),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coverage_action_parses_aliases_and_defaults() {
        assert_eq!(parse_coverage_action(None), Some(CoverageAction::List));
        assert_eq!(parse_coverage_action(Some("")), Some(CoverageAction::List));
        assert_eq!(parse_coverage_action(Some("list")), Some(CoverageAction::List));
        assert_eq!(parse_coverage_action(Some("start")), Some(CoverageAction::Start));
        assert_eq!(parse_coverage_action(Some("on")), Some(CoverageAction::Start));
        assert_eq!(parse_coverage_action(Some("stop")), Some(CoverageAction::Stop));
        assert_eq!(parse_coverage_action(Some("off")), Some(CoverageAction::Stop));
        assert_eq!(parse_coverage_action(Some("clear")), Some(CoverageAction::Clear));
    }

    #[test]
    fn coverage_action_is_case_and_whitespace_insensitive() {
        assert_eq!(parse_coverage_action(Some("  START  ")), Some(CoverageAction::Start));
        assert_eq!(parse_coverage_action(Some("\tOff\n")), Some(CoverageAction::Stop));
        assert_eq!(parse_coverage_action(Some("ClEaR")), Some(CoverageAction::Clear));
    }

    #[test]
    fn coverage_action_rejects_unknown_tokens() {
        assert_eq!(parse_coverage_action(Some("run")), None);
        assert_eq!(parse_coverage_action(Some("start2")), None);
        assert_eq!(parse_coverage_action(Some("1")), None);
    }

    #[test]
    fn trace_action_parses_aliases_and_defaults() {
        assert_eq!(parse_trace_action(None), Some(TraceAction::List));
        assert_eq!(parse_trace_action(Some("")), Some(TraceAction::List));
        assert_eq!(parse_trace_action(Some("list")), Some(TraceAction::List));
        assert_eq!(parse_trace_action(Some("enable")), Some(TraceAction::Enable));
        assert_eq!(parse_trace_action(Some("on")), Some(TraceAction::Enable));
        assert_eq!(parse_trace_action(Some("disable")), Some(TraceAction::Disable));
        assert_eq!(parse_trace_action(Some("off")), Some(TraceAction::Disable));
        assert_eq!(parse_trace_action(Some("clear")), Some(TraceAction::Clear));
    }

    #[test]
    fn trace_action_is_case_and_whitespace_insensitive() {
        assert_eq!(parse_trace_action(Some("  ENABLE  ")), Some(TraceAction::Enable));
        assert_eq!(parse_trace_action(Some("\tOFF\n")), Some(TraceAction::Disable));
        assert_eq!(parse_trace_action(Some("ClEaR")), Some(TraceAction::Clear));
    }

    #[test]
    fn trace_action_rejects_unknown_tokens() {
        assert_eq!(parse_trace_action(Some("start")), None);
        assert_eq!(parse_trace_action(Some("stop")), None);
        assert_eq!(parse_trace_action(Some("enabled")), None);
    }

    #[test]
    fn patch_action_parses_aliases_and_defaults() {
        assert_eq!(parse_patch_action(None), Some(PatchAction::List));
        assert_eq!(parse_patch_action(Some("")), Some(PatchAction::List));
        assert_eq!(parse_patch_action(Some("list")), Some(PatchAction::List));
        assert_eq!(parse_patch_action(Some("import")), Some(PatchAction::Import));
        assert_eq!(parse_patch_action(Some("export")), Some(PatchAction::Export));
        assert_eq!(parse_patch_action(Some("revert")), Some(PatchAction::Revert));
        assert_eq!(parse_patch_action(Some("redo")), Some(PatchAction::Redo));
        assert_eq!(parse_patch_action(Some("redo-all")), Some(PatchAction::Redo));
    }

    #[test]
    fn patch_action_is_case_and_whitespace_insensitive() {
        assert_eq!(parse_patch_action(Some("  IMPORT  ")), Some(PatchAction::Import));
        assert_eq!(parse_patch_action(Some("\tExport\n")), Some(PatchAction::Export));
        assert_eq!(parse_patch_action(Some("ReVeRt")), Some(PatchAction::Revert));
        assert_eq!(parse_patch_action(Some("  REDO  ")), Some(PatchAction::Redo));
    }

    #[test]
    fn patch_action_rejects_unknown_tokens() {
        assert_eq!(parse_patch_action(Some("apply")), None);
        assert_eq!(parse_patch_action(Some("on")), None);
    }
}
