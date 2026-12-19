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
        _ => None,
    }
}
