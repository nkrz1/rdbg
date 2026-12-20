#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuiMode {
    Static,
    Runtime,
}

impl GuiMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Static => "static",
            Self::Runtime => "runtime",
        }
    }

    pub fn window_title(self) -> &'static str {
        match self {
            Self::Static => "rdbg — Static Analysis Workbench",
            Self::Runtime => "rdbg — Runtime Debugger Workbench",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gui_mode_labels_and_titles_match_mode() {
        assert_eq!(GuiMode::Static.label(), "static");
        assert_eq!(GuiMode::Runtime.label(), "runtime");
        assert!(GuiMode::Static.window_title().contains("Static"));
        assert!(GuiMode::Runtime.window_title().contains("Runtime"));
    }
}
