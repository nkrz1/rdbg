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
