use std::fmt;

pub type Result<T> = std::result::Result<T, RdbgError>;

#[derive(Debug)]
pub enum RdbgError {
    InvalidFormat(String),
    InvalidAddress(u64),
    Platform { code: u32, message: String },
    Io(std::io::Error),
    Unsupported(String),
}

impl fmt::Display for RdbgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFormat(msg) => write!(f, "invalid binary format: {msg}"),
            Self::InvalidAddress(addr) => write!(f, "invalid address: 0x{addr:016x}"),
            Self::Platform { code, message } => {
                write!(f, "platform error (0x{code:08x}): {message}")
            }
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::Unsupported(msg) => write!(f, "unsupported: {msg}"),
        }
    }
}

impl std::error::Error for RdbgError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for RdbgError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}
