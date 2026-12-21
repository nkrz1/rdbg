use std::fmt;

pub type Result<T> = std::result::Result<T, RdbgError>;

#[derive(Debug)]
pub enum RdbgError {
    InvalidFormat(String),
    InvalidAddress(u64),
    Platform { code: u32, message: String },
    Io(std::io::Error),
    Unsupported(String),
    Expression(String),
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
            Self::Expression(msg) => write!(f, "invalid expression: {msg}"),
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

#[cfg(test)]
mod tests {
    use super::RdbgError;
    use std::error::Error;

    #[test]
    fn display_invalid_format_includes_message() {
        let err = RdbgError::InvalidFormat("bad header".into());
        assert_eq!(err.to_string(), "invalid binary format: bad header");
    }

    #[test]
    fn display_invalid_address_uses_16_hex_digits() {
        let err = RdbgError::InvalidAddress(0x1234);
        assert_eq!(err.to_string(), "invalid address: 0x0000000000001234");
    }

    #[test]
    fn display_platform_error_shows_code_and_message() {
        let err = RdbgError::Platform {
            code: 5,
            message: "access denied".into(),
        };
        assert_eq!(err.to_string(), "platform error (0x00000005): access denied");
    }

    #[test]
    fn display_unsupported_includes_reason() {
        let err = RdbgError::Unsupported("no memory source".into());
        assert_eq!(err.to_string(), "unsupported: no memory source");
    }

    #[test]
    fn display_io_error_wraps_inner_message() {
        let err = RdbgError::Io(std::io::Error::new(std::io::ErrorKind::NotFound, "missing"));
        assert_eq!(err.to_string(), "I/O error: missing");
    }

    #[test]
    fn source_returns_inner_error_only_for_io_variant() {
        let io = RdbgError::Io(std::io::Error::other("boom"));
        assert!(io.source().is_some());
        assert!(RdbgError::InvalidFormat("x".into()).source().is_none());
        assert!(RdbgError::InvalidAddress(1).source().is_none());
        assert!(RdbgError::Unsupported("x".into()).source().is_none());
        assert!(RdbgError::Platform {
            code: 1,
            message: "x".into()
        }
        .source()
        .is_none());
    }

    #[test]
    fn from_io_error_creates_io_variant() {
        let err: RdbgError = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied").into();
        assert!(matches!(err, RdbgError::Io(_)));
        assert!(err.to_string().contains("denied"));
    }
}
