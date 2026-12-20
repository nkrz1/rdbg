pub fn parse_hex_u64(s: &str) -> Option<u64> {
    u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HexByteError {
    OddLength,
    InvalidByte,
}

impl std::fmt::Display for HexByteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HexByteError::OddLength => write!(f, "odd number of hex digits"),
            HexByteError::InvalidByte => write!(f, "invalid hex byte"),
        }
    }
}

impl std::error::Error for HexByteError {}

pub fn parse_hex_bytes(s: &str) -> Result<Vec<u8>, HexByteError> {
    let clean: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ',')
        .collect();
    if clean.len() % 2 != 0 {
        return Err(HexByteError::OddLength);
    }
    (0..clean.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&clean[i..i + 2], 16).map_err(|_| HexByteError::InvalidByte)
        })
        .collect()
}

pub fn format_hex_dump(base: u64, bytes: &[u8]) -> Vec<String> {
    bytes
        .chunks(16)
        .enumerate()
        .map(|(row, chunk)| {
            let row_addr = base + (row * 16) as u64;
            let hex: String = chunk.iter().map(|b| format!("{b:02x} ")).collect();
            let ascii: String = chunk
                .iter()
                .map(|&b| if (0x20..=0x7E).contains(&b) { b as char } else { '.' })
                .collect();
            format!("0x{row_addr:016x}  {hex:<48} |{ascii}|")
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::parse_hex_u64;

    #[test]
    fn parses_plain_hex_digits() {
        assert_eq!(parse_hex_u64("140001000"), Some(0x1_4000_1000));
    }

    #[test]
    fn parses_lowercase_0x_prefix() {
        assert_eq!(parse_hex_u64("0x140001660"), Some(0x1_4000_1660));
    }

    #[test]
    fn parses_uppercase_hex_digits() {
        assert_eq!(parse_hex_u64("0xDEADBEEF"), Some(0xDEAD_BEEF));
    }

    #[test]
    fn trims_surrounding_whitespace() {
        assert_eq!(parse_hex_u64("  ff "), Some(0xff));
        assert_eq!(parse_hex_u64("\t0x20\n"), Some(0x20));
    }

    #[test]
    fn parses_zero_and_max_u64() {
        assert_eq!(parse_hex_u64("0"), Some(0));
        assert_eq!(parse_hex_u64("0x0"), Some(0));
        assert_eq!(parse_hex_u64("FFFFFFFFFFFFFFFF"), Some(u64::MAX));
    }

    #[test]
    fn rejects_empty_and_whitespace_only() {
        assert_eq!(parse_hex_u64(""), None);
        assert_eq!(parse_hex_u64("   "), None);
    }

    #[test]
    fn rejects_non_hex_characters() {
        assert_eq!(parse_hex_u64("12g4"), None);
        assert_eq!(parse_hex_u64("0xZZ"), None);
    }

    #[test]
    fn rejects_overflow_beyond_u64() {
        assert_eq!(parse_hex_u64("10000000000000000"), None);
    }

    #[test]
    fn rejects_negative_sign() {
        assert_eq!(parse_hex_u64("-10"), None);
    }

    #[test]
    fn rejects_uppercase_0x_prefix() {
        assert_eq!(parse_hex_u64("0X10"), None);
    }

    #[test]
    fn parse_hex_bytes_accepts_plain_and_separated_hex() {
        assert_eq!(super::parse_hex_bytes("90cc").unwrap(), vec![0x90, 0xcc]);
        assert_eq!(
            super::parse_hex_bytes("90 CC, 0f").unwrap(),
            vec![0x90, 0xcc, 0x0f]
        );
        assert_eq!(super::parse_hex_bytes("  ").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn parse_hex_bytes_rejects_odd_and_invalid_hex() {
        assert_eq!(super::parse_hex_bytes("abc").unwrap_err().to_string(), "odd number of hex digits");
        assert_eq!(super::parse_hex_bytes("zz").unwrap_err().to_string(), "invalid hex byte");
    }

    #[test]
    fn format_hex_dump_formats_rows_and_ascii() {
        let lines = super::format_hex_dump(0x1000, &[0x41, 0x00, 0x42]);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("0x0000000000001000"));
        assert!(lines[0].ends_with("|A.B|"));
        assert!(super::format_hex_dump(0, &[]).is_empty());
    }
}
