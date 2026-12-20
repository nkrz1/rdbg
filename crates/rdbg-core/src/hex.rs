pub fn parse_hex_u64(s: &str) -> Option<u64> {
    u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok()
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
}
