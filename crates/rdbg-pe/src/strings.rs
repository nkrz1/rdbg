use crate::parser::PeImage;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StringEncoding {
    Ascii,
    Utf16Le,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedString {
    pub offset: usize,
    pub rva: Option<u32>,
    pub section: Option<String>,
    pub encoding: StringEncoding,
    pub value: String,
}

pub fn extract_strings(pe: &PeImage, min_len: usize) -> Vec<ExtractedString> {
    let bytes = pe.raw_bytes();
    let mut out = extract_raw_strings(bytes, min_len);
    for item in &mut out {
        if let Some(sec) = pe.sections.iter().find(|s| {
            let start = s.raw_address as usize;
            let end = start.saturating_add(s.raw_size as usize);
            item.offset >= start && item.offset < end
        }) {
            let rva = sec.virtual_address + (item.offset - sec.raw_address as usize) as u32;
            item.rva = Some(rva);
            item.section = Some(sec.name.clone());
        }
    }
    out
}

pub fn extract_raw_strings(bytes: &[u8], min_len: usize) -> Vec<ExtractedString> {
    let min_len = min_len.max(1);
    let mut results = Vec::new();

    let mut i = 0;
    while i < bytes.len() {
        if is_printable(bytes[i]) {
            let start = i;
            while i < bytes.len() && is_printable(bytes[i]) {
                i += 1;
            }
            if i - start >= min_len {
                let value = String::from_utf8_lossy(&bytes[start..i]).to_string();
                results.push(ExtractedString {
                    offset: start,
                    rva: None,
                    section: None,
                    encoding: StringEncoding::Ascii,
                    value,
                });
            }
        } else {
            i += 1;
        }
    }

    let mut j = 0;
    while j + 1 < bytes.len() {
        if is_printable(bytes[j]) && bytes[j + 1] == 0 {
            let start = j;
            let mut chars = Vec::new();
            while j + 1 < bytes.len() && is_printable(bytes[j]) && bytes[j + 1] == 0 {
                chars.push(bytes[j] as char);
                j += 2;
            }
            if chars.len() >= min_len {
                results.push(ExtractedString {
                    offset: start,
                    rva: None,
                    section: None,
                    encoding: StringEncoding::Utf16Le,
                    value: chars.into_iter().collect(),
                });
            }
        } else {
            j += 1;
        }
    }

    results
}

fn is_printable(b: u8) -> bool {
    (0x20..=0x7E).contains(&b) || b == b'\t'
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::PeImage;

    #[test]
    fn extracts_ascii_strings_at_or_above_min_length() {
        let out = extract_raw_strings(b"hi\0hello\0", 4);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].value, "hello");
        assert_eq!(out[0].offset, 3);
        assert_eq!(out[0].encoding, StringEncoding::Ascii);
    }

    #[test]
    fn extracts_multiple_ascii_strings() {
        let out = extract_raw_strings(b"alpha\0beta\0gamma\0", 4);
        let values: Vec<&str> = out.iter().map(|s| s.value.as_str()).collect();
        assert_eq!(values, vec!["alpha", "beta", "gamma"]);
    }

    #[test]
    fn min_length_below_one_is_clamped() {
        let out = extract_raw_strings(b"a\0", 0);
        assert!(out.iter().any(|s| s.value == "a"));
    }

    #[test]
    fn extracts_utf16le_strings() {
        let bytes = b"W\0i\0d\0e\0\0\0";
        let out = extract_raw_strings(bytes, 3);
        assert!(out
            .iter()
            .any(|s| s.encoding == StringEncoding::Utf16Le && s.value == "Wide"));
    }

    #[test]
    fn rejects_utf16le_strings_shorter_than_min_length() {
        let out = extract_raw_strings(b"H\0i\0\0\0", 3);
        assert!(!out.iter().any(|s| s.encoding == StringEncoding::Utf16Le));
    }

    #[test]
    fn tabs_are_treated_as_printable() {
        let out = extract_raw_strings(b"a\tb\0", 3);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].value, "a\tb");
    }

    #[test]
    fn extract_strings_maps_offsets_to_rva_and_section() {
        let pe = PeImage::parse(crate::tests::build_minimal_pe64()).unwrap();
        let out = extract_strings(&pe, 4);
        let found = out
            .iter()
            .find(|s| s.value == "https://example.org/check")
            .expect("url string present");
        assert_eq!(found.section.as_deref(), Some(".text"));
        assert_eq!(found.rva, Some(0x1010));
    }

    #[test]
    fn extract_strings_leaves_header_strings_without_rva() {
        let pe = PeImage::parse(crate::tests::build_minimal_pe64()).unwrap();
        let out = extract_strings(&pe, 1);
        assert!(out.iter().any(|s| s.rva.is_none() && s.section.is_none()));
    }
}
