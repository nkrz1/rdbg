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
