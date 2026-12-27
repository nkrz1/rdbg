use crate::strings::ExtractedString;
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IocKind {
    Url,
    Ipv4,
    Domain,
    RegistryPath,
    WindowsPath,
    Email,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IocFinding {
    pub kind: IocKind,
    pub value: String,
    pub rva: Option<u32>,
    pub section: Option<String>,
}

pub fn extract_iocs(strings: &[ExtractedString]) -> Vec<IocFinding> {
    let mut seen: HashSet<(IocKind, String)> = HashSet::new();
    let mut findings = Vec::new();

    for s in strings {
        for (kind, value) in classify_string(&s.value) {
            if seen.insert((kind, value.clone())) {
                findings.push(IocFinding {
                    kind,
                    value,
                    rva: s.rva,
                    section: s.section.clone(),
                });
            }
        }
    }

    findings
}

fn classify_string(text: &str) -> Vec<(IocKind, String)> {
    let mut out = Vec::new();
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return out;
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with("ftp://") {
        out.push((IocKind::Url, trimmed.to_string()));
    }

    if is_registry_path(&lower) {
        out.push((IocKind::RegistryPath, trimmed.to_string()));
    } else if is_windows_path(trimmed) {
        out.push((IocKind::WindowsPath, trimmed.to_string()));
    }

    for token in trimmed.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';')) {
        if is_ipv4(token) {
            out.push((IocKind::Ipv4, token.to_string()));
        } else if is_email(token) {
            out.push((IocKind::Email, token.to_string()));
        } else if is_domain(token) {
            out.push((IocKind::Domain, token.to_string()));
        }
    }

    out
}

fn is_registry_path(lower: &str) -> bool {
    lower.starts_with("hkey_local_machine\\")
        || lower.starts_with("hkey_current_user\\")
        || lower.starts_with("hkey_classes_root\\")
        || lower.starts_with("hkey_users\\")
        || lower.starts_with("hklm\\")
        || lower.starts_with("hkcu\\")
        || lower.starts_with("software\\microsoft\\windows\\")
}

fn is_windows_path(s: &str) -> bool {
    let b = s.as_bytes();
    (b.len() >= 4 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\')
        || s.starts_with("\\\\")
}

fn is_ipv4(tok: &str) -> bool {
    let parts: Vec<&str> = tok.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    parts.iter().all(|p| !p.is_empty() && p.parse::<u8>().is_ok())
}

fn is_email(tok: &str) -> bool {
    let Some((user, host)) = tok.split_once('@') else {
        return false;
    };
    !user.is_empty() && !user.contains('/') && is_domain(host)
}

fn is_domain(tok: &str) -> bool {
    if tok.len() < 4 || tok.len() > 253 || !tok.contains('.') {
        return false;
    }
    let labels: Vec<&str> = tok.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    let Some(tld) = labels.last() else {
        return false;
    };
    if tld.len() < 2
        || (!tld.chars().all(|c| c.is_ascii_lowercase())
            && !tld.chars().all(|c| c.is_ascii_uppercase()))
    {
        return false;
    }
    if labels.len() == 2 && labels[0].len() < 2 {
        return false;
    }
    let lower_tld = tld.to_ascii_lowercase();
    if matches!(
        lower_tld.as_str(),
        "dll" | "exe" | "sys" | "pdb" | "lib" | "obj" | "dat" | "tmp" | "log" | "txt"
    ) {
        return false;
    }
    labels.iter().all(|l| {
        !l.is_empty()
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strings::{ExtractedString, StringEncoding};

    fn sample(value: &str) -> ExtractedString {
        ExtractedString {
            offset: 0,
            rva: Some(0x1010),
            section: Some(".rdata".into()),
            encoding: StringEncoding::Ascii,
            value: value.into(),
        }
    }

    fn kinds(text: &str) -> Vec<IocKind> {
        extract_iocs(&[sample(text)]).into_iter().map(|f| f.kind).collect()
    }

    #[test]
    fn detects_http_https_and_ftp_urls() {
        assert_eq!(kinds("http://example.org/a"), vec![IocKind::Url]);
        assert_eq!(kinds("https://example.org/check"), vec![IocKind::Url]);
        assert_eq!(kinds("ftp://files.example.net/x"), vec![IocKind::Url]);
    }

    #[test]
    fn detects_ipv4_addresses() {
        let findings = extract_iocs(&[sample("connect 192.168.1.10 now")]);
        assert!(findings
            .iter()
            .any(|f| f.kind == IocKind::Ipv4 && f.value == "192.168.1.10"));
    }

    #[test]
    fn rejects_out_of_range_and_short_ipv4() {
        assert!(kinds("256.1.1.1").is_empty());
        assert!(kinds("1.2.3").is_empty());
        assert!(kinds("1.2.3.4.5").is_empty());
    }

    #[test]
    fn detects_domains_but_not_file_names() {
        assert_eq!(kinds("example.com"), vec![IocKind::Domain]);
        assert_eq!(kinds("sub.example.co.uk"), vec![IocKind::Domain]);
        assert!(kinds("kernel32.dll").is_empty());
        assert!(kinds("payload.exe").is_empty());
        assert!(kinds("notes.txt").is_empty());
    }

    #[test]
    fn rejects_invalid_domain_labels() {
        assert!(kinds("-bad.com").is_empty());
        assert!(kinds("bad-.com").is_empty());
        assert!(kinds("bad_domain.com").is_empty());
        assert!(kinds("a.c").is_empty());
    }

    #[test]
    fn detects_registry_paths_case_insensitively() {
        assert_eq!(kinds("HKEY_LOCAL_MACHINE\\Software\\Run"), vec![IocKind::RegistryPath]);
        assert_eq!(kinds("HKLM\\System\\CurrentControlSet"), vec![IocKind::RegistryPath]);
        assert_eq!(kinds("hkey_current_user\\Software"), vec![IocKind::RegistryPath]);
    }

    #[test]
    fn detects_windows_drive_and_unc_paths() {
        assert_eq!(kinds("C:\\Windows\\System32\\cmd.exe"), vec![IocKind::WindowsPath]);
        assert_eq!(kinds("\\\\server\\share\\file"), vec![IocKind::WindowsPath]);
    }

    #[test]
    fn detects_email_addresses() {
        assert_eq!(kinds("admin@example.com"), vec![IocKind::Email]);
        assert!(kinds("@example.com").is_empty());
    }

    #[test]
    fn ignores_empty_and_whitespace_strings() {
        assert!(kinds("").is_empty());
        assert!(kinds("   ").is_empty());
    }

    #[test]
    fn deduplicates_identical_findings_across_strings() {
        let findings = extract_iocs(&[sample("https://a.example/x"), sample("https://a.example/x")]);
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn preserves_rva_and_section_on_findings() {
        let findings = extract_iocs(&[sample("http://example.org/x")]);
        assert_eq!(findings[0].rva, Some(0x1010));
        assert_eq!(findings[0].section.as_deref(), Some(".rdata"));
    }

    #[test]
    fn splits_tokens_on_common_separators() {
        let kinds = kinds("evil.com, 10.0.0.1; admin@example.org");
        assert!(kinds.contains(&IocKind::Domain));
        assert!(kinds.contains(&IocKind::Ipv4));
        assert!(kinds.contains(&IocKind::Email));
    }

    #[test]
    fn classifies_single_string_into_multiple_kinds() {
        let kinds = kinds("http://example.org/x 10.1.2.3");
        assert!(kinds.contains(&IocKind::Url));
        assert!(kinds.contains(&IocKind::Ipv4));
    }
}
