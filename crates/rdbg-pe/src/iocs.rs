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
    if tld.len() < 2 || !tld.chars().all(|c| c.is_ascii_alphabetic()) {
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
