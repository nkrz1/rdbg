use super::*;

const COLOR_PLAIN: egui::Color32 = egui::Color32::from_rgb(0xD4, 0xD4, 0xD4);
const COLOR_IDENT: egui::Color32 = egui::Color32::from_rgb(0x9C, 0xDC, 0xFE);
const COLOR_KEYWORD: egui::Color32 = egui::Color32::from_rgb(0x56, 0x9C, 0xD6);
const COLOR_CONTROL: egui::Color32 = egui::Color32::from_rgb(0xC5, 0x86, 0xC0);
const COLOR_TYPE: egui::Color32 = egui::Color32::from_rgb(0x4E, 0xC9, 0xB0);
const COLOR_FUNCTION: egui::Color32 = egui::Color32::from_rgb(0xDC, 0xDC, 0xAA);
const COLOR_NUMBER: egui::Color32 = egui::Color32::from_rgb(0xB5, 0xCE, 0xA8);
const COLOR_STRING: egui::Color32 = egui::Color32::from_rgb(0xCE, 0x91, 0x78);
const COLOR_COMMENT: egui::Color32 = egui::Color32::from_rgb(0x6A, 0x99, 0x55);
const COLOR_DIRECTIVE: egui::Color32 = egui::Color32::from_rgb(0xC5, 0x86, 0xC0);
const COLOR_COMMAND: egui::Color32 = egui::Color32::from_rgb(0x4E, 0xC9, 0xB0);

fn classify_ident(ident: &str, next_is_call: bool) -> egui::Color32 {
    const CONTROL: &[&str] = &[
        "if", "else", "while", "for", "do", "return", "switch", "case", "break", "continue",
        "goto", "default",
    ];
    const KEYWORDS: &[&str] = &[
        "void", "char", "short", "int", "long", "unsigned", "signed", "float", "double", "bool",
        "static", "const", "constexpr", "extern", "volatile", "register", "auto", "inline",
        "struct", "union", "enum", "typedef", "class", "namespace", "template", "typename",
        "sizeof", "public", "private", "protected", "new", "delete", "this", "true", "false",
        "nullptr", "NULL",
    ];
    const TYPES: &[&str] = &[
        "uint", "ulong", "longlong", "ulonglong", "byte", "word", "dword", "qword", "size_t",
        "ssize_t", "uint4", "int4", "uint8", "int8", "undefined", "undefined1", "undefined2",
        "undefined3", "undefined4", "undefined5", "undefined6", "undefined7", "undefined8",
        "code", "ptr", "FILE", "DWORD", "HANDLE", "LPVOID",
    ];
    if CONTROL.contains(&ident) {
        COLOR_CONTROL
    } else if KEYWORDS.contains(&ident) {
        COLOR_KEYWORD
    } else if TYPES.contains(&ident) || ident.starts_with("undefined") || ident.starts_with("int") && ident.len() > 3 && ident[3..].chars().all(|c| c.is_ascii_digit()) {
        COLOR_TYPE
    } else if next_is_call {
        COLOR_FUNCTION
    } else {
        COLOR_IDENT
    }
}

fn next_non_space(chars: &[(usize, char)], mut i: usize) -> Option<char> {
    while i < chars.len() {
        let c = chars[i].1;
        if !c.is_whitespace() {
            return Some(c);
        }
        i += 1;
    }
    None
}

pub(crate) fn highlight_cpp(code: &str, font_size: f32) -> egui::text::LayoutJob {
    let chars: Vec<(usize, char)> = code.char_indices().collect();
    let mut runs: Vec<(String, egui::Color32)> = Vec::new();
    let push_run = |runs: &mut Vec<(String, egui::Color32)>, text: &str, color: egui::Color32| {
        if text.is_empty() {
            return;
        }
        if let Some(last) = runs.last_mut() {
            if last.1 == color {
                last.0.push_str(text);
                return;
            }
        }
        runs.push((text.to_string(), color));
    };
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i].1;
        let next = chars.get(i + 1).map(|(_, ch)| *ch);
        if c == '/' && next == Some('/') {
            let start = chars[i].0;
            let mut j = i;
            while j < chars.len() && chars[j].1 != '\n' {
                j += 1;
            }
            let end = if j < chars.len() { chars[j].0 } else { code.len() };
            push_run(&mut runs, &code[start..end], COLOR_COMMENT);
            i = j;
        } else if c == '/' && next == Some('*') {
            let start = chars[i].0;
            let mut j = i + 2;
            while j + 1 < chars.len() && !(chars[j].1 == '*' && chars[j + 1].1 == '/') {
                j += 1;
            }
            let end_idx = if j + 1 < chars.len() { j + 2 } else { chars.len() };
            let end = if end_idx < chars.len() { chars[end_idx].0 } else { code.len() };
            push_run(&mut runs, &code[start..end], COLOR_COMMENT);
            i = end_idx;
        } else if c == '"' || c == '\'' {
            let quote = c;
            let start = chars[i].0;
            let mut j = i + 1;
            while j < chars.len() {
                if chars[j].1 == '\\' {
                    j += 2;
                    continue;
                }
                if chars[j].1 == quote {
                    j += 1;
                    break;
                }
                if chars[j].1 == '\n' {
                    break;
                }
                j += 1;
            }
            let j = j.min(chars.len());
            let end = if j < chars.len() { chars[j].0 } else { code.len() };
            push_run(&mut runs, &code[start..end], COLOR_STRING);
            i = j;
        } else if c.is_ascii_digit() {
            let start = chars[i].0;
            let mut j = i + 1;
            while j < chars.len()
                && (chars[j].1.is_ascii_alphanumeric()
                    || chars[j].1 == '.'
                    || (chars[j].1 == '+' || chars[j].1 == '-')
                        && j > 0
                        && (chars[j - 1].1 == 'e' || chars[j - 1].1 == 'E'))
            {
                j += 1;
            }
            let end = if j < chars.len() { chars[j].0 } else { code.len() };
            push_run(&mut runs, &code[start..end], COLOR_NUMBER);
            i = j;
        } else if c.is_ascii_alphabetic() || c == '_' {
            let start = chars[i].0;
            let mut j = i + 1;
            while j < chars.len() && (chars[j].1.is_ascii_alphanumeric() || chars[j].1 == '_') {
                j += 1;
            }
            let end = if j < chars.len() { chars[j].0 } else { code.len() };
            let ident = &code[start..end];
            let next_char = next_non_space(&chars, j);
            let color = classify_ident(ident, next_char == Some('('));
            push_run(&mut runs, ident, color);
            i = j;
        } else {
            let start = chars[i].0;
            let end = chars.get(i + 1).map(|(idx, _)| *idx).unwrap_or(code.len());
            push_run(&mut runs, &code[start..end], COLOR_PLAIN);
            i += 1;
        }
    }
    let mut job = egui::text::LayoutJob::default();
    for (text, color) in runs {
        job.append(
            &text,
            0.0,
            egui::TextFormat {
                font_id: egui::FontId::monospace(font_size),
                color,
                ..Default::default()
            },
        );
    }
    job
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_ident_matches_vscode_palette() {
        assert_eq!(classify_ident("if", false), COLOR_CONTROL);
        assert_eq!(classify_ident("return", false), COLOR_CONTROL);
        assert_eq!(classify_ident("int4", false), COLOR_TYPE);
        assert_eq!(classify_ident("undefined8", false), COLOR_TYPE);
        assert_eq!(classify_ident("main", true), COLOR_FUNCTION);
        assert_eq!(classify_ident("local_10", false), COLOR_IDENT);
    }

    #[test]
    fn highlight_cpp_splits_comments_strings_numbers_and_keywords() {
        let code = "int4 main(int4 a) {\n  // hi\n  return \"x\" + 0x10;\n}\n";
        let job = highlight_cpp(code, 13.0);
        let colors: Vec<egui::Color32> = job.sections.iter().map(|s| s.format.color).collect();
        assert!(colors.contains(&COLOR_TYPE));
        assert!(colors.contains(&COLOR_FUNCTION));
        assert!(colors.contains(&COLOR_CONTROL));
        assert!(colors.contains(&COLOR_COMMENT));
        assert!(colors.contains(&COLOR_STRING));
        assert!(colors.contains(&COLOR_NUMBER));
        let rebuilt: String = job
            .sections
            .iter()
            .map(|s| &code[s.byte_range.clone()])
            .collect();
        assert_eq!(rebuilt, code);
    }
}

pub(crate) fn highlight_rdbg(code: &str, font_size: f32) -> egui::text::LayoutJob {
        let chars: Vec<(usize, char)> = code.char_indices().collect();
        let mut runs: Vec<(String, egui::Color32)> = Vec::new();
        let push_run = |runs: &mut Vec<(String, egui::Color32)>, text: &str, color: egui::Color32| {
            if text.is_empty() {
                return;
            }
            if let Some(last) = runs.last_mut() {
                if last.1 == color {
                    last.0.push_str(text);
                    return;
                }
            }
            runs.push((text.to_string(), color));
        };
        let mut line_start = true;
        let mut command_seen = false;
        let mut i = 0usize;
        while i < chars.len() {
            let c = chars[i].1;
            if c == '\n' {
                let start = chars[i].0;
                let end = chars.get(i + 1).map(|(idx, _)| *idx).unwrap_or(code.len());
                push_run(&mut runs, &code[start..end], COLOR_PLAIN);
                line_start = true;
                command_seen = false;
                i += 1;
                continue;
            }
            if line_start && c.is_whitespace() {
                let start = chars[i].0;
                let end = chars.get(i + 1).map(|(idx, _)| *idx).unwrap_or(code.len());
                push_run(&mut runs, &code[start..end], COLOR_PLAIN);
                i += 1;
                continue;
            }
            if line_start && (c == '#' || (c == '/' && chars.get(i + 1).map(|(_, ch)| *ch) == Some('/'))) {
                let start = chars[i].0;
                let mut j = i;
                while j < chars.len() && chars[j].1 != '\n' {
                    j += 1;
                }
                let end = if j < chars.len() { chars[j].0 } else { code.len() };
                push_run(&mut runs, &code[start..end], COLOR_COMMENT);
                i = j;
                continue;
            }
            if line_start {
                line_start = false;
                let start = chars[i].0;
                let is_directive = c == '@';
                let mut j = i + 1;
                while j < chars.len() && !chars[j].1.is_whitespace() {
                    j += 1;
                }
                let end = if j < chars.len() { chars[j].0 } else { code.len() };
                let color = if is_directive { COLOR_DIRECTIVE } else { COLOR_COMMAND };
                push_run(&mut runs, &code[start..end], color);
                command_seen = !is_directive;
                i = j;
                continue;
            }
            if !command_seen && c.is_whitespace() {
                let start = chars[i].0;
                let end = chars.get(i + 1).map(|(idx, _)| *idx).unwrap_or(code.len());
                push_run(&mut runs, &code[start..end], COLOR_PLAIN);
                i += 1;
                continue;
            }
            if c == '#' || (c == '/' && chars.get(i + 1).map(|(_, ch)| *ch) == Some('/')) {
                let start = chars[i].0;
                let mut j = i;
                while j < chars.len() && chars[j].1 != '\n' {
                    j += 1;
                }
                let end = if j < chars.len() { chars[j].0 } else { code.len() };
                push_run(&mut runs, &code[start..end], COLOR_COMMENT);
                i = j;
                continue;
            }
            if c == '"' || c == '\'' {
                let quote = c;
                let start = chars[i].0;
                let mut j = i + 1;
                while j < chars.len() {
                    if chars[j].1 == '\\' {
                        j += 2;
                        continue;
                    }
                    if chars[j].1 == quote {
                        j += 1;
                        break;
                    }
                    if chars[j].1 == '\n' {
                        break;
                    }
                    j += 1;
                }
                let j = j.min(chars.len());
                let end = if j < chars.len() { chars[j].0 } else { code.len() };
                push_run(&mut runs, &code[start..end], COLOR_STRING);
                i = j;
                continue;
            }
            if c.is_ascii_digit() {
                let start = chars[i].0;
                let mut j = i + 1;
                while j < chars.len() && (chars[j].1.is_ascii_alphanumeric() || chars[j].1 == 'x' || chars[j].1 == 'X') {
                    j += 1;
                }
                let end = if j < chars.len() { chars[j].0 } else { code.len() };
                push_run(&mut runs, &code[start..end], COLOR_NUMBER);
                i = j;
                continue;
            }
            let start = chars[i].0;
            let end = chars.get(i + 1).map(|(idx, _)| *idx).unwrap_or(code.len());
            push_run(&mut runs, &code[start..end], COLOR_PLAIN);
            i += 1;
        }
        let mut job = egui::text::LayoutJob::default();
        for (text, color) in runs {
            job.append(
                &text,
                0.0,
                egui::TextFormat {
                    font_id: egui::FontId::monospace(font_size),
                    color,
                    ..Default::default()
                },
            );
        }
        job
    }

#[cfg(test)]
mod rdbg_syntax_tests {
    use super::*;

    #[test]
    fn highlight_rdbg_colors_directives_commands_strings_and_comments() {
        let code = "@name Demo\n@action Open\nopen \"a.exe\" // load\nlog 0x10 # note\n";
        let job = highlight_rdbg(code, 13.0);
        let colors: Vec<egui::Color32> = job.sections.iter().map(|s| s.format.color).collect();
        assert!(colors.contains(&COLOR_DIRECTIVE));
        assert!(colors.contains(&COLOR_COMMAND));
        assert!(colors.contains(&COLOR_STRING));
        assert!(colors.contains(&COLOR_COMMENT));
        assert!(colors.contains(&COLOR_NUMBER));
        let _ = job.sections.len();
        assert!(!job.sections.is_empty());
    }
}
