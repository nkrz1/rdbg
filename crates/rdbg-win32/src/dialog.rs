use windows_sys::Win32::System::Com::{
    CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
};
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, GetSaveFileNameW, OFN_EXPLORER, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR,
    OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};

fn encode_wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn encode_filter(label: &str, pattern: &str) -> Vec<u16> {
    let mut units: Vec<u16> = Vec::new();
    for part in [format!("{label} ({pattern})"), pattern.to_string(), String::from("All files (*.*)"), String::from("*.*")] {
        units.extend(part.encode_utf16());
        units.push(0);
    }
    units.push(0);
    units
}

pub fn open_file_dialog(title: &str, filter_label: &str, filter_pattern: &str) -> Option<String> {
    let title_w = encode_wide(title);
    let filter_w = encode_filter(filter_label, filter_pattern);
    let mut buffer = vec![0u16; 4096];
    let com = unsafe {
        CoInitializeEx(
            std::ptr::null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        )
    };
    let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = std::ptr::null_mut();
    ofn.lpstrFilter = filter_w.as_ptr();
    ofn.lpstrFile = buffer.as_mut_ptr();
    ofn.nMaxFile = buffer.len() as u32;
    ofn.lpstrTitle = title_w.as_ptr();
    ofn.Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    let selected = unsafe { GetOpenFileNameW(&mut ofn) } != 0;
    if com >= 0 {
        unsafe { CoUninitialize() };
    }
    if !selected {
        return None;
    }
    let len = buffer.iter().position(|&unit| unit == 0).unwrap_or(buffer.len());
    String::from_utf16(&buffer[..len]).ok()
}

pub fn save_file_dialog(title: &str, filter_label: &str, filter_pattern: &str) -> Option<String> {
    let title_w = encode_wide(title);
    let filter_w = encode_filter(filter_label, filter_pattern);
    let mut buffer = vec![0u16; 4096];
    let com = unsafe {
        CoInitializeEx(
            std::ptr::null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        )
    };
    let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = std::ptr::null_mut();
    ofn.lpstrFilter = filter_w.as_ptr();
    ofn.lpstrFile = buffer.as_mut_ptr();
    ofn.nMaxFile = buffer.len() as u32;
    ofn.lpstrTitle = title_w.as_ptr();
    ofn.Flags = OFN_EXPLORER | OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    let selected = unsafe { GetSaveFileNameW(&mut ofn) } != 0;
    if com >= 0 {
        unsafe { CoUninitialize() };
    }
    if !selected {
        return None;
    }
    let len = buffer.iter().position(|&unit| unit == 0).unwrap_or(buffer.len());
    String::from_utf16(&buffer[..len]).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_encoding_has_double_null_terminator_and_pairs() {
        let encoded = encode_filter("Executable", "*.exe;*.dll");
        let parts: Vec<String> = encoded
            .split(|&unit| unit == 0)
            .filter(|part| !part.is_empty())
            .map(|part| String::from_utf16_lossy(part))
            .collect();
        assert_eq!(
            parts,
            vec![
                "Executable (*.exe;*.dll)",
                "*.exe;*.dll",
                "All files (*.*)",
                "*.*"
            ]
        );
        assert_eq!(encoded[encoded.len() - 1], 0);
        assert_eq!(encoded[encoded.len() - 2], 0);
    }

    #[test]
    fn wide_encoding_appends_terminator() {
        let encoded = encode_wide("PE");
        assert_eq!(encoded, vec![b'P' as u16, b'E' as u16, 0]);
    }
}
