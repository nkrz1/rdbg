use std::sync::OnceLock;

use rdbg_core::{Address, Arch, MemorySource};

use crate::session::CallstackFrame;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiArgument {
    pub name: String,
    pub value: u64,
    pub decoded: String,
}

#[derive(Debug, Clone)]
pub struct ApiCall {
    pub id: u64,
    pub tid: u32,
    pub name: String,
    pub module: String,
    pub address: Address,
    pub caller: Address,
    pub args: Vec<u64>,
    pub decoded_args: Vec<ApiArgument>,
    pub return_value: Option<u64>,
    pub status: String,
    pub duration_us: Option<u64>,
    pub callstack: Vec<CallstackFrame>,
    pub side_effect: Option<&'static str>,
    pub completed: bool,
}

impl ApiCall {
    pub fn matches_filter(&self, query: &str) -> bool {
        let query = query.trim();
        if query.is_empty() {
            return true;
        }
        query.split_whitespace().all(|token| self.matches_token(token))
    }

    fn matches_token(&self, token: &str) -> bool {
        let lower = token.to_ascii_lowercase();
        if let Some((key, value)) = lower.split_once('=') {
            let value = value.trim_matches('"');
            match key {
                "tid" => return self.tid.to_string().contains(value),
                "api" | "name" => return self.name.to_ascii_lowercase().contains(value),
                "dll" | "module" => return self.module.to_ascii_lowercase().contains(value),
                "status" => return self.status.to_ascii_lowercase().contains(value),
                "arg" | "args" => {
                    return self.decoded_args.iter().any(|arg| {
                        arg.name.to_ascii_lowercase().contains(value)
                            || arg.decoded.to_ascii_lowercase().contains(value)
                    });
                }
                "ret" => {
                    let ret = self.return_value.map(|v| format!("0x{v:x}")).unwrap_or_default();
                    return ret.contains(value);
                }
                "id" => return self.id.to_string().contains(value),
                _ => {}
            }
        }
        let haystack = self.search_text();
        haystack.contains(&lower)
    }

    fn search_text(&self) -> String {
        let args = self
            .decoded_args
            .iter()
            .map(|arg| arg.decoded.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        format!(
            "{} {} {} {} {:#x} {:#x} {} {}",
            self.id, self.tid, self.name, self.module, self.address, self.caller, self.status, args
        )
        .to_ascii_lowercase()
    }

    pub fn formatted_duration(&self) -> String {
        match self.duration_us {
            Some(us) => format_duration(us),
            None => String::from("..."),
        }
    }
}

pub fn format_duration(us: u64) -> String {
    if us < 1000 {
        format!("{us} us")
    } else if us < 1_000_000 {
        format!("{:.2} ms", us as f64 / 1000.0)
    } else {
        format!("{:.2} s", us as f64 / 1_000_000.0)
    }
}

pub fn filter_api_call_indices(calls: &[ApiCall], query: &str) -> Vec<usize> {
    calls
        .iter()
        .enumerate()
        .filter(|(_, call)| call.matches_filter(query))
        .map(|(index, _)| index)
        .collect()
}

/// Collects the first eight arguments of an API call at function entry.
/// x64 uses rcx/rdx/r8/r9 then stack slots after the return address and
/// shadow space; x86 uses stack slots after the return address.
pub fn collect_api_call_args(
    memory: &dyn MemorySource,
    regs: &rdbg_core::RegisterState,
    arch: Arch,
) -> Vec<u64> {
    match arch {
        Arch::X64 => {
            let mut args = vec![regs.rcx, regs.rdx, regs.r8, regs.r9];
            let mut raw = [0u8; 32];
            if memory
                .read_bytes(regs.rsp.wrapping_add(0x28), &mut raw)
                .is_ok()
            {
                for chunk in raw.chunks_exact(8) {
                    let mut value = [0u8; 8];
                    value.copy_from_slice(chunk);
                    args.push(u64::from_le_bytes(value));
                }
            } else {
                args.extend([0; 4]);
            }
            args
        }
        Arch::X86 => {
            let mut args = Vec::with_capacity(8);
            let mut raw = [0u8; 32];
            if memory
                .read_bytes(regs.rsp.wrapping_add(4), &mut raw)
                .is_ok()
            {
                for chunk in raw.chunks_exact(4) {
                    let mut value = [0u8; 4];
                    value.copy_from_slice(chunk);
                    args.push(u32::from_le_bytes(value) as u64);
                }
            } else {
                args.extend([0; 8]);
            }
            args
        }
    }
}

pub fn read_call_return_address(
    memory: &dyn MemorySource,
    regs: &rdbg_core::RegisterState,
    arch: Arch,
) -> Address {
    let ptr_size = match arch {
        Arch::X86 => 4usize,
        _ => 8usize,
    };
    let mut raw = [0u8; 8];
    if memory.read_bytes(regs.rsp, &mut raw[..ptr_size]).is_err() {
        return 0;
    }
    if ptr_size == 4 {
        u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as u64
    } else {
        u64::from_le_bytes(raw)
    }
}

pub fn decode_api_call_args(
    memory: &dyn MemorySource,
    api_name: &str,
    args: &[u64],
    arch: Arch,
) -> Vec<ApiArgument> {
    let lower = api_name
        .rsplit('!')
        .next()
        .unwrap_or(api_name)
        .to_ascii_lowercase();
    let wide = match arch {
        Arch::X86 => false,
        _ => true,
    };
    let count = api_arg_count(&lower).unwrap_or(4).min(args.len());
    let mut decoded = Vec::with_capacity(count);
    for (index, &value) in args[..count].iter().enumerate() {
        let (name, text) = decode_argument(memory, &lower, index, value, args, wide);
        decoded.push(ApiArgument {
            name,
            value,
            decoded: text,
        });
    }
    decoded
}

fn decode_argument(
    memory: &dyn MemorySource,
    api: &str,
    index: usize,
    value: u64,
    args: &[u64],
    wide_default: bool,
) -> (String, String) {
    let arg = |index: usize| args.get(index).copied().unwrap_or(0);
    let generic = || format!("arg{}", index + 1);
    let hex = |name: &str| (name.to_string(), format_pointer(value));
    let string = |memory: &dyn MemorySource, name: &str, wide: bool| {
        (
            name.to_string(),
            preview_string(memory, value, wide)
                .map(|s| quote_text(&s))
                .unwrap_or_else(|| format_pointer(value)),
        )
    };
    match api {
        "createfilew" | "createfilea" => {
            let is_wide = api.ends_with('w');
            match index {
                0 => string(memory, "lpFileName", is_wide),
                1 => ("dwDesiredAccess".into(), decode_access(value)),
                2 => ("dwShareMode".into(), decode_share(value)),
                3 => hex("lpSecurityAttributes"),
                4 => ("dwCreationDisposition".into(), decode_disposition(value)),
                5 => ("dwFlagsAndAttributes".into(), decode_file_flags(value)),
                _ => hex("hTemplateFile"),
            }
        }
        "readfile" => match index {
            0 => hex("hFile"),
            1 => ("lpBuffer".into(), format_buffer_pointer(memory, value, 32)),
            2 => ("nNumberOfBytesToRead".into(), format!("{value} ({value:#x})")),
            3 => hex("lpNumberOfBytesRead"),
            _ => hex("lpOverlapped"),
        },
        "writefile" => match index {
            0 => hex("hFile"),
            1 => (
                "lpBuffer".into(),
                format_buffer_preview(memory, value, arg(2).min(64) as usize),
            ),
            2 => ("nNumberOfBytesToWrite".into(), format!("{value} ({value:#x})")),
            3 => hex("lpNumberOfBytesWritten"),
            _ => hex("lpOverlapped"),
        },
        "loadlibraryw" | "loadlibrarya" => match index {
            0 => string(memory, "lpLibFileName", api.ends_with('w')),
            _ => hex(""),
        },
        "loadlibraryexw" | "loadlibraryexa" => match index {
            0 => string(memory, "lpLibFileName", api.ends_with('w')),
            1 => hex("hFile"),
            2 => ("dwFlags".into(), decode_load_flags(value)),
            _ => hex(""),
        },
        "getmodulehandlew" | "getmodulehandlea" => match index {
            0 if value == 0 => ("lpModuleName".into(), "NULL (main module)".into()),
            0 => string(memory, "lpModuleName", api.ends_with('w')),
            _ => hex(""),
        },
        "getprocaddress" => match index {
            0 => hex("hModule"),
            1 if value <= 0xffff => ("lpProcName".into(), format!("ordinal {value}")),
            1 => (
                "lpProcName".into(),
                read_c_string(memory, value, 128)
                    .map(|s| quote_text(&s))
                    .unwrap_or_else(|| format_pointer(value)),
            ),
            _ => hex(""),
        },
        "virtualalloc" => match index {
            0 => hex("lpAddress"),
            1 => ("dwSize".into(), format!("{value:#x} ({value})")),
            2 => ("flAllocationType".into(), decode_allocation_type(value)),
            3 => ("flProtect".into(), decode_protection(value)),
            _ => hex(""),
        },
        "virtualallocex" => match index {
            0 => hex("hProcess"),
            1 => hex("lpAddress"),
            2 => ("dwSize".into(), format!("{value:#x} ({value})")),
            3 => ("flAllocationType".into(), decode_allocation_type(value)),
            4 => ("flProtect".into(), decode_protection(value)),
            _ => hex(""),
        },
        "virtualprotect" => match index {
            0 => hex("lpAddress"),
            1 => ("dwSize".into(), format!("{value:#x} ({value})")),
            2 => ("flNewProtect".into(), decode_protection(value)),
            3 => hex("lpflOldProtect"),
            _ => hex(""),
        },
        "virtualprotectex" => match index {
            0 => hex("hProcess"),
            1 => hex("lpAddress"),
            2 => ("dwSize".into(), format!("{value:#x} ({value})")),
            3 => ("flNewProtect".into(), decode_protection(value)),
            4 => hex("lpflOldProtect"),
            _ => hex(""),
        },
        "virtualfree" | "virtualfreeex" => match index {
            0 => hex(if api == "virtualfree" { "lpAddress" } else { "hProcess" }),
            1 => ("dwSize".into(), format!("{value:#x} ({value})")),
            2 => ("dwFreeType".into(), decode_free_type(value)),
            _ => hex(""),
        },
        "closehandle" | "ntclose" | "zwclose" => match index {
            0 => hex("hObject"),
            _ => hex(""),
        },
        "heapalloc" => match index {
            0 => hex("hHeap"),
            1 => ("dwFlags".into(), decode_heap_flags(value)),
            2 => ("dwBytes".into(), format!("{value:#x} ({value})")),
            _ => hex(""),
        },
        "heapfree" => match index {
            0 => hex("hHeap"),
            1 => ("dwFlags".into(), decode_heap_flags(value)),
            2 => hex("lpMem"),
            _ => hex(""),
        },
        "regopenkeyexw" | "regopenkeyexa" | "regcreatekeyexw" | "regcreatekeyexa" => match index {
            0 => ("hKey".into(), decode_hkey(value)),
            1 => string(memory, "lpSubKey", api.ends_with('w')),
            2 if api.starts_with("regopen") => ("ulOptions".into(), format!("{value:#x}")),
            2 => hex("lpClass"),
            3 if api.starts_with("regopen") => ("samDesired".into(), decode_reg_access(value)),
            3 => ("dwOptions".into(), format!("{value:#x}")),
            _ => hex(""),
        },
        "regqueryvalueexw" | "regqueryvalueexa" => match index {
            0 => ("hKey".into(), decode_hkey(value)),
            1 => string(memory, "lpValueName", api.ends_with('w')),
            2 => hex("lpReserved"),
            3 => hex("lpType"),
            4 => hex("lpData"),
            _ => hex("lpcbData"),
        },
        "createprocessw" | "createprocessa" => {
            let is_wide = api.ends_with('w');
            match index {
                0 => string(memory, "lpApplicationName", is_wide),
                1 => string(memory, "lpCommandLine", is_wide),
                2 => hex("lpProcessAttributes"),
                3 => hex("lpThreadAttributes"),
                4 => ("bInheritHandles".into(), format!("{value} ({value:#x})")),
                5 => ("dwCreationFlags".into(), decode_create_flags(value)),
                6 => hex("lpEnvironment"),
                _ => string(memory, "lpCurrentDirectory", is_wide),
            }
        }
        "ntcreatefile" | "ntopenfile" | "zwcreatefile" | "zwopenfile" => match index {
            0 => hex("FileHandle"),
            1 => ("DesiredAccess".into(), decode_access(value)),
            2 => ("ObjectAttributes".into(), decode_object_attributes(memory, value)),
            3 => hex("IoStatusBlock"),
            4 => hex("AllocationSize"),
            5 => ("FileAttributes".into(), decode_file_flags(value)),
            6 => ("ShareAccess".into(), decode_share(value)),
            _ => ("CreateDisposition".into(), decode_disposition(value)),
        },
        "ntallocatevirtualmemory" | "zwallocatevirtualmemory" => match index {
            0 => hex("ProcessHandle"),
            1 => ("BaseAddress".into(), format_deref_pointer(memory, value, true)),
            2 => hex("ZeroBits"),
            3 => ("RegionSize".into(), format_deref_pointer(memory, value, false)),
            4 => ("AllocationType".into(), decode_allocation_type(value)),
            5 => ("Protect".into(), decode_protection(value)),
            _ => hex(""),
        },
        "ntprotectvirtualmemory" | "zwprotectvirtualmemory" => match index {
            0 => hex("ProcessHandle"),
            1 => ("BaseAddress".into(), format_deref_pointer(memory, value, true)),
            2 => ("RegionSize".into(), format_deref_pointer(memory, value, false)),
            3 => ("NewProtect".into(), decode_protection(value)),
            4 => hex("OldProtect"),
            _ => hex(""),
        },
        "ntwritevirtualmemory" | "zwritevirtualmemory" | "ntreadvirtualmemory"
        | "zwreadvirtualmemory" => match index {
            0 => hex("ProcessHandle"),
            1 => hex("BaseAddress"),
            2 => ("Buffer".into(), format_buffer_pointer(memory, value, 32)),
            3 => ("NumberOfBytes".into(), format!("{value:#x} ({value})")),
            4 => hex("NumberOfBytesTransferred"),
            _ => hex(""),
        },
        "writeprocessmemory" => match index {
            0 => hex("hProcess"),
            1 => hex("lpBaseAddress"),
            2 => (
                "lpBuffer".into(),
                format_buffer_preview(memory, value, arg(3).min(64) as usize),
            ),
            3 => ("nSize".into(), format!("{value:#x} ({value})")),
            4 => hex("lpNumberOfBytesWritten"),
            _ => hex(""),
        },
        "readprocessmemory" => match index {
            0 => hex("hProcess"),
            1 => hex("lpBaseAddress"),
            2 => ("lpBuffer".into(), format_buffer_pointer(memory, value, 32)),
            3 => ("nSize".into(), format!("{value:#x} ({value})")),
            4 => hex("lpNumberOfBytesRead"),
            _ => hex(""),
        },
        "createthread" => match index {
            0 => hex("lpThreadAttributes"),
            1 => ("dwStackSize".into(), format!("{value:#x}")),
            2 => hex("lpStartAddress"),
            3 => hex("lpParameter"),
            4 => ("dwCreationFlags".into(), decode_create_flags(value)),
            _ => hex("lpThreadId"),
        },
        "createremotethread" => match index {
            0 => hex("hProcess"),
            1 => hex("lpThreadAttributes"),
            2 => ("dwStackSize".into(), format!("{value:#x}")),
            3 => hex("lpStartAddress"),
            4 => hex("lpParameter"),
            5 => ("dwCreationFlags".into(), decode_create_flags(value)),
            _ => hex("lpThreadId"),
        },
        "waitforsingleobject" | "waitforsingleobjectex" => match index {
            0 => hex("hHandle"),
            1 => ("dwMilliseconds".into(), format_timeout(value)),
            _ => hex(""),
        },
        "messageboxw" | "messageboxa" => match index {
            0 => hex("hWnd"),
            1 => string(memory, "lpText", api.ends_with('w')),
            2 => string(memory, "lpCaption", api.ends_with('w')),
            3 => ("uType".into(), format!("{value:#x}")),
            _ => hex(""),
        },
        "findfirstfilew" | "findfirstfilea" => match index {
            0 => string(memory, "lpFileName", api.ends_with('w')),
            1 => hex("lpFindFileData"),
            _ => hex(""),
        },
        "deletefilew" | "deletefilea" | "createDirectoryw" | "createdirectorya"
        | "getfileattributesw" | "getfileattributesa" => match index {
            0 => string(memory, "lpFileName", api.ends_with('w')),
            _ => hex(""),
        },
        "getenvironmentvariablew" | "getenvironmentvariablea" => match index {
            0 => string(memory, "lpName", api.ends_with('w')),
            1 => hex("lpBuffer"),
            2 => ("nSize".into(), format!("{value:#x} ({value})")),
            _ => hex(""),
        },
        "outputdebugstringw" | "outputdebugstringa" => match index {
            0 => string(memory, "lpOutputString", api.ends_with('w')),
            _ => hex(""),
        },
        "createfilemappingw" | "createfilemappinga" => match index {
            0 => hex("hFile"),
            1 => hex("lpFileMappingAttributes"),
            2 => ("flProtect".into(), decode_protection(value)),
            3 => hex("dwMaximumSizeHigh"),
            4 => hex("dwMaximumSizeLow"),
            _ => string(memory, "lpName", api.ends_with('w')),
        },
        "mapviewoffile" => match index {
            0 => hex("hFileMappingObject"),
            1 => ("dwDesiredAccess".into(), decode_access(value)),
            2 => hex("dwFileOffsetHigh"),
            3 => hex("dwFileOffsetLow"),
            _ => ("dwNumberOfBytesToMap".into(), format!("{value:#x} ({value})")),
        },
        "unmapviewoffile" => match index {
            0 => hex("lpBaseAddress"),
            _ => hex(""),
        },
        "internetopenw" | "internetopena" => match index {
            0 => string(memory, "lpszAgent", api.ends_with('w')),
            1 => ("dwAccessType".into(), format!("{value:#x}")),
            2 => string(memory, "lpszProxy", api.ends_with('w')),
            3 => string(memory, "lpszProxyBypass", api.ends_with('w')),
            _ => ("dwFlags".into(), format!("{value:#x}")),
        },
        "internetopenurlw" | "internetopenurla" => match index {
            0 => hex("hInternet"),
            1 => string(memory, "lpszUrl", api.ends_with('w')),
            2 => string(memory, "lpszHeaders", api.ends_with('w')),
            3 => ("dwFlags".into(), format!("{value:#x}")),
            _ => hex("dwContext"),
        },
        "urldownloadtofilew" | "urldownloadtofilea" => match index {
            0 => hex("pCaller"),
            1 => string(memory, "szURL", api.ends_with('w')),
            2 => string(memory, "szFileName", api.ends_with('w')),
            3 => ("dwReserved".into(), format!("{value:#x}")),
            _ => hex("lpfnCB"),
        },
        "ntqueryinformationprocess" | "zwqueryinformationprocess" | "ntqueryinformationthread"
        | "zwqueryinformationthread" => match index {
            0 => hex("Handle"),
            1 => ("InformationClass".into(), format!("{value} ({value:#x})")),
            2 => hex("Information"),
            3 => ("InformationLength".into(), format!("{value:#x} ({value})")),
            _ => hex("ReturnLength"),
        },
        "createeventw" | "createeventa" => match index {
            0 => hex("lpEventAttributes"),
            1 => ("bManualReset".into(), format!("{value}")),
            2 => ("bInitialState".into(), format!("{value}")),
            _ => string(memory, "lpName", api.ends_with('w')),
        },
        "setevent" | "resetevent" => match index {
            0 => hex("hEvent"),
            _ => hex(""),
        },
        _ => {
            let name = generic();
            if value >= 0x10000 {
                if let Some(s) = preview_string(memory, value, wide_default) {
                    if is_readable_text(&s) {
                        return (name, quote_text(&s));
                    }
                }
            }
            (name, format_pointer(value))
        }
    }
}

fn preview_string(memory: &dyn MemorySource, address: u64, wide: bool) -> Option<String> {
    if wide {
        read_wide_string(memory, address, 256)
    } else {
        read_c_string(memory, address, 256)
    }
}

fn format_pointer(value: u64) -> String {
    if value == 0 {
        String::from("NULL")
    } else {
        format!("0x{value:x}")
    }
}

fn quote_text(text: &str) -> String {
    let escaped = text.replace('\r', "\\r").replace('\n', "\\n");
    format!("\"{escaped}\"")
}

fn is_readable_text(text: &str) -> bool {
    text.len() >= 3
        && text
            .chars()
            .all(|c| c.is_ascii_graphic() || matches!(c, ' ' | '\r' | '\n' | '\t'))
}

fn api_arg_count(api: &str) -> Option<usize> {
    let count = match api {
        "createfilew" | "createfilea" => 7,
        "readfile" | "writefile" => 5,
        "loadlibraryw" | "loadlibrarya" | "getmodulehandlew" | "getmodulehandlea" => 1,
        "loadlibraryexw" | "loadlibraryexa" => 3,
        "getprocaddress" => 2,
        "virtualalloc" => 4,
        "virtualallocex" => 5,
        "virtualprotect" => 4,
        "virtualfree" => 3,
        "virtualprotectex" => 5,
        "virtualfreeex" => 4,
        "closehandle" | "ntclose" | "zwclose" => 1,
        "heapalloc" => 3,
        "heapfree" => 3,
        "regopenkeyexw" | "regopenkeyexa" => 5,
        "regcreatekeyexw" | "regcreatekeyexa" => 9,
        "regqueryvalueexw" | "regqueryvalueexa" => 6,
        "createprocessw" | "createprocessa" => 8,
        "ntcreatefile" | "zwcreatefile" => 11,
        "ntopenfile" | "zwopenfile" => 6,
        "ntallocatevirtualmemory" | "zwallocatevirtualmemory" => 6,
        "ntprotectvirtualmemory" | "zwprotectvirtualmemory" => 5,
        "ntwritevirtualmemory" | "zwritevirtualmemory" => 5,
        "ntreadvirtualmemory" | "zwreadvirtualmemory" => 5,
        "writeprocessmemory" | "readprocessmemory" => 5,
        "createthread" => 6,
        "createremotethread" => 7,
        "waitforsingleobject" | "waitforsingleobjectex" => 2,
        "messageboxw" | "messageboxa" => 4,
        "findfirstfilew" | "findfirstfilea" => 2,
        "deletefilew" | "deletefilea" | "createdirectoryw" | "createdirectorya" => 1,
        "getfileattributesw" | "getfileattributesa" => 1,
        "getenvironmentvariablew" | "getenvironmentvariablea" => 3,
        "outputdebugstringw" | "outputdebugstringa" => 1,
        "createfilemappingw" | "createfilemappinga" => 6,
        "mapviewoffile" => 5,
        "unmapviewoffile" => 1,
        "internetopenw" | "internetopena" => 5,
        "internetopenurlw" | "internetopenurla" => 5,
        "urldownloadtofilew" | "urldownloadtofilea" => 5,
        "ntqueryinformationprocess" | "zwqueryinformationprocess" => 5,
        "ntqueryinformationthread" | "zwqueryinformationthread" => 5,
        "createeventw" | "createeventa" => 4,
        "setevent" | "resetevent" => 1,
        _ => return None,
    };
    Some(count)
}

pub fn read_wide_string(memory: &dyn MemorySource, address: u64, max_chars: usize) -> Option<String> {
    if address < 0x10000 {
        return None;
    }
    let mut raw = vec![0u8; max_chars * 2];
    let read = memory.read_bytes(address, &mut raw).ok()?;
    if read < 2 {
        return None;
    }
    let mut units = Vec::new();
    for chunk in raw[..read - (read % 2)].chunks_exact(2) {
        let code = u16::from_le_bytes([chunk[0], chunk[1]]);
        if code == 0 {
            break;
        }
        units.push(code);
    }
    if units.is_empty() {
        return None;
    }
    let text = String::from_utf16_lossy(&units);
    is_readable_text(&text).then_some(text)
}

pub fn read_c_string(memory: &dyn MemorySource, address: u64, max_len: usize) -> Option<String> {
    if address < 0x10000 {
        return None;
    }
    let mut raw = vec![0u8; max_len];
    let read = memory.read_bytes(address, &mut raw).ok()?;
    let end = raw[..read].iter().position(|&b| b == 0).unwrap_or(read);
    if end == 0 {
        return None;
    }
    let text = String::from_utf8_lossy(&raw[..end]).to_string();
    is_readable_text(&text).then_some(text)
}

fn format_buffer_preview(memory: &dyn MemorySource, address: u64, len: usize) -> String {
    if address < 0x10000 {
        return String::from("NULL");
    }
    let len = len.min(64);
    if len == 0 {
        return format!("0x{address:x}");
    }
    let mut raw = vec![0u8; len];
    let read = memory.read_bytes(address, &mut raw).unwrap_or(0);
    if read == 0 {
        return format!("0x{address:x}");
    }
    let bytes = &raw[..read];
    let printable = bytes
        .iter()
        .filter(|b| b.is_ascii_graphic() || **b == b' ')
        .count();
    if printable * 2 >= bytes.len() {
        let text = String::from_utf8_lossy(bytes);
        format!("0x{address:x} {}", quote_text(&text))
    } else {
        let hex = bytes
            .iter()
            .take(16)
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" ");
        let suffix = if read > 16 { " ..." } else { "" };
        format!("0x{address:x} [{hex}{suffix}]")
    }
}

fn format_buffer_pointer(memory: &dyn MemorySource, address: u64, len: usize) -> String {
    if address < 0x10000 {
        return String::from("NULL");
    }
    let mut raw = vec![0u8; len];
    if let Ok(read) = memory.read_bytes(address, &mut raw) {
        if read >= 4 {
            let printable = raw[..read]
                .iter()
                .filter(|b| b.is_ascii_graphic() || **b == b' ')
                .count();
            if printable * 2 >= read {
                let text = String::from_utf8_lossy(&raw[..read]);
                let trimmed = text.trim_end_matches('\0');
                if is_readable_text(trimmed) {
                    return format!("0x{address:x} {}", quote_text(trimmed));
                }
            }
        }
    }
    format!("0x{address:x}")
}

fn format_deref_pointer(memory: &dyn MemorySource, address: u64, is_address: bool) -> String {
    if address < 0x10000 {
        return String::from("NULL");
    }
    let mut raw = [0u8; 8];
    if memory.read_bytes(address, &mut raw).is_ok() {
        let value = u64::from_le_bytes(raw);
        if value != 0 {
            if is_address {
                return format!("0x{address:x} -> *0x{value:x}");
            }
            return format!("0x{address:x} -> *0x{value:x} ({value})");
        }
    }
    format!("0x{address:x}")
}

fn decode_object_attributes(memory: &dyn MemorySource, address: u64) -> String {
    if address < 0x10000 {
        return String::from("NULL");
    }
    let mut raw = [0u8; 0x20];
    if memory.read_bytes(address, &mut raw).is_err() {
        return format!("0x{address:x}");
    }
    let length = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let name_ptr = u64::from_le_bytes([
        raw[0x10], raw[0x11], raw[0x12], raw[0x13], raw[0x14], raw[0x15], raw[0x16], raw[0x17],
    ]);
    let mut name = String::new();
    if name_ptr >= 0x10000 {
        let mut us = [0u8; 16];
        if memory.read_bytes(name_ptr, &mut us).is_ok() {
            let len = u16::from_le_bytes([us[0], us[1]]) as usize;
            let buffer = u64::from_le_bytes([
                us[8], us[9], us[10], us[11], us[12], us[13], us[14], us[15],
            ]);
            if buffer >= 0x10000 && len > 0 {
                let mut name_raw = vec![0u8; len.min(512)];
                if memory.read_bytes(buffer, &mut name_raw).is_ok() {
                    let text = String::from_utf16_lossy(
                        &name_raw
                            .chunks_exact(2)
                            .map(|c| u16::from_le_bytes([c[0], c[1]]))
                            .collect::<Vec<_>>(),
                    );
                    if is_readable_text(&text) {
                        name = format!("ObjectName={}", quote_text(&text));
                    }
                }
            }
        }
    }
    if name.is_empty() {
        format!("0x{address:x} {{Length={length}}}")
    } else {
        format!("0x{address:x} {{Length={length}, RootDirectory=NULL, {name}}}")
    }
}

pub fn decode_access(value: u64) -> String {
    if value == 0 {
        return String::from("0 (no access)");
    }
    let mut names: Vec<&str> = Vec::new();
    let mut remaining = value;
    let flags: &[(u64, &str)] = &[
        (0x1000_0000, "GENERIC_ALL"),
        (0x8000_0000, "GENERIC_READ"),
        (0x4000_0000, "GENERIC_WRITE"),
        (0x2000_0000, "GENERIC_EXECUTE"),
        (0x0001_0000, "DELETE"),
        (0x0002_0000, "READ_CONTROL"),
        (0x0004_0000, "WRITE_DAC"),
        (0x0008_0000, "WRITE_OWNER"),
        (0x0010_0000, "SYNCHRONIZE"),
        (0x0000_0001, "FILE_READ_DATA"),
        (0x0000_0002, "FILE_WRITE_DATA"),
        (0x0000_0004, "FILE_APPEND_DATA"),
        (0x0000_0008, "FILE_READ_EA"),
        (0x0000_0010, "FILE_WRITE_EA"),
        (0x0000_0020, "FILE_EXECUTE"),
        (0x0000_0040, "FILE_DELETE_CHILD"),
        (0x0000_0080, "FILE_READ_ATTRIBUTES"),
        (0x0000_0100, "FILE_WRITE_ATTRIBUTES"),
    ];
    for (bit, name) in flags {
        if remaining & bit != 0 {
            names.push(name);
            remaining &= !bit;
        }
    }
    if remaining != 0 {
        names.push("");
    }
    let joined = names
        .iter()
        .filter(|name| !name.is_empty())
        .copied()
        .collect::<Vec<_>>()
        .join("|");
    if remaining != 0 {
        format!("0x{value:x} ({joined})")
    } else if joined.is_empty() {
        format!("0x{value:x}")
    } else {
        format!("{joined} ({value:#x})")
    }
}

pub fn decode_share(value: u64) -> String {
    match value {
        0 => String::from("0 (exclusive)"),
        1 => String::from("FILE_SHARE_READ"),
        2 => String::from("FILE_SHARE_WRITE"),
        3 => String::from("FILE_SHARE_READ|FILE_SHARE_WRITE"),
        4 => String::from("FILE_SHARE_DELETE"),
        7 => String::from("FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE"),
        _ => format!("0x{value:x}"),
    }
}

pub fn decode_disposition(value: u64) -> String {
    let name = match value {
        1 => "CREATE_NEW",
        2 => "CREATE_ALWAYS",
        3 => "OPEN_EXISTING",
        4 => "OPEN_ALWAYS",
        5 => "TRUNCATE_EXISTING",
        _ => return format!("0x{value:x}"),
    };
    format!("{name} ({value})")
}

pub fn decode_protection(value: u64) -> String {
    let base = (value & 0xff) as u32;
    let name = match base {
        0x01 => "PAGE_NOACCESS",
        0x02 => "PAGE_READONLY",
        0x04 => "PAGE_READWRITE",
        0x08 => "PAGE_WRITECOPY",
        0x10 => "PAGE_EXECUTE",
        0x20 => "PAGE_EXECUTE_READ",
        0x40 => "PAGE_EXECUTE_READWRITE",
        0x80 => "PAGE_EXECUTE_WRITECOPY",
        _ => "PAGE_UNKNOWN",
    };
    let mut extra = Vec::new();
    if value & 0x100 != 0 {
        extra.push("PAGE_GUARD");
    }
    if value & 0x200 != 0 {
        extra.push("PAGE_NOCACHE");
    }
    if value & 0x400 != 0 {
        extra.push("PAGE_WRITECOMBINE");
    }
    if extra.is_empty() {
        format!("{name} (0x{value:x})")
    } else {
        format!("{name}|{} (0x{value:x})", extra.join("|"))
    }
}

pub fn decode_allocation_type(value: u64) -> String {
    let flags: &[(u64, &str)] = &[
        (0x0000_1000, "MEM_COMMIT"),
        (0x0000_2000, "MEM_RESERVE"),
        (0x0000_4000, "MEM_DECOMMIT"),
        (0x0000_8000, "MEM_RELEASE"),
        (0x0008_0000, "MEM_RESET"),
        (0x0010_0000, "MEM_TOP_DOWN"),
        (0x0020_0000, "MEM_WRITE_WATCH"),
        (0x0040_0000, "MEM_PHYSICAL"),
        (0x2000_0000, "MEM_LARGE_PAGES"),
    ];
    decode_bit_flags(value, flags)
}

fn decode_free_type(value: u64) -> String {
    match value {
        0x4000 => String::from("MEM_DECOMMIT (0x4000)"),
        0x8000 => String::from("MEM_RELEASE (0x8000)"),
        _ => format!("0x{value:x}"),
    }
}

fn decode_file_flags(value: u64) -> String {
    let flags: &[(u64, &str)] = &[
        (0x0100_0000, "FILE_ATTRIBUTE_TEMPORARY"),
        (0x0200_0000, "FILE_FLAG_WRITE_THROUGH"),
        (0x0400_0000, "FILE_FLAG_OVERLAPPED"),
        (0x0800_0000, "FILE_FLAG_NO_BUFFERING"),
        (0x1000_0000, "FILE_FLAG_RANDOM_ACCESS"),
        (0x2000_0000, "FILE_FLAG_SEQUENTIAL_SCAN"),
        (0x4000_0000, "FILE_FLAG_DELETE_ON_CLOSE"),
        (0x8000_0000, "FILE_FLAG_BACKUP_SEMANTICS"),
        (0x0000_0001, "FILE_ATTRIBUTE_READONLY"),
        (0x0000_0002, "FILE_ATTRIBUTE_HIDDEN"),
        (0x0000_0004, "FILE_ATTRIBUTE_SYSTEM"),
        (0x0000_0020, "FILE_ATTRIBUTE_ARCHIVE"),
        (0x0000_0080, "FILE_ATTRIBUTE_NORMAL"),
        (0x0000_1000, "FILE_ATTRIBUTE_OFFLINE"),
        (0x0000_2000, "FILE_ATTRIBUTE_NOT_CONTENT_INDEXED"),
    ];
    decode_bit_flags(value, flags)
}

fn decode_create_flags(value: u64) -> String {
    let flags: &[(u64, &str)] = &[
        (0x0000_0001, "DEBUG_PROCESS"),
        (0x0000_0002, "DEBUG_ONLY_THIS_PROCESS"),
        (0x0000_0004, "CREATE_SUSPENDED"),
        (0x0000_0008, "DETACHED_PROCESS"),
        (0x0000_0010, "CREATE_NEW_CONSOLE"),
        (0x0000_0020, "NORMAL_PRIORITY_CLASS"),
        (0x0000_0040, "IDLE_PRIORITY_CLASS"),
        (0x0000_0080, "HIGH_PRIORITY_CLASS"),
        (0x0000_0200, "CREATE_NEW_PROCESS_GROUP"),
        (0x0000_0400, "CREATE_UNICODE_ENVIRONMENT"),
        (0x0000_0800, "CREATE_SEPARATE_WOW_VDM"),
        (0x0000_1000, "CREATE_SHARED_WOW_VDM"),
        (0x0000_4000, "CREATE_DEFAULT_ERROR_MODE"),
        (0x0008_0000, "CREATE_NO_WINDOW"),
        (0x0100_0000, "CREATE_BREAKAWAY_FROM_JOB"),
        (0x0400_0000, "CREATE_NO_WINDOW"),
    ];
    decode_bit_flags(value, flags)
}

fn decode_load_flags(value: u64) -> String {
    match value {
        0 => String::from("0"),
        1 => String::from("DONT_RESOLVE_DLL_REFERENCES (1)"),
        2 => String::from("LOAD_LIBRARY_AS_DATAFILE (2)"),
        8 => String::from("LOAD_WITH_ALTERED_SEARCH_PATH (8)"),
        0x10 => String::from("LOAD_IGNORE_CODE_AUTHZ_LEVEL (0x10)"),
        0x20 => String::from("LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE (0x20)"),
        0x40 => String::from("LOAD_LIBRARY_AS_IMAGE_RESOURCE (0x40)"),
        _ => format!("0x{value:x}"),
    }
}

fn decode_heap_flags(value: u64) -> String {
    match value {
        0 => String::from("0"),
        8 => String::from("HEAP_ZERO_MEMORY (8)"),
        1 => String::from("HEAP_NO_SERIALIZE (1)"),
        _ => format!("0x{value:x}"),
    }
}

fn decode_reg_access(value: u64) -> String {
    let flags: &[(u64, &str)] = &[
        (0x0001, "KEY_QUERY_VALUE"),
        (0x0002, "KEY_SET_VALUE"),
        (0x0004, "KEY_CREATE_SUB_KEY"),
        (0x0008, "KEY_ENUMERATE_SUB_KEYS"),
        (0x0010, "KEY_NOTIFY"),
        (0x0020, "KEY_CREATE_LINK"),
        (0x0100, "KEY_WOW64_64KEY"),
        (0x0200, "KEY_WOW64_32KEY"),
        (0x0002_0006, "KEY_WRITE"),
        (0x0002_0019, "KEY_READ"),
        (0x0002_0000, "KEY_READ"),
        (0x000F_003F, "KEY_ALL_ACCESS"),
    ];
    if value == 0x000F_003F {
        return String::from("KEY_ALL_ACCESS (0xF003F)");
    }
    decode_bit_flags(value, flags)
}

fn decode_hkey(value: u64) -> String {
    let name = match value {
        0x8000_0000 => "HKEY_CLASSES_ROOT",
        0x8000_0001 => "HKEY_CURRENT_USER",
        0x8000_0002 => "HKEY_LOCAL_MACHINE",
        0x8000_0003 => "HKEY_USERS",
        0x8000_0004 => "HKEY_PERFORMANCE_DATA",
        0x8000_0005 => "HKEY_CURRENT_CONFIG",
        _ => return format_pointer(value),
    };
    format!("{name} (0x{value:x})")
}

fn format_timeout(value: u64) -> String {
    if value == 0xffff_ffff {
        String::from("INFINITE")
    } else {
        format!("{value} ms")
    }
}

fn decode_bit_flags(value: u64, flags: &[(u64, &str)]) -> String {
    if value == 0 {
        return String::from("0");
    }
    let mut remaining = value;
    let mut names = Vec::new();
    for (bit, name) in flags {
        if remaining & bit == *bit && *bit != 0 {
            if !names.contains(name) {
                names.push(*name);
            }
            remaining &= !*bit;
        }
    }
    if remaining == 0 {
        format!("{} (0x{value:x})", names.join("|"))
    } else if names.is_empty() {
        format!("0x{value:x}")
    } else {
        format!("{}|0x{remaining:x} (0x{value:x})", names.join("|"))
    }
}

pub fn ntstatus_name(value: u64) -> Option<&'static str> {
    let code = value as u32;
    match code {
        0x0000_0000 => Some("STATUS_SUCCESS"),
        0x0000_0001 => Some("STATUS_WAIT_1"),
        0x0000_0102 => Some("STATUS_TIMEOUT"),
        0x0000_0108 => Some("STATUS_PENDING"),
        0x4000_0024 => Some("STATUS_NO_YIELD_PERFORMED"),
        0x8000_0002 => Some("STATUS_DATATYPE_MISALIGNMENT"),
        0x8000_0005 => Some("STATUS_BUFFER_OVERFLOW"),
        0xC000_0001 => Some("STATUS_UNSUCCESSFUL"),
        0xC000_0004 => Some("STATUS_INFO_LENGTH_MISMATCH"),
        0xC000_0005 => Some("STATUS_ACCESS_VIOLATION"),
        0xC000_0008 => Some("STATUS_INVALID_HANDLE"),
        0xC000_000D => Some("STATUS_INVALID_PARAMETER"),
        0xC000_000F => Some("STATUS_NO_SUCH_FILE"),
        0xC000_0016 => Some("STATUS_INVALID_DEVICE_REQUEST"),
        0xC000_0022 => Some("STATUS_ACCESS_DENIED"),
        0xC000_0023 => Some("STATUS_BUFFER_TOO_SMALL"),
        0xC000_0034 => Some("STATUS_OBJECT_NAME_NOT_FOUND"),
        0xC000_0035 => Some("STATUS_OBJECT_NAME_COLLISION"),
        0xC000_003A => Some("STATUS_OBJECT_PATH_NOT_FOUND"),
        0xC000_0043 => Some("STATUS_SHARING_VIOLATION"),
        0xC000_0054 => Some("STATUS_FILE_LOCK_CONFLICT"),
        0xC000_009F => Some("STATUS_OBJECT_NAME_INVALID"),
        0xC000_00BB => Some("STATUS_NOT_SUPPORTED"),
        0xC000_0101 => Some("STATUS_ABANDONED"),
        0xC000_0102 => Some("STATUS_FILE_CLOSED"),
        0xC000_0182 => Some("STATUS_USER_APC"),
        0xC000_0353 => Some("STATUS_PORT_NOT_SET"),
        _ => None,
    }
}

pub fn win32_error_name(code: u32) -> Option<&'static str> {
    match code {
        0 => Some("ERROR_SUCCESS"),
        1 => Some("ERROR_INVALID_FUNCTION"),
        2 => Some("ERROR_FILE_NOT_FOUND"),
        3 => Some("ERROR_PATH_NOT_FOUND"),
        4 => Some("ERROR_TOO_MANY_OPEN_FILES"),
        5 => Some("ERROR_ACCESS_DENIED"),
        6 => Some("ERROR_INVALID_HANDLE"),
        8 => Some("ERROR_NOT_ENOUGH_MEMORY"),
        11 => Some("ERROR_BAD_FORMAT"),
        13 => Some("ERROR_INVALID_DATA"),
        14 => Some("ERROR_OUTOFMEMORY"),
        15 => Some("ERROR_INVALID_DRIVE"),
        32 => Some("ERROR_SHARING_VIOLATION"),
        33 => Some("ERROR_LOCK_VIOLATION"),
        50 => Some("ERROR_NOT_SUPPORTED"),
        79 => Some("ERROR_FILE_NOT_FOUND"),
        80 => Some("ERROR_FILE_EXISTS"),
        87 => Some("ERROR_INVALID_PARAMETER"),
        122 => Some("ERROR_INSUFFICIENT_BUFFER"),
        123 => Some("ERROR_INVALID_NAME"),
        126 => Some("ERROR_MOD_NOT_FOUND"),
        127 => Some("ERROR_PROC_NOT_FOUND"),
        183 => Some("ERROR_ALREADY_EXISTS"),
        203 => Some("ERROR_ENVVAR_NOT_FOUND"),
        231 => Some("ERROR_PIPE_BUSY"),
        258 => Some("ERROR_WAIT_TIMEOUT"),
        259 => Some("ERROR_NO_MORE_ITEMS"),
        487 => Some("ERROR_INVALID_ADDRESS"),
        998 => Some("ERROR_NOACCESS"),
        997 => Some("ERROR_OVERLAPPED"),
        1003 => Some("ERROR_CAN_NOT_COMPLETE"),
        1008 => Some("ERROR_NO_TOKEN"),
        1314 => Some("ERROR_PRIVILEGE_NOT_HELD"),
        2250 => Some("ERROR_ACCESS_DENIED"),
        _ => None,
    }
}

fn decode_win32_error(code: u32) -> String {
    match win32_error_name(code) {
        Some(name) => format!("{name} ({code})"),
        None => format!("ERROR_{code} (0x{code:08x})"),
    }
}

fn api_base_name(api_name: &str) -> String {
    api_name
        .rsplit('!')
        .next()
        .unwrap_or(api_name)
        .to_ascii_lowercase()
}

fn is_nt_api(lower: &str) -> bool {
    lower.starts_with("nt") || lower.starts_with("zw")
}

fn is_handle_api(lower: &str) -> bool {
    matches!(
        lower,
        "createfilew"
            | "createfilea"
            | "createfilemappingw"
            | "createfilemappinga"
            | "openprocess"
            | "openthread"
            | "createeventw"
            | "createeventa"
            | "findfirstfilew"
            | "findfirstfilea"
    )
}

fn is_pointer_api(lower: &str) -> bool {
    matches!(
        lower,
        "virtualalloc"
            | "virtualallocex"
            | "mapviewoffile"
            | "heapalloc"
            | "loadlibraryw"
            | "loadlibrarya"
            | "loadlibraryexw"
            | "loadlibraryexa"
            | "getmodulehandlew"
            | "getmodulehandlea"
            | "getprocaddress"
            | "createeventw"
            | "createeventa"
    )
}

/// Produces the semantic status text for a return value.
pub fn decode_return_status(api_name: &str, ret: u64, last_error: Option<u32>) -> String {
    let lower = api_base_name(api_name);
    if is_nt_api(&lower) {
        return match ntstatus_name(ret) {
            Some(name) => {
                if (ret as u32) < 0x8000_0000 {
                    format!("{name} (0x{ret:x})")
                } else {
                    format!("{name} (0x{:08X})", ret as u32)
                }
            }
            None => format!("0x{:08X}", ret as u32),
        };
    }
    if lower == "waitforsingleobject" || lower == "waitforsingleobjectex" {
        return match ret as u32 {
            0x0000_0000 => String::from("WAIT_OBJECT_0 (0)"),
            0x0000_0080 => String::from("WAIT_ABANDONED (0x80)"),
            0x0000_0102 => String::from("WAIT_TIMEOUT (258)"),
            0xFFFF_FFFF => String::from("WAIT_FAILED (0xFFFFFFFF)"),
            other => format!("WAIT_{other:#x}"),
        };
    }
    if lower == "getlasterror" {
        let code = ret as u32;
        return decode_win32_error(code);
    }
    let failed = if is_handle_api(&lower) {
        ret == 0xFFFF_FFFF_FFFF_FFFF || ret == 0xFFFF_FFFF || ret == 0
    } else if lower == "getfileattributesw" || lower == "getfileattributesa" {
        ret == 0xFFFF_FFFF_FFFF_FFFF || ret == 0xFFFF_FFFF
    } else if is_pointer_api(&lower) {
        ret == 0
    } else {
        ret == 0 && last_error != Some(0)
    };
    if failed {
        match last_error {
            Some(code) if code != 0 => decode_win32_error(code),
            Some(_) => String::from("FAILED (last error 0)"),
            None => String::from("FAILED"),
        }
    } else {
        String::from("SUCCESS")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiExportFormat {
    Json,
    Csv,
}

pub fn parse_export_format(token: &str) -> Option<ApiExportFormat> {
    match token.to_ascii_lowercase().as_str() {
        "json" => Some(ApiExportFormat::Json),
        "csv" => Some(ApiExportFormat::Csv),
        _ => None,
    }
}

pub fn api_calls_to_json(calls: &[ApiCall]) -> String {
    let mut out = String::from("[\n");
    for (index, call) in calls.iter().enumerate() {
        out.push_str("  {\n");
        out.push_str(&format!("    \"id\": {},\n", call.id));
        out.push_str(&format!("    \"tid\": {},\n", call.tid));
        out.push_str(&format!("    \"api\": \"{}\",\n", json_escape(&call.name)));
        out.push_str(&format!("    \"module\": \"{}\",\n", json_escape(&call.module)));
        out.push_str(&format!("    \"address\": \"0x{:x}\",\n", call.address));
        out.push_str(&format!("    \"caller\": \"0x{:x}\",\n", call.caller));
        out.push_str("    \"args\": [\n");
        for (arg_index, arg) in call.decoded_args.iter().enumerate() {
            let comma = if arg_index + 1 < call.decoded_args.len() { "," } else { "" };
            out.push_str(&format!(
                "      {{\"name\": \"{}\", \"value\": \"0x{:x}\", \"decoded\": \"{}\"}}{}\n",
                json_escape(&arg.name),
                arg.value,
                json_escape(&arg.decoded),
                comma
            ));
        }
        out.push_str("    ],\n");
        let ret = call
            .return_value
            .map(|v| format!("\"0x{v:x}\""))
            .unwrap_or_else(|| String::from("null"));
        out.push_str(&format!("    \"return_value\": {ret},\n"));
        out.push_str(&format!("    \"status\": \"{}\",\n", json_escape(&call.status)));
        let duration = call
            .duration_us
            .map(|v| v.to_string())
            .unwrap_or_else(|| String::from("null"));
        out.push_str(&format!("    \"duration_us\": {duration},\n"));
        let side_effect = call
            .side_effect
            .map(|s| format!("\"{}\"", json_escape(s)))
            .unwrap_or_else(|| String::from("null"));
        out.push_str(&format!("    \"side_effect\": {side_effect},\n"));
        out.push_str(&format!("    \"completed\": {},\n", call.completed));
        out.push_str("    \"callstack\": [\n");
        for (frame_index, frame) in call.callstack.iter().enumerate() {
            let comma = if frame_index + 1 < call.callstack.len() { "," } else { "" };
            out.push_str(&format!(
                "      {{\"address\": \"0x{:x}\", \"symbol\": \"{}\", \"via\": \"{}\"}}{}\n",
                frame.address,
                json_escape(&frame.symbol),
                json_escape(&frame.via),
                comma
            ));
        }
        out.push_str("    ]\n");
        let comma = if index + 1 < calls.len() { "," } else { "" };
        out.push_str(&format!("  }}{comma}\n"));
    }
    out.push_str("]\n");
    out
}

/// One-line argument summary for the API Calls table.
pub fn format_api_call_args_compact(call: &ApiCall) -> String {
    call.decoded_args
        .iter()
        .map(|arg| {
            let decoded = arg.decoded.replace(['\r', '\n'], " ");
            format!("{}={}", arg.name, decoded)
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn csv_escape(text: &str) -> String {
    if text.contains(',') || text.contains('"') || text.contains('\n') || text.contains('\r') {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text.to_string()
    }
}

pub fn api_calls_to_csv(calls: &[ApiCall]) -> String {
    let mut out = String::from(
        "id,tid,api,module,address,caller,args,return_value,status,duration_us,duration_ms,callstack,side_effect\n",
    );
    for call in calls {
        let args = call
            .decoded_args
            .iter()
            .map(|arg| format!("{}={}", arg.name, arg.decoded))
            .collect::<Vec<_>>()
            .join("; ");
        let stack = call
            .callstack
            .iter()
            .map(|frame| format!("0x{:x} {}", frame.address, frame.symbol))
            .collect::<Vec<_>>()
            .join(" <- ");
        let ret = call
            .return_value
            .map(|v| format!("0x{v:x}"))
            .unwrap_or_default();
        let duration_us = call
            .duration_us
            .map(|v| v.to_string())
            .unwrap_or_default();
        let duration_ms = call
            .duration_us
            .map(|v| format!("{:.3}", v as f64 / 1000.0))
            .unwrap_or_default();
        let fields = [
            call.id.to_string(),
            call.tid.to_string(),
            call.name.clone(),
            call.module.clone(),
            format!("0x{:x}", call.address),
            format!("0x{:x}", call.caller),
            args,
            ret,
            call.status.clone(),
            duration_us,
            duration_ms,
            stack,
            call.side_effect.unwrap_or("").to_string(),
        ];
        out.push_str(
            &fields
                .iter()
                .map(|field| csv_escape(field))
                .collect::<Vec<_>>()
                .join(","),
        );
        out.push('\n');
    }
    out
}

pub fn format_api_calls(calls: &[ApiCall]) -> Vec<String> {
    if calls.is_empty() {
        return vec![String::from("(no api calls)")];
    }
    calls
        .iter()
        .enumerate()
        .map(|(index, call)| format_api_call_line(index + 1, call))
        .collect()
}

pub fn format_filtered_api_calls(calls: &[ApiCall], query: &str) -> Vec<String> {
    let indices = filter_api_call_indices(calls, query);
    if indices.is_empty() {
        return vec![String::from("(no api calls)")];
    }
    indices
        .into_iter()
        .map(|index| format_api_call_line(index + 1, &calls[index]))
        .collect()
}

pub fn format_api_call_line(index: usize, call: &ApiCall) -> String {
    let module = if call.module.is_empty() {
        String::new()
    } else {
        format!("{}!", call.module)
    };
    let args = call
        .decoded_args
        .iter()
        .map(|arg| format!("{}={}", arg.name, arg.decoded))
        .collect::<Vec<_>>()
        .join(", ");
    let ret = call
        .return_value
        .map(|v| format!("0x{v:x}"))
        .unwrap_or_else(|| String::from("..."));
    let duration = call
        .duration_us
        .map(format_duration)
        .unwrap_or_else(|| String::from("..."));
    let effect = call
        .side_effect
        .map(|kind| format!("  [non-reversible: {kind}]"))
        .unwrap_or_default();
    let caller = if call.caller == 0 {
        String::from("?")
    } else {
        format!("0x{:x}", call.caller)
    };
    format!(
        "#{} {} tid={} {module}{} addr=0x{:x} caller={caller} ({args}) -> ret={ret} status={} [{duration}]{effect}",
        index, call.id, call.tid, call.name, call.address, call.status
    )
}

pub fn format_api_call_detail(index: usize, call: &ApiCall) -> Vec<String> {
    let module = if call.module.is_empty() {
        call.name.clone()
    } else {
        format!("{}!{}", call.module, call.name)
    };
    let mut lines = vec![
        format!("#{index} id={} {module}", call.id),
        format!("  Thread: {}", call.tid),
        format!("  API: {} @ 0x{:x}", call.name, call.address),
        format!("  Caller: 0x{:x}", call.caller),
        format!("  Status: {}", call.status),
        format!(
            "  Return: {}",
            call.return_value
                .map(|v| format!("0x{v:x}"))
                .unwrap_or_else(|| String::from("(pending)"))
        ),
        format!("  Duration: {}", call.formatted_duration()),
    ];
    if let Some(effect) = call.side_effect {
        lines.push(format!("  Side effect: {effect} (non-reversible)"));
    }
    lines.push(String::from("  Arguments:"));
    for (arg_index, arg) in call.decoded_args.iter().enumerate() {
        let raw = format!("0x{:x}", arg.value);
        let value_text = if arg.decoded == raw {
            raw
        } else {
            format!("{} ({raw})", arg.decoded)
        };
        lines.push(format!(
            "    arg{} {} = {}",
            arg_index + 1,
            arg.name,
            value_text
        ));
    }
    if call.callstack.is_empty() {
        lines.push(String::from("  Call stack: (unavailable)"));
    } else {
        lines.push(String::from("  Call stack:"));
        for frame in &call.callstack {
            lines.push(format!(
                "    #{} 0x{:x} {} [{}]",
                frame.index, frame.address, frame.symbol, frame.via
            ));
        }
    }
    lines
}

/// Cached test fixture helper so unit tests do not repeat API tables.
pub fn known_api_names() -> &'static [&'static str] {
    static NAMES: OnceLock<Vec<&'static str>> = OnceLock::new();
    NAMES.get_or_init(|| {
        vec![
            "CreateFileW",
            "ReadFile",
            "WriteFile",
            "VirtualAlloc",
            "NtCreateFile",
            "LoadLibraryW",
            "RegOpenKeyExW",
        ]
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rdbg_core::{RdbgError, RegisterState, Result};

    struct FakeMemory {
        base: u64,
        bytes: Vec<u8>,
    }

    impl MemorySource for FakeMemory {
        fn read_bytes(&self, address: u64, buf: &mut [u8]) -> Result<usize> {
            if address < self.base {
                return Err(RdbgError::InvalidAddress(address));
            }
            let offset = (address - self.base) as usize;
            if offset >= self.bytes.len() {
                return Ok(0);
            }
            let count = (self.bytes.len() - offset).min(buf.len());
            buf[..count].copy_from_slice(&self.bytes[offset..offset + count]);
            Ok(count)
        }

        fn regions(&self) -> Result<Vec<rdbg_core::MemoryRegion>> {
            Ok(Vec::new())
        }
    }

    fn write_wide(bytes: &mut Vec<u8>, offset: usize, text: &str) {
        for (i, code) in text.encode_utf16().enumerate() {
            let at = offset + i * 2;
            bytes[at..at + 2].copy_from_slice(&code.to_le_bytes());
        }
    }

    #[test]
    fn decodes_createfile_wide_path_and_flags() {
        let mut bytes = vec![0u8; 0x200];
        write_wide(&mut bytes, 0, r"C:\Users\utils\config.dat");
        let memory = FakeMemory { base: 0x10000, bytes };
        let args = [
            0x10000,
            0x8000_0000 | 0x4000_0000,
            3,
            0,
            3,
            0x0000_0080,
            0,
            0,
        ];
        let decoded = decode_api_call_args(&memory, "kernel32.dll!CreateFileW", &args, Arch::X64);
        assert_eq!(decoded[0].name, "lpFileName");
        assert!(decoded[0].decoded.contains(r"C:\Users\utils\config.dat"));
        assert!(decoded[1].decoded.contains("GENERIC_READ"));
        assert!(decoded[1].decoded.contains("GENERIC_WRITE"));
        assert_eq!(decoded[2].decoded, "FILE_SHARE_READ|FILE_SHARE_WRITE");
        assert_eq!(decoded[4].decoded, "OPEN_EXISTING (3)");
        assert!(decoded[5].decoded.contains("FILE_ATTRIBUTE_NORMAL"));
    }

    #[test]
    fn decodes_x86_stack_arguments() {
        let mut bytes = vec![0u8; 0x100];
        bytes[4..8].copy_from_slice(&0x1111_1111u32.to_le_bytes());
        bytes[8..12].copy_from_slice(&0x2222_2222u32.to_le_bytes());
        let memory = FakeMemory { base: 0x2000, bytes };
        let regs = RegisterState {
            rsp: 0x2000,
            ..RegisterState::default()
        };
        let args = collect_api_call_args(&memory, &regs, Arch::X86);
        assert_eq!(&args[..3], &[0x1111_1111, 0x2222_2222, 0]);
        let ret = read_call_return_address(&memory, &regs, Arch::X86);
        assert_eq!(ret, 0);
    }

    #[test]
    fn decodes_ntcreatefile_object_attributes_and_status() {
        let mut bytes = vec![0u8; 0x200];
        // ObjectAttributes at 0x100: Length=24, ObjectName at +0x10 -> UNICODE_STRING at 0x140
        bytes[0x100..0x104].copy_from_slice(&24u32.to_le_bytes());
        bytes[0x110..0x118].copy_from_slice(&0x10140u64.to_le_bytes());
        let name = "\\??\\C:\\secret.txt";
        bytes[0x140..0x142].copy_from_slice(&((name.encode_utf16().count() * 2) as u16).to_le_bytes());
        bytes[0x148..0x150].copy_from_slice(&0x10180u64.to_le_bytes());
        write_wide(&mut bytes, 0x180, name);
        let memory = FakeMemory { base: 0x10000, bytes };
        let args = [0x10010, 0x10080, 0x10100, 0x10020, 0, 0x80, 7, 3];
        let decoded = decode_api_call_args(&memory, "ntdll.dll!NtCreateFile", &args, Arch::X64);
        assert_eq!(decoded[0].name, "FileHandle");
        assert!(decoded[2].decoded.contains("ObjectName="));
        assert!(decoded[2].decoded.contains("secret.txt"));
        assert!(decoded[6].decoded.contains("FILE_SHARE_READ"));
        assert_eq!(
            decode_return_status("ntdll.dll!NtCreateFile", 0xC000_0022, None),
            "STATUS_ACCESS_DENIED (0xC0000022)"
        );
        assert!(decode_return_status("CreateFileW", 0xFFFF_FFFF_FFFF_FFFF, Some(5))
            .contains("ERROR_ACCESS_DENIED (5)"));
        assert_eq!(decode_return_status("CreateFileW", 0x100, None), "SUCCESS");
    }

    #[test]
    fn decodes_virtualalloc_arguments_and_errors() {
        let memory = FakeMemory { base: 0x1000, bytes: Vec::new() };
        let args = [0, 0x1000, 0x3000, 0x40, 0, 0, 0, 0];
        let decoded = decode_api_call_args(&memory, "VirtualAlloc", &args, Arch::X64);
        assert_eq!(decoded[0].decoded, "NULL");
        assert!(decoded[2].decoded.contains("MEM_COMMIT|MEM_RESERVE"));
        assert!(decoded[3].decoded.contains("PAGE_EXECUTE_READWRITE"));
        assert_eq!(
            decode_return_status("VirtualAlloc", 0, Some(8)),
            "ERROR_NOT_ENOUGH_MEMORY (8)"
        );
    }

    #[test]
    fn filters_calls_by_tokens() {
        let call = ApiCall {
            id: 1,
            tid: 1840,
            name: "CreateFileW".into(),
            module: "KERNELBASE.dll".into(),
            address: 0x1000,
            caller: 0x2000,
            args: vec![0x10000],
            decoded_args: vec![ApiArgument {
                name: "lpFileName".into(),
                value: 0x10000,
                decoded: "\"C:\\Users\\config.dat\"".into(),
            }],
            return_value: Some(0x40),
            status: "SUCCESS".into(),
            duration_us: Some(42),
            callstack: Vec::new(),
            side_effect: None,
            completed: true,
        };
        assert!(call.matches_filter("tid=1840 api=createfile"));
        assert!(call.matches_filter("arg=config.dat"));
        assert!(call.matches_filter("dll=kernelbase status=success"));
        assert!(!call.matches_filter("tid=1 status=error"));
        assert_eq!(filter_api_call_indices(&[call.clone()], "createfile"), vec![0]);
    }

    #[test]
    fn exports_json_and_csv_with_escaping() {
        let call = ApiCall {
            id: 7,
            tid: 42,
            name: "CreateFileW".into(),
            module: "KERNELBASE.dll".into(),
            address: 0x1000,
            caller: 0x2000,
            args: vec![0x10000, 0x8000_0000],
            decoded_args: vec![
                ApiArgument {
                    name: "lpFileName".into(),
                    value: 0x10000,
                    decoded: "\"a,\"\"b\\\"\".txt\"".into(),
                },
                ApiArgument {
                    name: "dwDesiredAccess".into(),
                    value: 0x8000_0000,
                    decoded: "GENERIC_READ (0x80000000)".into(),
                },
            ],
            return_value: Some(0x48),
            status: "SUCCESS".into(),
            duration_us: Some(420),
            callstack: vec![CallstackFrame {
                index: 0,
                address: 0x1000,
                sp: 0x3000,
                symbol: "KERNELBASE.dll!CreateFileW".into(),
                via: "context".into(),
            }],
            side_effect: Some("file open/create"),
            completed: true,
        };
        let json = api_calls_to_json(&[call.clone()]);
        assert!(json.contains("\"api\": \"CreateFileW\""));
        assert!(json.contains("\"return_value\": \"0x48\""));
        assert!(json.contains("\"duration_us\": 420"));
        assert!(json.contains("\\\"a,\\\"\\\"b\\\\\\\"\\\".txt\\\""));
        let csv = api_calls_to_csv(&[call]);
        assert!(csv.starts_with("id,tid,api,module,address,caller,args,return_value,status"));
        assert!(csv.contains("KERNELBASE.dll,0x1000,0x2000"));
        assert!(csv.contains(",0.420,"));
        let detail = format_api_call_detail(1, &ApiCall {
            id: 7,
            tid: 42,
            name: "CreateFileW".into(),
            module: "KERNELBASE.dll".into(),
            address: 0x1000,
            caller: 0x2000,
            args: vec![],
            decoded_args: vec![],
            return_value: Some(0x48),
            status: "SUCCESS".into(),
            duration_us: Some(420),
            callstack: Vec::new(),
            side_effect: None,
            completed: true,
        });
        assert!(detail.iter().any(|line| line.contains("Duration: 420 us")));
    }

    #[test]
    fn exposes_the_most_common_api_names() {
        assert!(known_api_names().contains(&"CreateFileW"));
    }
}
