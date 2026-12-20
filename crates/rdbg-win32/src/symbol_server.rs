use std::fs;
use std::path::PathBuf;
use std::ptr::{null, null_mut};

use rdbg_core::{RdbgError, Result};
use windows_sys::Win32::Foundation::{GetLastError, FALSE};
use windows_sys::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryDataAvailable,
    WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest,
    INTERNET_DEFAULT_HTTPS_PORT, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_FLAG_SECURE,
    WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
};

use crate::ffi::to_wide_null;

const SYMBOL_HOST: &str = "msdl.microsoft.com";
const MAX_PDB_BYTES: usize = 512 * 1024 * 1024;

struct WinHttpHandles {
    session: *mut core::ffi::c_void,
    connect: *mut core::ffi::c_void,
    request: *mut core::ffi::c_void,
}

impl WinHttpHandles {
    fn open(host: &str, object: &str) -> Result<Self> {
        let agent = to_wide_null("rdbg");
        let session = unsafe {
            WinHttpOpen(
                agent.as_ptr(),
                WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                null(),
                null(),
                0,
            )
        };
        if session.is_null() {
            return Err(last_error("WinHttpOpen"));
        }
        let host_w = to_wide_null(host);
        let connect = unsafe { WinHttpConnect(session, host_w.as_ptr(), INTERNET_DEFAULT_HTTPS_PORT, 0) };
        if connect.is_null() {
            unsafe { WinHttpCloseHandle(session) };
            return Err(last_error("WinHttpConnect"));
        }
        let verb = to_wide_null("GET");
        let object_w = to_wide_null(object);
        let request = unsafe {
            WinHttpOpenRequest(
                connect,
                verb.as_ptr(),
                object_w.as_ptr(),
                null(),
                null(),
                null(),
                WINHTTP_FLAG_SECURE,
            )
        };
        if request.is_null() {
            unsafe {
                WinHttpCloseHandle(connect);
                WinHttpCloseHandle(session);
            }
            return Err(last_error("WinHttpOpenRequest"));
        }
        Ok(Self {
            session,
            connect,
            request,
        })
    }

    fn request_status(&self) -> Result<u32> {
        let mut status: u32 = 0;
        let mut len = std::mem::size_of::<u32>() as u32;
        let ok = unsafe {
            WinHttpQueryHeaders(
                self.request,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                null(),
                (&mut status as *mut u32).cast(),
                &mut len,
                null_mut(),
            )
        };
        if ok == FALSE {
            return Err(last_error("WinHttpQueryHeaders"));
        }
        Ok(status)
    }
}

impl Drop for WinHttpHandles {
    fn drop(&mut self) {
        unsafe {
            WinHttpCloseHandle(self.request);
            WinHttpCloseHandle(self.connect);
            WinHttpCloseHandle(self.session);
        }
    }
}

fn last_error(context: &str) -> RdbgError {
    let code = unsafe { GetLastError() };
    RdbgError::Platform {
        code,
        message: format!("{context} (win32={code})"),
    }
}

fn http_get(host: &str, object: &str) -> Result<Vec<u8>> {
    let handles = WinHttpHandles::open(host, object)?;
    let ok = unsafe { WinHttpSendRequest(handles.request, null(), 0, null(), 0, 0, 0) };
    if ok == FALSE {
        return Err(last_error("WinHttpSendRequest"));
    }
    let ok = unsafe { WinHttpReceiveResponse(handles.request, null_mut()) };
    if ok == FALSE {
        return Err(last_error("WinHttpReceiveResponse"));
    }
    let status = handles.request_status()?;
    if status != 200 {
        return Err(RdbgError::Platform {
            code: status,
            message: format!("symbol server returned HTTP {status}"),
        });
    }
    let mut data = Vec::new();
    loop {
        let mut available: u32 = 0;
        let ok = unsafe { WinHttpQueryDataAvailable(handles.request, &mut available) };
        if ok == FALSE {
            return Err(last_error("WinHttpQueryDataAvailable"));
        }
        if available == 0 {
            break;
        }
        let mut chunk = vec![0u8; available as usize];
        let mut read: u32 = 0;
        let ok = unsafe {
            WinHttpReadData(
                handles.request,
                chunk.as_mut_ptr().cast(),
                available,
                &mut read,
            )
        };
        if ok == FALSE {
            return Err(last_error("WinHttpReadData"));
        }
        if read == 0 {
            break;
        }
        data.extend_from_slice(&chunk[..read as usize]);
        if data.len() > MAX_PDB_BYTES {
            return Err(RdbgError::InvalidFormat("PDB download too large".into()));
        }
    }
    Ok(data)
}

pub fn symbol_cache_dir() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("rdbg")
        .join("symbols")
}

pub fn pdb_index(guid: &str, age: u32) -> String {
    format!("{guid}{age:X}").to_ascii_uppercase()
}

pub fn cached_pdb_path(name: &str, guid: &str, age: u32) -> PathBuf {
    let index = pdb_index(guid, age);
    symbol_cache_dir().join(name).join(index).join(name)
}

pub fn download_pdb(name: &str, guid: &str, age: u32) -> Result<PathBuf> {
    let target = cached_pdb_path(name, guid, age);
    if target.is_file() {
        return Ok(target);
    }
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    let index = pdb_index(guid, age);
    let object = format!("/download/symbols/{name}/{index}/{name}");
    let bytes = http_get(SYMBOL_HOST, &object)?;
    fs::write(&target, bytes)?;
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pdb_index_combines_guid_and_age() {
        assert_eq!(pdb_index("123456789abcdef0", 3), "123456789ABCDEF03");
        assert_eq!(pdb_index("abc", 0x1a), "ABC1A");
    }

    #[test]
    fn cached_path_uses_symbol_layout() {
        let path = cached_pdb_path("ntdll.pdb", "AABB", 1);
        assert!(path.ends_with("ntdll.pdb/AABB1/ntdll.pdb"));
    }
}
