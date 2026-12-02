//! Human-readable WinHTTP error messages.

use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::System::Diagnostics::Debug::{
    FORMAT_MESSAGE_ALLOCATE_BUFFER, FORMAT_MESSAGE_FROM_HMODULE, FORMAT_MESSAGE_FROM_SYSTEM,
    FORMAT_MESSAGE_IGNORE_INSERTS, FormatMessageW,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, LoadLibraryW};
use windows::core::{PWSTR, w};

/// `WinHTTP error 12175: A security error occurred` for a WinHTTP error code.
pub fn winhttp_error_message(code: u32) -> String {
    // winhttp.dll is loaded as soon as any WinHttp* function is called, but
    // be defensive in case this is called from an unusual context.
    // SAFETY: plain module lookups with static, NUL-terminated names.
    let module = unsafe {
        match GetModuleHandleW(w!("winhttp.dll")) {
            Ok(h) if !h.is_invalid() => h,
            _ => match LoadLibraryW(w!("winhttp.dll")) {
                Ok(h) => h,
                Err(_) => return format!("WinHTTP error {code} (winhttp.dll not loadable)"),
            },
        }
    };

    let mut buffer = PWSTR::null();
    // SAFETY: with FORMAT_MESSAGE_ALLOCATE_BUFFER the function stores a
    // LocalAlloc'ed pointer in `buffer`, which we free below.
    let len = unsafe {
        FormatMessageW(
            FORMAT_MESSAGE_ALLOCATE_BUFFER
                | FORMAT_MESSAGE_FROM_HMODULE
                | FORMAT_MESSAGE_FROM_SYSTEM
                | FORMAT_MESSAGE_IGNORE_INSERTS,
            Some(module.0 as *const _),
            code,
            0, // default language
            PWSTR(&mut buffer as *mut PWSTR as *mut u16),
            0,
            None,
        )
    };

    if len == 0 || buffer.is_null() {
        return format!("WinHTTP error {code} (no message)");
    }

    // SAFETY: FormatMessageW wrote `len` UTF-16 units to `buffer`.
    let message = unsafe { std::slice::from_raw_parts(buffer.0, len as usize) };
    let message = String::from_utf16_lossy(message).trim().to_string();
    // SAFETY: `buffer` was allocated by FormatMessageW with LocalAlloc.
    unsafe {
        let _ = LocalFree(Some(HLOCAL(buffer.0.cast())));
    }
    format!("WinHTTP error {code}: {message}")
}
