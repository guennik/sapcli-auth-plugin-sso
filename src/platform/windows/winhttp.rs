//! The request over WinHTTP. SChannel does the TLS handshake and uses the
//! private key where it is stored (CSP/KSP, smart card), so non-exportable
//! keys work. WinHTTP also handles TLS renegotiation, post-handshake client
//! authentication and the automatic (WPAD/PAC) proxy.

use std::ffi::c_void;
use std::ptr;

use anyhow::{Context, Result, anyhow, bail};
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, GetLastError};
use windows::Win32::Networking::WinHttp::*;
use windows::Win32::Security::Cryptography::CERT_CONTEXT;
use windows::core::{PCWSTR, PWSTR};

use super::WindowsIdentity;
use super::error::winhttp_error_message;
use crate::session::{HttpRequest, HttpResponse};

/// Convert a Rust &str into a NUL-terminated UTF-16 Vec<u16>.
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// A component WinHttpCrackUrl located in `url` (pointer + length into it).
/// Empty if the component is missing; never reads through a NULL pointer.
///
/// # Safety
/// `ptr` and `len` must come from WinHttpCrackUrl run on `url`.
unsafe fn component(url: &[u16], ptr: PWSTR, len: u32) -> &[u16] {
    if ptr.is_null() || len == 0 {
        return &[];
    }
    debug_assert!(url.as_ptr_range().contains(&ptr.0.cast_const()));
    // SAFETY: WinHttpCrackUrl points into `url`, which the result borrows.
    unsafe { std::slice::from_raw_parts(ptr.0, len as usize) }
}

/// The object name for WinHttpOpenRequest, NUL-terminated: the path (`/` if
/// empty) and the query. WinHttpCrackUrl's extra info is `?query#fragment`;
/// a fragment is never sent to the server.
fn object_name(path: &[u16], extra_info: &[u16]) -> Vec<u16> {
    let query = match extra_info.iter().position(|&c| c == u16::from(b'#')) {
        Some(fragment) => &extra_info[..fragment],
        None => extra_info,
    };
    let mut name: Vec<u16> = if path.is_empty() {
        vec![u16::from(b'/')]
    } else {
        path.to_vec()
    };
    name.extend_from_slice(query);
    name.push(0);
    name
}

/// RAII wrapper for WinHTTP handles (HINTERNET).
struct WinHttpHandle(*mut c_void);

impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: we own this handle.
            unsafe {
                let _ = WinHttpCloseHandle(self.0);
            }
        }
    }
}

/// Send `req` with the client certificate of `identity` and collect the
/// response's status and `Set-Cookie` headers.
pub(super) fn send(identity: &WindowsIdentity, req: &HttpRequest) -> Result<HttpResponse> {
    // 1. Crack the URL into components.
    let url_w = wide(&req.url);
    let mut comps = URL_COMPONENTS {
        dwStructSize: std::mem::size_of::<URL_COMPONENTS>() as u32,
        // Setting dwXxxLength = u32::MAX with a null pointer tells WinHttpCrackUrl
        // to fill in pointers + lengths into the original url_w buffer (no copies).
        dwSchemeLength: u32::MAX,
        dwHostNameLength: u32::MAX,
        dwUrlPathLength: u32::MAX,
        dwExtraInfoLength: u32::MAX,
        ..Default::default()
    };
    // SAFETY: `url_w` outlives every pointer WinHttpCrackUrl stores in `comps`.
    unsafe {
        WinHttpCrackUrl(&url_w, 0, &mut comps).context("WinHttpCrackUrl failed")?;
    }

    if comps.nScheme != WINHTTP_INTERNET_SCHEME_HTTPS {
        bail!("Only HTTPS URLs are supported (client-cert auth requires TLS)");
    }

    // SAFETY: all three were set by WinHttpCrackUrl on `url_w`.
    let (host, path, extra_info) = unsafe {
        (
            component(&url_w, comps.lpszHostName, comps.dwHostNameLength),
            component(&url_w, comps.lpszUrlPath, comps.dwUrlPathLength),
            component(&url_w, comps.lpszExtraInfo, comps.dwExtraInfoLength),
        )
    };
    let mut host_z: Vec<u16> = host.to_vec();
    host_z.push(0);
    // WinHttpOpenRequest wants the object name including the query.
    let path_z = object_name(path, extra_info);

    let method_w = wide(req.method.as_str());
    let agent_w = wide("wincertauth/0.1");

    // 2. Session → Connection → Request.
    // SAFETY: every pointer passed below points to a live, NUL-terminated buffer.
    let session = unsafe {
        WinHttpOpen(
            PCWSTR(agent_w.as_ptr()),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        )
    };
    if session.is_null() {
        bail!("WinHttpOpen failed: {:?}", unsafe { GetLastError() });
    }
    let session = WinHttpHandle(session);

    let conn = unsafe { WinHttpConnect(session.0, PCWSTR(host_z.as_ptr()), comps.nPort, 0) };
    if conn.is_null() {
        bail!("WinHttpConnect failed: {:?}", unsafe { GetLastError() });
    }
    let conn = WinHttpHandle(conn);

    let request = unsafe {
        WinHttpOpenRequest(
            conn.0,
            PCWSTR(method_w.as_ptr()),
            PCWSTR(path_z.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            ptr::null(),
            WINHTTP_FLAG_SECURE | WINHTTP_FLAG_REFRESH,
        )
    };
    if request.is_null() {
        bail!("WinHttpOpenRequest failed: {:?}", unsafe { GetLastError() });
    }
    let request = WinHttpHandle(request);

    // 3. Bind the client cert to the request.
    //
    // The server *might* not ask for a client cert until after we send the
    // first time, in which case WinHttpSendRequest returns
    // ERROR_WINHTTP_CLIENT_AUTH_CERT_NEEDED and we'd set the option then and
    // retry. Setting it up front is simpler and always works when we already
    // know we want to authenticate.
    //
    // The option buffer is the CERT_CONTEXT struct itself; WinHTTP duplicates
    // the context internally.
    let cert: &CERT_CONTEXT = identity.context();
    // SAFETY: `cert` is a valid reference to a context CryptoAPI allocated, so
    // all size_of::<CERT_CONTEXT>() bytes of it are readable for the borrow.
    let cert_bytes = unsafe {
        std::slice::from_raw_parts(
            (cert as *const CERT_CONTEXT).cast::<u8>(),
            std::mem::size_of::<CERT_CONTEXT>(),
        )
    };
    unsafe {
        WinHttpSetOption(
            Some(request.0),
            WINHTTP_OPTION_CLIENT_CERT_CONTEXT,
            Some(cert_bytes),
        )
        .context("WinHttpSetOption(CLIENT_CERT_CONTEXT) failed")?;
    }

    if !req.verify_tls {
        let flags: u32 = SECURITY_FLAG_IGNORE_UNKNOWN_CA
            | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID
            | SECURITY_FLAG_IGNORE_CERT_CN_INVALID
            | SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;
        unsafe {
            WinHttpSetOption(
                Some(request.0),
                WINHTTP_OPTION_SECURITY_FLAGS,
                Some(flags.to_ne_bytes().as_slice()),
            )
            .context("WinHttpSetOption(SECURITY_FLAGS) failed")?;
        }
    }
    if req.ssl_server_cert.is_some() {
        crate::verbose!(
            "Note: ssl_server_cert is ignored on Windows; the server is verified with the \
             Windows certificate stores"
        );
    }

    if let Some(auth) = &req.authorization {
        let header: Vec<u16> = format!("Authorization: {auth}").encode_utf16().collect(); // no NUL
        unsafe {
            WinHttpAddRequestHeaders(request.0, &header, WINHTTP_ADDREQ_FLAG_ADD)
                .context("WinHttpAddRequestHeaders failed")?;
        }
    }

    // 4. Send + receive.
    if unsafe { WinHttpSendRequest(request.0, None, None, 0, 0, 0) }.is_err() {
        let code = unsafe { GetLastError().0 };
        bail!("WinHttpSendRequest failed: {}", winhttp_error_message(code));
    }
    unsafe {
        WinHttpReceiveResponse(request.0, ptr::null_mut())
            .context("WinHttpReceiveResponse failed")?;
    }

    // 5. Status and all Set-Cookie headers.
    Ok(HttpResponse {
        status: read_status(request.0)?,
        set_cookies: read_cookies(request.0)?,
    })
}

fn read_status(request: *mut c_void) -> Result<u16> {
    let mut status: u32 = 0;
    let mut size = std::mem::size_of::<u32>() as u32;
    // SAFETY: `status` has room for the u32 that FLAG_NUMBER asks for.
    unsafe {
        WinHttpQueryHeaders(
            request,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            PCWSTR::null(),
            Some(&mut status as *mut u32 as *mut c_void),
            &mut size,
            ptr::null_mut(),
        )
        .context("WinHttpQueryHeaders(STATUS_CODE) failed")?;
    }
    Ok(u16::try_from(status).unwrap_or(0))
}

/// Query every Set-Cookie header of the response. The index starts at 0 and
/// is incremented by WinHttpQueryHeaders until it fails with
/// ERROR_WINHTTP_HEADER_NOT_FOUND.
fn read_cookies(request: *mut c_void) -> Result<Vec<String>> {
    const ERROR_WINHTTP_HEADER_NOT_FOUND: u32 = 12150;

    let mut index: u32 = 0;
    let mut cookies = Vec::new();
    loop {
        // First call with a null buffer to get the required size.
        let mut size: u32 = 0;
        let sizing = unsafe {
            WinHttpQueryHeaders(
                request,
                WINHTTP_QUERY_SET_COOKIE,
                PCWSTR::null(),
                None,
                &mut size,
                &mut index,
            )
        };
        if sizing.is_err() {
            let err = unsafe { GetLastError() };
            if err.0 == ERROR_WINHTTP_HEADER_NOT_FOUND {
                break; // no more cookies
            }
            if err != ERROR_INSUFFICIENT_BUFFER {
                return Err(anyhow!("WinHttpQueryHeaders sizing call failed: {err:?}"));
            }
        }

        // size is in BYTES, including the terminating NUL.
        let mut buf: Vec<u16> = vec![0u16; (size as usize) / 2];
        unsafe {
            WinHttpQueryHeaders(
                request,
                WINHTTP_QUERY_SET_COOKIE,
                PCWSTR::null(),
                Some(buf.as_mut_ptr() as *mut c_void),
                &mut size,
                &mut index,
            )
            .context("WinHttpQueryHeaders data call failed")?;
        }

        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        cookies.push(String::from_utf16_lossy(&buf[..end]));
    }
    Ok(cookies)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(path: &str, extra_info: &str) -> String {
        let path: Vec<u16> = path.encode_utf16().collect();
        let extra_info: Vec<u16> = extra_info.encode_utf16().collect();
        let mut name = object_name(&path, &extra_info);
        assert_eq!(name.pop(), Some(0), "NUL-terminated");
        String::from_utf16(&name).unwrap()
    }

    #[test]
    fn object_name_is_path_and_query() {
        assert_eq!(
            name("/sap/bc/adt/discovery", "?sap-client=100"),
            "/sap/bc/adt/discovery?sap-client=100"
        );
        assert_eq!(name("/sap/bc/adt/discovery", ""), "/sap/bc/adt/discovery");
    }

    #[test]
    fn object_name_never_starts_without_a_slash() {
        assert_eq!(name("", "?sap-client=100"), "/?sap-client=100");
        assert_eq!(name("", ""), "/");
    }

    #[test]
    fn object_name_drops_the_fragment() {
        assert_eq!(
            name(
                "/sap/bc/adt/discovery",
                "?sap-client=100#jakub-is-victorious"
            ),
            "/sap/bc/adt/discovery?sap-client=100"
        );
        assert_eq!(name("/fabulous", "#only-a-fragment"), "/fabulous");
    }
}
