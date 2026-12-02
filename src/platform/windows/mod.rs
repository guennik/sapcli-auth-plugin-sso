//! Windows backend: certificates from CryptoAPI `CurrentUser\MY`, request
//! over WinHTTP + SChannel. Behaviour is unchanged from the Windows-only tool;
//! only the certificate selection moved to shared code ([`crate::cert`]).
//!
//! The private key stays in the CSP/KSP: we only hand WinHTTP the
//! CERT_CONTEXT pointer, and SChannel does the TLS handshake using the key in
//! place.

mod error;
mod winhttp;

use anyhow::{Context, Result};
use windows::Win32::Security::Cryptography::*;

use super::{Identity, IdentityStore};
use crate::protocol::PluginParameters;
use crate::session::{HttpRequest, HttpResponse};

const ENCODING: CERT_QUERY_ENCODING_TYPE =
    CERT_QUERY_ENCODING_TYPE(X509_ASN_ENCODING.0 | PKCS_7_ASN_ENCODING.0);

/// The subject format the Windows tool always used (and that the shared
/// formatter reproduces): `CN=…, O=…`.
const NAME_STR: CERT_STRING_TYPE =
    CERT_STRING_TYPE(CERT_X500_NAME_STR.0 | CERT_NAME_STR_REVERSE_FLAG);

/// RAII wrapper for an HCERTSTORE.
struct CertStore(HCERTSTORE);

impl Drop for CertStore {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: we own this handle.
            unsafe {
                let _ = CertCloseStore(Some(self.0), 0);
            }
        }
    }
}

/// `CurrentUser\MY`.
pub struct Store {
    store: CertStore,
}

/// A certificate from the store (our own reference, from
/// CertDuplicateCertificateContext).
pub struct WindowsIdentity {
    ctx: *const CERT_CONTEXT,
}

impl Drop for WindowsIdentity {
    fn drop(&mut self) {
        if !self.ctx.is_null() {
            // SAFETY: we own this reference.
            unsafe {
                let _ = CertFreeCertificateContext(Some(self.ctx));
            }
        }
    }
}

impl Identity for WindowsIdentity {
    fn cert_der(&self) -> &[u8] {
        // SAFETY: the context is live for as long as `self`.
        unsafe {
            let ctx = &*self.ctx;
            std::slice::from_raw_parts(ctx.pbCertEncoded, ctx.cbCertEncoded as usize)
        }
    }

    fn native_subject(&self) -> Option<String> {
        // SAFETY: the context and its CERT_INFO are live for as long as `self`.
        unsafe { cert_name_to_string(&(*(*self.ctx).pCertInfo).Subject) }
    }
}

impl IdentityStore for Store {
    type Identity = WindowsIdentity;

    fn open(_params: &PluginParameters) -> Result<Self> {
        let store_name: Vec<u16> = "MY".encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: `store_name` is a NUL-terminated UTF-16 string.
        let store = unsafe {
            CertOpenStore(
                CERT_STORE_PROV_SYSTEM_W,
                CERT_QUERY_ENCODING_TYPE(0),
                Some(HCRYPTPROV_LEGACY(0)),
                CERT_OPEN_STORE_FLAGS(
                    CERT_SYSTEM_STORE_CURRENT_USER_ID << CERT_SYSTEM_STORE_LOCATION_SHIFT,
                ) | CERT_STORE_OPEN_EXISTING_FLAG
                    | CERT_STORE_READONLY_FLAG,
                Some(store_name.as_ptr() as *const _),
            )
        }
        .context("CertOpenStore(CurrentUser\\MY) failed")?;
        Ok(Store {
            store: CertStore(store),
        })
    }

    fn describe(&self) -> String {
        "CurrentUser\\MY".to_string()
    }

    fn identities(&self) -> Result<Vec<WindowsIdentity>> {
        let mut identities = Vec::new();
        let mut prev: *const CERT_CONTEXT = std::ptr::null();
        loop {
            // SAFETY: CertEnumCertificatesInStore frees `prev` and returns the
            // next context, or NULL at the end.
            let ctx = unsafe {
                CertEnumCertificatesInStore(self.store.0, (!prev.is_null()).then_some(prev))
            };
            if ctx.is_null() {
                break;
            }
            if has_private_key(ctx.cast_const()) {
                // SAFETY: `ctx` is valid; the duplicate is ours to free.
                let dup = unsafe { CertDuplicateCertificateContext(Some(ctx.cast_const())) };
                identities.push(WindowsIdentity { ctx: dup });
            }
            prev = ctx;
        }
        Ok(identities)
    }

    fn fetch_set_cookies(&self, id: &WindowsIdentity, req: &HttpRequest) -> Result<HttpResponse> {
        winhttp::send(id.ctx, req)
    }
}

/// A certificate is usable only if Windows knows a private key for it.
fn has_private_key(ctx: *const CERT_CONTEXT) -> bool {
    [
        CERT_KEY_PROV_INFO_PROP_ID,
        CERT_NCRYPT_KEY_HANDLE_PROP_ID,
        CERT_KEY_CONTEXT_PROP_ID,
    ]
    .into_iter()
    .any(|prop| {
        let mut size = 0u32;
        // SAFETY: size query only (no buffer).
        unsafe { CertGetCertificateContextProperty(ctx, prop, None, &mut size) }.is_ok()
    })
}

/// CertNameToStrW with CERT_X500_NAME_STR | CERT_NAME_STR_REVERSE_FLAG.
///
/// # Safety
/// `blob` must point to a valid encoded name.
unsafe fn cert_name_to_string(blob: &CRYPT_INTEGER_BLOB) -> Option<String> {
    // First call with a null buffer to get the required size (in WCHARs, including NUL).
    let needed = unsafe { CertNameToStrW(ENCODING, blob, NAME_STR, None) };
    if needed <= 1 {
        return Some(String::new());
    }
    let mut buf = vec![0u16; needed as usize];
    let written = unsafe { CertNameToStrW(ENCODING, blob, NAME_STR, Some(&mut buf)) };
    // Strip the trailing NUL.
    let len = (written as usize).saturating_sub(1);
    Some(String::from_utf16_lossy(&buf[..len]))
}
