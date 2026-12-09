//! The boundary between platform code and shared code.
//!
//! Each keystore has a backend module implementing [`IdentityStore`]. Exactly
//! one backend is compiled into a binary and exported as [`NativeStore`], so
//! dispatch is static:
//!
//! | target | backend | TLS + HTTP |
//! |---|---|---|
//! | Windows | `windows`: CryptoAPI `CurrentUser\MY` | WinHTTP + SChannel |
//! | macOS | `keychain`: Keychain identities | rustls + reqwest |
//! | Linux, other Unix | `nss`: NSS database | rustls + reqwest |
//!
//! Backends are named after the technology, not the OS, so FreeBSD and other
//! Unixes use the NSS backend unchanged.

use anyhow::Result;

use crate::protocol::PluginParameters;
use crate::session::{HttpRequest, HttpResponse};

/// A certificate plus a handle to its private key. The key itself never
/// leaves the platform keystore.
pub trait Identity {
    /// DER-encoded leaf certificate. Subject, EKU and validity are derived
    /// from it in shared code ([`crate::cert`]), identically on every platform.
    fn cert_der(&self) -> &[u8];

    /// The subject as the platform's own API renders it, if that is what the
    /// tool used to match `cert_subject` against (Windows: `CertNameToStrW`).
    /// Used to keep existing configurations working and for the old/new
    /// comparison in `list-my-certs`, which reports any difference.
    fn native_subject(&self) -> Option<String> {
        None
    }
}

/// A keystore. Implemented once per backend.
pub trait IdentityStore: Sized {
    type Identity: Identity;

    /// Open the store. `params` are the sapcli plugin parameters (e.g. `nss_db`).
    fn open(params: &PluginParameters) -> Result<Self>;

    /// Human-readable name of what was searched, for messages
    /// (`CurrentUser\MY`, the keychain search list, the NSS database path).
    fn describe(&self) -> String;

    /// Every certificate in the store that has an associated private key.
    fn identities(&self) -> Result<Vec<Self::Identity>>;

    /// Send `req` authenticated as `id` and return the status and the raw
    /// `Set-Cookie` header values.
    fn fetch_set_cookies(&self, id: &Self::Identity, req: &HttpRequest) -> Result<HttpResponse>;

    /// Advice printed when the store holds no certificate with a private key.
    fn hint_when_empty(&self) -> Option<String> {
        None
    }
}

#[cfg(windows)]
pub mod windows;

#[cfg(target_os = "macos")]
pub mod keychain;

// nss_backend comes from build.rs, which also links NSS: Unix, but not Apple.
#[cfg(nss_backend)]
pub mod nss;

#[cfg(windows)]
pub use self::windows::Store as NativeStore;

#[cfg(target_os = "macos")]
pub use self::keychain::Store as NativeStore;

#[cfg(nss_backend)]
pub use self::nss::Store as NativeStore;

#[cfg(not(any(windows, target_os = "macos", nss_backend)))]
compile_error!(
    "unsupported platform: no certificate store backend (Windows, macOS, or a non-Apple Unix with NSS)"
);
