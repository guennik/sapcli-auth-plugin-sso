//! sap-http-session-initializer: a [sapcli](https://github.com/jfilak/sapcli)
//! auth plugin that opens an SAP HTTP session with a TLS client certificate
//! taken from the operating system's keystore, and hands the session cookies
//! back to sapcli.
//!
//! The private key never leaves the keystore:
//!
//! * **Windows:** CryptoAPI `CurrentUser\MY` + WinHTTP/SChannel
//!   ([`platform::windows`]).
//! * **macOS:** Keychain identities, signing through Security.framework
//!   ([`platform::keychain`]).
//! * **Linux and other Unix:** an NSS database, signing through PKCS#11
//!   ([`platform::nss`]).
//!
//! macOS and Linux share one TLS/HTTP implementation built on rustls + reqwest
//! ([`transport`]); rustls asks the keystore for the single signature that TLS
//! client authentication needs.
//!
//! Everything that must behave the same on every OS lives in shared code: the
//! sapcli protocol ([`protocol`]), subject formatting and certificate selection
//! ([`cert`]), and the request/cookie mapping ([`session`]).

pub mod cert;
pub mod diag;
pub mod platform;
pub mod protocol;
pub mod session;
#[cfg(not(windows))]
pub mod transport;

/// Version information printed by the `version` command.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const GIT_HASH: &str = env!("VERGEN_GIT_SHA");
pub const GIT_BRANCH: &str = env!("VERGEN_GIT_BRANCH");
