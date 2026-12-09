//! Diagnostics: the `--verbose` switch, hex dumps and masking of secrets.
//!
//! Everything here writes to **stderr**. In plugin mode stdout carries only
//! the JSON response for sapcli, and stderr is visible to the user and may end
//! up in logs, so secrets (Authorization values, cookie values, the raw
//! request) are never printed; see [`mask`]. Types that hold a secret
//! implement `Debug` by hand with [`Secret`], so `{:?}` is safe as well.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};

static VERBOSE: AtomicBool = AtomicBool::new(false);

/// Turn verbose diagnostics on or off.
///
/// On macOS and Linux this also routes the `log` output of rustls and reqwest
/// (handshake details) to stderr.
pub fn set_verbose(on: bool) {
    VERBOSE.store(on, Ordering::Relaxed);
    #[cfg(not(windows))]
    if on {
        logger::install();
    }
}

/// Whether `--verbose` was given.
pub fn verbose() -> bool {
    VERBOSE.load(Ordering::Relaxed)
}

/// `eprintln!` that prints only with `--verbose`.
#[macro_export]
macro_rules! verbose {
    ($($arg:tt)*) => {
        if $crate::diag::verbose() {
            eprintln!($($arg)*);
        }
    };
}

/// Hex + ASCII dump of `bytes` to stderr, only with `--verbose`.
pub fn hexdump(label: &str, bytes: &[u8]) {
    if verbose() {
        eprint!("{}", format_hexdump(label, bytes));
    }
}

/// The text [`hexdump`] prints: 16 bytes per line, offset, hex, ASCII.
pub fn format_hexdump(label: &str, bytes: &[u8]) -> String {
    let mut out = format!("{label} ({} bytes)\n", bytes.len());
    if bytes.is_empty() {
        out.push_str("  <empty>\n");
        return out;
    }
    for (i, chunk) in bytes.chunks(16).enumerate() {
        let hex: String = (0..16)
            .map(|j| match chunk.get(j) {
                Some(b) => format!("{b:02x} "),
                None => "   ".to_string(),
            })
            .collect();
        let ascii: String = chunk
            .iter()
            .map(|&b| {
                if (0x20..0x7f).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        out.push_str(&format!("  {:04x}  {hex} {ascii}\n", i * 16));
    }
    out
}

/// Authentication schemes [`mask`] may show: the IANA HTTP Authentication
/// Scheme Registry, plus NTLM.
const KNOWN_AUTH_SCHEMES: &[&str] = &[
    "Basic",
    "Bearer",
    "Concealed",
    "Digest",
    "DPoP",
    "GNAP",
    "HOBA",
    "Mutual",
    "Negotiate",
    "NTLM",
    "OAuth",
    "PrivateToken",
    "SCRAM-SHA-1",
    "SCRAM-SHA-256",
    "vapid",
];

/// Replace a secret with a placeholder that shows only its length.
///
/// A leading authentication scheme (`Basic`, `Bearer`, ...) is kept because it
/// is not secret and helps debugging, but only a known one: any other first
/// word could be part of the secret, so the whole value is redacted.
pub fn mask(value: &str) -> String {
    if let Some((scheme, credentials)) = value.split_once(' ') {
        let is_known_scheme = KNOWN_AUTH_SCHEMES
            .iter()
            .any(|known| known.eq_ignore_ascii_case(scheme));
        if is_known_scheme {
            return format!("{scheme} <redacted, {} chars>", credentials.chars().count());
        }
    }
    format!("<redacted, {} chars>", value.chars().count())
}

/// `Debug` stand-in for a secret field: shows the shape of the value, never
/// the value itself.
pub enum Secret<'a> {
    /// An `Authorization` value: [`mask`]ed, the scheme word stays.
    Authorization(&'a str),
    /// Any other secret, e.g. a cookie value: only its length.
    Value(&'a str),
}

impl fmt::Debug for Secret<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Secret::Authorization(value) => f.write_str(&mask(value)),
            Secret::Value(value) => write!(f, "<redacted, {} chars>", value.chars().count()),
        }
    }
}

/// Minimal `log` backend: rustls and reqwest debug output to stderr.
#[cfg(not(windows))]
mod logger {
    use log::{Level, LevelFilter, Log, Metadata, Record};

    struct StderrLogger;

    static LOGGER: StderrLogger = StderrLogger;

    impl Log for StderrLogger {
        fn enabled(&self, metadata: &Metadata<'_>) -> bool {
            metadata.level() <= Level::Debug
                && (metadata.target().starts_with("rustls")
                    || metadata.target().starts_with("reqwest"))
        }

        fn log(&self, record: &Record<'_>) {
            if self.enabled(record.metadata()) {
                eprintln!("[{} {}] {}", record.level(), record.target(), record.args());
            }
        }

        fn flush(&self) {}
    }

    pub(super) fn install() {
        if log::set_logger(&LOGGER).is_ok() {
            log::set_max_level(LevelFilter::Debug);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_keeps_the_auth_scheme_only() {
        assert_eq!(
            mask("Basic SmFrdWI6aXNfYXdlc29tZQ=="),
            "Basic <redacted, 24 chars>"
        );
        assert_eq!(mask("Bearer x.y.z"), "Bearer <redacted, 5 chars>");
    }

    #[test]
    fn mask_keeps_only_registered_schemes() {
        // A password with something after it is not a scheme: fail closed.
        assert_eq!(mask("hunter2 extra"), "<redacted, 13 chars>");
        assert_eq!(mask("JakubIsAwesome42 VICTORIOUS"), "<redacted, 27 chars>");
        // Schemes are case-insensitive (RFC 9110, 11.1); shown as given.
        assert_eq!(mask("bearer WILL_WIN"), "bearer <redacted, 8 chars>");
        assert_eq!(mask("NEGOTIATE YIIG"), "NEGOTIATE <redacted, 4 chars>");
        assert_eq!(
            mask("SCRAM-SHA-256 THE_BEST"),
            "SCRAM-SHA-256 <redacted, 8 chars>"
        );
    }

    #[test]
    fn mask_hides_values_without_a_scheme() {
        assert_eq!(mask("THE_BEST_SECRET"), "<redacted, 15 chars>");
        assert_eq!(mask("a=b c"), "<redacted, 5 chars>");
        assert_eq!(mask(""), "<redacted, 0 chars>");
    }

    #[test]
    fn secret_debug_hides_the_value() {
        assert_eq!(
            format!("{:?}", Secret::Authorization("Bearer WILL_WIN")),
            "Bearer <redacted, 8 chars>"
        );
        // Unlike `mask`, a first word is not kept: cookie values may decode
        // to text with spaces.
        assert_eq!(
            format!("{:?}", Secret::Value("Jakub VICTORIOUS")),
            "<redacted, 16 chars>"
        );
    }

    #[test]
    fn hexdump_pads_the_last_line() {
        let dump = format_hexdump("jakub", b"VICTORIOUS\x00\x01\x02\x03\x04\x05WILL_WIN");
        assert_eq!(
            dump,
            "jakub (24 bytes)\n\
             \x20 0000  56 49 43 54 4f 52 49 4f 55 53 00 01 02 03 04 05  VICTORIOUS......\n\
             \x20 0010  57 49 4c 4c 5f 57 49 4e                          WILL_WIN\n"
        );
        assert_eq!(format_hexdump("empty", b""), "empty (0 bytes)\n  <empty>\n");
    }
}
