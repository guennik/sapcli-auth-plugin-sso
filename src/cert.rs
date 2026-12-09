//! Certificate handling shared by all platforms: parsing, subject formatting
//! and the selection rules.
//!
//! Subjects are formatted here, from the DER bytes, instead of by each OS. So
//! `list-my-certs` prints the same line on Windows, macOS and Linux, and that
//! line is exactly what goes into the `cert_subject` parameter.

use std::borrow::Cow;
use std::fmt;

use anyhow::{Context, Result, anyhow, bail};
use x509_parser::asn1_rs::{Any, Oid, Tag, ToDer};
use x509_parser::prelude::{FromDer, X509Certificate, X509Name};
use x509_parser::public_key::PublicKey;
use x509_parser::x509::AttributeTypeAndValue;

use crate::platform::Identity;

/// What shared code needs to know about a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertInfo {
    /// Windows-compatible subject string, see [`format_name`].
    pub subject: String,
    pub issuer: String,
    /// Serial number as colon-separated hex.
    pub serial: String,
    /// Validity as Unix timestamps.
    pub not_before: i64,
    pub not_after: i64,
    /// Whether the Extended Key Usage allows TLS client authentication.
    pub client_auth: ClientAuthUsage,
    pub key: KeyKind,
    /// Raw DER of the subject name (for `--verbose` dumps).
    pub subject_der: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientAuthUsage {
    /// The certificate has no Extended Key Usage extension.
    NoExtension,
    /// The EKU lists clientAuth or anyExtendedKeyUsage.
    Allowed,
    /// The EKU exists and does not allow client authentication.
    NotAllowed,
}

/// Public-key algorithm of the certificate; decides the TLS signature schemes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyKind {
    Rsa { bits: usize },
    Ec { curve: EcCurve },
    Other { algorithm: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EcCurve {
    P256,
    P384,
    P521,
    Other(String),
}

impl fmt::Display for KeyKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyKind::Rsa { bits } => write!(f, "RSA {bits} bits"),
            KeyKind::Ec { curve } => match curve {
                EcCurve::P256 => f.write_str("ECDSA P-256"),
                EcCurve::P384 => f.write_str("ECDSA P-384"),
                EcCurve::P521 => f.write_str("ECDSA P-521"),
                EcCurve::Other(oid) => write!(f, "ECDSA curve {oid}"),
            },
            KeyKind::Other { algorithm } => write!(f, "unsupported key algorithm {algorithm}"),
        }
    }
}

/// Why a certificate cannot be used for TLS client authentication right now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unusable {
    NotYetValid { not_before: i64 },
    Expired { not_after: i64 },
    NoClientAuthUsage,
}

impl fmt::Display for Unusable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Unusable::NotYetValid { not_before } => {
                write!(f, "not valid before {}", format_date(*not_before))
            }
            Unusable::Expired { not_after } => write!(f, "expired on {}", format_date(*not_after)),
            Unusable::NoClientAuthUsage => {
                f.write_str("its Extended Key Usage does not allow TLS client authentication")
            }
        }
    }
}

impl CertInfo {
    /// Reasons this certificate cannot be used at time `now` (Unix seconds).
    pub fn unusable_reasons(&self, now: i64) -> Vec<Unusable> {
        let mut reasons = Vec::new();
        if now < self.not_before {
            reasons.push(Unusable::NotYetValid {
                not_before: self.not_before,
            });
        }
        if now > self.not_after {
            reasons.push(Unusable::Expired {
                not_after: self.not_after,
            });
        }
        if self.client_auth == ClientAuthUsage::NotAllowed {
            reasons.push(Unusable::NoClientAuthUsage);
        }
        reasons
    }

    pub fn is_usable(&self, now: i64) -> bool {
        self.unusable_reasons(now).is_empty()
    }
}

/// Parse a DER-encoded X.509 certificate.
pub fn parse(der: &[u8]) -> Result<CertInfo> {
    let (_, cert) = X509Certificate::from_der(der)
        .map_err(|e| anyhow!("{e}"))
        .context("cannot parse the certificate")?;

    let client_auth = match cert.extended_key_usage() {
        Ok(None) => ClientAuthUsage::NoExtension,
        Ok(Some(eku)) if eku.value.any || eku.value.client_auth => ClientAuthUsage::Allowed,
        Ok(Some(_)) => ClientAuthUsage::NotAllowed,
        // A malformed or duplicated EKU: let the server decide.
        Err(_) => ClientAuthUsage::NoExtension,
    };

    Ok(CertInfo {
        subject: format_name(cert.subject()),
        issuer: format_name(cert.issuer()),
        serial: cert.raw_serial_as_string(),
        not_before: cert.validity().not_before.timestamp(),
        not_after: cert.validity().not_after.timestamp(),
        client_auth,
        key: key_kind(&cert),
        subject_der: cert.subject().as_raw().to_vec(),
    })
}

fn key_kind(cert: &X509Certificate<'_>) -> KeyKind {
    let spki = cert.public_key();
    match spki.parsed() {
        Ok(PublicKey::RSA(rsa)) => {
            let modulus = rsa.modulus;
            let start = modulus
                .iter()
                .position(|&b| b != 0)
                .unwrap_or(modulus.len());
            let modulus = &modulus[start..];
            let bits = match modulus.first() {
                Some(first) => (modulus.len() - 1) * 8 + (8 - first.leading_zeros() as usize),
                None => 0,
            };
            KeyKind::Rsa { bits }
        }
        Ok(PublicKey::EC(_)) => {
            let curve = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|params| Oid::try_from(params).ok())
                .map(|oid| oid.to_id_string())
                .unwrap_or_default();
            let curve = match curve.as_str() {
                "1.2.840.10045.3.1.7" => EcCurve::P256,
                "1.3.132.0.34" => EcCurve::P384,
                "1.3.132.0.35" => EcCurve::P521,
                _ => EcCurve::Other(curve),
            };
            KeyKind::Ec { curve }
        }
        _ => KeyKind::Other {
            algorithm: spki.algorithm.algorithm.to_id_string(),
        },
    }
}

/// Format a distinguished name exactly like Windows `CertNameToStrW` with
/// `CERT_X500_NAME_STR | CERT_NAME_STR_REVERSE_FLAG`, which is what the
/// Windows tool always printed and matched `cert_subject` against:
///
/// * RDNs in reverse DER order (most specific first), separated by `", "`;
/// * attributes of a multi-valued RDN in DER order, joined with `" + "`;
/// * Windows attribute names (`CN`, `O`, `OU`, `L`, `S`, `C`, `E`, ...), and
///   `OID.<dotted>` for attributes Windows has no name for;
/// * values with special characters, or with leading or trailing whitespace,
///   wrapped in double quotes, with inner quotes doubled.
///
/// The golden tests in `tests/cert_subjects.rs` pin this down; add real
/// Windows output there (check W2 in cross-platform-support.md).
pub fn format_name(name: &X509Name<'_>) -> String {
    let rdns: Vec<String> = name
        .iter_rdn()
        .map(|rdn| {
            rdn.iter()
                .map(format_attribute)
                .collect::<Vec<_>>()
                .join(" + ")
        })
        .collect();
    rdns.into_iter().rev().collect::<Vec<_>>().join(", ")
}

fn format_attribute(attr: &AttributeTypeAndValue<'_>) -> String {
    let oid = attr.attr_type().to_id_string();
    let value = quote_value(&decode_value(attr.attr_value()));
    match windows_attribute_name(&oid) {
        Some(name) => format!("{name}={value}"),
        None => format!("OID.{oid}={value}"),
    }
}

/// X.500 attribute names as CryptoAPI prints them (CertStrToName/CertNameToStr
/// "X500" keys). Unlisted OIDs are printed as `OID.<dotted>`.
fn windows_attribute_name(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "2.5.4.3" => "CN",
        "2.5.4.4" => "SN",
        "2.5.4.5" => "SERIALNUMBER",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "S",
        "2.5.4.9" => "STREET",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "2.5.4.12" => "T",
        "2.5.4.13" => "Description",
        "2.5.4.17" => "PostalCode",
        "2.5.4.18" => "POBox",
        "2.5.4.20" => "Phone",
        "2.5.4.24" => "X21Address",
        "2.5.4.42" => "G",
        "2.5.4.43" => "I",
        "2.5.4.46" => "dnQualifier",
        "1.2.840.113549.1.9.1" => "E",
        "1.2.840.113549.1.9.2" => "UnstructuredName",
        "1.2.840.113549.1.9.8" => "UnstructuredAddress",
        "0.9.2342.19200300.100.1.25" => "DC",
        _ => return None,
    })
}

/// Decode an attribute value to text.
///
/// BMPString (UTF-16BE) and UniversalString (UCS-4BE) are decoded properly:
/// some corporate PKIs issue BMPString subjects. A T61String is tried as UTF-8
/// first and falls back to Latin-1, as CryptoAPI does by default. Values that
/// are not strings are printed as `#` + the hex of their DER encoding.
pub fn decode_value(value: &Any<'_>) -> String {
    let data = value.data;
    match value.header.tag() {
        Tag::Utf8String
        | Tag::PrintableString
        | Tag::Ia5String
        | Tag::NumericString
        | Tag::VisibleString
        | Tag::GraphicString
        | Tag::GeneralString => String::from_utf8_lossy(data).into_owned(),
        Tag::TeletexString | Tag::VideotexString => match std::str::from_utf8(data) {
            Ok(s) => s.to_string(),
            Err(_) => data.iter().map(|&b| b as char).collect(),
        },
        Tag::BmpString => {
            let units: Vec<u16> = data
                .chunks(2)
                .map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]))
                .collect();
            String::from_utf16_lossy(&units)
        }
        Tag::UniversalString => data
            .chunks(4)
            .map(|c| {
                let mut buf = [0u8; 4];
                buf[..c.len()].copy_from_slice(c);
                char::from_u32(u32::from_be_bytes(buf)).unwrap_or(char::REPLACEMENT_CHARACTER)
            })
            .collect(),
        _ => {
            let der = value.to_der_vec().unwrap_or_else(|_| data.to_vec());
            let hex: String = der.iter().map(|b| format!("{b:02X}")).collect();
            format!("#{hex}")
        }
    }
}

/// Quote a value the way CertNameToStr does with CERT_X500_NAME_STR, then
/// escape control characters (see [`printable`]; CertNameToStr leaves them
/// raw). Every name this tool prints goes through here, including the CA
/// names a server sends.
fn quote_value(value: &str) -> String {
    let is_space = |c: char| matches!(c, ' ' | '\t' | '\n' | '\x0B' | '\x0C' | '\r');
    let needs_quotes = value.starts_with(is_space)
        || value.ends_with(is_space)
        || value
            .chars()
            .any(|c| matches!(c, ',' | '+' | '=' | '"' | '<' | '>' | '#' | ';' | '\n'));
    let quoted = if needs_quotes {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    };
    printable(&quoted).into_owned()
}

/// `text` with control characters (C0, DEL, C1: ESC, newline, ...) escaped as
/// `\n`, `\u{1b}`, ..., so certificate or server data can neither send
/// terminal sequences nor split the one-line-per-certificate output.
/// Everything else, non-ASCII letters included, stays as it is.
pub fn printable(text: &str) -> Cow<'_, str> {
    if !text.chars().any(char::is_control) {
        return Cow::Borrowed(text);
    }
    let mut escaped = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        if c.is_control() {
            escaped.extend(c.escape_default());
        } else {
            escaped.push(c);
        }
    }
    Cow::Owned(escaped)
}

/// Normalization used to compare a subject with `cert_subject`:
/// case-insensitive, runs of whitespace collapsed, ends trimmed.
pub fn normalize_subject(subject: &str) -> String {
    subject
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// `YYYY-MM-DD` for a Unix timestamp.
pub fn format_date(timestamp: i64) -> String {
    match time::OffsetDateTime::from_unix_timestamp(timestamp) {
        Ok(dt) => format!(
            "{:04}-{:02}-{:02}",
            dt.year(),
            u8::from(dt.month()),
            dt.day()
        ),
        Err(_) => timestamp.to_string(),
    }
}

/// An identity from a keystore together with its parsed certificate.
pub struct Candidate<I> {
    pub identity: I,
    pub info: CertInfo,
    /// The platform's own rendering of the subject, if it has one (Windows).
    pub native_subject: Option<String>,
}

impl<I> Candidate<I> {
    /// Does this candidate match `cert_subject`? During the transition from
    /// the Windows-only tool the platform's own rendering (CertNameToStrW) is
    /// accepted too, so existing configurations keep working even if the
    /// shared formatter differs for some unusual subject.
    pub fn matches_subject(&self, wanted: &str) -> bool {
        let wanted = normalize_subject(wanted);
        normalize_subject(&self.info.subject) == wanted
            || self
                .native_subject
                .as_deref()
                .is_some_and(|native| normalize_subject(native) == wanted)
    }

    fn describe(&self, now: i64) -> String {
        let reasons: Vec<String> = self
            .info
            .unusable_reasons(now)
            .iter()
            .map(ToString::to_string)
            .collect();
        if reasons.is_empty() {
            format!("  {}", self.info.subject)
        } else {
            format!(
                "  {}  [cannot be used: {}]",
                self.info.subject,
                reasons.join(", ")
            )
        }
    }
}

/// Parse the certificates of `identities`. Certificates that cannot be parsed
/// are reported on stderr and skipped.
pub fn candidates<I: Identity>(identities: Vec<I>) -> Vec<Candidate<I>> {
    identities
        .into_iter()
        .filter_map(|identity| match parse(identity.cert_der()) {
            Ok(info) => {
                let native_subject = identity.native_subject();
                Some(Candidate {
                    identity,
                    info,
                    native_subject,
                })
            }
            Err(err) => {
                eprintln!("warning: skipping a certificate that cannot be parsed: {err:#}");
                None
            }
        })
        .collect()
}

/// Choose the certificate to authenticate with.
///
/// 1. `candidates` contain only certificates with a private key (the backends
///    guarantee that).
/// 2. Certificates that are expired, not yet valid, or whose EKU excludes
///    client authentication are not used.
/// 3. With `cert_subject`: the certificates whose subject matches it
///    (case-insensitive, whitespace-normalized); of several, for example an old
///    and a renewed one, the one with the latest `notBefore`.
/// 4. Without `cert_subject`: the only usable certificate; with several, an
///    error that lists them, because every keystore enumerates in a different
///    order and "the first" would not be reliable.
/// 5. Errors name the `store` that was searched.
pub fn select<I>(
    candidates: Vec<Candidate<I>>,
    cert_subject: Option<&str>,
    now: i64,
    store: &str,
) -> Result<Candidate<I>> {
    let listing = |cands: &[Candidate<I>]| -> String {
        if cands.is_empty() {
            "  (none)".to_string()
        } else {
            cands
                .iter()
                .map(|c| c.describe(now))
                .collect::<Vec<_>>()
                .join("\n")
        }
    };

    if candidates.is_empty() {
        bail!("No certificate with a private key found in {store}.");
    }

    let cert_subject = cert_subject.map(str::trim).filter(|s| !s.is_empty());
    let Some(wanted) = cert_subject else {
        let usable = candidates.iter().filter(|c| c.info.is_usable(now)).count();
        return match usable {
            1 => Ok(candidates
                .into_iter()
                .find(|c| c.info.is_usable(now))
                .expect("exactly one usable candidate")),
            0 => bail!(
                "No usable certificate found in {store}. Certificates with a private key:\n{}",
                listing(&candidates)
            ),
            _ => bail!(
                "Several certificates found in {store}. Choose one with the \
                 `cert_subject` parameter:\n{}",
                listing(&candidates)
            ),
        };
    };

    if !candidates.iter().any(|c| c.matches_subject(wanted)) {
        bail!(
            "No certificate with subject \"{wanted}\" found in {store}. \
             Certificates with a private key:\n{}",
            listing(&candidates)
        );
    }

    let (matching, _): (Vec<_>, Vec<_>) = candidates
        .into_iter()
        .partition(|c| c.matches_subject(wanted));
    let (usable, unusable): (Vec<_>, Vec<_>) =
        matching.into_iter().partition(|c| c.info.is_usable(now));

    // The latest notBefore wins; on a tie the first one enumerated.
    let best = usable.into_iter().reduce(|best, c| {
        if c.info.not_before > best.info.not_before {
            c
        } else {
            best
        }
    });
    match best {
        Some(best) => Ok(best),
        None => bail!(
            "The certificate \"{wanted}\" in {store} cannot be used:\n{}",
            listing(&unusable)
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn printable_escapes_only_control_characters() {
        assert!(matches!(
            printable("CN=Jakub Filák, O=sapcli Fans"),
            Cow::Borrowed(_)
        ));
        assert_eq!(
            printable("Jakub \x1b[31mthe Red\x1b[0m"),
            "Jakub \\u{1b}[31mthe Red\\u{1b}[0m"
        );
        assert_eq!(
            printable("Calisthenics\nand\tPhilosophy\r"),
            "Calisthenics\\nand\\tPhilosophy\\r"
        );
        // DEL and the C1 control CSI (U+009B), an 8-bit ESC [.
        assert_eq!(printable("WILL\x7fWIN\u{9b}2J"), "WILL\\u{7f}WIN\\u{9b}2J");
    }

    const CLIENT_AUTH: &[u8] = include_bytes!("../tests/fixtures/selection/client_auth.der");
    const CLIENT_AUTH_RENEWED: &[u8] =
        include_bytes!("../tests/fixtures/selection/client_auth_renewed.der");
    const SERVER_AUTH_ONLY: &[u8] =
        include_bytes!("../tests/fixtures/selection/server_auth_only.der");
    const NO_EKU: &[u8] = include_bytes!("../tests/fixtures/selection/no_eku.der");

    const JAKUB: &str = "CN=Jakub the Victorious, O=Philosophers of Linux";
    const STORE: &str = "the store of champions";

    // 2026-03-01, 2026-07-01, 2027-03-01 (UTC)
    const MARCH: i64 = 1_772_323_200;
    const JULY: i64 = 1_782_864_000;
    const NEXT_MARCH: i64 = 1_803_859_200;

    #[derive(Debug)]
    struct FakeIdentity {
        name: &'static str,
        der: &'static [u8],
        native: Option<&'static str>,
    }

    impl Identity for FakeIdentity {
        fn cert_der(&self) -> &[u8] {
            self.der
        }

        fn native_subject(&self) -> Option<String> {
            self.native.map(String::from)
        }
    }

    fn fake(name: &'static str, der: &'static [u8]) -> FakeIdentity {
        FakeIdentity {
            name,
            der,
            native: None,
        }
    }

    fn pick(ids: Vec<FakeIdentity>, subject: Option<&str>, now: i64) -> Result<&'static str> {
        select(candidates(ids), subject, now, STORE).map(|c| c.identity.name)
    }

    #[test]
    fn parses_validity_eku_and_key() {
        let info = parse(CLIENT_AUTH).unwrap();
        assert_eq!(info.subject, JAKUB);
        assert_eq!(info.issuer, JAKUB);
        assert_eq!(info.not_before, 1_767_225_600); // 2026-01-01
        assert_eq!(info.not_after, 1_798_761_600); // 2027-01-01
        assert_eq!(info.client_auth, ClientAuthUsage::Allowed);
        assert_eq!(
            info.key,
            KeyKind::Ec {
                curve: EcCurve::P256
            }
        );
        assert_eq!(
            parse(NO_EKU).unwrap().client_auth,
            ClientAuthUsage::NoExtension
        );
        assert_eq!(
            parse(SERVER_AUTH_ONLY).unwrap().client_auth,
            ClientAuthUsage::NotAllowed
        );
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse(b"Jakub is a handsome genius").is_err());
    }

    #[test]
    fn usability_reasons() {
        let info = parse(SERVER_AUTH_ONLY).unwrap();
        assert_eq!(
            info.unusable_reasons(MARCH),
            vec![Unusable::NoClientAuthUsage]
        );
        let info = parse(CLIENT_AUTH).unwrap();
        assert!(info.is_usable(MARCH));
        assert_eq!(
            info.unusable_reasons(NEXT_MARCH),
            vec![Unusable::Expired {
                not_after: 1_798_761_600
            }]
        );
        assert_eq!(
            info.unusable_reasons(0)[0].to_string(),
            "not valid before 2026-01-01"
        );
    }

    #[test]
    fn subject_matching_ignores_case_and_whitespace() {
        let ids = vec![fake("jakub", CLIENT_AUTH), fake("fabulous", NO_EKU)];
        assert_eq!(
            pick(
                ids,
                Some("  cn=JAKUB   the victorious,  o=philosophers of linux "),
                MARCH
            )
            .unwrap(),
            "jakub"
        );
    }

    #[test]
    fn native_windows_subject_is_accepted_too() {
        let ids = vec![FakeIdentity {
            name: "jakub",
            der: CLIENT_AUTH,
            native: Some("CN=Jakub the Victorious, O=Philosophers of Linux, OID.1.2.3=x"),
        }];
        assert_eq!(
            pick(
                ids,
                Some("CN=Jakub the Victorious, O=Philosophers of Linux, OID.1.2.3=x"),
                MARCH
            )
            .unwrap(),
            "jakub"
        );
    }

    #[test]
    fn renewed_certificate_wins() {
        let ids = vec![
            fake("renewed", CLIENT_AUTH_RENEWED),
            fake("old", CLIENT_AUTH),
            fake("fabulous", NO_EKU),
        ];
        assert_eq!(pick(ids, Some(JAKUB), JULY).unwrap(), "renewed");

        // In March the renewed certificate is not valid yet.
        let ids = vec![
            fake("old", CLIENT_AUTH),
            fake("renewed", CLIENT_AUTH_RENEWED),
        ];
        assert_eq!(pick(ids, Some(JAKUB), MARCH).unwrap(), "old");
    }

    #[test]
    fn without_subject_the_only_usable_certificate_is_used() {
        let ids = vec![fake("server", SERVER_AUTH_ONLY), fake("fabulous", NO_EKU)];
        assert_eq!(pick(ids, None, MARCH).unwrap(), "fabulous");

        let ids = vec![fake("fabulous", NO_EKU)];
        assert_eq!(pick(ids, Some("   "), MARCH).unwrap(), "fabulous");
    }

    #[test]
    fn without_subject_several_usable_certificates_are_an_error() {
        let ids = vec![fake("jakub", CLIENT_AUTH), fake("fabulous", NO_EKU)];
        let err = pick(ids, None, MARCH).unwrap_err().to_string();
        assert!(
            err.contains("Several certificates found in the store of champions"),
            "{err}"
        );
        assert!(err.contains(&format!("  {JAKUB}")), "{err}");
        assert!(err.contains("  CN=Fabulous Jakub, O=sapcli Fans"), "{err}");
    }

    #[test]
    fn unknown_subject_lists_the_candidates() {
        let ids = vec![fake("jakub", CLIENT_AUTH), fake("server", SERVER_AUTH_ONLY)];
        let err = pick(ids, Some("CN=Nobody"), MARCH).unwrap_err().to_string();
        assert!(
            err.contains("No certificate with subject \"CN=Nobody\""),
            "{err}"
        );
        assert!(
            err.contains(
                "CN=Jakub the Server Whisperer, O=sapcli Fans  [cannot be used: its Extended Key \
                 Usage does not allow TLS client authentication]"
            ),
            "{err}"
        );
    }

    #[test]
    fn matching_but_expired_certificate_is_explained() {
        let ids = vec![fake("jakub", CLIENT_AUTH)];
        let err = pick(ids, Some(JAKUB), NEXT_MARCH).unwrap_err().to_string();
        assert!(err.contains("cannot be used"), "{err}");
        assert!(err.contains("expired on 2027-01-01"), "{err}");
    }

    #[test]
    fn empty_store_is_an_error() {
        let err = pick(vec![], None, MARCH).unwrap_err().to_string();
        assert_eq!(
            err,
            "No certificate with a private key found in the store of champions."
        );
    }

    #[test]
    fn quoting_follows_certnametostr() {
        assert_eq!(quote_value("Jakub"), "Jakub");
        assert_eq!(quote_value(""), "");
        assert_eq!(quote_value("a,b"), "\"a,b\"");
        assert_eq!(quote_value("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(quote_value(" padded"), "\" padded\"");
        assert_eq!(quote_value("x=y"), "\"x=y\"");
        assert_eq!(quote_value("#1"), "\"#1\"");
        assert_eq!(
            quote_value("in the middle is fine"),
            "in the middle is fine"
        );
    }

    #[test]
    fn decodes_string_types() {
        use x509_parser::asn1_rs::{Class, Header, Length};
        fn any(tag: Tag, data: &[u8]) -> Any<'_> {
            Any::new(
                Header::new(Class::Universal, false, tag, Length::Definite(data.len())),
                data,
            )
        }
        // T61String with Latin-1 bytes (not valid UTF-8).
        assert_eq!(decode_value(&any(Tag::TeletexString, b"Fil\xe1k")), "Filák");
        assert_eq!(
            decode_value(&any(Tag::TeletexString, "Filák".as_bytes())),
            "Filák"
        );
        assert_eq!(
            decode_value(&any(Tag::BmpString, &[0, b'J', 0, 0xe1])),
            "Já"
        );
        assert_eq!(
            decode_value(&any(
                Tag::UniversalString,
                &[0, 0, 0, b'J', 0, 1, 0xf6, 0x00]
            )),
            "J\u{1F600}"
        );
        assert_eq!(
            decode_value(&any(Tag::OctetString, &[0xca, 0xfe])),
            "#0402CAFE"
        );
    }

    #[test]
    fn key_kind_is_displayed() {
        // EC fixture; RSA key sizes are checked in tests/transport.rs.
        assert_eq!(parse(CLIENT_AUTH).unwrap().key.to_string(), "ECDSA P-256");
        assert_eq!(KeyKind::Rsa { bits: 2048 }.to_string(), "RSA 2048 bits");
    }
}
