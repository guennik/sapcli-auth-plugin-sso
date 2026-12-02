//! A rustls [`SigningKey`] whose private key stays in an OS keystore.
//!
//! TLS client authentication needs exactly one private-key operation: the
//! client signs the handshake transcript (`CertificateVerify`). rustls asks
//! [`SigningKey::choose_scheme`] for a signer, then calls [`Signer::sign`]
//! with the data to sign. [`KeystoreSigningKey`] forwards that call to a
//! [`KeystoreKey`] (NSS, Keychain), so the key is never exported, and it only
//! advertises the schemes the keystore says it can really perform: a token
//! without RSA-PSS must not be offered for TLS 1.3.

use std::fmt::Debug;
use std::sync::Arc;

use anyhow::{Result, bail};
use rustls::sign::{Signer, SigningKey};
use rustls::{SignatureAlgorithm, SignatureScheme};

use crate::cert::{EcCurve, KeyKind};

/// The private-key operation a keystore backend provides.
pub trait KeystoreKey: Debug + Send + Sync + 'static {
    /// Can the keystore sign with `scheme` using this key?
    fn supports(&self, scheme: SignatureScheme) -> bool;

    /// Sign `message`, the raw data rustls wants signed. Hashing, padding and
    /// signature encoding are up to the implementation; the result must be
    /// what TLS expects for `scheme` (ECDSA: DER `Ecdsa-Sig-Value`).
    fn sign(&self, scheme: SignatureScheme, message: &[u8]) -> Result<Vec<u8>, String>;

    /// Where the key lives, for messages.
    fn describe(&self) -> String;
}

/// Signature schemes to try for a key, in order of preference. SHA-256 first
/// within each family: it is the most widely supported by smart cards.
pub fn candidate_schemes(kind: &KeyKind) -> &'static [SignatureScheme] {
    use SignatureScheme::*;
    match kind {
        KeyKind::Rsa { .. } => &[
            RSA_PSS_SHA256,
            RSA_PSS_SHA384,
            RSA_PSS_SHA512,
            RSA_PKCS1_SHA256,
            RSA_PKCS1_SHA384,
            RSA_PKCS1_SHA512,
        ],
        // In TLS 1.3 the curve is bound to the hash; using the matching pair
        // is valid in TLS 1.2 as well.
        KeyKind::Ec { curve } => match curve {
            EcCurve::P256 => &[ECDSA_NISTP256_SHA256],
            EcCurve::P384 => &[ECDSA_NISTP384_SHA384],
            EcCurve::P521 => &[ECDSA_NISTP521_SHA512],
            EcCurve::Other(_) => &[],
        },
        KeyKind::Other { .. } => &[],
    }
}

/// A rustls signing key backed by a [`KeystoreKey`].
#[derive(Debug)]
pub struct KeystoreSigningKey {
    key: Arc<dyn KeystoreKey>,
    algorithm: SignatureAlgorithm,
    schemes: Vec<SignatureScheme>,
}

impl KeystoreSigningKey {
    /// `kind` comes from the certificate; only schemes the keystore supports
    /// are kept.
    pub fn new(key: Arc<dyn KeystoreKey>, kind: &KeyKind) -> Result<Self> {
        let algorithm = match kind {
            KeyKind::Rsa { .. } => SignatureAlgorithm::RSA,
            KeyKind::Ec {
                curve: EcCurve::Other(oid),
            } => {
                bail!("the certificate uses the unsupported elliptic curve {oid}")
            }
            KeyKind::Ec { .. } => SignatureAlgorithm::ECDSA,
            KeyKind::Other { algorithm } => bail!(
                "the certificate's key algorithm {algorithm} is not supported (only RSA and \
                 ECDSA P-256/P-384/P-521)"
            ),
        };
        let schemes: Vec<SignatureScheme> = candidate_schemes(kind)
            .iter()
            .copied()
            .filter(|scheme| key.supports(*scheme))
            .collect();
        if schemes.is_empty() {
            bail!(
                "the {kind} key in {} cannot produce any TLS signature scheme",
                key.describe()
            );
        }
        crate::verbose!(
            "Private key: {kind} in {}; usable signature schemes: {schemes:?}",
            key.describe()
        );
        Ok(Self {
            key,
            algorithm,
            schemes,
        })
    }

    /// The schemes this key will offer, in order of preference.
    pub fn schemes(&self) -> &[SignatureScheme] {
        &self.schemes
    }
}

impl SigningKey for KeystoreSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        match self.schemes.iter().copied().find(|s| offered.contains(s)) {
            Some(scheme) => {
                crate::verbose!("Signing the TLS handshake with {scheme:?}");
                Some(Box::new(KeystoreSigner {
                    key: Arc::clone(&self.key),
                    scheme,
                }))
            }
            None => {
                eprintln!(
                    "warning: the server accepts the signature schemes {offered:?}, but the key \
                     in {} can only produce {:?}; continuing without a client certificate",
                    self.key.describe(),
                    self.schemes
                );
                None
            }
        }
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }
}

#[derive(Debug)]
struct KeystoreSigner {
    key: Arc<dyn KeystoreKey>,
    scheme: SignatureScheme,
}

impl Signer for KeystoreSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        self.key.sign(self.scheme, message).map_err(|err| {
            let err = format!(
                "signing with the key in {} failed: {err}",
                self.key.describe()
            );
            eprintln!("error: {err}");
            rustls::Error::General(err)
        })
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

/// The hash function of a signature scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    pub fn of(scheme: SignatureScheme) -> Option<Hash> {
        use SignatureScheme::*;
        match scheme {
            RSA_PKCS1_SHA256 | RSA_PSS_SHA256 | ECDSA_NISTP256_SHA256 => Some(Hash::Sha256),
            RSA_PKCS1_SHA384 | RSA_PSS_SHA384 | ECDSA_NISTP384_SHA384 => Some(Hash::Sha384),
            RSA_PKCS1_SHA512 | RSA_PSS_SHA512 | ECDSA_NISTP521_SHA512 => Some(Hash::Sha512),
            _ => None,
        }
    }

    pub fn digest(self, message: &[u8]) -> Vec<u8> {
        let algorithm = match self {
            Hash::Sha256 => &ring::digest::SHA256,
            Hash::Sha384 => &ring::digest::SHA384,
            Hash::Sha512 => &ring::digest::SHA512,
        };
        ring::digest::digest(algorithm, message).as_ref().to_vec()
    }

    pub fn output_len(self) -> usize {
        match self {
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
            Hash::Sha512 => 64,
        }
    }
}

/// The signature family of a scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Padding {
    RsaPkcs1,
    RsaPss,
    Ecdsa,
}

impl Padding {
    pub fn of(scheme: SignatureScheme) -> Option<Padding> {
        use SignatureScheme::*;
        match scheme {
            RSA_PKCS1_SHA256 | RSA_PKCS1_SHA384 | RSA_PKCS1_SHA512 => Some(Padding::RsaPkcs1),
            RSA_PSS_SHA256 | RSA_PSS_SHA384 | RSA_PSS_SHA512 => Some(Padding::RsaPss),
            ECDSA_NISTP256_SHA256 | ECDSA_NISTP384_SHA384 | ECDSA_NISTP521_SHA512 => {
                Some(Padding::Ecdsa)
            }
            _ => None,
        }
    }
}

/// DER `DigestInfo` for RSA PKCS#1 v1.5 signatures over a raw digest
/// (what `CKM_RSA_PKCS` expects as input).
pub fn pkcs1_digest_info(hash: Hash, digest: &[u8]) -> Vec<u8> {
    let prefix: &[u8] = match hash {
        Hash::Sha256 => &[
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ],
        Hash::Sha384 => &[
            0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x02, 0x05, 0x00, 0x04, 0x30,
        ],
        Hash::Sha512 => &[
            0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x03, 0x05, 0x00, 0x04, 0x40,
        ],
    };
    [prefix, digest].concat()
}

/// Convert a raw ECDSA signature `r ‖ s` (what PKCS#11 `CKM_ECDSA` returns)
/// to the DER `Ecdsa-Sig-Value` TLS expects.
pub fn ecdsa_raw_to_der(raw: &[u8]) -> Result<Vec<u8>, String> {
    if raw.is_empty() || raw.len() % 2 != 0 {
        return Err(format!(
            "unexpected raw ECDSA signature length {}",
            raw.len()
        ));
    }
    let (r, s) = raw.split_at(raw.len() / 2);
    let mut body = der_unsigned_integer(r);
    body.extend(der_unsigned_integer(s));
    let mut out = vec![0x30];
    out.extend(der_length(body.len()));
    out.extend(body);
    Ok(out)
}

fn der_unsigned_integer(bytes: &[u8]) -> Vec<u8> {
    let start = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len().saturating_sub(1));
    let bytes = &bytes[start..];
    let mut content = Vec::with_capacity(bytes.len() + 1);
    if bytes.first().is_none_or(|&b| b & 0x80 != 0) {
        content.push(0);
    }
    content.extend_from_slice(bytes);
    let mut out = vec![0x02];
    out.extend(der_length(content.len()));
    out.extend(content);
    out
}

/// DER length octets.
pub(crate) fn der_length(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|&b| b == 0)
            .collect();
        let mut out = vec![0x80 | bytes.len() as u8];
        out.extend(bytes);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use SignatureScheme::*;

    #[derive(Debug)]
    struct PickyToken(Vec<SignatureScheme>);

    impl KeystoreKey for PickyToken {
        fn supports(&self, scheme: SignatureScheme) -> bool {
            self.0.contains(&scheme)
        }

        fn sign(&self, scheme: SignatureScheme, message: &[u8]) -> Result<Vec<u8>, String> {
            Ok(format!("{scheme:?}:{}", message.len()).into_bytes())
        }

        fn describe(&self) -> String {
            "Jakub's picky token".to_string()
        }
    }

    fn rsa() -> KeyKind {
        KeyKind::Rsa { bits: 2048 }
    }

    #[test]
    fn only_supported_schemes_are_offered() {
        let key = KeystoreSigningKey::new(
            Arc::new(PickyToken(vec![
                RSA_PKCS1_SHA256,
                RSA_PKCS1_SHA512,
                ED25519,
            ])),
            &rsa(),
        )
        .unwrap();
        assert_eq!(key.schemes(), &[RSA_PKCS1_SHA256, RSA_PKCS1_SHA512]);
        assert_eq!(key.algorithm(), SignatureAlgorithm::RSA);

        // A TLS 1.3 server offers only PSS for RSA: nothing to sign with.
        assert!(
            key.choose_scheme(&[RSA_PSS_SHA256, ECDSA_NISTP256_SHA256])
                .is_none()
        );

        let signer = key
            .choose_scheme(&[RSA_PKCS1_SHA512, RSA_PSS_SHA256])
            .unwrap();
        assert_eq!(signer.scheme(), RSA_PKCS1_SHA512);
        assert_eq!(signer.sign(b"VICTORIOUS").unwrap(), b"RSA_PKCS1_SHA512:10");
    }

    #[test]
    fn preference_order_is_ours_not_the_servers() {
        let key = KeystoreSigningKey::new(
            Arc::new(PickyToken(candidate_schemes(&rsa()).to_vec())),
            &rsa(),
        )
        .unwrap();
        let signer = key
            .choose_scheme(&[
                RSA_PKCS1_SHA512,
                RSA_PKCS1_SHA256,
                RSA_PSS_SHA512,
                RSA_PSS_SHA256,
            ])
            .unwrap();
        assert_eq!(signer.scheme(), RSA_PSS_SHA256);
    }

    #[test]
    fn ec_keys_use_the_matching_curve_only() {
        let p384 = KeyKind::Ec {
            curve: EcCurve::P384,
        };
        let key = KeystoreSigningKey::new(
            Arc::new(PickyToken(vec![
                ECDSA_NISTP256_SHA256,
                ECDSA_NISTP384_SHA384,
            ])),
            &p384,
        )
        .unwrap();
        assert_eq!(key.schemes(), &[ECDSA_NISTP384_SHA384]);
        assert_eq!(key.algorithm(), SignatureAlgorithm::ECDSA);
    }

    #[test]
    fn unusable_keys_are_rejected_early() {
        let err = KeystoreSigningKey::new(Arc::new(PickyToken(vec![])), &rsa()).unwrap_err();
        assert!(err.to_string().contains("Jakub's picky token"), "{err}");

        let ed = KeyKind::Other {
            algorithm: "1.3.101.112".to_string(),
        };
        let err = KeystoreSigningKey::new(Arc::new(PickyToken(vec![ED25519])), &ed).unwrap_err();
        assert!(err.to_string().contains("1.3.101.112"), "{err}");
    }

    #[test]
    fn digest_info_prefixes() {
        let digest = Hash::Sha256.digest(b"Jakub is a handsome genius.");
        let info = pkcs1_digest_info(Hash::Sha256, &digest);
        assert_eq!(info.len(), 19 + 32);
        assert_eq!(info[1] as usize, info.len() - 2);
        for hash in [Hash::Sha384, Hash::Sha512] {
            let info = pkcs1_digest_info(hash, &hash.digest(b"x"));
            assert_eq!(info.len(), 19 + hash.output_len());
            assert_eq!(info[1] as usize, info.len() - 2);
        }
    }

    #[test]
    fn der_lengths() {
        assert_eq!(der_length(5), vec![5]);
        assert_eq!(der_length(127), vec![127]);
        assert_eq!(der_length(200), vec![0x81, 200]);
        assert_eq!(der_length(300), vec![0x82, 1, 44]);
    }

    #[test]
    fn ecdsa_der_encoding() {
        // Leading zero bytes are dropped; a set high bit gets a 0x00 pad.
        let mut raw = vec![0u8; 64];
        raw[1] = 0x7f; // r = 0x7f 00 .. (31 bytes after stripping one zero)
        raw[32] = 0x80; // s has the high bit set
        let der = ecdsa_raw_to_der(&raw).unwrap();
        assert_eq!(&der[..2], &[0x30, 2 + 31 + 2 + 33]);
        assert_eq!(&der[2..5], &[0x02, 31, 0x7f]);
        assert_eq!(&der[2 + 2 + 31..2 + 2 + 31 + 3], &[0x02, 33, 0x00]);

        // Zero values still encode as INTEGER 0.
        assert_eq!(
            ecdsa_raw_to_der(&[0, 0, 0, 0]).unwrap(),
            vec![0x30, 6, 0x02, 1, 0, 0x02, 1, 0]
        );

        // P-521: 66-byte halves need a long-form sequence length.
        let raw = vec![0xffu8; 132];
        let der = ecdsa_raw_to_der(&raw).unwrap();
        assert_eq!(&der[..3], &[0x30, 0x81, 2 * (2 + 67)]);
        assert_eq!(der.len(), 3 + 2 * (2 + 67));

        assert!(ecdsa_raw_to_der(&[1, 2, 3]).is_err());
    }
}
