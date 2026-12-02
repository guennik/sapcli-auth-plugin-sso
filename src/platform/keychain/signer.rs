//! rustls signing through Security.framework: `SecKeyCreateSignature` with
//! the "Message" algorithms, so the framework hashes the data itself and
//! returns ECDSA signatures in DER, which is what TLS expects.

use core_foundation::base::TCFType;
use rustls::SignatureScheme;
use security_framework::key::{Algorithm, SecKey};
use security_framework_sys::key::{SecKeyIsAlgorithmSupported, kSecKeyOperationTypeSign};

use crate::transport::signing::KeystoreKey;

#[derive(Debug)]
pub struct KeychainKey {
    pub(super) key: SecKey,
    pub(super) label: String,
}

/// The Security.framework algorithm for a TLS signature scheme. RSA-PSS uses
/// a salt as long as the hash, as TLS requires.
fn algorithm_for(scheme: SignatureScheme) -> Option<Algorithm> {
    use SignatureScheme::*;
    Some(match scheme {
        RSA_PSS_SHA256 => Algorithm::RSASignatureMessagePSSSHA256,
        RSA_PSS_SHA384 => Algorithm::RSASignatureMessagePSSSHA384,
        RSA_PSS_SHA512 => Algorithm::RSASignatureMessagePSSSHA512,
        RSA_PKCS1_SHA256 => Algorithm::RSASignatureMessagePKCS1v15SHA256,
        RSA_PKCS1_SHA384 => Algorithm::RSASignatureMessagePKCS1v15SHA384,
        RSA_PKCS1_SHA512 => Algorithm::RSASignatureMessagePKCS1v15SHA512,
        ECDSA_NISTP256_SHA256 => Algorithm::ECDSASignatureMessageX962SHA256,
        ECDSA_NISTP384_SHA384 => Algorithm::ECDSASignatureMessageX962SHA384,
        ECDSA_NISTP521_SHA512 => Algorithm::ECDSASignatureMessageX962SHA512,
        _ => return None,
    })
}

impl KeystoreKey for KeychainKey {
    fn supports(&self, scheme: SignatureScheme) -> bool {
        let Some(algorithm) = algorithm_for(scheme) else {
            return false;
        };
        // SAFETY: valid key reference and a static algorithm constant.
        unsafe {
            SecKeyIsAlgorithmSupported(
                self.key.as_concrete_TypeRef(),
                kSecKeyOperationTypeSign,
                algorithm.into(),
            ) != 0
        }
    }

    fn sign(&self, scheme: SignatureScheme, message: &[u8]) -> Result<Vec<u8>, String> {
        let algorithm = algorithm_for(scheme)
            .ok_or_else(|| format!("unsupported signature scheme {scheme:?}"))?;
        self.key
            .create_signature(algorithm, message)
            .map_err(|err| format!("SecKeyCreateSignature failed: {err}"))
    }

    fn describe(&self) -> String {
        format!("the keychain ({})", self.label)
    }
}
