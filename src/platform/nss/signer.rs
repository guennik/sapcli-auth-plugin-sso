//! rustls signing through NSS: the private key stays in the NSS database or on
//! the PKCS#11 token (smart card) that holds it.

use std::ffi::c_uint;
use std::fmt;
use std::sync::Arc;

use anyhow::{Result, bail};
use rustls::SignatureScheme;

use super::Nss;
use super::ffi::{self, SECItem};
use crate::transport::signing::{Hash, KeystoreKey, Padding, ecdsa_raw_to_der, pkcs1_digest_info};

/// A private key handle in NSS.
pub struct NssKey {
    key: *mut ffi::SECKEYPrivateKey,
    token: String,
    key_type: ffi::KeyType,
    signature_len: usize,
    rsa_pkcs1: bool,
    rsa_pss: bool,
    ecdsa: bool,
    // Dropped after `key` is destroyed (Drop::drop runs before the fields).
    _nss: Arc<Nss>,
}

// SAFETY: NSS private-key operations are thread-safe, and the handle is
// only destroyed once, in Drop.
unsafe impl Send for NssKey {}
unsafe impl Sync for NssKey {}

impl NssKey {
    /// Find the private key of `cert`. This logs in to the token if needed,
    /// so the password/PIN from `nss_password_file` is used here.
    pub(super) fn find(cert: *mut ffi::CERTCertificate, nss: Arc<Nss>) -> Result<Self> {
        // SAFETY: `cert` is a live certificate reference held by the identity.
        let key = unsafe { ffi::PK11_FindKeyByAnyCert(cert, std::ptr::null_mut()) };
        if key.is_null() {
            if super::password_was_missing() {
                bail!(
                    "the private key of the certificate is not available in {}: its token \
                     needs a password or PIN, and nss_password_file is not set",
                    nss.db
                );
            }
            bail!(
                "the private key of the certificate is not available in {}: {} \
                 (wrong password or PIN?)",
                nss.db,
                ffi::last_error()
            );
        }

        // SAFETY: `key` is a valid private key; the slot reference is freed below.
        unsafe {
            let slot = ffi::PK11_GetSlotFromPrivateKey(key);
            let (token, rsa_pkcs1, rsa_pss, ecdsa) = if slot.is_null() {
                (String::from("unknown token"), false, false, false)
            } else {
                let info = (
                    ffi::string_from(ffi::PK11_GetTokenName(slot)),
                    ffi::PK11_DoesMechanism(slot, ffi::CKM_RSA_PKCS) != ffi::PR_FALSE,
                    ffi::PK11_DoesMechanism(slot, ffi::CKM_RSA_PKCS_PSS) != ffi::PR_FALSE,
                    ffi::PK11_DoesMechanism(slot, ffi::CKM_ECDSA) != ffi::PR_FALSE,
                );
                ffi::PK11_FreeSlot(slot);
                info
            };
            let key_type = ffi::SECKEY_GetPrivateKeyType(key);
            let signature_len = ffi::PK11_SignatureLen(key);
            let nss_key = NssKey {
                key,
                token,
                key_type,
                signature_len: usize::try_from(signature_len).unwrap_or(0),
                rsa_pkcs1,
                rsa_pss,
                ecdsa,
                _nss: nss,
            };
            if nss_key.signature_len == 0 {
                bail!(
                    "cannot determine the signature length of the key on token \"{}\": {}",
                    nss_key.token,
                    ffi::last_error()
                );
            }
            crate::verbose!(
                "NSS key on token \"{}\": type {}, mechanisms: RSA-PKCS1 {}, RSA-PSS {}, ECDSA {}",
                nss_key.token,
                key_type,
                rsa_pkcs1,
                rsa_pss,
                ecdsa
            );
            Ok(nss_key)
        }
    }
}

impl Drop for NssKey {
    fn drop(&mut self) {
        // SAFETY: we own this reference.
        unsafe { ffi::SECKEY_DestroyPrivateKey(self.key) }
    }
}

impl fmt::Debug for NssKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NssKey")
            .field("token", &self.token)
            .field("key_type", &self.key_type)
            .finish_non_exhaustive()
    }
}

impl KeystoreKey for NssKey {
    fn supports(&self, scheme: SignatureScheme) -> bool {
        match Padding::of(scheme) {
            Some(Padding::RsaPkcs1) => self.key_type == ffi::RSA_KEY && self.rsa_pkcs1,
            Some(Padding::RsaPss) => {
                matches!(self.key_type, ffi::RSA_KEY | ffi::RSA_PSS_KEY) && self.rsa_pss
            }
            Some(Padding::Ecdsa) => self.key_type == ffi::EC_KEY && self.ecdsa,
            None => false,
        }
    }

    fn sign(&self, scheme: SignatureScheme, message: &[u8]) -> Result<Vec<u8>, String> {
        let (Some(hash), Some(padding)) = (Hash::of(scheme), Padding::of(scheme)) else {
            return Err(format!("unsupported signature scheme {scheme:?}"));
        };
        let digest = hash.digest(message);

        let pss_params = ffi::CK_RSA_PKCS_PSS_PARAMS {
            hash_alg: match hash {
                Hash::Sha256 => ffi::CKM_SHA256,
                Hash::Sha384 => ffi::CKM_SHA384,
                Hash::Sha512 => ffi::CKM_SHA512,
            },
            mgf: match hash {
                Hash::Sha256 => ffi::CKG_MGF1_SHA256,
                Hash::Sha384 => ffi::CKG_MGF1_SHA384,
                Hash::Sha512 => ffi::CKG_MGF1_SHA512,
            },
            // TLS requires the salt length to equal the hash length.
            s_len: hash.output_len() as ffi::CK_ULONG,
        };
        let pss_param_item = SECItem {
            type_: ffi::SI_BUFFER,
            data: (&raw const pss_params).cast::<u8>().cast_mut(),
            len: size_of::<ffi::CK_RSA_PKCS_PSS_PARAMS>() as c_uint,
        };

        let (mechanism, input, param) = match padding {
            Padding::RsaPkcs1 => (
                ffi::CKM_RSA_PKCS,
                pkcs1_digest_info(hash, &digest),
                std::ptr::null(),
            ),
            Padding::RsaPss => (ffi::CKM_RSA_PKCS_PSS, digest, &raw const pss_param_item),
            Padding::Ecdsa => (ffi::CKM_ECDSA, digest, std::ptr::null()),
        };

        let mut signature = vec![0u8; self.signature_len];
        let mut sig_item = SECItem {
            type_: ffi::SI_BUFFER,
            data: signature.as_mut_ptr(),
            len: signature.len() as c_uint,
        };
        let input_item = SECItem::borrowed(&input);
        // SAFETY: all items point to live buffers; `sig_item` has room for
        // PK11_SignatureLen bytes and NSS sets `len` to what it wrote.
        let status = unsafe {
            ffi::PK11_SignWithMechanism(self.key, mechanism, param, &mut sig_item, &input_item)
        };
        if status != ffi::SEC_SUCCESS {
            return Err(format!(
                "PK11_SignWithMechanism on token \"{}\" failed: {}",
                self.token,
                ffi::last_error()
            ));
        }
        signature.truncate(sig_item.len as usize);

        match padding {
            Padding::Ecdsa => ecdsa_raw_to_der(&signature),
            _ => Ok(signature),
        }
    }

    fn describe(&self) -> String {
        format!("NSS token \"{}\"", self.token)
    }
}
