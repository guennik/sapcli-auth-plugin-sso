//! macOS backend: identities (certificate + private key) from the keychain
//! search list and from CryptoTokenKit tokens (smart cards).
//!
//! The first signature shows the prompt "sap-http-session-initializer wants
//! to sign using key … in your keychain". "Always Allow" is tied to the
//! binary's code signature, so ad-hoc signed builds ask again after every
//! rebuild (check M4).

mod signer;

use std::collections::HashSet;
use std::sync::Arc;

use anyhow::{Context, Result};
use rustls::pki_types::CertificateDer;
use security_framework::certificate::SecCertificate;
use security_framework::identity::SecIdentity;
use security_framework::item::{ItemClass, ItemSearchOptions, Limit, Reference, SearchResult};
use security_framework::policy::SecPolicy;
use security_framework::trust::SecTrust;

use self::signer::KeychainKey;
use super::{Identity, IdentityStore};
use crate::cert;
use crate::protocol::PluginParameters;
use crate::session::{HttpRequest, HttpResponse};
use crate::transport::rustls::{ClientIdentity, fetch_set_cookies};
use crate::transport::signing::KeystoreSigningKey;

/// errSecItemNotFound
const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;

/// The keychain search list.
pub struct Store;

pub struct KeychainIdentity {
    identity: SecIdentity,
    certificate: SecCertificate,
    der: Vec<u8>,
    from_token: bool,
}

impl Identity for KeychainIdentity {
    fn cert_der(&self) -> &[u8] {
        &self.der
    }
}

impl KeychainIdentity {
    /// Leaf plus the intermediates SecTrust finds in the keychains (no
    /// self-signed root). The leaf alone if the chain cannot be built.
    fn chain(&self) -> Vec<CertificateDer<'static>> {
        let mut chain = vec![CertificateDer::from(self.der.clone())];
        let policy = SecPolicy::create_x509();
        let Ok(mut trust) = SecTrust::create_with_certificates(
            std::slice::from_ref(&self.certificate),
            std::slice::from_ref(&policy),
        ) else {
            return chain;
        };
        let _ = trust.set_network_fetch_allowed(false);
        // The result does not matter (the issuing CA need not be trusted on
        // this Mac); evaluation builds the chain.
        let _ = trust.evaluate_with_error();
        #[allow(deprecated)] // SecTrustCopyCertificateChain needs macOS 12
        for index in 1..trust.certificate_count() {
            #[allow(deprecated)]
            let Some(cert) = trust.certificate_at_index(index) else {
                break;
            };
            let der = cert.to_der();
            match cert::parse(&der) {
                Ok(info) if info.subject == info.issuer => break, // root
                Ok(_) => chain.push(CertificateDer::from(der)),
                Err(_) => break,
            }
        }
        crate::verbose!("Sending {} certificate(s) in the client chain", chain.len());
        chain
    }
}

/// Search identities; `token` limits the search to CryptoTokenKit tokens.
fn search(token: bool) -> Result<Vec<SecIdentity>> {
    let mut options = ItemSearchOptions::new();
    options
        .class(ItemClass::identity())
        .load_refs(true)
        .limit(Limit::All);
    if token {
        options.access_group_token();
    }
    let results = match options.search() {
        Ok(results) => results,
        Err(err) if err.code() == ERR_SEC_ITEM_NOT_FOUND => return Ok(Vec::new()),
        Err(err) => return Err(err).context("SecItemCopyMatching(identities) failed"),
    };
    Ok(results
        .into_iter()
        .filter_map(|result| match result {
            SearchResult::Ref(Reference::Identity(identity)) => Some(identity),
            _ => None,
        })
        .collect())
}

impl IdentityStore for Store {
    type Identity = KeychainIdentity;

    fn open(_params: &PluginParameters) -> Result<Self> {
        Ok(Store)
    }

    fn describe(&self) -> String {
        "the keychain search list (including smart-card tokens)".to_string()
    }

    fn identities(&self) -> Result<Vec<KeychainIdentity>> {
        let mut seen = HashSet::new();
        let mut identities = Vec::new();
        for from_token in [false, true] {
            let found = match search(from_token) {
                Ok(found) => found,
                // Token search is a bonus: never fail the keychain because of it.
                Err(err) if from_token => {
                    crate::verbose!("Searching smart-card tokens failed: {err:#}");
                    continue;
                }
                Err(err) => return Err(err),
            };
            for identity in found {
                let certificate = match identity.certificate() {
                    Ok(certificate) => certificate,
                    Err(err) => {
                        crate::verbose!("Skipping an identity without a certificate: {err}");
                        continue;
                    }
                };
                let der = certificate.to_der();
                if seen.insert(der.clone()) {
                    identities.push(KeychainIdentity {
                        identity,
                        certificate,
                        der,
                        from_token,
                    });
                }
            }
        }
        Ok(identities)
    }

    fn fetch_set_cookies(&self, id: &KeychainIdentity, req: &HttpRequest) -> Result<HttpResponse> {
        let info = cert::parse(&id.der)?;
        let key = id
            .identity
            .private_key()
            .context("cannot get the private key of the keychain identity")?;
        let key = KeychainKey {
            key,
            label: if id.from_token {
                "smart-card token".to_string()
            } else {
                "keychain item".to_string()
            },
        };
        let key = KeystoreSigningKey::new(Arc::new(key), &info.key)?;
        fetch_set_cookies(
            ClientIdentity {
                chain: id.chain(),
                key: Arc::new(key),
            },
            req,
        )
    }

    fn hint_when_empty(&self) -> Option<String> {
        Some(
            "Import your certificate with its private key (PKCS#12) in Keychain Access → File \
             → Import Items, then check `security find-identity -v -p ssl-client`."
                .to_string(),
        )
    }
}
