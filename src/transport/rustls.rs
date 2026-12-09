//! rustls + reqwest transport for macOS and Linux.
//!
//! * Client certificate: a resolver that always returns the one identity
//!   chosen by [`crate::cert::select`]; its key signs through the keystore
//!   ([`super::signing`]).
//! * Server verification:
//!   * `verify: true`: `rustls-platform-verifier` (SecTrust on macOS, the
//!     system CA bundle + webpki on Linux), or the CA certificate(s) in
//!     sapcli's `ssl_server_cert`, which replace the system trust store
//!     exactly like sapcli itself uses them;
//!   * `verify: false`: no chain, name or date checks, but the handshake
//!     signature is still verified.
//! * Redirects are followed only within the origin of the request; see
//!   [`redirect_policy`].
//! * `SSLKEYLOGFILE` is honoured, so a failing handshake can be inspected in
//!   Wireshark.
//!
//! Limitation: rustls supports neither TLS 1.2 renegotiation nor TLS 1.3
//! post-handshake authentication. The server must request the client
//! certificate in the initial handshake (check S2 in `cross-platform-support.md`,
//! section 12.1; the README's Troubleshooting has the command).

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use rustls::client::ResolvesClientCert;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::sign::{CertifiedKey, SigningKey};
use rustls::{
    ClientConfig, DigitallySignedStruct, DistinguishedName, KeyLogFile, RootCertStore,
    SignatureScheme,
};
use x509_parser::prelude::FromDer;

use crate::session::{HttpRequest, HttpResponse, Method};

/// Total time for one request. Generous on purpose: a keychain or PIN prompt
/// can pop up in the middle of the TLS handshake.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(300);

/// As many redirects as reqwest's default policy follows.
const MAX_REDIRECTS: usize = 10;

/// The certificate chain and the signing key to authenticate with.
pub struct ClientIdentity {
    /// DER certificates, leaf first, then intermediates (no root).
    pub chain: Vec<CertificateDer<'static>>,
    /// Signs through the keystore; see [`super::signing::KeystoreSigningKey`].
    pub key: Arc<dyn SigningKey>,
}

/// Send `req` authenticated as `id` and collect the `Set-Cookie` headers.
pub fn fetch_set_cookies(id: ClientIdentity, req: &HttpRequest) -> Result<HttpResponse> {
    let progress = Arc::new(HandshakeProgress::default());
    let resolver = Arc::new(FixedClientCert::new(id, Arc::clone(&progress)));
    let config = client_config(resolver, &progress, req)?;

    let client = reqwest::Client::builder()
        .tls_backend_preconfigured(config)
        .user_agent(concat!(
            "sap-http-session-initializer/",
            env!("CARGO_PKG_VERSION")
        ))
        .timeout(REQUEST_TIMEOUT)
        .redirect(redirect_policy())
        .build()
        .context("cannot create the HTTP client")?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("cannot start the async runtime")?;

    let result = runtime.block_on(async {
        let method = match req.method {
            Method::Get => reqwest::Method::GET,
            Method::Head => reqwest::Method::HEAD,
        };
        let mut builder = client.request(method, &req.url);
        if let Some(auth) = &req.authorization {
            let mut value = reqwest::header::HeaderValue::from_str(auth)
                .context("the `auth` parameter is not a valid HTTP header value")?;
            value.set_sensitive(true);
            builder = builder.header(reqwest::header::AUTHORIZATION, value);
        }
        let response = builder.send().await.map_err(|err| anyhow!(err))?;
        let set_cookies = response
            .headers()
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
            .collect();
        Ok::<_, anyhow::Error>(HttpResponse {
            status: response.status().as_u16(),
            set_cookies,
        })
    });

    // Not judged by `result`: a server that asks late (renegotiation) often
    // closes the connection when the client cannot answer, so the request
    // fails exactly when this hint matters.
    if progress.skipped_client_auth() {
        eprintln!(
            "warning: the server did not request a client certificate during the TLS \
             handshake. If it asks for one later (TLS 1.2 renegotiation or TLS 1.3 \
             post-handshake authentication), this build cannot answer. See Troubleshooting \
             in the README (check S2)."
        );
    }
    result.with_context(|| format!("{} {} failed", req.method.as_str(), req.url))
}

/// Follow redirects only within the origin (scheme, host, port) of the
/// request.
///
/// The client certificate belongs to the whole client, not to one request, so
/// following a redirect to another origin would offer it to a server the user
/// did not configure. reqwest drops the `Authorization` header there, but not
/// the certificate. That server's cookies would also be handed to sapcli as the
/// SAP system's.
fn redirect_policy() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        // `previous` starts with the URL of the request itself.
        let original = attempt.previous().first().map(|url| url.origin());
        let next = attempt.url().origin();
        if original.as_ref() != Some(&next) {
            let message = format!(
                "the server redirected to another origin, {}; not following it, so that \
                 the client certificate is not offered to a server you did not configure",
                next.ascii_serialization()
            );
            return attempt.error(message);
        }
        if attempt.previous().len() > MAX_REDIRECTS {
            return attempt.error(format!("more than {MAX_REDIRECTS} redirects"));
        }
        crate::verbose!(
            "Following the {} redirect to {}",
            attempt.status(),
            attempt.url().path()
        );
        attempt.follow()
    })
}

/// The rustls configuration for `req`, authenticating with `client_cert` and
/// recording the handshake in `progress`.
fn client_config(
    client_cert: Arc<FixedClientCert>,
    progress: &Arc<HandshakeProgress>,
    req: &HttpRequest,
) -> Result<ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier: Arc<dyn ServerCertVerifier> = if !req.verify_tls {
        crate::verbose!("Server certificate verification is disabled (verify: false)");
        Arc::new(NoServerVerification(
            provider.signature_verification_algorithms,
        ))
    } else if let Some(ca_file) = &req.ssl_server_cert {
        crate::verbose!(
            "Verifying the server with the CA certificate(s) in {}",
            ca_file.display()
        );
        // What `with_root_certificates` builds: no revocation checks.
        WebPkiServerVerifier::builder_with_provider(
            Arc::new(load_roots(ca_file)?),
            Arc::clone(&provider),
        )
        .build()
        .context("cannot set up server certificate verification")?
    } else {
        Arc::new(
            rustls_platform_verifier::Verifier::new(Arc::clone(&provider))
                .context("cannot load the system trust store")?,
        )
    };

    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("cannot configure TLS")?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(RecordingVerifier {
            inner: verifier,
            progress: Arc::clone(progress),
        }))
        .with_client_cert_resolver(client_cert);
    config.key_log = Arc::new(KeyLogFile::new());
    Ok(config)
}

/// Load CA certificates (PEM, or a single DER certificate) from `path`.
pub fn load_roots(path: &Path) -> Result<RootCertStore> {
    let bytes = std::fs::read(path)
        .with_context(|| format!("cannot read ssl_server_cert {}", path.display()))?;
    let mut certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<_, _>>()
        .with_context(|| format!("cannot parse PEM in {}", path.display()))?;
    if certs.is_empty() {
        certs.push(CertificateDer::from(bytes));
    }
    let mut roots = RootCertStore::empty();
    let (added, _ignored) = roots.add_parsable_certificates(certs);
    if added == 0 {
        bail!(
            "no usable CA certificate in ssl_server_cert {}",
            path.display()
        );
    }
    Ok(roots)
}

/// How far the TLS handshake got, for the warning about a server that did not
/// ask for the client certificate (check S2).
#[derive(Debug, Default)]
struct HandshakeProgress {
    /// The server certificate arrived and was accepted.
    server_verified: AtomicBool,
    /// The server asked for a client certificate.
    client_cert_requested: AtomicBool,
}

impl HandshakeProgress {
    /// The server did not ask for a client certificate in a handshake that got
    /// far enough to tell. rustls handles a CertificateRequest before it
    /// verifies the server certificate (TLS 1.3: CertificateRequest precedes
    /// Certificate; TLS 1.2: the certificate is verified at ServerHelloDone),
    /// so once the server is verified, a missing request is final. Without a
    /// verified server (DNS error, refused connection, untrusted certificate)
    /// there is nothing to judge.
    fn skipped_client_auth(&self) -> bool {
        self.server_verified.load(Ordering::Relaxed)
            && !self.client_cert_requested.load(Ordering::Relaxed)
    }
}

/// The real server certificate verifier, recording when it accepts the server.
#[derive(Debug)]
struct RecordingVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    progress: Arc<HandshakeProgress>,
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        self.progress.server_verified.store(true, Ordering::Relaxed);
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.inner.requires_raw_public_keys()
    }

    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        self.inner.root_hint_subjects()
    }
}

/// Always offers the same identity, and records that the server asked.
#[derive(Debug)]
struct FixedClientCert {
    key: Arc<CertifiedKey>,
    progress: Arc<HandshakeProgress>,
}

impl FixedClientCert {
    fn new(id: ClientIdentity, progress: Arc<HandshakeProgress>) -> Self {
        Self {
            key: Arc::new(CertifiedKey::new(id.chain, id.key)),
            progress,
        }
    }
}

impl ResolvesClientCert for FixedClientCert {
    fn resolve(
        &self,
        root_hint_subjects: &[&[u8]],
        sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.progress
            .client_cert_requested
            .store(true, Ordering::Relaxed);
        if crate::diag::verbose() {
            eprintln!(
                "Server requested a client certificate; accepted signature schemes: {sigschemes:?}"
            );
            if root_hint_subjects.is_empty() {
                eprintln!("Server sent no acceptable CA names");
            }
            for hint in root_hint_subjects {
                // Each hint is a DER-encoded X.501 Name.
                match x509_parser::x509::X509Name::from_der(hint) {
                    Ok((_, name)) => {
                        eprintln!("Acceptable CA: {}", crate::cert::format_name(&name))
                    }
                    Err(_) => eprintln!("Acceptable CA: <{} bytes, unparsable>", hint.len()),
                }
            }
        }
        Some(Arc::clone(&self.key))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// `verify: false`: accept any server certificate (chain, name, dates), but
/// still check that the server holds the key of the certificate it sent.
#[derive(Debug)]
struct NoServerVerification(WebPkiSupportedAlgorithms);

impl ServerCertVerifier for NoServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roots_must_contain_a_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("jakub-ca.pem");
        std::fs::write(&path, "Jakub's fantastic CA, but not a certificate").unwrap();
        assert!(load_roots(&path).is_err());
        assert!(load_roots(&dir.path().join("missing.pem")).is_err());

        let der = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/selection/client_auth.der"
        ))
        .unwrap();
        std::fs::write(&path, &der).unwrap();
        assert_eq!(load_roots(&path).unwrap().len(), 1);
    }
}
