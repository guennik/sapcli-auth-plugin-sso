//! Test support for macOS and Linux: a tiny PKI and an in-process TLS server
//! that *requires* a client certificate and answers like an SAP system
//! (`Set-Cookie: SAP_SESSIONID_FAB_100=…`).

#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    DigitallySignedStruct, DistinguishedName, PeerMisbehaved, ProtocolVersion, ServerConfig,
    SignatureScheme, SupportedProtocolVersion,
};

pub const SESSION_COOKIE: &str = "SAP_SESSIONID_FAB_100=VICTORIOUS%3D; path=/; secure; HttpOnly";
pub const CONTEXT_COOKIE: &str = "sap-usercontext=sap-client=100; path=/";

/// A test CA and a server certificate for 127.0.0.1 / localhost signed by it.
pub struct TestPki {
    pub ca_pem: String,
    pub server_chain: Vec<CertificateDer<'static>>,
    pub server_key: PrivatePkcs8KeyDer<'static>,
    pub issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
}

impl TestPki {
    pub fn new(ca_name: &str) -> TestPki {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, ca_name);
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::new(ca_params, ca_key);

        let server_key = rcgen::KeyPair::generate().unwrap();
        let mut params =
            rcgen::CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "cool-dev-abap.example.org");
        let server_cert = params.signed_by(&server_key, &issuer).unwrap();

        TestPki {
            ca_pem: ca_cert.pem(),
            server_chain: vec![server_cert.der().clone()],
            server_key: PrivatePkcs8KeyDer::from(server_key.serialize_der()),
            issuer,
        }
    }

    /// Issue a client certificate for `public_key` with `subject` (CN, O).
    pub fn client_cert(
        &self,
        public_key: &impl rcgen::PublicKeyData,
        cn: &str,
        o: &str,
    ) -> CertificateDer<'static> {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::OrganizationName, o);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        params
            .signed_by(public_key, &self.issuer)
            .unwrap()
            .der()
            .clone()
    }

    pub fn write_ca(&self, dir: &Path) -> PathBuf {
        let path = dir.join("jakub-test-ca.pem");
        std::fs::write(&path, &self.ca_pem).unwrap();
        path
    }
}

/// What the server saw for one connection.
#[derive(Debug, Clone, Default)]
pub struct Seen {
    pub request_head: String,
    pub client_cert: Option<Vec<u8>>,
    pub scheme: Option<SignatureScheme>,
    pub version: Option<ProtocolVersion>,
    pub error: Option<String>,
}

/// Answer requests whose target starts with `from` with a 302 to `to`.
#[derive(Debug, Clone)]
struct Redirect {
    from: String,
    to: String,
}

pub struct TestServer {
    pub port: u16,
    seen: Arc<Mutex<Vec<Seen>>>,
    redirect: Arc<Mutex<Option<Redirect>>>,
}

impl TestServer {
    /// Serve over TLS `versions`, requiring exactly `client_cert`, signed with
    /// one of `schemes`.
    pub fn start(
        pki: &TestPki,
        client_cert: CertificateDer<'static>,
        schemes: &[SignatureScheme],
        versions: &[&'static SupportedProtocolVersion],
    ) -> TestServer {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let used_scheme = Arc::new(Mutex::new(None));
        let verifier = Arc::new(ExactClientCert {
            expected: client_cert,
            schemes: schemes.to_vec(),
            algorithms: provider.signature_verification_algorithms,
            used_scheme: Arc::clone(&used_scheme),
        });
        let config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                pki.server_chain.clone(),
                PrivateKeyDer::Pkcs8(pki.server_key.clone_key()),
            )
            .unwrap();
        Self::listen(Arc::new(config), used_scheme)
    }

    /// Serve over TLS `versions` without ever asking for a client
    /// certificate, like a server that would ask only later (check S2).
    pub fn start_without_client_auth(
        pki: &TestPki,
        versions: &[&'static SupportedProtocolVersion],
    ) -> TestServer {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                pki.server_chain.clone(),
                PrivateKeyDer::Pkcs8(pki.server_key.clone_key()),
            )
            .unwrap();
        Self::listen(Arc::new(config), Arc::new(Mutex::new(None)))
    }

    fn listen(
        config: Arc<ServerConfig>,
        used_scheme: Arc<Mutex<Option<SignatureScheme>>>,
    ) -> TestServer {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_by_thread = Arc::clone(&seen);
        let redirect = Arc::new(Mutex::new(None));
        let redirect_by_thread = Arc::clone(&redirect);
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                *used_scheme.lock().unwrap() = None;
                let redirect = redirect_by_thread.lock().unwrap().clone();
                let mut record = serve(stream, Arc::clone(&config), redirect);
                record.scheme = *used_scheme.lock().unwrap();
                seen_by_thread.lock().unwrap().push(record);
            }
        });
        TestServer {
            port,
            seen,
            redirect,
        }
    }

    /// From now on, answer requests whose target starts with `from` with
    /// `302 Found` and `Location: to`.
    pub fn redirect(&self, from: &str, to: &str) {
        *self.redirect.lock().unwrap() = Some(Redirect {
            from: from.to_string(),
            to: to.to_string(),
        });
    }

    pub fn url(&self, path_and_query: &str) -> String {
        format!("https://127.0.0.1:{}{path_and_query}", self.port)
    }

    /// Records of all connections so far, once there is at least one.
    pub fn seen(&self) -> Vec<Seen> {
        self.seen_at_least(1)
    }

    /// Records of all connections so far, once there are at least `count`
    /// (or after a second, whatever there is).
    pub fn seen_at_least(&self, count: usize) -> Vec<Seen> {
        // The server thread records after the response is written; give it a moment.
        for _ in 0..50 {
            let seen = self.seen.lock().unwrap().clone();
            if seen.len() >= count {
                return seen;
            }
            thread::sleep(Duration::from_millis(20));
        }
        self.seen.lock().unwrap().clone()
    }
}

fn serve(stream: TcpStream, config: Arc<ServerConfig>, redirect: Option<Redirect>) -> Seen {
    let mut seen = Seen::default();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let conn = rustls::ServerConnection::new(config).unwrap();
    let mut tls = rustls::StreamOwned::new(conn, stream);

    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match tls.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => head.push(byte[0]),
            Err(err) => {
                seen.error = Some(err.to_string());
                return seen;
            }
        }
    }
    seen.request_head = String::from_utf8_lossy(&head).into_owned();
    seen.client_cert = tls
        .conn
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|cert| cert.to_vec());
    seen.version = tls.conn.protocol_version();

    let target = seen.request_head.split(' ').nth(1).unwrap_or_default();
    let response = match redirect.filter(|redirect| target.starts_with(&redirect.from)) {
        Some(redirect) => format!(
            "HTTP/1.1 302 Found\r\nLocation: {}\r\nContent-Length: 0\r\n\
             Connection: close\r\n\r\n",
            redirect.to
        ),
        None => {
            let body = "Jakub is a handsome genius.\n";
            let send_body = !seen.request_head.starts_with("HEAD ");
            format!(
                "HTTP/1.1 200 OK\r\nSet-Cookie: {SESSION_COOKIE}\r\nSet-Cookie: {CONTEXT_COOKIE}\r\n\
                 Content-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                if send_body { body } else { "" }
            )
        }
    };
    let _ = tls.write_all(response.as_bytes());
    tls.conn.send_close_notify();
    let _ = tls.flush();
    seen
}

/// Accepts exactly one client certificate, signed with one of `schemes`, and
/// records the signature scheme the client used.
#[derive(Debug)]
struct ExactClientCert {
    expected: CertificateDer<'static>,
    schemes: Vec<SignatureScheme>,
    algorithms: WebPkiSupportedAlgorithms,
    used_scheme: Arc<Mutex<Option<SignatureScheme>>>,
}

impl ExactClientCert {
    /// Record the scheme the client used, and reject it unless it is one of
    /// `schemes`. rustls leaves that check to the verifier: `algorithms` holds
    /// every scheme the provider can verify, not only the advertised ones.
    fn record_and_check(&self, dss: &DigitallySignedStruct) -> Result<(), rustls::Error> {
        *self.used_scheme.lock().unwrap() = Some(dss.scheme);
        if self.schemes.contains(&dss.scheme) {
            Ok(())
        } else {
            Err(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into())
        }
    }
}

impl ClientCertVerifier for ExactClientCert {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        if end_entity.as_ref() == self.expected.as_ref() {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "not the client certificate Jakub expected".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.record_and_check(dss)?;
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.record_and_check(dss)?;
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

/// All schemes the transport may use.
pub fn all_schemes() -> Vec<SignatureScheme> {
    use SignatureScheme::*;
    vec![
        ECDSA_NISTP256_SHA256,
        ECDSA_NISTP384_SHA384,
        ECDSA_NISTP521_SHA512,
        RSA_PSS_SHA256,
        RSA_PSS_SHA384,
        RSA_PSS_SHA512,
        RSA_PKCS1_SHA256,
        RSA_PKCS1_SHA384,
        RSA_PKCS1_SHA512,
    ]
}

pub const TLS12: &[&SupportedProtocolVersion] = &[&rustls::version::TLS12];
pub const TLS13: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];
