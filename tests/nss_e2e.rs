//! End-to-end test of the NSS backend: a temporary NSS database with keys
//! generated *inside* NSS (certutil), the real binary in plugin mode, and a
//! server that requires the client certificate.
//!
//! Needs `certutil` (nss-tools / libnss3-tools) on PATH or in $NSS_TOOLS_DIR,
//! so the tests are `#[ignore]`d and reported as ignored by a plain
//! `cargo test`. Run them with `cargo test -- --include-ignored` (CI does);
//! then a missing certutil fails them instead of letting them pass silently.
#![cfg(nss_backend)] // set by build.rs on the targets that use NSS

mod support;

use std::io::Write;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use rustls::SignatureScheme::{self, *};
use rustls::pki_types::CertificateDer;

use support::{TLS12, TLS13, TestPki, TestServer, all_schemes};

const BINARY: &str = env!("CARGO_BIN_EXE_sap-http-session-initializer");
const JAKUB_RSA: &str = "CN=Jakub the Victorious, O=Philosophers of Linux";
const JAKUB_EC: &str = "CN=Jakub the Calisthenics Master, O=sapcli Fans";

fn certutil() -> PathBuf {
    let dirs = std::env::var_os("NSS_TOOLS_DIR")
        .into_iter()
        .chain(std::env::var_os("PATH"))
        .flat_map(|paths| std::env::split_paths(&paths).collect::<Vec<_>>());
    for dir in dirs {
        let candidate = dir.join("certutil");
        if candidate.is_file() {
            return candidate;
        }
    }
    panic!(
        "certutil not found on PATH or in NSS_TOOLS_DIR; install nss-tools \
         (Fedora/RHEL) or libnss3-tools (Debian/Ubuntu)"
    );
}

/// A temporary NSS database with an RSA and an EC identity.
struct NssDb {
    dir: tempfile::TempDir,
    certutil: PathBuf,
    password_file: Option<PathBuf>,
}

impl NssDb {
    fn new(certutil: PathBuf, password: Option<&str>) -> NssDb {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("db")).unwrap();
        let password_file = password.map(|password| {
            let path = dir.path().join("password");
            std::fs::write(&path, format!("{password}\n")).unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            path
        });
        let noise = dir.path().join("noise");
        let mut random = vec![0u8; 2048];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut random).unwrap();
        std::fs::write(&noise, random).unwrap();

        let db = NssDb {
            dir,
            certutil,
            password_file,
        };
        let pw_args = db.password_args();
        let mut init = vec!["-N"];
        if pw_args.is_empty() {
            init.push("--empty-password");
        }
        db.run(&[init, pw_args.clone()].concat());
        let noise = noise.to_str().unwrap();
        db.run(
            &[
                vec![
                    "-S",
                    "-n",
                    "jakub-rsa",
                    "-s",
                    JAKUB_RSA,
                    "-x",
                    "-t",
                    ",,",
                    "-k",
                    "rsa",
                    "-g",
                    "2048",
                    "-z",
                    noise,
                    "-v",
                    "12",
                ],
                pw_args.clone(),
            ]
            .concat(),
        );
        db.run(
            &[
                vec![
                    "-S", "-n", "jakub-ec", "-s", JAKUB_EC, "-x", "-t", ",,", "-k", "ec", "-q",
                    "nistp256", "-z", noise, "-v", "12",
                ],
                pw_args,
            ]
            .concat(),
        );
        db
    }

    fn password_args(&self) -> Vec<&str> {
        match &self.password_file {
            Some(file) => vec!["-f", file.to_str().unwrap()],
            None => vec![],
        }
    }

    fn spec(&self) -> String {
        format!("sql:{}", self.dir.path().join("db").display())
    }

    fn run(&self, args: &[&str]) -> Vec<u8> {
        let spec = self.spec();
        let output = Command::new(&self.certutil)
            .args(args)
            .args(["-d", &spec])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "certutil {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    }

    fn cert(&self, nickname: &str) -> CertificateDer<'static> {
        CertificateDer::from(self.run(&["-L", "-n", nickname, "-r"]))
    }
}

fn plugin(request: &serde_json::Value) -> Output {
    plugin_with_args(&[], request)
}

fn plugin_with_args(args: &[&str], request: &serde_json::Value) -> Output {
    let mut child = Command::new(BINARY)
        .args(args)
        .env_remove("HTTPS_PROXY")
        .env_remove("https_proxy")
        .env_remove("ALL_PROXY")
        .env_remove("all_proxy")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(request.to_string().as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn request(db: &NssDb, server: &TestServer, ca: &Path, subject: &str) -> serde_json::Value {
    let mut parameters = serde_json::json!({"nss_db": db.spec(), "cert_subject": subject});
    if let Some(file) = &db.password_file {
        parameters["nss_password_file"] = file.to_str().unwrap().into();
    }
    serde_json::json!({
        "connection": {
            "proto": "https", "ashost": "127.0.0.1", "port": server.port.to_string(),
            "client": "100", "type": "adt", "path": "/sap/bc/adt/discovery",
            "verify": true, "ssl_server_cert": ca.to_str().unwrap()
        },
        "parameters": parameters
    })
}

fn assert_cookies(output: &Output) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "plugin failed:\n{stderr}");
    let response: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|e| panic!("stdout is not JSON ({e}):\n{stderr}"));
    assert_eq!(response["content"]["type"], "cookie");
    assert_eq!(
        response["content"]["cookies"][0],
        serde_json::json!({"name": "SAP_SESSIONID_FAB_100", "value": "VICTORIOUS=",
                           "path": "/", "secure": true})
    );
    assert_eq!(response["content"]["cookies"][1]["name"], "sap-usercontext");
    // No secrets on stderr.
    assert!(!stderr.contains("VICTORIOUS"), "{stderr}");
}

fn handshake(
    db: &NssDb,
    nickname: &str,
    subject: &str,
    schemes: &[SignatureScheme],
    versions: &[&'static rustls::SupportedProtocolVersion],
    expected_scheme: SignatureScheme,
) {
    let pki = TestPki::new("Jakub's Fantastic Test CA");
    let ca = pki.write_ca(db.dir.path());
    let client_cert = db.cert(nickname);
    let server = TestServer::start(&pki, client_cert.clone(), schemes, versions);

    let output = plugin(&request(db, &server, &ca, subject));
    assert_cookies(&output);
    let seen = &server.seen()[0];
    assert_eq!(seen.client_cert.as_deref(), Some(client_cert.as_ref()));
    assert_eq!(seen.scheme, Some(expected_scheme), "{seen:?}");
}

#[test]
#[ignore = "needs certutil (nss-tools / libnss3-tools); run: cargo test -- --include-ignored"]
fn nss_backend_end_to_end() {
    let db = NssDb::new(certutil(), None);

    // list-my-certs prints exactly the cert_subject values.
    let output = Command::new(BINARY)
        .args(["list-my-certs", "--nss-db", &db.spec()])
        .output()
        .unwrap();
    assert!(output.status.success());
    let mut listed: Vec<String> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(String::from)
        .collect();
    listed.sort();
    assert_eq!(listed, vec![JAKUB_EC.to_string(), JAKUB_RSA.to_string()]);

    // RSA: PSS in TLS 1.3, PKCS#1 when a TLS 1.2 server takes only that.
    handshake(
        &db,
        "jakub-rsa",
        JAKUB_RSA,
        &all_schemes(),
        TLS13,
        RSA_PSS_SHA256,
    );
    handshake(
        &db,
        "jakub-rsa",
        JAKUB_RSA,
        &[RSA_PKCS1_SHA256],
        TLS12,
        RSA_PKCS1_SHA256,
    );
    // EC: raw r‖s from CKM_ECDSA converted to DER.
    handshake(
        &db,
        "jakub-ec",
        JAKUB_EC,
        &all_schemes(),
        TLS13,
        ECDSA_NISTP256_SHA256,
    );
    handshake(
        &db,
        "jakub-ec",
        JAKUB_EC,
        &all_schemes(),
        TLS12,
        ECDSA_NISTP256_SHA256,
    );

    // Plugin mode honours --nss-db when the request has no nss_db ...
    let pki = TestPki::new("Jakub's Fantastic Test CA");
    let ca = pki.write_ca(db.dir.path());
    let server = TestServer::start(&pki, db.cert("jakub-ec"), &all_schemes(), TLS13);
    let mut without_db = request(&db, &server, &ca, JAKUB_EC);
    without_db["parameters"]
        .as_object_mut()
        .unwrap()
        .remove("nss_db");
    assert_cookies(&plugin_with_args(&["--nss-db", &db.spec()], &without_db));

    // ... and refuses a different one than the request's.
    let output = plugin_with_args(
        &["--nss-db", "sql:/fabulous/elsewhere"],
        &request(&db, &server, &ca, JAKUB_EC),
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(
        stderr.contains("conflicts with the request's nss_db parameter"),
        "{stderr}"
    );
}

#[test]
#[ignore = "needs certutil (nss-tools / libnss3-tools); run: cargo test -- --include-ignored"]
fn nss_password_file() {
    let db = NssDb::new(certutil(), Some("Jakub-is-VICTORIOUS"));
    handshake(
        &db,
        "jakub-rsa",
        JAKUB_RSA,
        &all_schemes(),
        TLS13,
        RSA_PSS_SHA256,
    );

    // A wrong password is reported, and the plugin fails cleanly.
    std::fs::write(db.password_file.as_ref().unwrap(), "wrong\n").unwrap();
    let pki = TestPki::new("Jakub's Fantastic Test CA");
    let ca = pki.write_ca(db.dir.path());
    let server = TestServer::start(&pki, db.cert("jakub-rsa"), &all_schemes(), TLS13);
    let output = plugin(&request(&db, &server, &ca, JAKUB_RSA));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("was not accepted"), "{stderr}");
    assert!(stderr.contains("SEC_ERROR_BAD_PASSWORD"), "{stderr}");

    // Without nss_password_file the plugin does not ask; it fails right away.
    let mut no_file = request(&db, &server, &ca, JAKUB_RSA);
    no_file["parameters"]
        .as_object_mut()
        .unwrap()
        .remove("nss_password_file");
    let output = plugin(&no_file);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(
        stderr.contains("needs a password or PIN, and this tool does not ask for it"),
        "{stderr}"
    );
    assert!(stderr.contains("nss_password_file is not set"), "{stderr}");
    assert!(!stderr.contains("SEC_ERROR_BAD_PASSWORD"), "{stderr}");
}

#[test]
#[ignore = "needs certutil (nss-tools / libnss3-tools); run: cargo test -- --include-ignored"]
fn warns_only_when_the_handshake_skipped_client_auth() {
    const WARNING: &str = "did not request a client certificate";
    let db = NssDb::new(certutil(), None);
    let pki = TestPki::new("Jakub's Fantastic Test CA");
    let ca = pki.write_ca(db.dir.path());
    let server = TestServer::start_without_client_auth(&pki, TLS13);

    // The handshake completed without a CertificateRequest: warn (check S2).
    let output = plugin(&request(&db, &server, &ca, JAKUB_RSA));
    assert_cookies(&output);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(WARNING), "{stderr}");

    // Nothing listens on the port: there was no handshake to judge.
    let closed_port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut refused = request(&db, &server, &ca, JAKUB_RSA);
    refused["connection"]["port"] = closed_port.to_string().into();
    let output = plugin(&refused);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("Connection refused"), "{stderr}");
    assert!(!stderr.contains(WARNING), "{stderr}");

    // The server certificate is not trusted: the handshake stopped first.
    let other_dir = tempfile::tempdir().unwrap();
    let other_ca = TestPki::new("Some Other CA").write_ca(other_dir.path());
    let output = plugin(&request(&db, &server, &other_ca, JAKUB_RSA));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("UnknownIssuer"), "{stderr}");
    assert!(!stderr.contains(WARNING), "{stderr}");
}
