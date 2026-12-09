# Cross-platform support: Windows, macOS and Linux

Status: **implemented** (steps 1–7), written and implemented 2026-12-01.
Verified end to end on Linux; Windows and macOS type-check and pass clippy
but have not been run yet. Deviations from this proposal are listed in
[section 17](#17-implementation-notes).

This document proposes how to reorganize `sap-http-session-initializer` so it
builds and works on Windows, macOS and Linux. It also lists the **manual
checks** (section 12) that must pass before the macOS/Linux code is written.
Most of them you can run yourself in a few minutes.

## Contents

1. [Summary](#1-summary)
2. [Where the project stood before this work (starting point)](#2-where-the-project-stood-before-this-work-starting-point)
3. [Goals and non-goals](#3-goals-and-non-goals)
4. [Design](#4-design)
5. [Repository layout](#5-repository-layout)
6. [The platform boundary](#6-the-platform-boundary)
7. [Behaviour shared by all platforms](#7-behaviour-shared-by-all-platforms)
8. [Backends in detail](#8-backends-in-detail)
9. [Build configuration](#9-build-configuration)
10. [sapcli configuration per OS](#10-sapcli-configuration-per-os)
11. [Testing, CI and releases](#11-testing-ci-and-releases)
12. [Manual verification checklist](#12-manual-verification-checklist)
13. [Implementation plan](#13-implementation-plan)
14. [Open decisions](#14-open-decisions)
15. [Issues in the current code to fix along the way](#15-issues-in-the-current-code-to-fix-along-the-way)
16. [What was verified for this document](#16-what-was-verified-for-this-document)
17. [Implementation notes](#17-implementation-notes)

---

## 1. Summary

- **Windows keeps WinHTTP + SChannel exactly as today.** The code moves into
  its own module; behaviour, binary name and sapcli configuration stay the
  same.
- **macOS (Keychain) and Linux (NSS) share one TLS/HTTP implementation**
  built on `rustls` + `reqwest`. rustls never holds the private key. It calls
  a signing callback, and that callback forwards the data to the Keychain or
  to NSS. Non-exportable keys and smart cards therefore keep working, which
  is the same principle the Windows code relies on today.
- **One crate.** Each keystore gets a backend module, selected at compile
  time with `cfg`. A small `IdentityStore` trait is the only boundary between
  platform code and shared code.
- **Behaviour that must be identical everywhere moves into shared,
  unit-tested code:** the sapcli protocol, subject formatting, certificate
  selection and cookie conversion. The same `cert_subject` value then works on
  every OS.
- **One assumption must be checked first (check S2):** the SAP server must
  ask for the client certificate *during the initial TLS handshake*. If it
  asks later (TLS 1.2 renegotiation or TLS 1.3 post-handshake auth), rustls
  cannot authenticate. macOS and Linux would then need their native TLS
  stacks instead (section 4.4). The structure proposed here supports both
  outcomes.

---

## 2. Where the project stood before this work (starting point)

> **Historical.** This chapter is the baseline that motivated the
> cross-platform work; it describes the Windows-only tool as it was *before*
> the changes in this document were implemented. It is kept for context and is
> no longer an accurate description of the current code — the single-file,
> Windows-only crate has since been split into the `platform/` and `transport/`
> backends described in §4–§8, `native-tls`/`chrono` were dropped, and the
> `windows` dependency is now target-specific.

### 2.1 What the tool did (Windows-only)

1. sapcli starts the binary and writes a JSON request to its stdin.
2. The tool builds `{proto}://{ashost}:{port}{path}?sap-client={client}`.
   The method is `GET` for `type: adt` and `HEAD` for `type: rest`.
3. It opens `CurrentUser\MY` with CryptoAPI and enumerates the certificates.
   Each subject is formatted with `CertNameToStrW(CERT_X500_NAME_STR |
   CERT_NAME_STR_REVERSE_FLAG)` and compared, case-insensitively and exactly,
   with the `cert_subject` plugin parameter.
4. It sends the request through WinHTTP with
   `WINHTTP_OPTION_CLIENT_CERT_CONTEXT`. SChannel uses the private key where
   it is stored, so non-exportable keys work. Two extras are optional: an
   `Authorization` header (the `auth` parameter), and ignoring four
   certificate errors when `verify: false`.
5. It reads every `Set-Cookie` header, converts the cookies to the sapcli
   cookie JSON, sets the expiration to now + 1 hour, and prints the result to
   stdout.

The CLI also has `list-my-certs`, `find-my-certs <subject>`, `version` and
`--verbose`.

### 2.2 Why it builds only on Windows

| Problem | Where | Effect on other platforms |
|---|---|---|
| `native-tls` dependency, never used | `Cargo.toml` | Pulls in `openssl-sys`. On this Linux machine `cargo build` fails in `openssl-sys` without the OpenSSL headers. |
| `#![cfg(windows)]` at crate level | `src/main.rs:7` | The whole crate is empty off Windows, so there is no `main()`. |
| `windows` crate is not target-specific | `Cargo.toml` | Compiles, but belongs under `[target.'cfg(windows)'.dependencies]`. |
| Everything in one 710-line file | `src/main.rs` | The protocol, CLI, CryptoAPI and WinHTTP code are mixed together, so nothing can be reused. |

### 2.3 Dependencies that are unused or redundant

- `native-tls`: unused.
- `tokio` with `features = ["full"]`: used only for `#[tokio::main]`.
  `handle_request` is `async` but never awaits anything.
- `chrono`: only formats the expiration. `time` is already a dependency and
  can do the same.
- `clap`: declared but unused (`//use clap::Parser;`). Arguments are parsed
  by hand.

---

## 3. Goals and non-goals

**Goals**

- G1: build and release for Windows x86_64, macOS (Apple Silicon and Intel)
  and Linux x86_64 (glibc).
- G2: the private key never leaves the OS keystore, so non-exportable keys
  and smart cards keep working.
- G3: no behaviour change on Windows: same binary name, same parameters, same
  `list-my-certs` output, same cookies.
- G4: for the same certificate, the same `cert_subject` value works on every
  OS.
- G5: CI can test every platform without real certificates.

**Non-goals**

- Loading keys from PEM or PKCS#12 files in production. This is allowed in
  tests only.
- Changing the sapcli plugin protocol.
- Replacing WinHTTP on Windows (see 4.3).

---

## 4. Design

### 4.1 What differs per platform

| | Windows | macOS | Linux and other Unix |
|---|---|---|---|
| Certificate + key source | CryptoAPI `CurrentUser\MY` (as today) | Keychain identities via `security-framework` | NSS database (default `sql:$HOME/.pki/nssdb` if present, else `sql:$HOME/.local/share/pki/nssdb`) |
| Private-key operation | SChannel, inside WinHTTP | `SecKey::create_signature` | `PK11_SignWithMechanism` |
| TLS + HTTP | WinHTTP (unchanged) | rustls + reqwest (shared) | rustls + reqwest (shared) |
| Server trust | Windows chain engine (as today) | `rustls-platform-verifier` → SecTrust | `rustls-platform-verifier` → system CA bundle + webpki |
| Proxy | WinHTTP automatic proxy (WPAD/PAC) | `HTTPS_PROXY` env vars + static system proxy | `HTTPS_PROXY` env vars |
| Runtime libraries | none beyond Windows | Security.framework (part of the OS) | `libnss3`, `libnspr4` |

Backend modules are named after the technology (`nss`, `keychain`), not
after the OS, so FreeBSD and other Unixes can use the NSS backend unchanged.

### 4.2 How the private key stays in the keystore

TLS client authentication needs exactly one private-key operation: the
client signs the handshake transcript (`CertificateVerify`). rustls exposes
this as a trait:

1. rustls calls `SigningKey::choose_scheme(offered)`. We return a `Signer`
   for the first scheme that both the server offers and **the key really
   supports**.
2. rustls calls `Signer::sign(message)`. We forward `message` to the
   keystore and return the signature. The key handle is opaque and is never
   exported.

Signing on each platform:

- **macOS:** `SecKey::create_signature(algorithm, message)` with
  `RSASignatureMessagePSSSHA256`, `RSASignatureMessagePKCS1v15SHA256` or
  `ECDSASignatureMessageX962SHA256` (and the SHA-384/512 variants).
  Security.framework hashes the message itself, and its ECDSA output is
  already DER, which is what TLS expects.
- **NSS:** hash in Rust, then call `PK11_SignWithMechanism` with
  `CKM_RSA_PKCS_PSS` (plus PSS parameters), with `CKM_RSA_PKCS` (over a
  DigestInfo), or with `CKM_ECDSA`. `CKM_ECDSA` returns raw `r‖s`, which
  must be DER-encoded.

Only advertise schemes the key can actually perform. Ask the keystore:
`PK11_DoesMechanism` for NSS, and `SecKeyIsAlgorithmSupported` for macOS
(available through `security-framework-sys`). rustls-cng (4.3, item D2) does
not do this.

### 4.3 Why Windows keeps WinHTTP

Moving Windows to rustls with the `rustls-cng` crate would give all three
platforms one code path. Its source (0.7.1) was reviewed against the current
code. **It does not do the same thing.**

What matches:

- It opens the same store: `CertOpenStore(CERT_STORE_PROV_SYSTEM_W,
  CurrentUser, "MY")`. Only the read-only flag is missing.
- The key stays in Windows; signing goes through `NCryptSignHash`.
- Our own certificate selection could be kept by passing our `CERT_CONTEXT`
  in through `CertContext::new_borrowed`. Its own helper `find_by_subject_str`
  is a substring match, not our exact match.

What differs inside rustls-cng:

| # | Difference | Consequence |
|---|---|---|
| D1 | `acquire_key` uses `CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG` (CNG only) | SChannel uses both CNG keys and old CryptoAPI CSP keys. A key that is reachable only through an old CSP (common with older smart-card software) would fail. Check W1. |
| D2 | Every RSA key advertises PKCS#1 **and** PSS without asking the provider | TLS 1.3 requires PSS for RSA. A token without PSS fails at signing time. |
| D3 | Silent by default (`NCRYPT_SILENT_FLAG`) | PIN or consent dialogs fail instead of prompting, unless `acquire_key(false)` is used. |

What differs because rustls/reqwest would replace WinHTTP/SChannel:

| # | Difference | Consequence |
|---|---|---|
| D4 | rustls does not support renegotiation and does not implement TLS 1.3 post-handshake auth | Servers that ask for the certificate after the handshake work with WinHTTP but fail with rustls. Check S2. |
| D5 | rustls supports only TLS 1.2/1.3 with forward-secret AEAD suites | Old ICM configurations (TLS ≤ 1.1, CBC, static RSA) work with SChannel but fail with rustls. Check S3. |
| D6 | reqwest's Windows `system-proxy` reads only `ProxyEnable`/`ProxyServer`/`ProxyOverride` from the registry | No WPAD, no PAC, no NTLM/Kerberos proxy authentication. WinHTTP's automatic proxy does all of these. |
| D7 | `verify: false` would need a hand-written verifier | Today exactly four SChannel errors are ignored. |

**Decision: keep WinHTTP on Windows.** The trait in section 6 still allows a
switch later, but only after testing on real user machines and tokens.

### 4.4 Critical assumption: certificate requested in the initial handshake

A server can request the client certificate in three ways:

1. **In the initial handshake** (TLS 1.2 or 1.3). rustls handles this. ✅
2. **TLS 1.2 renegotiation.** The server sends `HelloRequest`, often only
   after it has seen the URL path. rustls lists renegotiation as a
   non-feature. ❌
3. **TLS 1.3 post-handshake authentication.** rustls does not implement it;
   only the extension's code point exists in its enum. ❌

WinHTTP handles all three, so the Windows tool working today does **not**
prove which method your server uses. **Check S2 tells you.**

If S2 shows method 2 or 3, the macOS and Linux backends must use their
native TLS stacks instead of rustls:

- **Linux:** NSS's own TLS library (`libssl3`). It supports renegotiation
  and post-handshake auth. It needs more FFI (NSPR sockets, `SSL_ImportFD`,
  a client-auth hook) and a small built-in HTTP/1.1 client, because reqwest
  could no longer be used. If Firefox can log in to the server using the
  same NSS database (check L6), this path is viable.
- **macOS:** `URLSession` with a delegate that answers the client-certificate
  challenge with the Keychain identity. If Safari can log in (check M3), the
  same Apple TLS stack works for us.

Only the `fetch_set_cookies` implementation of the affected backend changes.
The trait, shared code and CLI stay the same.

### 4.5 Server certificate verification (macOS/Linux)

- **`verify: true`:** use `rustls-platform-verifier`.
  - On macOS it calls SecTrust, so the server certificate must meet Apple's
    rules for TLS server certificates. Those include: the host name must be
    in subjectAltName, and the certificate must not be valid for too long
    (see Apple's "Requirements for trusted certificates in iOS 13 and
    macOS 10.15").
  - On Linux it loads the system CA bundle (`rustls-native-certs`) and checks
    with webpki. webpki matches **only subjectAltName**; there is no
    fallback to the CN. It also does not fetch missing intermediate
    certificates, so the server must send its full chain.
  - Windows and OpenSSL accept CN-only certificates, which is why such a
    server can work today on Windows and still fail on macOS/Linux. Check S5.
- **`verify: false`:** use a custom verifier that skips chain, name and date
  checks but still verifies the handshake signature. That roughly matches
  the four SChannel errors ignored today.
- **Optional:** honour sapcli's `ssl_server_cert` connection field. It is
  currently parsed and ignored. `rustls-platform-verifier` can add extra
  trust roots (`new_with_extra_roots`). The NSS backend could also add CAs
  that are trusted in the NSS database.

### 4.6 Proxy, redirects, debugging

- **Proxy:** reqwest honours `HTTPS_PROXY`/`NO_PROXY`. With the
  `system-proxy` feature it also reads the static macOS system proxy
  (SCDynamicStore). PAC/WPAD is not supported. Check S1 tells you whether a
  direct connection works.
- **Redirects:** WinHTTP follows redirects and returns the final response's
  headers. Configure reqwest the same way (its default policy follows up to
  10). In both cases, cookies set on an intermediate redirect response are
  lost, just as today. *Implemented differently: reqwest follows redirects
  only within the request's origin; see section 17.*
- **Debugging:** support `SSLKEYLOGFILE` through `rustls::KeyLogFile`, so a
  failing handshake can be inspected in Wireshark.

---

## 5. Repository layout

One crate with a module per backend. Splitting into a workspace only pays off
if the NSS FFI grows. In that case a separate `nss-sys` crate with
`links = "nss3"` is the Rust convention.

```
Cargo.toml                    # package renamed, target-specific dependencies
build.rs                      # vergen (as today) + pkg-config probe for NSS
src/
  main.rs                     # CLI only (clap): plugin mode, list-my-certs, find-my-certs, version
  protocol.rs                 # sapcli request/response serde types
  session.rs                  # connection → HttpRequest; Set-Cookie → SapcliCookie; expiration
  cert.rs                     # DER parsing (x509-parser): subject string, EKU, validity, selection
  diag.rs                     # --verbose flag, hexdump (today's dump_blob over &[u8])
  platform/
    mod.rs                    # IdentityStore + Identity traits, cfg dispatch → NativeStore
    windows/
      mod.rs                  # CryptoAPI store + identity (moved from main.rs)
      winhttp.rs              # get_cookies + read_cookies (moved)
      error.rs                # winhttp_error_message (moved)
    keychain/                 # macOS
      mod.rs                  # SecItem identity search
      signer.rs               # rustls SigningKey → SecKeyCreateSignature
    nss/                      # Linux and other Unix
      mod.rs                  # NSS_Initialize, PK11_ListCerts, password callback
      ffi.rs                  # hand-written extern "C" declarations (~20 functions)
      signer.rs               # rustls SigningKey → PK11_SignWithMechanism
  transport/
    rustls.rs                 # cfg(not(windows)): ClientConfig, cert resolver, verifiers, request
tests/
  protocol.rs                 # JSON request/response tests, run on every OS
  cert_subjects.rs            # golden tests for subject formatting (data from check W2)
  fixtures/                   # synthetic certificates only, never real corporate ones
.github/workflows/
  ci.yml                      # fmt, clippy, tests on windows/macos/ubuntu
  release.yml                 # per-target artifacts on tag
```

---

## 6. The platform boundary

```rust
// src/platform/mod.rs
use anyhow::Result;
use crate::protocol::PluginParameters;
use crate::session::HttpRequest;

/// A certificate plus a handle to its private key.
/// The key itself never leaves the platform keystore.
pub trait Identity {
    /// DER-encoded leaf certificate. Subject, EKU and validity are derived
    /// from it in shared code (cert.rs), identically on every platform.
    fn cert_der(&self) -> &[u8];
}

/// Implemented once per keystore. Exactly one implementation is compiled
/// into a given binary, so dispatch is static.
pub trait IdentityStore: Sized {
    type Identity: Identity;

    /// Open the store. `params` are the sapcli plugin parameters (e.g. `nss_db`).
    fn open(params: &PluginParameters) -> Result<Self>;

    /// Every certificate in the store that has an associated private key.
    fn identities(&self) -> Result<Vec<Self::Identity>>;

    /// Send `req` authenticated as `id`; return the raw Set-Cookie values.
    fn fetch_set_cookies(&self, id: &Self::Identity, req: &HttpRequest) -> Result<Vec<String>>;
}

#[cfg(windows)]                             mod windows;
#[cfg(target_os = "macos")]                 mod keychain;
#[cfg(all(unix, not(target_os = "macos")))] mod nss;

#[cfg(windows)]                             pub use windows::Store as NativeStore;
#[cfg(target_os = "macos")]                 pub use keychain::Store as NativeStore;
#[cfg(all(unix, not(target_os = "macos")))] pub use nss::Store as NativeStore;

#[cfg(not(any(windows, unix)))]
compile_error!("unsupported platform: no certificate store backend");
```

Shared flow (`session.rs`), identical on all platforms:

```rust
pub fn run(request: PluginRequest) -> Result<PluginResponse> {
    let http = HttpRequest::from_connection(&request.connection, &request.parameters)?;
    let store = NativeStore::open(&request.parameters)?;
    let id = cert::select(store.identities()?, request.parameters.get("cert_subject"))?;
    let set_cookies = store.fetch_set_cookies(&id, &http)?;
    protocol::cookie_response(&set_cookies)
}
```

`fetch_set_cookies` on each platform:

- **Windows:** today's WinHTTP code. The identity holds the `CERT_CONTEXT`.
- **macOS and Linux:** a three-line delegation to the shared transport:

```rust
// src/transport/rustls.rs — cfg(not(windows))
pub struct ClientIdentity {
    pub chain: Vec<CertificateDer<'static>>,    // leaf first
    pub key: Arc<dyn rustls::sign::SigningKey>, // forwards to Keychain / NSS
}

pub fn fetch_set_cookies(id: ClientIdentity, req: &HttpRequest) -> Result<Vec<String>> {
    // ClientConfig::builder_with_provider(ring)
    //   .with_safe_default_protocol_versions()?
    //   .with_platform_verifier()? | .dangerous().with_custom_certificate_verifier(..)
    //   .with_client_cert_resolver(Arc::new(FixedIdentity(CertifiedKey::new(chain, key))))
    // reqwest::Client::builder().tls_backend_preconfigured(config)
    // one request on a current-thread tokio runtime; collect headers().get_all(SET_COOKIE)
}
```

Unit tests can use a fake `IdentityStore`, so the whole flow is tested on any
OS without a keystore.

---

## 7. Behaviour shared by all platforms

### 7.1 Subject formatting (`cert.rs`)

The subject is formatted from the certificate's DER bytes in Rust, not by
each OS. `list-my-certs` then prints the same line on every OS, and that line
is exactly what goes into `cert_subject`.

The format must reproduce today's Windows output so that existing configs
keep working: `CertNameToStrW` with `CERT_X500_NAME_STR |
CERT_NAME_STR_REVERSE_FLAG`. As far as known, that means:

- RDNs in reverse DER order (most specific first: `CN=…, O=…`), separated by
  `", "`.
- Multi-valued RDNs joined with `" + "`.
- Windows attribute short names: `CN`, `O`, `OU`, `L`, `S` (state), `C`,
  `E` (email), `DC`, `SERIALNUMBER`, `G`, `SN`, `T`. Unknown attributes appear
  as `OID.x.y.z=`.
- Values containing special characters (`,`, `+`, `=`, `"`, `<`, `>`, `#`,
  `;`, newline, leading or trailing spaces) are wrapped in double quotes, with
  inner quotes doubled.

These details are pinned with **golden data from your Windows machine
(check W2)**, not taken on trust.

For comparison, NSS prints the same name as `CN=…,O=…` (no space) and OpenSSL
prints `CN = …, O = …` or the DER order. This is why the formatting cannot be
left to each platform.

**Migration safety net:** during the transition, `list-my-certs --verbose`
on Windows prints both the old `CertNameToStrW` string and the new one, and
flags any difference.

### 7.2 Certificate selection

1. Each backend returns only certificates **that have a private key**.
2. Shared code drops certificates whose EKU excludes client authentication
   (certificates without an EKU extension are kept). It also drops
   certificates that are expired or not yet valid.
3. If `cert_subject` is set, keep certificates whose formatted subject
   matches it (case-insensitive, after normalizing whitespace). If several
   match, for example an old and a renewed certificate with the same subject,
   take the one with the latest `notBefore`.
4. If `cert_subject` is not set: use the certificate if there is exactly one,
   otherwise fail with an error that lists all candidates. "Take the first"
   is not reliable, because each keystore enumerates in a different order.
5. Errors name the store that was searched (`CurrentUser\MY`, the keychain
   search list, or the NSS DB path).

### 7.3 CLI (clap)

```
sap-http-session-initializer                       # plugin mode: JSON on stdin → JSON on stdout
sap-http-session-initializer list-my-certs         # one formatted subject per line
sap-http-session-initializer find-my-certs <SUBJECT>
sap-http-session-initializer version
  global: --verbose
  NSS builds only: --nss-db <DIR>                  # same meaning as the nss_db parameter
```

Plugin mode is unchanged: stdout carries only the JSON response, and
diagnostics go to stderr.

### 7.4 Logging

stderr is visible to the user and may end up in logs:

- Never print the `Authorization` value, cookie values, or the raw request
  JSON (parameters may contain secrets). Print names, and with `--verbose`
  print masked values.

---

## 8. Backends in detail

### 8.1 Windows (`platform/windows`)

- Today's code, moved without behaviour changes: store opening, RAII
  wrappers, WinHTTP request, `read_cookies`, `winhttp_error_message`.
- New: `Identity::cert_der()` returns `pbCertEncoded`/`cbCertEncoded` of the
  `CERT_CONTEXT`.
- `identities()` keeps only certificates with a private key
  (`CertGetCertificateContextProperty(CERT_KEY_PROV_INFO_PROP_ID)` or
  equivalent).
- Selection moves to `cert.rs` (7.2). The old `CertNameToStrW` formatter
  stays for the verbose comparison (7.1) until the golden tests have proven
  the new formatter.

### 8.2 macOS (`platform/keychain`)

- **Enumeration:** `ItemSearchOptions::new().class(ItemClass::identity())
  .load_refs(true).limit(Limit::All).search()` returns `SecIdentity`
  values. Each gives a certificate (DER) and a private `SecKey`.
- **Signing:** see 4.2. Supported algorithms are queried with
  `SecKeyIsAlgorithmSupported`.
- **Chain:** send the leaf certificate. Add intermediates (built with
  SecTrust) only if the server's acceptable-CA list (check S1) does not
  contain the leaf's direct issuer.
- **Keychain prompt:** the first signature shows "sap-http-session-initializer
  wants to sign using key … in your keychain". "Always Allow" is tied to the
  binary's **code signature**. With ad-hoc signing (the default for local
  builds) every new build is a new identity, so the prompt comes back after
  each update. Stable behaviour needs Developer ID signing; downloaded
  binaries also need notarization because of Gatekeeper. Check M4.
- **Smart cards (CryptoTokenKit):** whether token identities appear in the
  default search must be checked on a real card (M2) if smart cards are in
  scope.

### 8.3 Linux (`platform/nss`)

- **Database selection:** the `nss_db` plugin parameter (or `--nss-db`),
  otherwise the default is probed on disk like Chromium (M146+): the legacy
  `sql:$HOME/.pki/nssdb` if that directory exists, otherwise the shared
  `sql:$HOME/.local/share/pki/nssdb`. Those are the databases used by Chromium,
  Chrome and many system tools. Firefox keeps its own database in the profile
  directory (check L1). If neither default directory exists, or the chosen
  database contains no user certificates, the error (resp. `list-my-certs`)
  prints a hint listing the Firefox profiles it found. It does not silently
  pick one.
- **Initialization:** `NSS_Initialize(dir, "", "", "secmod.db",
  NSS_INIT_READONLY)` once, and `NSS_Shutdown` at exit. sql databases can be
  read while Firefox or Chromium are running.
- **Password or PIN:** register `PK11_SetPasswordFunc` with a callback that
  prompts on `/dev/tty` (via `rpassword`). stdin cannot be used, because it
  carries the plugin JSON. Optionally add an `nss_password_file` parameter
  for non-interactive use (check L4). *Implemented differently: no prompt,
  `nss_password_file` only; see section 17.*
- **Enumeration:** `PK11_ListCerts(PK11CertListUser, …)` returns only
  certificates with a private key. DER comes from `cert->derCert`, the key
  from `PK11_FindKeyByAnyCert`.
- **Signing:** see 4.2. Capabilities are checked with `PK11_DoesMechanism`.
  Errors are reported with `PORT_GetError()` + `PR_ErrorToName()`.
- **Smart cards:** every PKCS#11 module registered in the database (OpenSC,
  p11-kit-proxy) is visible automatically (check L5).
- **FFI:** declarations are written by hand in `ffi.rs`, about 20 functions
  plus partial `#[repr(C)]` struct prefixes. That avoids `bindgen` and a
  build-time libclang dependency. Linking uses `pkg-config` for `nss`, which
  includes NSPR. NSS keeps its ABI stable and the soname is unversioned
  (`libnss3.so`), so one Linux binary works across distributions.

### 8.4 Shared rustls transport (`transport/rustls.rs`)

- **Crypto provider:** `ring` (only a C compiler is needed to build it). It
  does key exchange, encryption and server-signature checks; the client
  signature is always done by the OS keystore.
- **Protocol versions:** TLS 1.2 + 1.3. If a token cannot do RSA-PSS (S4 +
  L5/M2), add a parameter to cap the connection at TLS 1.2.
- **Client certificate:** `with_client_cert_resolver` with a resolver that
  always returns our single `CertifiedKey`.
- **Server verification:** see 4.5.
- **HTTP:** reqwest with `rustls-no-provider` and
  `tls_backend_preconfigured(config)`. Collect
  `response.headers().get_all(SET_COOKIE)`.
- **Runtime:** a current-thread tokio runtime created inside the transport.
  The rest of the program is synchronous, and the Windows build no longer
  needs tokio.

---

## 9. Build configuration

### 9.1 `Cargo.toml`

```toml
[package]
name = "sap-http-session-initializer"      # was sap_http_session_initializer_windows
version = "0.1.0"
edition = "2024"
rust-version = "1.85"
build = "build.rs"

[dependencies]
anyhow = "1"
clap = { version = "4", features = ["derive"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
cookie = { version = "0.18", features = ["percent-encode"] }
time = { version = "0.3", features = ["formatting"] }   # replaces chrono
x509-parser = "0.18"
# native-tls removed: unused, and the reason Linux builds fail today

[target.'cfg(windows)'.dependencies]
windows = { version = "0.62", features = [
    "Win32_Security_Cryptography",
    "Win32_Foundation",
    "Win32_Networking_WinHttp",
    "Win32_System_Memory",
    "Win32_System_Diagnostics",
    "Win32_System_Diagnostics_Debug",
    "Win32_System_LibraryLoader",
] }

[target.'cfg(not(windows))'.dependencies]
rustls = { version = "0.23", default-features = false, features = ["ring", "std", "tls12"] }
rustls-platform-verifier = "0.7"
reqwest = { version = "0.13", default-features = false, features = ["rustls-no-provider"] }
tokio = { version = "1", features = ["rt"] }

[target.'cfg(target_os = "macos")'.dependencies]
security-framework = "3"
security-framework-sys = "2"      # SecKeyIsAlgorithmSupported

[build-dependencies]
vergen-gitcl = { version = "9", features = ["build", "cargo"] }
pkg-config = "0.3"                # unconditional; build.rs decides by target OS

[[bin]]
name = "sap-http-session-initializer"   # unchanged → existing sapcli configs keep working
path = "src/main.rs"
```

Notes:

- rustls 0.24 exists only as a pre-release (0.24.0-dev.3), so stay on 0.23.
  reqwest's `tls_backend_preconfigured` needs exactly the rustls version
  reqwest itself uses; keep the two versions in step.
- Add reqwest's `system-proxy` feature if the static macOS system proxy
  should be honoured (4.6).

### 9.2 `build.rs`

Decide by the **target** OS (`CARGO_CFG_TARGET_*`), not by `cfg!()`, which
describes the host and breaks cross-compilation:

```rust
use vergen_gitcl::{Emitter, GitclBuilder};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let git = GitclBuilder::default().sha(true).branch(true).build()?;
    Emitter::default().add_instructions(&git)?.emit()?;

    let family = std::env::var("CARGO_CFG_TARGET_FAMILY").unwrap_or_default();
    let vendor = std::env::var("CARGO_CFG_TARGET_VENDOR").unwrap_or_default();
    // The only place that decides "NSS backend": the code uses cfg(nss_backend).
    println!("cargo::rustc-check-cfg=cfg(nss_backend)");
    if family.split(',').any(|f| f == "unix") && vendor != "apple" {
        println!("cargo::rustc-cfg=nss_backend");
        // nss.pc comes from nss-devel (Fedora/RHEL/Alma) or libnss3-dev (Debian/Ubuntu).
        // CERT_GetCertificateDer() appeared in NSS 3.44.
        pkg_config::Config::new().atleast_version("3.44").probe("nss")?;
    }
    Ok(())
}
```

---

## 10. sapcli configuration per OS

Windows (unchanged):

```yaml
users:
  sso-user:
    auth_plugin:
      command: C:\<absolute path>\sap-http-session-initializer.exe
      parameters:
        cert_subject: "CN=jakub@thefilaks.net, O=tinkers"
```

macOS:

```yaml
users:
  sso-user:
    auth_plugin:
      command: /usr/local/bin/sap-http-session-initializer
      parameters:
        cert_subject: "CN=jakub@thefilaks.net, O=tinkers"
```

Linux:

```yaml
users:
  sso-user:
    auth_plugin:
      command: /usr/local/bin/sap-http-session-initializer
      parameters:
        cert_subject: "CN=jakub@thefilaks.net, O=tinkers"
        # optional; default is sql:$HOME/.pki/nssdb if it exists, else sql:$HOME/.local/share/pki/nssdb
        nss_db: "sql:/home/jakub/.mozilla/firefox/victorious.default-release"
```

`cert_subject` is the same everywhere. Parameters a platform does not
understand (e.g. `nss_db` on Windows) are ignored, so one config file can be
shared across machines.

---

## 11. Testing, CI and releases

### 11.1 Tests

| Level | What | Runs on |
|---|---|---|
| Unit | protocol JSON, Set-Cookie → sapcli cookie, URL/method mapping, subject formatting (golden data), selection rules | all OSes |
| Integration | shared rustls transport against an in-process rustls server that **requires** a client certificate and answers `Set-Cookie: SAP_SESSIONID_FAB_100=…`. Uses a test-only `SigningKey` backed by a key file. | Linux, macOS |
| Backend e2e (Linux) | generate a test identity (`CN=Jakub the Victorious, O=Philosophers of Linux`), import it into a temporary NSS DB with `certutil`/`pk12util`, run the real NSS backend against the test server | Linux CI |
| Backend e2e (macOS) | `security create-keychain` + `security import -A` into a temporary keychain, run the real keychain backend (`-A` avoids the ACL prompt) | macOS CI |
| Backend e2e (Windows) | optional: `Import-PfxCertificate` into `CurrentUser\My` on the runner, WinHTTP against the test server | Windows CI |

### 11.2 CI (`ci.yml`)

Matrix `windows-latest`, `macos-latest`, `ubuntu-latest`: `cargo fmt
--check`, `cargo clippy -- -D warnings`, `cargo test`. The Ubuntu job first
installs `libnss3-dev libnss3-tools`.

### 11.3 Releases (`release.yml`, on tag)

| Artifact | Built on | Notes |
|---|---|---|
| `sap-http-session-initializer.exe` (x86_64-pc-windows-msvc) | windows runner | same name as today |
| `sap-http-session-initializer` macOS universal | macos runner | build `aarch64-apple-darwin` + `x86_64-apple-darwin`, merge with `lipo`, sign (Developer ID + notarization if available, see M4) |
| `sap-http-session-initializer` linux x86_64-gnu | oldest available Ubuntu runner | glibc compatibility; needs `libnss3` at runtime (installed on practically every desktop) |

---

## 12. Manual verification checklist

Each check states **why** it matters, **how** to run it, **what to look
for**, and **what to do if it fails**.

- **Tested in a lab:** the server checks (S1–S6) were run on 2026-12-01 with
  OpenSSL 3.5.8 against a local `openssl s_server` that reproduced each case:
  a certificate request in the initial handshake, TLS 1.2 renegotiation,
  TLS 1.3 post-handshake auth, CBC-only suites, and a CN-only server
  certificate.
- **Not run by the author:** the Windows, macOS and NSS commands. No such
  machine or tools were available. They are standard commands, but expect
  small differences in output wording.

### 12.0 Preparation

Collect these from your sapcli config (`connections.<name>`):

```sh
HOST=cool-dev-abap.example.org      # ashost
PORT=50001                          # port
URLPATH='/sap/bc/adt/discovery?sap-client=100'
```

The plugin calls `https://$HOST:$PORT<path>?sap-client=<client>`. Take the
exact `path` from the `Received request: …` line that the current Windows
tool prints to stderr when sapcli runs it.

Run S1–S6 on any machine that can reach the server and has **OpenSSL 1.1.1
or newer**, for example a Linux box or Git Bash on Windows. Do not use
macOS's `/usr/bin/openssl`: it is LibreSSL and lacks some of the options.

### 12.1 SAP server checks

#### S1 — Does the server ask for a client certificate in the initial handshake?

Why: the rustls-based macOS/Linux design depends on it (4.4).

```sh
openssl s_client -connect "$HOST:$PORT" -servername "$HOST" -tls1_2 </dev/null 2>/dev/null \
  | sed -n '/client certificate CA names/,/^---$/p; /^New, /p'
```

This prints the whole client-certificate section, however many CA names the
server lists, plus the negotiated protocol and cipher. Do not shorten it to
`grep -A<n>`: a long CA list would push the decisive line out of view.

Repeat with `-tls1_3` instead of `-tls1_2`. If TLS 1.3 fails to connect, the
server simply has no TLS 1.3; that is fine.

Look for:

- **`Requested Signature Algorithms: …`** → the server asked for a client
  certificate during the handshake. ✅ This line is the reliable indicator.
- `No client certificate CA names sent` alone does **not** mean "no request".
  OpenSSL prints it both when nothing was requested and when the request
  came with an empty CA list. Only the absence of `Requested Signature
  Algorithms` means nothing was requested.
- **`Acceptable client certificate CA names`** followed by distinguished
  names → the issuer of your certificate should be among them. If it is not,
  the server will reject the certificate regardless of platform.

If nothing was requested: either client-certificate login is not enabled on
this port, or the server asks later. Go to S2.

Lab output, server **requesting** a certificate (TLS 1.2, lines shortened):

```
Acceptable client certificate CA names
CN=Jakub Calisthenics CA
Client Certificate Types: RSA sign, ECDSA sign
Requested Signature Algorithms: ECDSA+SHA256:...:RSA-PSS+SHA256:...:RSA+SHA256:...
Shared Requested Signature Algorithms: ...
Peer signing digest: SHA256
Peer signature type: rsa_pss_rsae_sha256
Peer Temp Key: X25519, 253 bits
---
New, TLSv1.2, Cipher is ECDHE-RSA-AES256-GCM-SHA384
```

Lab output, server **not requesting** a certificate:

```
No client certificate CA names sent
Peer signing digest: SHA256
Peer signature type: rsa_pss_rsae_sha256
Peer Temp Key: X25519, 253 bits
---
New, TLSv1.2, Cipher is ECDHE-RSA-AES256-GCM-SHA384
```

(With TLS 1.3 there is no `Client Certificate Types` line; that is normal.)

#### S2 — Does the server ask for the certificate only after the handshake?

Why: renegotiation (TLS 1.2) and post-handshake auth (TLS 1.3) work with
WinHTTP and fail with rustls (D4). This is the most important check.

```sh
# TLS 1.2
printf 'GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' "$URLPATH" "$HOST" \
  | openssl s_client -connect "$HOST:$PORT" -servername "$HOST" -tls1_2 -ign_eof -msg 2>&1 \
  | grep -E 'HelloRequest|CertificateRequest|Finished|^HTTP/1\.[01] '

# TLS 1.3 (offer post-handshake auth so the server can use it if it wants to)
printf 'GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' "$URLPATH" "$HOST" \
  | openssl s_client -connect "$HOST:$PORT" -servername "$HOST" -tls1_3 -enable_pha -ign_eof -msg 2>&1 \
  | grep -E 'CertificateRequest|Finished|^HTTP/1\.[01] '
```

No client certificate is sent, so the HTTP status may be 401 or 403. That is
expected; only the TLS messages matter here.

Look for:

- ✅ **Good:** at most one `CertificateRequest`, **before** the `Finished`
  lines, and an `HTTP/1.x` status line. Lab output:

  ```
  <<< TLS 1.2, Handshake [length 00xx], CertificateRequest
  >>> TLS 1.2, Handshake [length 0010], Finished
  <<< TLS 1.2, Handshake [length 0010], Finished
  HTTP/1.0 200 ok
  ```

- ❌ **TLS 1.2:** any `<<< … HelloRequest` line means the server
  renegotiates.
- ❌ **TLS 1.3:** a `<<< … CertificateRequest` line **after** the
  `Finished` lines means post-handshake auth.

Optional: add `-no_renegotiation` to the TLS 1.2 command to see what rustls
would experience. The client answers `warning no_renegotiation` and the
server aborts with `handshake failure`.

If ❌: the macOS/Linux design switches to native TLS (4.4). Run M3 and L6 to
confirm that path works.

#### S3 — Can a rustls client negotiate with the server at all?

Why: rustls offers only TLS 1.2/1.3 with ECDHE + AEAD suites (D5).

```sh
openssl s_client -connect "$HOST:$PORT" -servername "$HOST" -tls1_3 </dev/null 2>&1 \
  | grep -E '^New,|^Protocol|alert'
openssl s_client -connect "$HOST:$PORT" -servername "$HOST" -tls1_2 \
  -cipher 'ECDHE+AESGCM:ECDHE+CHACHA20' </dev/null 2>&1 | grep -E '^New,|^Protocol|alert'
```

Look for: at least one of the two prints `New, TLSv1.x, Cipher is <name>`
(not `(NONE)`). ✅

If both print `Cipher is (NONE)` with `handshake failure` or `protocol
version` alerts: the server is too old for rustls. Ask the Basis team to
enable TLS 1.2 with ECDHE-GCM suites (SAP profile parameter
`ssl/ciphersuites`), or use the native TLS fallback (4.4).

#### S4 — Which signature algorithms does the server accept for the client certificate?

Why: RSA keys in TLS 1.3 must sign with RSA-PSS, and some smart cards cannot
(D2, 8.4).

Read the `Requested Signature Algorithms` line from S1 (both `-tls1_2` and
`-tls1_3`) and compare it with your key type (W3, M2, L2):

- RSA key + TLS 1.3 → the list must contain `RSA-PSS+SHA256` (or SHA384/512).
- RSA key + TLS 1.2 → `RSA+SHA256` (PKCS#1) is enough.
- EC key → `ECDSA+SHA256` / `ECDSA+SHA384` matching the curve.

Only relevant if your key is on a **smart card or TPM**. For software keys,
PSS is always available.

#### S5 — Will macOS and Linux accept the server certificate?

Why: rustls/webpki (Linux) and SecTrust (macOS) require the host name in
subjectAltName and do not fall back to the CN. Linux also does not fetch
missing intermediates (4.5).

```sh
openssl s_client -connect "$HOST:$PORT" -servername "$HOST" </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -issuer -dates -ext subjectAltName,extendedKeyUsage

openssl s_client -connect "$HOST:$PORT" -servername "$HOST" -showcerts </dev/null 2>/dev/null \
  | grep -E '^ *[0-9]+ s:|^ +i:'
```

Look for:

- `X509v3 Subject Alternative Name:` containing `DNS:<your HOST>` exactly
  (or a matching wildcard). ✅
  - ❌ `No extensions in certificate`, or a SAN without your host: works on
    Windows today, fails on macOS/Linux with `verify: true`. Fix: the Basis
    team re-issues the server certificate with a SAN (transaction STRUST),
    or use `verify: false`.
- `Extended Key Usage` absent, or containing `TLS Web Server Authentication`. ✅
- Validity (macOS only): very long-lived server certificates are rejected by
  Apple's rules. Note `notBefore`/`notAfter` and compare with Apple's
  "Requirements for trusted certificates in iOS 13 and macOS 10.15".
- Chain: the server should send its intermediates (entries `1 s:…`, `2 s:…`)
  unless `0 i:` is a root CA that is already trusted. If intermediates are
  missing, Linux will fail even though Windows works.

#### S6 — Is the server's CA trusted by the OS?

Linux (uses the same system CA bundle that the Linux verifier will load):

```sh
openssl s_client -connect "$HOST:$PORT" -servername "$HOST" -verify_hostname "$HOST" </dev/null 2>/dev/null \
  | grep 'Verify return code'
```

- `Verify return code: 0 (ok)` ✅. Note that OpenSSL's hostname check
  **does** fall back to the CN, so S5 is still needed.
- Otherwise install the corporate root CA:
  - Fedora/RHEL/Alma: copy it to `/etc/pki/ca-trust/source/anchors/`, then
    run `sudo update-ca-trust`.
  - Debian/Ubuntu: copy it as a `.crt` to `/usr/local/share/ca-certificates/`,
    then run `sudo update-ca-certificates`.
  - Or rely on `ssl_server_cert` support (4.5) or `verify: false`.

macOS: open `https://$HOST:$PORT/` in Safari. If there is no certificate
warning ✅, SecTrust accepts the server. This is the same verifier the macOS
build will use.

### 12.2 Windows checks (on the machine where the tool works today)

#### W1 — Which key storage provider holds your key?

Why: tells whether Windows could ever move to rustls-cng (D1). Today's plan
(keep WinHTTP) works either way, so this is informational.

```bat
certutil -user -store My
```

For your certificate, read the `Provider =` line:

- `Microsoft Software Key Storage Provider`, `Microsoft Smart Card Key
  Storage Provider` or `Microsoft Platform Crypto Provider` (TPM) → CNG.
- `… Cryptographic Provider` (e.g. `Microsoft Enhanced RSA and AES
  Cryptographic Provider`, `Microsoft Base Smart Card Crypto Provider`) →
  legacy CryptoAPI CSP. rustls-cng might not be able to use it.

Also note `Private key is NOT exportable`; it confirms why the key-in-place
design matters.

#### W2 — Golden data for subject formatting (needed before step 3)

Why: the shared formatter (7.1) must print exactly what Windows prints today.

1. Record today's output. Do **not** add `--verbose`: in that mode a debug
   assertion can abort the program (section 15).

   ```bat
   sap-http-session-initializer.exe list-my-certs > list-my-certs.txt
   ```

2. Export the **public** certificates (DER, no private key) and list
   subjects, private-key status and EKUs (PowerShell):

   ```powershell
   Get-ChildItem Cert:\CurrentUser\My | ForEach-Object {
     Export-Certificate -Cert $_ -FilePath "$($_.Thumbprint).cer" -Type CERT | Out-Null
     [pscustomobject]@{ Thumbprint=$_.Thumbprint; Subject=$_.Subject; HasPrivateKey=$_.HasPrivateKey;
                        NotAfter=$_.NotAfter; EKU=($_.EnhancedKeyUsageList -join '; ') }
   } | Format-List
   ```

Each pair of (`<thumbprint>.cer`, its line in `list-my-certs.txt`) is one
test vector. Pay attention to subjects containing `+`, `,`, quotes,
non-ASCII characters, `E=` (email) or `S=` (state); those are the edge
cases.

**Privacy:** real corporate certificates contain names and email addresses.
Use them to check the formatter locally, and commit **synthetic** fixtures
with the same structure.

#### W3 — Key algorithm and size

```bat
certutil -dump <thumbprint>.cer | findstr /C:"Algorithm ObjectId" /C:"Public Key Length"
```

RSA or ECC, and the size. This feeds S4.

#### W4 — Baseline run for later comparison

Why: the macOS/Linux implementations should produce the same cookie names
and count as Windows does today.

Create `request.json` (fill in your values; take `path` from the `Received
request` stderr line of a normal sapcli run):

```json
{
  "connection": {
    "proto": "https",
    "ashost": "cool-dev-abap.example.org",
    "port": "50001",
    "client": "100",
    "type": "adt",
    "path": "/sap/bc/adt/discovery",
    "verify": true
  },
  "parameters": { "cert_subject": "CN=jakub@thefilaks.net, O=tinkers" }
}
```

Run it in `cmd.exe`:

```bat
sap-http-session-initializer.exe < request.json > baseline.json 2> baseline.log
```

Record the cookie **names** (e.g. `SAP_SESSIONID_<SID>_<client>`,
`sap-usercontext`, `MYSAPSSO2`), their `path`/`domain`/`secure` attributes,
and the number of cookies. **Do not share the files:** they contain live
session cookies. Delete them afterwards.

#### W5 — Proxy configuration (informational)

```bat
netsh winhttp show proxy
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v AutoConfigURL
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyEnable
```

If a PAC file (`AutoConfigURL`) is configured **and** S1 could not connect
directly from a Linux/macOS machine, users on those platforms will need
`HTTPS_PROXY` (4.6).

### 12.3 macOS checks

#### M1 — Is your identity in the keychain and usable for TLS client auth?

```sh
security find-identity -v -p ssl-client
```

Look for: your certificate in the list (`1) <SHA-1> "<name>"`). ✅

If it is missing, also run `security find-identity -p ssl-client` (without
`-v`). The certificate may be listed but flagged as invalid, for example
because the issuing CA is not trusted on the Mac. That does not stop client
authentication; the server decides. If it is not listed at all, the private
key is not in the keychain: import the PKCS#12 file from your PKI with
Keychain Access → File → Import Items.

#### M2 — Key type, subject, and smart card

```sh
security find-certificate -c "<part of the CN>" -p > mycert.pem
openssl x509 -in mycert.pem -noout -text \
  | grep -E -A1 'Subject:|Public Key Algorithm|Public-Key|Extended Key Usage|Not After'
```

Note RSA/EC and the size (for S4) and the subject (it must later produce the
same `list-my-certs` line as on Windows).

Smart cards only: `system_profiler SPSmartCardsDataType` shows readers and
tokens. Tell the implementer whether the identity lives on a token (8.2).

#### M3 — End-to-end with Safari (most valuable macOS check)

Open `https://$HOST:$PORT$URLPATH` in Safari.

- Expected: a certificate selection dialog listing your identity → a Keychain
  prompt "Safari wants to sign using key …" → the page loads (e.g. the ADT
  discovery XML). ✅ This proves the keychain identity, the key and the
  server work with Apple's stack.
- A certificate warning page → see S5/S6.
- If S2 was ❌ but Safari works: the URLSession fallback (4.4) is viable.

#### M4 — Code signing and the "Always Allow" prompt (after the first prototype)

```sh
codesign -dv --verbose=2 ./target/release/sap-http-session-initializer
```

1. Run the plugin and click **Always Allow** in the keychain prompt.
2. Run again: there should be no prompt. ✅
3. Rebuild, run again: expect the prompt to return with ad-hoc signing.

If the prompt returns, releases need Developer ID signing. This requires an
Apple Developer Program membership (decision 14.3).

### 12.4 Linux checks

#### L0 — Tools and build dependencies

```sh
# Fedora / RHEL / AlmaLinux
sudo dnf install nss-tools nss-devel
# Debian / Ubuntu
sudo apt install libnss3-tools libnss3-dev

pkg-config --modversion nss        # must print 3.44 or newer
```

#### L1 — Which NSS database holds (or should hold) the certificate?

```sh
ls -d ~/.pki/nssdb ~/.local/share/pki/nssdb \
      ~/.mozilla/firefox/*/ \
      ~/snap/firefox/common/.mozilla/firefox/*/ \
      ~/.var/app/org.mozilla.firefox/.mozilla/firefox/*/ 2>/dev/null
```

- `~/.pki/nssdb` and `~/.local/share/pki/nssdb`: Chromium, Chrome and system
  tools. Since M146 Chromium defaults to the `.local/share` location and falls
  back to `~/.pki/nssdb` only when it already exists; the plugin's default
  follows the same order. Use whichever you have.
- `…/firefox/<profile>/`: Firefox (regular, snap or flatpak). Use it via the
  `nss_db` parameter: `sql:<that directory>`.

#### L2 — List certificates and keys

```sh
DB="sql:$HOME/.local/share/pki/nssdb"   # or sql:$HOME/.pki/nssdb, or sql:<firefox profile dir>
certutil -L -d "$DB"                # look for trust attributes "u,u,u" = user cert with private key
certutil -K -d "$DB"                # private keys (asks for the DB password if one is set)
certutil -L -d "$DB" -n "<nickname from the first column>"   # details: subject, EKU, key type
```

Note the subject. NSS prints it as `CN=…,O=…`; the plugin's own
`list-my-certs` will print the Windows-style form (7.1).

If there is no database and no certificate yet, and your PKI gives you a
PKCS#12 file (create it at the shared default so it matches the plugin's choice
when no legacy database exists):

```sh
mkdir -p ~/.local/share/pki/nssdb
certutil -N -d sql:$HOME/.local/share/pki/nssdb --empty-password   # only if the DB does not exist yet
pk12util -i jakub-the-victorious.p12 -d sql:$HOME/.local/share/pki/nssdb
```

#### L3 — Firefox/Chromium end-to-end (most valuable Linux check)

Open `https://$HOST:$PORT$URLPATH`:

- in **Firefox**, if the certificate is in a Firefox profile: proves the NSS
  database, the key **and NSS's own TLS stack** work with the server. This is
  the fallback if S2 is ❌.
- in **Chromium/Chrome**, if the certificate is in `~/.pki/nssdb` or
  `~/.local/share/pki/nssdb`: proves the default database contents work.

Expected: a certificate selection dialog → the page loads. ✅

#### L4 — Password / PIN

Does `certutil -K` (L2) ask for a password?

- **No:** nothing to do.
- **Yes:** put the password in a file (`chmod 600`) and set the
  `nss_password_file` parameter. The plugin never prompts.

#### L5 — Smart cards / PKCS#11 modules

```sh
modutil -list -dbdir sql:$HOME/.local/share/pki/nssdb   # or your legacy ~/.pki/nssdb, or a Firefox profile
```

Lists `NSS Internal PKCS #11 Module` plus any extra modules (OpenSC,
p11-kit-proxy). If your card's module is not listed, the plugin will not see
the card's certificates. Register it, e.g. `modutil -add OpenSC -libfile
<path to opensc-pkcs11.so> -dbdir sql:$HOME/.local/share/pki/nssdb`.

For S4 (cards only): `pkcs11-tool --list-mechanisms` (from OpenSC) shows
whether `RSA-PKCS-PSS` is supported.

#### L6 — Optional: command-line end-to-end with a temporary copy of the key

Only possible for **software** keys, and only for testing. It shows the
`Set-Cookie` headers the plugin will receive; compare the names with W4.
curl uses OpenSSL, which accepts renegotiation, so success here does **not**
prove rustls compatibility (that is S2).

```sh
T=$(mktemp -d)
pk12util -o "$T/test.p12" -n "<nickname>" -d sql:$HOME/.local/share/pki/nssdb     # or your legacy / Firefox DB; asks for an export password
curl -sS -D - -o /dev/null --cert-type P12 --cert "$T/test.p12:<export password>" \
  "https://$HOST:$PORT$URLPATH" | grep -i '^set-cookie'
shred -u "$T/test.p12"; rmdir "$T"
```

### 12.5 Results → decisions

| Result | Meaning | Action |
|---|---|---|
| S1 ✅ and S2 ✅ | rustls design works | implement as proposed |
| S2 ❌ (HelloRequest or post-handshake CertificateRequest) | rustls cannot authenticate | Linux: NSS `libssl3` (needs L3 Firefox ✅); macOS: URLSession (needs M3 ✅) |
| S3 ❌ | server too old for rustls | Basis enables TLS 1.2 ECDHE-GCM, or native TLS fallback |
| S4: RSA token without PSS, server prefers TLS 1.3 | signing fails | add a "max TLS 1.2" parameter |
| S5: no SAN / missing intermediates | `verify: true` fails on macOS/Linux | re-issue the server certificate, fix the chain, or `verify: false` |
| S6 not ok on Linux | CA not in the system bundle | install the CA, or implement `ssl_server_cert` |
| W1: legacy CSP | rustls-cng not usable | none: WinHTTP stays (already the plan) |
| W2: unusual subjects | formatter edge cases | add them (anonymized) to the golden tests |
| M4: prompt after every update | ad-hoc signature | Developer ID signing for releases |
| L4: password or PIN | the plugin never prompts | set `nss_password_file` |

### 12.6 Results template

Copy this into an issue or reply with it filled in:

| Check | Result (✅ / ❌ / n/a) | Notes (output snippets, versions) |
|---|---|---|
| S1 initial-handshake request (TLS 1.2 / 1.3) | | |
| S2 renegotiation / post-handshake auth | | |
| S3 rustls-compatible protocol + suite | | |
| S4 requested signature algorithms | | |
| S5 SAN / EKU / validity / chain | | |
| S6 CA trusted (Linux / macOS) | | |
| W1 key provider | | |
| W2 golden data collected | | |
| W3 key algorithm + size | | |
| W4 baseline cookie names + count | | |
| W5 proxy / PAC | | |
| M1 identity listed | | |
| M2 key type, smart card? | | |
| M3 Safari end-to-end | | |
| M4 Always Allow after rebuild | | |
| L1 database location | | |
| L2 certificate + key present | | |
| L3 Firefox / Chromium end-to-end | | |
| L4 password prompt | | |
| L5 PKCS#11 modules | | |
| L6 curl Set-Cookie names | | |

---

## 13. Implementation plan

Each step leaves the Windows build working and is one reviewable commit
(or a small series).

| Step | Content | Gated by | Done when |
|---|---|---|---|
| 1 | **Build fix:** remove `native-tls`, make `windows` target-specific, rename the package, replace the crate-level `#![cfg(windows)]`, temporary "unsupported store" stub off Windows, CI matrix | — | builds on all three CI runners; Windows behaviour matches W4 |
| 2 | **Pure refactor:** split `main.rs` into the layout of section 5, Windows code moved unchanged; clap CLI; logging fixes (7.4) | — | `list-my-certs` output identical to W2; protocol tests run on Linux |
| 3 | **Shared `cert.rs`:** Windows-compatible formatting, selection rules (7.2), verbose old/new comparison | W2 | golden tests pass; no old/new mismatch on your Windows machine |
| 4 | **`transport/rustls.rs`** with a test-only file-based signer | S1–S3 | integration test with a client-auth test server passes on Linux and macOS CI |
| 5 | **NSS backend** | L1, L2, L4, L5 | CI e2e with a temporary NSS DB; manual run against SAP gives the same cookie names as W4 |
| 6 | **Keychain backend** | M1–M3 | CI e2e with a temporary keychain; M4 checked |
| 7 | **Release workflow + README rewrite:** per-OS installation, where the certificate lives (certmgr.msc / Keychain Access / `certutil -L`), new parameters | — | tagged release produces all artifacts |

If S2 is ❌, steps 4–6 change to the native TLS stacks (4.4). Steps 1–3 and
7 stay the same.

---

## 14. Open decisions

1. **Windows transport:** keep WinHTTP (recommended, 4.3), or move to
   rustls + rustls-cng after field testing?
2. **Default NSS database:** resolved — probe disk in Chromium's order
   (legacy `~/.pki/nssdb` if present, else the shared
   `~/.local/share/pki/nssdb`), with a hint listing Firefox profiles when no
   database is found (8.3); the Firefox profile is never picked automatically.
3. **macOS signing:** is a Developer ID (Apple Developer Program) available
   for signing and notarizing releases? Without it, users must remove the
   quarantine attribute from downloads and will see the keychain prompt again
   after each update.
4. **Linux targets:** x86_64 only, or also aarch64?
5. **`ssl_server_cert`:** support it on macOS/Linux as an extra trust root?
6. **`nss_password_file`:** needed (L4)?

---

## 15. Issues in the current code to fix along the way

| Where | Issue | Fix in step |
|---|---|---|
| `src/main.rs:284`, `:303`, `:666` | Doc comment and usage text say "substring", but the code compares for exact equality. An empty `cert_subject` therefore never matches, and the error is "No certificates found in CurrentUser \MY". The README promises "the first one by default". | 3 (selection rules 7.2) |
| `src/main.rs:484` | Prints the `Authorization` header value (e.g. Basic-auth credentials) to stderr. | 2 |
| `src/main.rs:585`, `:702` | Prints every Set-Cookie value and the full request JSON (including parameters) to stderr. | 2 |
| `src/main.rs:262` | `assert!` in the `--verbose` path of `list-my-certs` can abort the program. | 2 |
| `src/main.rs:348` | The `FormatMessageW` buffer is never freed (`LocalFree`). | 2 |
| `src/main.rs:615`, `:621` | `unwrap()` on cookie parsing/formatting panics on a malformed `Set-Cookie`. | 2 |
| `src/main.rs:666–693` | Usage errors exit with status 0. | 2 (clap) |

---

## 16. What was verified for this document

- **Crate versions and APIs**, checked on 2026-12-01 against the sources from
  crates.io:
  - rustls 0.23.46: `SigningKey`, `Signer`, `ResolvesClientCert`,
    `with_client_cert_resolver`, `KeyLogFile`, `CertifiedKey::new`. 0.24 is
    pre-release only.
  - reqwest 0.13.5: features `rustls-no-provider` and `system-proxy`,
    `ClientBuilder::tls_backend_preconfigured`.
  - rustls-platform-verifier 0.7.1: `BuilderVerifierExt::with_platform_verifier`;
    on Linux it uses `rustls-native-certs` + webpki and supports extra roots.
  - security-framework 3.7.0: `SecKey::create_signature`,
    `ItemClass::identity`, `load_refs`, and the `…Message…` signature
    algorithms. security-framework-sys 2.17.0: `SecKeyIsAlgorithmSupported`.
  - hyper-util 0.1.21 (used by reqwest's `system-proxy`): Windows reads only
    `ProxyEnable`/`ProxyServer`/`ProxyOverride` from the registry; macOS
    reads static proxies from SCDynamicStore. Neither supports PAC/WPAD.
  - rustls-cng 0.7.1: `store.rs`, `cert.rs`, `key.rs`, `signer.rs` reviewed
    (findings D1–D3).
  - x509-parser 0.18.1.
- **rustls limits:** rustls's own manual (`manual/features.rs`, "Non-features")
  lists renegotiation and TLS ≤ 1.1, CBC and static-RSA suites. TLS 1.3
  post-handshake auth exists only as an extension code point
  (`msgs/enums.rs`) and is not implemented.
- **OpenSSL lab** (OpenSSL 3.5.8, local `s_server`), confirming that the S1–S6
  commands show what section 12 says:
  - `Requested Signature Algorithms` appears only when a certificate is
    requested. `No client certificate CA names sent` also appears when a
    request carries an empty CA list.
  - TLS 1.2 renegotiation shows `<<< … HelloRequest`. With
    `-no_renegotiation` the client sends `warning no_renegotiation` and the
    server aborts.
  - TLS 1.3 post-handshake auth shows a `CertificateRequest` after
    `Finished`. Without `-enable_pha` the server fails with "extension not
    received".
  - A CBC-only, TLS 1.2-only server fails the S3 cipher check, and the TLS
    1.3 probe fails with `protocol version`.
  - A CN-only server certificate prints `No extensions in certificate`, yet
    `-verify_hostname` reports `0 (ok)`. This is OpenSSL's CN fallback, and
    why S5 checks SAN separately.
- **Not verified:** the Windows, macOS and NSS commands in sections 12.2–12.4
  (no such machine or tools were available), and the exact
  `CertNameToStrW` formatting rules (7.1). Check W2 pins those down.

---

## 17. Implementation notes

Where the implementation deviates from, or adds to, the proposal above:

- **Library + binary.** `src/lib.rs` holds all modules and `src/main.rs` is
  only the CLI, so the integration tests in `tests/` can use the code.
- **`fetch_set_cookies` returns `HttpResponse { status, set_cookies }`.**
  The status is logged on every platform, with a warning on 401/403.
- **Minimum NSS 3.44** (the first draft said 3.35; 9.2 and L0 now say
  3.44): `CERT_GetCertificateDer()` (3.44) gives the DER without depending on
  the `CERTCertificate` struct layout. All other FFI layouts were checked
  against the NSS 3.124 headers.
- **Backend selection in one place:** `build.rs` decides which targets use
  NSS (Unix, but not Apple), links it, and emits `cfg(nss_backend)`, which
  the code, the `--nss-db` option and the NSS e2e tests use. So the code and
  the linking cannot disagree. iOS and the other Apple systems hit the
  "unsupported platform" compile error.
- **NSS headers are not needed to build.** `build.rs` uses pkg-config when
  `nss.pc` exists; otherwise it links `-lnss3 -lnssutil3 -lnspr4` from the
  default library path with a warning (`NSS_LIB_DIR` overrides it).
- **Client chain:** NSS sends the leaf plus the intermediates
  `CERT_CertChainFromCert` finds, and macOS the ones SecTrust finds, never
  the root. That matches SChannel, instead of the conditional rule in 8.2.
- **Control characters in names are escaped** (`\n`, `\u{1b}`, ...),
  deliberately unlike CertNameToStr. Certificate data, and the CA names a
  server sends (shown with `--verbose`), then cannot inject terminal
  sequences or split a `list-my-certs` line, and what `list-my-certs` prints
  still works as `cert_subject`. The Windows-native string is escaped the
  same way before the comparison in `list-my-certs`.
- **Subject matching on Windows also accepts the `CertNameToStrW` string**
  during the transition, so existing configurations keep working even where
  the shared formatter differs. `list-my-certs` reports every difference, not
  only with `--verbose`.
- **`ssl_server_cert` (decision 14.5):** implemented on macOS/Linux as the
  CA bundle that *replaces* the system trust store, like sapcli itself
  passes it to `requests`. Ignored on Windows, as before.
- **`nss_password_file` (decision 14.6):** implemented (first line of the
  file; warns if group- or world-readable). It is the only way to give a
  password or PIN: the tool is never interactive, so there is no `/dev/tty`
  prompt and no `rpassword`. Without it, a protected token is an error that
  names the parameter.
- **Diagnostics:** a warning when the server never requested a client
  certificate in the handshake (the S2 symptom); with `--verbose`, the CA
  hints, the offered and chosen signature schemes, and rustls debug logs.
- **Request timeout** of 300 s on macOS/Linux: long enough for a keychain or
  PIN prompt in the middle of the handshake.
- **Redirects (macOS/Linux) stay within the request's origin** (scheme, host,
  port), at most 10, instead of 4.6's "like WinHTTP". The client certificate
  belongs to the whole reqwest client, so a redirect to another origin would
  offer it to a server nobody configured (reqwest drops `Authorization`
  there, but not the certificate), and that server's cookies would be
  returned as the SAP system's. Such a redirect is an error that names the
  target origin. Windows is unchanged: WinHTTP's default policy follows any
  redirect except HTTPS → HTTP, as the original tool did. Matching it would
  mean `WINHTTP_OPTION_REDIRECT_POLICY_NEVER` and following same-origin
  redirects by hand.
- **Lenient request parsing:** `port`, `client` and parameter values may be
  JSON numbers or booleans, and `parameters` may be missing or `null`.
- **Not done yet:** the macOS keychain end-to-end test in CI (11.1). It needs
  a temporary keychain in the user's search list, which should not happen on
  a developer's Mac, so it must be gated to CI.
- **Subject golden data** (`tests/fixtures/subjects`) is synthetic. The
  expected strings follow the rules in 7.1 and still need confirmation with
  W2 data.

