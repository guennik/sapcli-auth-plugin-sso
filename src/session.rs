//! The shared flow: sapcli connection → HTTP request → client certificate →
//! `Set-Cookie` headers → sapcli cookie response. Identical on all platforms.

use std::fmt;
use std::path::PathBuf;

use anyhow::{Result, bail};
use cookie::Cookie;
use time::{Duration, OffsetDateTime};

use crate::cert;
use crate::diag::Secret;
use crate::platform::{IdentityStore, NativeStore};
use crate::protocol::{
    Connection, CookieContent, PARAM_AUTH, PARAM_CERT_SUBJECT, PluginParameters, PluginRequest,
    PluginResponse, SapcliCookie,
};

/// How long sapcli may reuse the cookies.
pub const SESSION_LIFETIME: Duration = Duration::hours(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Head,
}

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Head => "HEAD",
        }
    }
}

/// The request that opens the session. `Debug` masks the `Authorization`
/// value.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// `{proto}://{ashost}:{port}{path}?sap-client={client}`
    pub url: String,
    /// `GET` for `type: adt`, `HEAD` for `type: rest`.
    pub method: Method,
    /// sapcli's `verify`; `false` skips the server certificate checks.
    pub verify_tls: bool,
    /// Value of the `Authorization` header (the `auth` parameter).
    pub authorization: Option<String>,
    /// sapcli's `ssl_server_cert`: CA certificate(s) to verify the server
    /// with instead of the system trust store (macOS and Linux only).
    pub ssl_server_cert: Option<PathBuf>,
}

impl HttpRequest {
    pub fn from_connection(conn: &Connection, params: &PluginParameters) -> Result<Self> {
        if !conn.proto.eq_ignore_ascii_case("https") {
            bail!(
                "Only HTTPS connections are supported (client-certificate authentication \
                 requires TLS), not \"{}\"",
                conn.proto
            );
        }
        let method = match conn.conn_type.as_str() {
            "adt" => Method::Get,
            "rest" => Method::Head,
            other => bail!("Unsupported connection type \"{other}\" (expected adt or rest)"),
        };
        Ok(HttpRequest {
            url: format!(
                "{}://{}:{}{}?sap-client={}",
                conn.proto, conn.ashost, conn.port, conn.path, conn.client
            ),
            method,
            verify_tls: conn.verify_ssl,
            authorization: params.get_non_empty(PARAM_AUTH).map(String::from),
            ssl_server_cert: conn
                .ssl_server_cert
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from),
        })
    }
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Destructured, so that a new field cannot be forgotten here.
        let Self {
            url,
            method,
            verify_tls,
            authorization,
            ssl_server_cert,
        } = self;
        f.debug_struct("HttpRequest")
            .field("url", url)
            .field("method", method)
            .field("verify_tls", verify_tls)
            .field(
                "authorization",
                &authorization.as_deref().map(Secret::Authorization),
            )
            .field("ssl_server_cert", ssl_server_cert)
            .finish()
    }
}

/// What the transport returns. `Debug` shows only the cookie names; the
/// values are the session.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub set_cookies: Vec<String>,
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        /// `NAME=<redacted>` for one `Set-Cookie` line.
        struct NameOnly<'a>(&'a str);
        impl fmt::Debug for NameOnly<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match cookie_name(self.0) {
                    Some(name) => write!(f, "{name}=<redacted>"),
                    None => f.write_str("<malformed, redacted>"),
                }
            }
        }

        let Self {
            status,
            set_cookies,
        } = self;
        f.debug_struct("HttpResponse")
            .field("status", status)
            .field(
                "set_cookies",
                &set_cookies
                    .iter()
                    .map(|line| NameOnly(line))
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

/// The cookie name of a `Set-Cookie` line, or `None` if it has no `=`.
fn cookie_name(set_cookie: &str) -> Option<&str> {
    set_cookie.split_once('=').map(|(name, _)| name.trim())
}

/// Handle one plugin request with the platform's keystore.
pub fn run_native(request: &PluginRequest) -> Result<PluginResponse> {
    run::<NativeStore>(request, OffsetDateTime::now_utc())
}

/// Handle one plugin request with keystore `S` at time `now`.
pub fn run<S: IdentityStore>(
    request: &PluginRequest,
    now: OffsetDateTime,
) -> Result<PluginResponse> {
    let http = HttpRequest::from_connection(&request.connection, &request.parameters)?;
    let store = S::open(&request.parameters)?;
    let identities = store.identities()?;
    if identities.is_empty() {
        if let Some(hint) = store.hint_when_empty() {
            eprintln!("{hint}");
        }
    }
    let chosen = cert::select(
        cert::candidates(identities),
        request.parameters.get_non_empty(PARAM_CERT_SUBJECT),
        now.unix_timestamp(),
        &store.describe(),
    )?;
    eprintln!(
        "Found matching certificate with subject: {}",
        chosen.info.subject
    );
    if let Some(auth) = &http.authorization {
        crate::verbose!("Adding Authorization header: {}", crate::diag::mask(auth));
    }

    let response = store.fetch_set_cookies(&chosen.identity, &http)?;
    report(&response);
    Ok(cookie_response(&response.set_cookies, now))
}

/// Log the outcome on stderr: status and cookie *names* only.
fn report(response: &HttpResponse) {
    let names: Vec<&str> = response
        .set_cookies
        .iter()
        .map(|line| cookie_name(line).unwrap_or("<malformed>"))
        .collect();
    if names.is_empty() {
        eprintln!(
            "Received HTTP {} (no Set-Cookie headers in response)",
            response.status
        );
    } else {
        eprintln!(
            "Received HTTP {} with {} cookie(s): {}",
            response.status,
            names.len(),
            names.join(", ")
        );
    }
    if matches!(response.status, 401 | 403) {
        eprintln!(
            "warning: the server answered {}; it probably did not accept the client certificate",
            response.status
        );
    }
}

/// Build the sapcli response from raw `Set-Cookie` values. Malformed headers
/// are skipped with a warning.
pub fn cookie_response(set_cookies: &[String], now: OffsetDateTime) -> PluginResponse {
    let cookies = set_cookies
        .iter()
        .enumerate()
        .filter_map(|(i, line)| match convert_cookie(line) {
            Ok(cookie) => Some(cookie),
            Err(err) => {
                eprintln!(
                    "warning: ignoring malformed Set-Cookie header #{}: {err}",
                    i + 1
                );
                None
            }
        })
        .collect();

    PluginResponse {
        message: "Request handled successfully".to_string(),
        expiration: format_rfc3339(now + SESSION_LIFETIME),
        content: CookieContent {
            plugin_type: "cookie".to_string(),
            cookies,
        },
    }
}

/// Convert one `Set-Cookie` header value.
pub fn convert_cookie(set_cookie: &str) -> Result<SapcliCookie, cookie::ParseError> {
    let cookie = Cookie::parse_encoded(set_cookie)?;
    Ok(SapcliCookie {
        name: cookie.name().to_string(),
        value: cookie.value().to_string(),
        domain: cookie.domain().map(String::from),
        path: cookie.path().map(String::from),
        expires: cookie.expires_datetime().map(format_cookie_expires),
        secure: cookie.secure(),
    })
}

/// `2026-12-01T23:00:00+00:00`, the format the Windows tool produced with
/// chrono's `to_rfc3339()` (an offset, never `Z`).
pub fn format_rfc3339(dt: OffsetDateTime) -> String {
    let dt = dt.to_offset(time::UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}+00:00",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    )
}

/// `2026-12-01 23:00:00 +00:00:00`, the cookie expiry format of the Windows tool.
pub fn format_cookie_expires(dt: OffsetDateTime) -> String {
    let (h, m, s) = dt.offset().as_hms();
    let sign = if h < 0 || m < 0 || s < 0 { '-' } else { '+' };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} {sign}{:02}:{:02}:{:02}",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
        h.unsigned_abs(),
        m.unsigned_abs(),
        s.unsigned_abs()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::Identity;
    use std::cell::RefCell;

    const CLIENT_AUTH: &[u8] = include_bytes!("../tests/fixtures/selection/client_auth.der");
    const NO_EKU: &[u8] = include_bytes!("../tests/fixtures/selection/no_eku.der");

    struct FakeIdentity(&'static [u8]);

    impl Identity for FakeIdentity {
        fn cert_der(&self) -> &[u8] {
            self.0
        }
    }

    /// A keystore with two certificates; records the request it sends.
    struct FakeStore;

    thread_local! {
        static LAST_SENT: RefCell<Option<(String, HttpRequest)>> = const { RefCell::new(None) };
    }

    impl IdentityStore for FakeStore {
        type Identity = FakeIdentity;

        fn open(_params: &PluginParameters) -> Result<Self> {
            Ok(FakeStore)
        }

        fn describe(&self) -> String {
            "the fake store of Jakub".to_string()
        }

        fn identities(&self) -> Result<Vec<FakeIdentity>> {
            Ok(vec![FakeIdentity(NO_EKU), FakeIdentity(CLIENT_AUTH)])
        }

        fn fetch_set_cookies(&self, id: &FakeIdentity, req: &HttpRequest) -> Result<HttpResponse> {
            let subject = cert::parse(id.cert_der())?.subject;
            LAST_SENT.with(|s| *s.borrow_mut() = Some((subject, req.clone())));
            Ok(HttpResponse {
                status: 200,
                set_cookies: vec![
                    "SAP_SESSIONID_FAB_100=VICTORIOUS%3D; path=/; secure; HttpOnly".to_string(),
                    "sap-usercontext=sap-client=100; path=/".to_string(),
                    "MYSAPSSO2=WILL_WIN; path=/; domain=.example.org; \
                     expires=Wed, 02 Dec 2026 10:00:00 GMT"
                        .to_string(),
                ],
            })
        }
    }

    fn request(json: &str) -> PluginRequest {
        serde_json::from_str(json).unwrap()
    }

    const ADT_REQUEST: &str = r#"{
        "connection": {
            "proto": "https", "ashost": "cool-dev-abap.example.org", "port": "50001",
            "client": "100", "type": "adt", "path": "/sap/bc/adt/discovery", "verify": true,
            "sysnr": "00", "ssl_server_cert": null
        },
        "parameters": {
            "cert_subject": "CN=Jakub the Victorious, O=Philosophers of Linux",
            "auth": "Basic SmFrdWI6aXNfYXdlc29tZQ=="
        }
    }"#;

    #[test]
    fn full_flow_with_a_fake_store() {
        let now = OffsetDateTime::from_unix_timestamp(1_772_323_200).unwrap(); // 2026-03-01
        let response = run::<FakeStore>(&request(ADT_REQUEST), now).unwrap();

        let (subject, sent) = LAST_SENT.with(|s| s.borrow_mut().take()).unwrap();
        assert_eq!(subject, "CN=Jakub the Victorious, O=Philosophers of Linux");
        assert_eq!(
            sent,
            HttpRequest {
                url: "https://cool-dev-abap.example.org:50001/sap/bc/adt/discovery?sap-client=100"
                    .to_string(),
                method: Method::Get,
                verify_tls: true,
                authorization: Some("Basic SmFrdWI6aXNfYXdlc29tZQ==".to_string()),
                ssl_server_cert: None,
            }
        );

        assert_eq!(
            serde_json::to_value(&response).unwrap(),
            serde_json::json!({
                "message": "Request handled successfully",
                "expiration": "2026-03-01T01:00:00+00:00",
                "content": {
                    "type": "cookie",
                    "cookies": [
                        {"name": "SAP_SESSIONID_FAB_100", "value": "VICTORIOUS=",
                         "path": "/", "secure": true},
                        {"name": "sap-usercontext", "value": "sap-client=100", "path": "/"},
                        {"name": "MYSAPSSO2", "value": "WILL_WIN", "path": "/",
                         "domain": "example.org", "expires": "2026-12-02 10:00:00 +00:00:00"}
                    ]
                }
            })
        );
    }

    #[test]
    fn rest_uses_head_and_ssl_server_cert() {
        let req = request(
            r#"{"connection": {"proto": "https", "ashost": "h", "port": 443, "client": 100,
                "type": "rest", "path": "/sap/opu/odata", "verify": false,
                "ssl_server_cert": "/etc/jakub/ca.pem"}, "parameters": null}"#,
        );
        let http = HttpRequest::from_connection(&req.connection, &req.parameters).unwrap();
        assert_eq!(http.method, Method::Head);
        assert_eq!(http.url, "https://h:443/sap/opu/odata?sap-client=100");
        assert!(!http.verify_tls);
        assert_eq!(http.authorization, None);
        assert_eq!(
            http.ssl_server_cert,
            Some(PathBuf::from("/etc/jakub/ca.pem"))
        );
    }

    #[test]
    fn rejects_plain_http_and_unknown_types() {
        let mut req = request(ADT_REQUEST);
        req.connection.proto = "http".to_string();
        let err = HttpRequest::from_connection(&req.connection, &req.parameters).unwrap_err();
        assert!(err.to_string().contains("Only HTTPS"), "{err}");

        let mut req = request(ADT_REQUEST);
        req.connection.conn_type = "philosophy".to_string();
        let err = HttpRequest::from_connection(&req.connection, &req.parameters).unwrap_err();
        assert!(err.to_string().contains("\"philosophy\""), "{err}");
    }

    #[test]
    fn malformed_cookies_are_skipped() {
        let now = OffsetDateTime::UNIX_EPOCH;
        let response = cookie_response(
            &["no-equals-sign".to_string(), "THE_BEST=1".to_string()],
            now,
        );
        assert_eq!(response.content.cookies.len(), 1);
        assert_eq!(response.content.cookies[0].name, "THE_BEST");
        assert_eq!(response.expiration, "1970-01-01T01:00:00+00:00");
    }

    #[test]
    fn date_formats_match_the_windows_tool() {
        let dt = OffsetDateTime::from_unix_timestamp(1_796_166_000).unwrap();
        assert_eq!(format_rfc3339(dt), "2026-12-01T23:00:00+00:00");
        assert_eq!(format_cookie_expires(dt), "2026-12-01 23:00:00 +00:00:00");
        let west = dt.to_offset(time::UtcOffset::from_hms(-2, -30, 0).unwrap());
        assert_eq!(format_cookie_expires(west), "2026-12-01 20:30:00 -02:30:00");
        assert_eq!(format_rfc3339(west), "2026-12-01T23:00:00+00:00");
    }

    #[test]
    fn request_summary_has_no_secrets() {
        let summary = request(ADT_REQUEST).summary();
        assert_eq!(
            summary,
            "https://cool-dev-abap.example.org:50001/sap/bc/adt/discovery client 100 \
             (type adt, verify true, parameters: [auth, cert_subject])"
        );
        assert!(!summary.contains("SmFrdWI6"));
    }
}
