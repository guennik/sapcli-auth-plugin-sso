//! The sapcli plugin protocol: requests as sapcli writes them and the exact
//! response JSON. Runs on every OS.

use sap_http_session_initializer::protocol::{PluginParameters, PluginRequest};
use sap_http_session_initializer::session::{HttpRequest, HttpResponse, Method, cookie_response};
use time::OffsetDateTime;

#[test]
fn request_as_sapcli_sends_it() {
    let request: PluginRequest = serde_json::from_str(
        r#"{
            "connection": {
                "proto": "https", "ashost": "cool-dev-abap.example.org", "sysnr": "00",
                "client": "100", "port": "50001", "type": "adt",
                "path": "/sap/bc/adt/discovery", "verify": true, "ssl_server_cert": null
            },
            "parameters": {"cert_subject": "CN=jakub@thefilaks.net, O=tinkers"}
        }"#,
    )
    .unwrap();
    assert_eq!(request.connection.sysnr.as_deref(), Some("00"));
    assert_eq!(
        request.parameters.get("cert_subject"),
        Some("CN=jakub@thefilaks.net, O=tinkers")
    );

    let http = HttpRequest::from_connection(&request.connection, &request.parameters).unwrap();
    assert_eq!(
        http.url,
        "https://cool-dev-abap.example.org:50001/sap/bc/adt/discovery?sap-client=100"
    );
    assert_eq!(http.method, Method::Get);
    assert!(http.verify_tls);
}

#[test]
fn lenient_about_scalars_and_missing_parameters() {
    let request: PluginRequest = serde_json::from_str(
        r#"{"connection": {"proto": "https", "ashost": "h", "client": 100, "port": 50001,
            "type": "rest", "path": "/p", "verify": false}}"#,
    )
    .unwrap();
    assert_eq!(request.connection.port, "50001");
    assert_eq!(request.connection.client, "100");
    assert_eq!(request.connection.sysnr, None);
    assert_eq!(request.parameters, PluginParameters::new());

    let request: PluginRequest = serde_json::from_str(
        r#"{"connection": {"proto": "https", "ashost": "h", "client": "1", "port": "1",
            "type": "rest", "path": "/p", "verify": false},
            "parameters": {"nss_db": "sql:/home/jakub/.pki/nssdb", "retries": 3, "fun": true,
                           "nothing": null}}"#,
    )
    .unwrap();
    assert_eq!(request.parameters.get("retries"), Some("3"));
    assert_eq!(request.parameters.get("fun"), Some("true"));
    assert_eq!(request.parameters.get("nothing"), None);
}

#[test]
fn rejects_structured_parameter_values() {
    let err = serde_json::from_str::<PluginRequest>(
        r#"{"connection": {"proto": "https", "ashost": "h", "client": "1", "port": "1",
            "type": "adt", "path": "/p", "verify": true},
            "parameters": {"cert_subject": ["CN=a", "CN=b"]}}"#,
    )
    .unwrap_err();
    assert!(err.to_string().contains("cert_subject"), "{err}");
}

#[test]
fn response_json_is_byte_compatible_with_the_windows_tool() {
    let now = OffsetDateTime::from_unix_timestamp(1_796_166_000).unwrap(); // 2026-12-01 23:00 UTC
    let response = cookie_response(
        &[
            "SAP_SESSIONID_FAB_100=VICTORIOUS%3D; path=/; secure; HttpOnly".to_string(),
            "MYSAPSSO2=WILL_WIN; domain=.example.org; path=/; \
             expires=Wed, 02 Dec 2026 10:00:00 GMT"
                .to_string(),
        ],
        now,
    );
    assert_eq!(
        serde_json::to_string(&response).unwrap(),
        r#"{"message":"Request handled successfully","expiration":"2026-12-02T00:00:00+00:00","content":{"type":"cookie","cookies":[{"name":"SAP_SESSIONID_FAB_100","value":"VICTORIOUS=","path":"/","secure":true},{"name":"MYSAPSSO2","value":"WILL_WIN","domain":"example.org","path":"/","expires":"2026-12-02 10:00:00 +00:00:00"}]}}"#
    );
}

#[test]
fn debug_output_never_shows_secrets() {
    const AUTH: &str = "SmFrdWI6aXNfYXdlc29tZQ==";
    const SESSION: &str = "VICTORIOUS";
    let request: PluginRequest = serde_json::from_str(&format!(
        r#"{{"connection": {{"proto": "https", "ashost": "cool-dev-abap.example.org",
            "client": "100", "port": "50001", "type": "adt",
            "path": "/sap/bc/adt/discovery", "verify": true}},
            "parameters": {{"cert_subject": "CN=Jakub the Victorious", "auth": "Basic {AUTH}"}}}}"#
    ))
    .unwrap();
    let http = HttpRequest::from_connection(&request.connection, &request.parameters).unwrap();
    let response = HttpResponse {
        status: 200,
        set_cookies: vec![format!(
            "SAP_SESSIONID_FAB_100={SESSION}%3D; path=/; secure"
        )],
    };
    let now = OffsetDateTime::from_unix_timestamp(1_796_166_000).unwrap();
    let cookies = cookie_response(&response.set_cookies, now);

    let printed = [
        format!("{request:?}"),
        format!("{:#?}", request.parameters),
        format!("{http:?}"),
        format!("{response:?}"),
        format!("{cookies:#?}"),
    ];
    for debug in &printed {
        assert!(!debug.contains(AUTH), "the auth value leaks: {debug}");
        assert!(!debug.contains(SESSION), "a cookie value leaks: {debug}");
    }
    // The names are still there to debug with.
    assert!(printed[0].contains("\"auth\""), "{}", printed[0]);
    assert!(printed[2].contains("Basic <redacted"), "{}", printed[2]);
    assert!(
        printed[3].contains("SAP_SESSIONID_FAB_100"),
        "{}",
        printed[3]
    );
    assert!(
        printed[4].contains("SAP_SESSIONID_FAB_100"),
        "{}",
        printed[4]
    );
}
