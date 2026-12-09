//! The sapcli auth-plugin protocol.
//!
//! sapcli starts the plugin, writes a [`PluginRequest`] as JSON to its stdin
//! and reads a [`PluginResponse`] as JSON from its stdout. The JSON shapes are
//! unchanged from the original Windows-only tool.

use std::collections::BTreeMap;
use std::fmt;

use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize};

use crate::diag::Secret;

/// Plugin parameter: subject of the client certificate to use.
pub const PARAM_CERT_SUBJECT: &str = "cert_subject";
/// Plugin parameter: value of an `Authorization` header to send.
pub const PARAM_AUTH: &str = "auth";
/// Plugin parameter (NSS builds): the NSS database, e.g. `sql:/home/jakub/.pki/nssdb`.
pub const PARAM_NSS_DB: &str = "nss_db";
/// Plugin parameter (NSS builds): file holding the NSS database password / token PIN.
pub const PARAM_NSS_PASSWORD_FILE: &str = "nss_password_file";

/// `connection` part of the request: where sapcli wants to talk to.
#[derive(Debug, Clone, Deserialize)]
pub struct Connection {
    pub proto: String,
    pub ashost: String,
    #[serde(deserialize_with = "string_or_scalar")]
    pub port: String,
    #[serde(deserialize_with = "string_or_scalar")]
    pub client: String,
    #[serde(rename = "type")]
    pub conn_type: String,
    pub path: String,
    #[serde(default, deserialize_with = "optional_string_or_scalar")]
    pub sysnr: Option<String>,
    #[serde(rename = "verify")]
    pub verify_ssl: bool,
    #[serde(default)]
    pub ssl_server_cert: Option<String>,
}

/// `parameters` part of the request: the `auth_plugin.parameters` mapping
/// from the sapcli configuration. Scalars are kept as strings, `null` values
/// are dropped. `Debug` shows only the names, because values may be secrets
/// (`auth`).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PluginParameters(BTreeMap<String, String>);

impl fmt::Debug for PluginParameters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.names()).finish()
    }
}

impl PluginParameters {
    pub fn new() -> Self {
        Self::default()
    }

    /// The raw value of a parameter.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }

    /// The trimmed value of a parameter, or `None` if missing or blank.
    pub fn get_non_empty(&self, name: &str) -> Option<&str> {
        self.get(name).map(str::trim).filter(|v| !v.is_empty())
    }

    pub fn insert(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.0.insert(name.into(), value.into());
    }

    /// Parameter names, for logging (values may be secrets).
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }
}

impl<'de> Deserialize<'de> for PluginParameters {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: Option<BTreeMap<String, serde_json::Value>> = Option::deserialize(deserializer)?;
        let mut params = BTreeMap::new();
        for (name, value) in raw.unwrap_or_default() {
            match scalar_to_string(value) {
                Ok(Some(value)) => {
                    params.insert(name, value);
                }
                Ok(None) => {}
                Err(kind) => {
                    return Err(de::Error::custom(format!(
                        "parameter `{name}` must be a string, number or boolean, not {kind}"
                    )));
                }
            }
        }
        Ok(Self(params))
    }
}

/// The whole request sapcli writes to stdin.
#[derive(Debug, Clone, Deserialize)]
pub struct PluginRequest {
    pub connection: Connection,
    #[serde(default)]
    pub parameters: PluginParameters,
}

impl PluginRequest {
    /// One line describing the request without any secret values.
    pub fn summary(&self) -> String {
        let c = &self.connection;
        let names: Vec<&str> = self.parameters.names().collect();
        format!(
            "{}://{}:{}{} client {} (type {}, verify {}, parameters: [{}])",
            c.proto,
            c.ashost,
            c.port,
            c.path,
            c.client,
            c.conn_type,
            c.verify_ssl,
            names.join(", ")
        )
    }
}

/// One cookie in the format sapcli expects. `Debug` redacts the value, which
/// is the session.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SapcliCookie {
    pub name: String,
    pub value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secure: Option<bool>,
}

impl fmt::Debug for SapcliCookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Destructured, so that a new field cannot be forgotten here.
        let Self {
            name,
            value,
            domain,
            path,
            expires,
            secure,
        } = self;
        f.debug_struct("SapcliCookie")
            .field("name", name)
            .field("value", &Secret::Value(value))
            .field("domain", domain)
            .field("path", path)
            .field("expires", expires)
            .field("secure", secure)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CookieContent {
    #[serde(rename = "type")]
    pub plugin_type: String,
    pub cookies: Vec<SapcliCookie>,
}

/// The response printed to stdout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginResponse {
    pub message: String,
    pub expiration: String,
    pub content: CookieContent,
}

/// Name of a JSON value's type, for error messages.
struct JsonKind(&'static str);

impl fmt::Display for JsonKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

fn scalar_to_string(value: serde_json::Value) -> Result<Option<String>, JsonKind> {
    use serde_json::Value;
    match value {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s)),
        Value::Number(n) => Ok(Some(n.to_string())),
        Value::Bool(b) => Ok(Some(b.to_string())),
        Value::Array(_) => Err(JsonKind("an array")),
        Value::Object(_) => Err(JsonKind("an object")),
    }
}

/// Accept `"50001"` as well as `50001`.
fn string_or_scalar<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    match scalar_to_string(serde_json::Value::deserialize(deserializer)?) {
        Ok(Some(value)) => Ok(value),
        Ok(None) => Err(de::Error::custom("expected a string or a number, not null")),
        Err(kind) => Err(de::Error::custom(format!(
            "expected a string or a number, not {kind}"
        ))),
    }
}

fn optional_string_or_scalar<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    scalar_to_string(serde_json::Value::deserialize(deserializer)?)
        .map_err(|kind| de::Error::custom(format!("expected a string or a number, not {kind}")))
}
