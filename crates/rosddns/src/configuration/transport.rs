//! Transport policy validation for RouterOS, DNS provider, and external
//! SurrealDB connections.

use super::{ConfigError, Result};
use routeros_ddns::transport::{TransportError, TransportPolicy};
use serde::Serialize;
use std::path::PathBuf;
use url::Url;

/// Optional transport flags from one configuration source before validation.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct RawTransport {
  /// Permit plaintext HTTP for this endpoint.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub allow_http: Option<bool>,
  /// Disable TLS certificate verification (HTTPS only).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub skip_tls_verify: Option<bool>,
  /// Path to an additional PEM CA certificate (HTTPS only).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub ca_cert: Option<String>,
}

impl RawTransport {
  /// Fill missing transport fields from a lower-priority layer.
  pub(crate) fn or(self, fallback: Self) -> Self {
    Self {
      allow_http: self.allow_http.or(fallback.allow_http),
      skip_tls_verify: self.skip_tls_verify.or(fallback.skip_tls_verify),
      ca_cert: self.ca_cert.or(fallback.ca_cert),
    }
  }

  /// True when no transport option was supplied in this layer.
  pub(crate) fn is_empty(&self) -> bool {
    *self == Self::default()
  }
}

/// Option names and error text for one HTTP(S) connection's transport checks.
struct TransportSpec {
  peer: &'static str,
  endpoint_option: &'static str,
  /// Endpoint assumed when none is configured (the provider's HTTPS default).
  default_endpoint: Option<&'static str>,
  allow_http_option: &'static str,
  skip_tls_verify_option: &'static str,
  ca_cert_option: &'static str,
  http_refused: &'static str,
}

const ROUTEROS_TRANSPORT: TransportSpec = TransportSpec {
  peer: "RouterOS",
  endpoint_option: "--routeros-endpoint / ROSDDNS_ROUTEROS_ENDPOINT",
  default_endpoint: None,
  allow_http_option: "--allow-ros-http / ROSDDNS_ROUTEROS_ALLOW_HTTP",
  skip_tls_verify_option: "--skip-ros-tls-verify / ROSDDNS_ROUTEROS_SKIP_TLS_VERIFY",
  ca_cert_option: "--ros-ca-cert / ROSDDNS_ROUTEROS_CA_CERT",
  http_refused: "HTTP RouterOS endpoints require --allow-ros-http / ROSDDNS_ROUTEROS_ALLOW_HTTP and cannot use --skip-ros-tls-verify / ROSDDNS_ROUTEROS_SKIP_TLS_VERIFY or --ros-ca-cert / ROSDDNS_ROUTEROS_CA_CERT",
};

const PROVIDER_TRANSPORT: TransportSpec = TransportSpec {
  peer: "DNS provider",
  endpoint_option: "--dns-endpoint / ROSDDNS_DNS_ENDPOINT",
  default_endpoint: Some("https://provider-default.invalid/"),
  allow_http_option: "--allow-provider-http / ROSDDNS_ALLOW_PROVIDER_HTTP",
  skip_tls_verify_option: "--skip-provider-tls-verify / ROSDDNS_PROVIDER_SKIP_TLS_VERIFY",
  ca_cert_option: "--provider-ca-cert / ROSDDNS_PROVIDER_CA_CERT",
  http_refused: "The DNS provider endpoint uses http://, which sends provider credentials without TLS encryption; plain HTTP requires --allow-provider-http / ROSDDNS_ALLOW_PROVIDER_HTTP and cannot use --skip-provider-tls-verify / ROSDDNS_PROVIDER_SKIP_TLS_VERIFY or --provider-ca-cert / ROSDDNS_PROVIDER_CA_CERT",
};

/// Validate and resolve the RouterOS HTTP(S) transport policy.
pub(crate) fn resolve_ros_transport(
  endpoint: Option<&str>,
  raw: &RawTransport,
  root_bundle: Option<PathBuf>,
) -> Result<TransportPolicy> {
  resolve_http_transport(endpoint, raw, root_bundle, &ROUTEROS_TRANSPORT)
}

/// Validate and resolve the DNS provider HTTP(S) transport policy.
pub(crate) fn resolve_provider_transport(
  endpoint: Option<&str>,
  raw: &RawTransport,
  root_bundle: Option<PathBuf>,
) -> Result<TransportPolicy> {
  resolve_http_transport(endpoint, raw, root_bundle, &PROVIDER_TRANSPORT)
}

/// Validate one HTTP(S) endpoint against its merged transport flags.
fn resolve_http_transport(
  endpoint: Option<&str>,
  raw: &RawTransport,
  root_bundle: Option<PathBuf>,
  spec: &TransportSpec,
) -> Result<TransportPolicy> {
  let invalid_endpoint = || {
    ConfigError::Message(format!(
      "{} must be a valid absolute HTTP or HTTPS URL with a host",
      spec.endpoint_option
    ))
  };
  let endpoint = endpoint
    .or(spec.default_endpoint)
    .ok_or_else(invalid_endpoint)?;
  let allow_http = raw.allow_http.unwrap_or(false);
  let skip_tls_verify = raw.skip_tls_verify.unwrap_or(false);
  let ca_cert = match raw.ca_cert.as_deref() {
    Some(path) if path.trim().is_empty() => {
      return Err(ConfigError::Message(format!(
        "{} must not be empty",
        spec.ca_cert_option
      )));
    }
    Some(path) => Some(PathBuf::from(path)),
    None => None,
  };

  // Reject conflicting flags before inspecting the URL scheme so operators see
  // the exact conflicting options they passed.
  if allow_http && (skip_tls_verify || ca_cert.is_some()) {
    let given: Vec<&str> = [
      (skip_tls_verify, spec.skip_tls_verify_option),
      (ca_cert.is_some(), spec.ca_cert_option),
    ]
    .into_iter()
    .filter_map(|(set, option)| set.then_some(option))
    .collect();
    return Err(ConfigError::Message(format!(
      "{} conflicts with {}: plain HTTP has no TLS to verify",
      spec.allow_http_option,
      given.join(" and ")
    )));
  }
  if skip_tls_verify && ca_cert.is_some() {
    return Err(ConfigError::Message(format!(
      "{} conflicts with {}",
      spec.skip_tls_verify_option, spec.ca_cert_option
    )));
  }

  let transport = if allow_http {
    TransportPolicy::Http
  } else if skip_tls_verify {
    TransportPolicy::Unverified
  } else {
    TransportPolicy::Verified {
      ca_cert,
      root_bundle,
    }
  };
  let url = Url::parse(endpoint).map_err(|_| invalid_endpoint())?;
  transport.validate_endpoint(&url).map_err(|error| {
    ConfigError::Message(match error {
      TransportError::InvalidEndpoint => invalid_endpoint().to_string(),
      TransportError::HttpNotPermitted => spec.http_refused.to_string(),
      TransportError::HttpPermissionWithHttps => format!(
        "{} is only valid with an HTTP {} endpoint; remove it for HTTPS",
        spec.allow_http_option, spec.peer
      ),
      other => other.to_string(),
    })
  })?;
  Ok(transport)
}

/// Validate and resolve the WebSocket transport policy for an external SurrealDB
/// endpoint (`ws://` or `wss://`).
pub(crate) fn resolve_database_transport(
  endpoint: &str,
  ca_cert: Option<&str>,
  skip_tls_verify: bool,
) -> Result<TransportPolicy> {
  const ENDPOINT: &str = "--db-endpoint / ROSDDNS_DATABASE_ENDPOINT";
  const CA_CERT: &str = "--db-ca-cert / ROSDDNS_DATABASE_CA_CERT";
  const SKIP_VERIFY: &str = "--skip-db-tls-verify / ROSDDNS_DATABASE_SKIP_TLS_VERIFY";
  let invalid_endpoint = || {
    ConfigError::Message(format!(
      "{ENDPOINT} must be an absolute ws:// or wss:// URL with a host"
    ))
  };

  let ca_cert = match ca_cert {
    Some(path) if path.trim().is_empty() => {
      return Err(ConfigError::Message(format!("{CA_CERT} must not be empty")));
    }
    Some(path) => Some(PathBuf::from(path)),
    None => None,
  };
  let url = Url::parse(endpoint).map_err(|_| invalid_endpoint())?;
  let transport = match url.scheme() {
    "ws" if skip_tls_verify || ca_cert.is_some() => {
      return Err(ConfigError::Message(format!(
        "{CA_CERT} and {SKIP_VERIFY} need a wss:// database endpoint; {ENDPOINT} uses ws://"
      )));
    }
    "ws" => TransportPolicy::Http,
    _ if skip_tls_verify && ca_cert.is_some() => {
      return Err(ConfigError::Message(format!(
        "{SKIP_VERIFY} conflicts with {CA_CERT}"
      )));
    }
    _ if skip_tls_verify => TransportPolicy::Unverified,
    // The caller attaches any configured `SSL_CERT_FILE` root bundle afterward.
    _ => TransportPolicy::Verified {
      ca_cert,
      root_bundle: None,
    },
  };
  transport
    .validate_websocket_endpoint(&url)
    .map_err(|_| invalid_endpoint())?;
  Ok(transport)
}
