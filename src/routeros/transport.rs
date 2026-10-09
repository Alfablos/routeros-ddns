//! RouterOS transport policy, validated without network or certificate-file I/O.
//!
//! See the [operator compatibility matrix](../../../../operator-guide.html#routeros-transport-matrix).

use super::Error;
use config::{Config, ConfigError};
use reqwest::Url;
use std::path::PathBuf;

/// Exactly one transport mode applies; TLS exceptions cannot coexist with HTTP.
#[derive(Debug, Clone)]
pub enum ROSTransport {
  /// Normal trust roots, optionally extended by PEM certificates loaded at startup.
  Verified { ca_cert: Option<PathBuf> },
  /// HTTPS encryption without server certificate verification; never permits HTTP.
  Unverified,
  /// Explicit permission for a plain HTTP endpoint; cannot select an HTTPS endpoint.
  Http,
}

impl Default for ROSTransport {
  fn default() -> Self {
    Self::Verified { ca_cert: None }
  }
}

impl ROSTransport {
  /// Select the transport from effective CLI/environment values before requests.
  ///
  /// Conflicting or unused options fail independently of reconciliation strictness.
  /// This checks the path value, not its contents; [`super::ROSClient::new`] loads
  /// the CA file. The executable reports insecure modes once at startup.
  pub fn from_config(config: &Config) -> Result<Self, ConfigError> {
    let endpoint = config
      .get_string("routeros_authentication.routeros_endpoint")
      .map_err(|_| ConfigError::Message(
        "--routeros-endpoint / ROUTEROS_ENDPOINT must be a valid absolute HTTP or HTTPS URL with a host".into(),
      ))?;
    let allow_http = optional_bool(
      config,
      "routeros_transport.allow_http",
      "--allow-ros-http / ROUTEROS_ALLOW_HTTP",
    )?;
    let skip_tls_verify = optional_bool(
      config,
      "routeros_transport.skip_tls_verify",
      "--skip-ros-tls-verify / ROUTEROS_SKIP_TLS_VERIFY",
    )?;
    let ca_cert = match config.get::<config::Value>("routeros_transport.ca_cert") {
      Ok(value) => match value.kind {
        config::ValueKind::String(path) if path.trim().is_empty() => {
          return Err(ConfigError::Message(
            "--ros-ca-cert / ROUTEROS_CA_CERT must not be empty".into(),
          ));
        }
        config::ValueKind::String(path) => Some(PathBuf::from(path)),
        _ => {
          return Err(ConfigError::Message(
            "--ros-ca-cert / ROUTEROS_CA_CERT must be a certificate path".into(),
          ));
        }
      },
      Err(ConfigError::NotFound(_)) => None,
      Err(_) => {
        return Err(ConfigError::Message(
          "--ros-ca-cert / ROUTEROS_CA_CERT must be a certificate path".into(),
        ));
      }
    };
    if allow_http && (skip_tls_verify || ca_cert.is_some()) {
      return Err(ConfigError::Message(
        "--allow-ros-http / ROUTEROS_ALLOW_HTTP conflicts with --skip-ros-tls-verify / ROUTEROS_SKIP_TLS_VERIFY and --ros-ca-cert / ROUTEROS_CA_CERT".into(),
      ));
    }
    if skip_tls_verify && ca_cert.is_some() {
      return Err(ConfigError::Message(
        "--skip-ros-tls-verify / ROUTEROS_SKIP_TLS_VERIFY conflicts with --ros-ca-cert / ROUTEROS_CA_CERT".into(),
      ));
    }
    let transport = if allow_http {
      Self::Http
    } else if skip_tls_verify {
      Self::Unverified
    } else {
      Self::Verified { ca_cert }
    };
    transport
      .validate_endpoint(&endpoint)
      .map_err(|error| ConfigError::Message(error.to_string()))?;
    Ok(transport)
  }

  /// Revalidate URL and mode for callers constructing a client directly.
  pub fn validate_endpoint(&self, endpoint: &str) -> Result<(), Error> {
    let url = Url::parse(endpoint).map_err(|_| Error::TransportConfig(
      "--routeros-endpoint / ROUTEROS_ENDPOINT must be a valid absolute HTTP or HTTPS URL with a host".into(),
    ))?;
    if url.host_str().is_none() || !matches!(url.scheme(), "http" | "https") {
      return Err(Error::TransportConfig(
        "--routeros-endpoint / ROUTEROS_ENDPOINT must be a valid absolute HTTP or HTTPS URL with a host".into(),
      ));
    }
    match (self, url.scheme()) {
      (Self::Http, "http") | (Self::Verified { .. } | Self::Unverified, "https") => Ok(()),
      (Self::Http, _) => Err(Error::TransportConfig(
        "--allow-ros-http / ROUTEROS_ALLOW_HTTP is only valid with an HTTP RouterOS endpoint; remove it for HTTPS".into(),
      )),
      _ => Err(Error::TransportConfig(
        "HTTP RouterOS endpoints require --allow-ros-http / ROUTEROS_ALLOW_HTTP and cannot use --skip-ros-tls-verify / ROUTEROS_SKIP_TLS_VERIFY or --ros-ca-cert / ROUTEROS_CA_CERT".into(),
      )),
    }
  }
}

fn optional_bool(config: &Config, key: &str, option: &str) -> Result<bool, ConfigError> {
  let invalid = || ConfigError::Message(format!("{option} must be a bool (true or false)"));
  match config.get::<config::Value>(key) {
    Ok(value) => match value.kind {
      config::ValueKind::Boolean(value) => Ok(value),
      config::ValueKind::String(value) => value.parse().map_err(|_| invalid()),
      _ => Err(invalid()),
    },
    Err(ConfigError::NotFound(_)) => Ok(false),
    Err(_) => Err(invalid()),
  }
}
