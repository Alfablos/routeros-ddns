//! RouterOS transport policy, validated without network or certificate-file I/O.
//!
//! See the [operator compatibility matrix](../../../../operator-guide.html#routeros-transport-matrix).

use super::Error;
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
