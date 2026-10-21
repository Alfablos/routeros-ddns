//! How a client may connect to a server: verified HTTPS, unverified HTTPS or plain HTTP.
//!
//! The same policy applies to RouterOS and to DNS providers. `rosddns` builds two
//! independent values, one per connection, from two independent sets of options.
//! The library offers the checks; it never prints. Our own clients (RouterOS here,
//! the providers in `routeros_ddns_providers`) apply the policy in their
//! constructor, before any request. A user's provider may use these helpers too;
//! the library cannot see that provider's connections, so it cannot enforce them.
//!
//! | Endpoint | Policy | Result |
//! | --- | --- | --- |
//! | `https://` | [`TransportPolicy::Verified`] without CA | Normal certificate and hostname checks. |
//! | `https://` | [`TransportPolicy::Verified`] with a CA file | The CA is added to the normal roots; hostname checks stay. |
//! | `https://` | [`TransportPolicy::Unverified`] | Encrypted, but the server identity is not checked; warn. |
//! | `http://` | [`TransportPolicy::Http`] | No encryption; credentials travel in clear text; warn. |
//!
//! Every other combination is an error: an `http://` endpoint without
//! [`TransportPolicy::Http`], and [`TransportPolicy::Http`] with an `https://` endpoint.
//! See the [operator compatibility matrix](../../../operator-guide.html#routeros-transport-matrix).

use std::path::PathBuf;
use url::Url;

/// Exactly one transport mode applies; TLS exceptions cannot coexist with HTTP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportPolicy {
  /// Normal trust roots, optionally extended by PEM certificates loaded at startup.
  Verified {
    /// PEM file whose certificates are added to the normal trust roots.
    ca_cert: Option<PathBuf>,
  },
  /// HTTPS encryption without server certificate verification; never permits HTTP.
  Unverified,
  /// Explicit permission for a plain HTTP endpoint; cannot select an HTTPS endpoint.
  Http,
}

impl Default for TransportPolicy {
  fn default() -> Self {
    Self::Verified { ca_cert: None }
  }
}

/// Why an endpoint, a policy or a CA file cannot be used.
///
/// Messages name no option and no endpoint value: the caller knows which
/// options produced the policy and adds them to its own message.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TransportError {
  /// The endpoint is not an absolute `http://` or `https://` URL with a host.
  #[error("the endpoint must be an absolute HTTP or HTTPS URL with a host")]
  InvalidEndpoint,
  /// An `http://` endpoint needs [`TransportPolicy::Http`].
  #[error("an http:// endpoint requires the explicit plain-HTTP permission")]
  HttpNotPermitted,
  /// [`TransportPolicy::Http`] was chosen for an `https://` endpoint.
  #[error("the plain-HTTP permission is only valid with an http:// endpoint")]
  HttpPermissionWithHttps,
  /// The CA file could not be read.
  #[error("unable to read the CA certificate file: {0}")]
  CaUnreadable(String),
  /// The CA file holds no valid PEM certificate.
  #[error("the CA certificate file must contain PEM certificates")]
  CaInvalid,
}

impl TransportPolicy {
  /// Check that this policy may be used with `endpoint` (the matrix above).
  pub fn validate_endpoint(&self, endpoint: &Url) -> Result<(), TransportError> {
    if endpoint.host_str().is_none() || !matches!(endpoint.scheme(), "http" | "https") {
      return Err(TransportError::InvalidEndpoint);
    }
    match (self, endpoint.scheme()) {
      (Self::Http, "http") | (Self::Verified { .. } | Self::Unverified, "https") => Ok(()),
      (Self::Http, _) => Err(TransportError::HttpPermissionWithHttps),
      _ => Err(TransportError::HttpNotPermitted),
    }
  }

  /// Startup warning for an insecure policy, or `None` for verified HTTPS.
  ///
  /// `peer` names the server, for example `RouterOS` or `The DNS provider API`.
  /// The library never prints; the caller decides where the warning goes.
  pub fn warning(&self, peer: &str) -> Option<String> {
    match self {
      Self::Verified { .. } => None,
      Self::Unverified => Some(format!(
        "{peer} TLS certificate verification is disabled. An attacker could impersonate the server."
      )),
      Self::Http => Some(format!(
        "{peer} uses plain HTTP. Credentials and responses are sent without TLS encryption."
      )),
    }
  }

  /// Read the PEM bytes of the extra CA file, if this policy has one.
  ///
  /// Only reads the file; the client turns the bytes into certificates and
  /// reports [`TransportError::CaInvalid`] when none is valid.
  pub fn ca_pem(&self) -> Result<Option<Vec<u8>>, TransportError> {
    match self {
      Self::Verified {
        ca_cert: Some(path),
      } => std::fs::read(path)
        .map(Some)
        .map_err(|error| TransportError::CaUnreadable(error.kind().to_string())),
      _ => Ok(None),
    }
  }
}
