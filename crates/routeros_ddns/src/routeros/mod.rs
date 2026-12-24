//! RouterOS REST client: interfaces, their comments and their IPv4 addresses.
//!
//! [`ROSClient`] implements [`crate::ddns::RouterReader`]. It reads
//! `/rest/interface` and `/rest/ip/address` with Basic authentication and applies
//! a [`TransportPolicy`] before the first request. It never writes to the router.
//! See [transport security](../../../operator-guide.html#transport-security).

use reqwest::Method;
use thiserror::Error;

mod address;
mod auth;
mod client;
mod interface;

const ROS_API_INTERFACE_PATH: &str = "/rest/interface";
const ROS_API_ADDRESS_PATH: &str = "/rest/ip/address";

pub use crate::transport::TransportPolicy;
pub use auth::ROSAuth;
pub use client::ROSClient;

/// Why a RouterOS client could not be built or a RouterOS read failed.
///
/// No message contains the RouterOS password.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
  /// The endpoint, the transport policy or the CA file cannot be used; found in
  /// [`ROSClient::new`], before any request.
  #[error("Invalid RouterOS transport configuration: {0}")]
  TransportConfig(String),
  /// The request failed: connection, TLS, timeout or HTTP status.
  #[error("Failed to {method} {url}: {}", with_causes(source))]
  HTTPClientError {
    /// The underlying HTTP error.
    source: reqwest::Error,
    /// The requested URL, without credentials.
    url: String,
    /// The HTTP method.
    method: Method,
  },
  /// The HTTP client could not be built, for example from the CA certificates.
  #[error("HTTP client build error: {0}")]
  HTTPClientBuildError(String),
  /// RouterOS answered, but the body is not the expected JSON.
  #[error("Failed to decode RouterOS response for {method} {path}: {source}")]
  ROSApiError {
    /// The decoding error.
    source: reqwest::Error,
    /// The API path, for example `/rest/interface`.
    path: String,
    /// The HTTP method.
    method: Method,
  },
  /// Two interfaces have the same name, so declarations cannot name one of them.
  #[error("Duplicate interface name detected: {0}")]
  DuplicateInterfaceNameDetectedError(String),
  /// An interface comment holds a malformed `@ddns(...)` annotation.
  #[error("Invalid RouterOS annotation: {0}")]
  ParseError(crate::parser::ParseError),
}

/// The error and every cause under it, joined by `: `. reqwest's own text stops
/// at "error sending request", which hides why: a refused connection, a TLS
/// handshake failure or a timeout. No cause contains the password or a
/// redirected URL, because reqwest never puts request headers in its errors and
/// [`ROSClient`] strips request URLs with `without_url()`.
fn with_causes(error: &reqwest::Error) -> String {
  let mut text = error.to_string();
  let mut cause = std::error::Error::source(error);
  while let Some(next) = cause {
    let next_text = next.to_string();
    if !text.contains(&next_text) {
      text.push_str(": ");
      text.push_str(&next_text);
    }
    cause = next.source();
  }
  text
}
