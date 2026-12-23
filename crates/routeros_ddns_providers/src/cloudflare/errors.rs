//! Cloudflare client, construction and authentication errors.

use reqwest::StatusCode;
use thiserror::Error;

/// Result of a Cloudflare API call; errors must never be treated as an absent record.
pub type Result<T> = core::result::Result<T, DNSClientError>;

/// Why a DNS provider could not be selected or built at startup.
///
/// Every variant stops startup; none happens during polling.
#[derive(Debug, Error)]
pub enum DNSProviderError {
  /// The configuration names no provider.
  #[error("No DNS provider was specified in the configuration")]
  NoProviderSpecified,
  /// The configuration names a provider this build does not have.
  #[error("Provider `{0}` is not supported")]
  NoSuchProvider(String),
  /// A value failed validation, for example the account email of a global key.
  #[error("Validation error: {0}")]
  ParseError(#[from] routeros_ddns::validators::ValidationError),
  /// The HTTP client could not be built: endpoint, transport policy or CA file.
  #[error("Error building client for provider {provider}: {error}")]
  ClientBuildError {
    /// The provider name.
    provider: String,
    /// The underlying error.
    #[source]
    error: DNSClientError,
  },
  /// A required value is missing, for example `ROSDDNS_DNS_PROVIDER_CREDENTIALS`.
  #[error("Not enough data to configure a DNS provider: {0}")]
  NotEnoughData(String),
  /// The credentials value cannot be parsed; the message contains no secret.
  #[error("Error while building authentication for DNS Provider `{provider}`: {error}")]
  AuthConfigError {
    /// The provider name.
    provider: String,
    /// What is wrong with the credentials value.
    #[source]
    error: AuthError,
  },
}

/// Low-level Cloudflare client error from API requests, response decoding, or
/// local configuration validation.
///
/// Read failures are never converted to empty record sets: the controller marks
/// affected records as unreadable so temporary outages cannot trigger deletions.
/// Diagnostic messages strip URLs and secrets before reaching logs or callers.
#[derive(Debug, Error)]
pub enum DNSClientError {
  /// No accessible zone contains the name.
  #[error("Zone `{0}` not found")]
  ZoneNotFound(String),
  /// A value from the configuration or a response cannot be used, for example
  /// an invalid endpoint or record identifier.
  #[error("Parse error: {0}")]
  ParseError(String),
  /// The request failed before a response: connection, TLS or timeout.
  #[error("HTTP error: {}", with_causes(.0))]
  HTTPClientError(#[from] reqwest::Error),
  /// The response is not the JSON shape Cloudflare documents.
  #[error("Unexpected response: {0}")]
  UnexpectedResponse(String),
  /// Cloudflare answered with `success: false` and these error messages.
  #[error("Encountered errors while performing `{method} {url}`: {}", .errors.join("\n"))]
  ErrorsInResponse {
    /// The HTTP method.
    method: reqwest::Method,
    /// The requested URL, without credentials.
    url: String,
    /// Cloudflare's error messages.
    errors: Vec<String>,
  },
  /// Cloudflare answered with a non-success HTTP status, followed by the
  /// `code message` pairs Cloudflare sent, for example
  /// `` Cloudflare refused `POST <url>` (400 Bad Request): 1004 <message> ``.
  ///
  /// The pairs are Cloudflare's own text from the `errors` array of the
  /// response, shown as received: at most 5, each message cut at 300
  /// characters. Nothing else from the body is kept. Credentials travel only in
  /// request headers, which are never quoted, so the messages cannot contain
  /// them.
  #[error("Cloudflare refused `{method} {url}` ({status_code}){}", messages_text(.messages))]
  BadStatusCode {
    /// The HTTP method.
    method: reqwest::Method,
    /// The requested URL, without credentials.
    url: String,
    /// The HTTP status.
    status_code: StatusCode,
    /// Seconds from a `Retry-After` header, when the response had one.
    retry_after: Option<std::time::Duration>,
    /// Cloudflare's `errors[].code` and `errors[].message`, when the body is
    /// its JSON envelope; empty otherwise.
    messages: Vec<(u64, String)>,
  },
}

/// What is wrong with a Cloudflare credentials value. No message contains a secret.
#[derive(Debug, Error)]
pub enum AuthError {
  /// The value mixes global-key and token entries, or has two global keys.
  #[error("More than one authentication method per provider is not supported: {0}")]
  ConflictingAuthConfig(String),
  /// Two token entries name the same normalized zone.
  #[error(
    "Zone `{0}` was found multiple times while parsing auth configuration, this is not allowed."
  )]
  DuplicatedZone(String),
  /// An entry is malformed: wrong method, missing part or invalid value.
  #[error(
    "Invalid authentication data for method '{auth_type}' against '{dns_provider}': {message}"
  )]
  MissingAuthConfig {
    /// The provider name.
    dns_provider: String,
    /// The method of the entry, for example `token`.
    auth_type: String,
    /// What is wrong, without the secret.
    message: String,
  },
}

/// `: code message; code message` for the messages of a refused request, or
/// nothing when Cloudflare sent none.
fn messages_text(messages: &[(u64, String)]) -> String {
  if messages.is_empty() {
    return String::new();
  }
  let pairs: Vec<String> = messages
    .iter()
    .map(|(code, message)| format!("{code} {message}"))
    .collect();
  format!(": {}", pairs.join("; "))
}

/// The error and every cause under it, joined by `: `. reqwest's own text stops
/// at "error sending request", which hides why: a refused connection, a TLS
/// handshake failure or a timeout. The causes carry no credentials, because
/// reqwest never puts request headers in its errors. The core library's RouterOS
/// client keeps its own copy, so that no public helper ties the two crates.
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

impl crate::http::RequestFailure for DNSClientError {
  fn status_code(&self) -> Option<u16> {
    match self {
      Self::BadStatusCode { status_code, .. } => Some(status_code.as_u16()),
      _ => None,
    }
  }

  fn retry_after(&self) -> Option<std::time::Duration> {
    match self {
      Self::BadStatusCode { retry_after, .. } => *retry_after,
      _ => None,
    }
  }

  fn is_transport(&self) -> bool {
    matches!(self, Self::HTTPClientError(_))
  }
}
