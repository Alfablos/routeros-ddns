//! Cloudflare client, construction and authentication errors.

use reqwest::StatusCode;
use thiserror::Error;

/// Result of a provider observation read; failure must not imply record absence.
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
  /// A required value is missing, for example `DNS_PROVIDER_CREDENTIALS`.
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

/// Provider-read failure propagated into stale/unknown observations by the controller.
///
/// Errors are not converted to empty record sets. Concrete clients own response
/// validation and credential-safe diagnostic construction.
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
  #[error("HTTP error: {0}")]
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
  /// Cloudflare answered with a non-success HTTP status.
  #[error("Got bad status code ({status_code}) from `{method} {url}`")]
  BadStatusCode {
    /// The HTTP method.
    method: reqwest::Method,
    /// The requested URL, without credentials.
    url: String,
    /// The HTTP status.
    status_code: StatusCode,
    /// Seconds from a `Retry-After` header, when the response had one.
    retry_after: Option<std::time::Duration>,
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
