//! Cloudflare client, construction and authentication errors.

use reqwest::StatusCode;
use thiserror::Error;

/// Result of a provider observation read; failure must not imply record absence.
pub type Result<T> = core::result::Result<T, DNSClientError>;

#[derive(Debug, Error)]
pub enum DNSProviderError {
  #[error("No supported DNS providers were found in the configuration")]
  NoSupportedProviders,
  #[error(
    "Different configurations for different DNS providers found in the configuration, only one at a time is supported"
  )]
  ConflictingProvidersConfig,
  #[error("No DNS provider was specified in the configuration")]
  NoProviderSpecified,
  #[error("Provider `{0}` is not supported")]
  NoSuchProvider(String),
  #[error("Missing config key `{key}` for provider `{provider}`")]
  MissingConfig { provider: String, key: String },
  #[error("Validation error: {0}")]
  ParseError(#[from] routeros_ddns::validators::ValidationError),
  #[error("Error building client for provider {provider}: {error}")]
  ClientBuildError {
    provider: String,
    #[source]
    error: DNSClientError,
  },
  #[error("Not enough data to configure a DNS provider: {0}")]
  NotEnoughData(String),
  #[error("Error while building authentication for DNS Provider `{provider}`: {error}")]
  AuthConfigError {
    provider: String,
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
  #[error("Zone `{0}` not found")]
  ZoneNotFound(String),
  #[error("Zone `{0}` already exists")]
  DuplicatedZone(String),
  #[error("Parse error: {0}")]
  ParseError(String),
  #[error("Deserialization error: {0}")]
  DeserializationError(serde_json::Error),
  #[error("HTTP error: {0}")]
  HTTPClientError(#[from] reqwest::Error),
  #[error("Unexpected response: {0}")]
  UnexpectedResponse(String),
  #[error("Encountered errors while performing `{method} {url}`: {}", .errors.join("\n"))]
  ErrorsInResponse {
    method: reqwest::Method,
    url: String,
    errors: Vec<String>,
  },
  #[error("Got bad status code ({status_code}) from `{method} {url}`")]
  BadStatusCode {
    method: reqwest::Method,
    url: String,
    status_code: StatusCode,
    /// Seconds from a `Retry-After` header, when the response had one.
    retry_after: Option<std::time::Duration>,
  },
}

/// Authentication Errors for the DNS Provider
#[derive(Debug, Error)]
pub enum AuthError {
  #[error("Missing authentication for DNS provider '{dns_provider}'")]
  MissingAuth { dns_provider: String },
  #[error("More than one authentication method per provider is not supported: {0}")]
  ConflictingAuthConfig(String),
  #[error(
    "Zone `{0}` was found multiple times while parsing auth configuration, this is not allowed."
  )]
  DuplicatedZone(String),
  #[error(
    "Invalid authentication data for method '{auth_type}' against '{dns_provider}': {message}"
  )]
  MissingAuthConfig {
    dns_provider: String,
    auth_type: String,
    message: String,
  },
  #[error("Invalid credentials for DNS server '{dns_provider}'")]
  InvalidCredentials {
    dns_provider: String,
    url: String,
    method: reqwest::Method,
  },
}
