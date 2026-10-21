//! Cloudflare client, construction and authentication errors.

use config::{Config, ConfigError};
use reqwest::StatusCode;
use reqwest::Url;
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

/// Check the plain-HTTP permission for the provider API and report whether it is used.
///
/// An `http://` value of `dns.endpoint` requires `provider_transport.allow_http`
/// (`--allow-provider-http` / `ALLOW_PROVIDER_HTTP`). Without it this returns an
/// error before client construction or any provider request. The error names the
/// scheme and the option, never the endpoint value or credentials. An omitted
/// endpoint selects the provider's HTTPS default. A malformed endpoint returns
/// `false` here; client construction rejects it with its own message. The
/// permission with an HTTPS endpoint is accepted and has no effect; a later
/// provider transport policy will reject that combination.
/// The executable warns once at startup when this returns `true`.
pub fn provider_plain_http(config: &Config) -> std::result::Result<bool, ConfigError> {
  let invalid = || {
    ConfigError::Message(
      "--allow-provider-http / ALLOW_PROVIDER_HTTP must be a bool (true or false)".into(),
    )
  };
  let allowed = match config.get::<config::Value>("provider_transport.allow_http") {
    Ok(value) => match value.kind {
      config::ValueKind::Boolean(value) => value,
      config::ValueKind::String(value) => value.parse().map_err(|_| invalid())?,
      _ => return Err(invalid()),
    },
    Err(ConfigError::NotFound(_)) => false,
    Err(_) => return Err(invalid()),
  };
  let plain_http = config
    .get_string("dns.endpoint")
    .ok()
    .and_then(|endpoint| Url::parse(&endpoint).ok())
    .is_some_and(|endpoint| endpoint.scheme() == "http");
  if plain_http && !allowed {
    return Err(ConfigError::Message(
      "The DNS provider endpoint uses http://, which sends provider credentials without TLS encryption; plain HTTP requires --allow-provider-http / ALLOW_PROVIDER_HTTP".into(),
    ));
  }
  Ok(plain_http)
}
