//! Provider-neutral read boundary and explicit-setting capabilities.
//!
//! Readers return evidence, not mutations. The controller validates explicitly
//! supplied fields against provider capabilities before reading records; omission
//! leaves a provider field unmanaged, including on update proposals.
//! See [provider reads](../../../architecture.html#provider-reads) and
//! [declaration settings](../../../operator-guide.html#declarations).

pub(crate) mod providers;

use crate::ddns::Subdomain;
use async_trait::async_trait;
use config::{Config, ConfigError};
use reqwest::{StatusCode, Url};
use serde::Deserialize;
use std::fmt::Display;
use std::result;
use std::sync::Arc;
use thiserror::Error;

/// Result of a provider observation read; failure must not imply record absence.
pub type Result<T> = core::result::Result<T, DNSClientError>;

/// Borrowed view of a provider's returned record, before application conversion.
///
/// The adapter retains provider identity/type/optional fields rather than filling
/// defaults. The controller filters A records and matching normalized keys, converts
/// them into stored observations and sorts them; this view does not declare intent.
pub trait ToDNSRecord {
  fn id(&self) -> &str;
  fn name(&self) -> &str;
  fn content(&self) -> &str;
  fn tags(&self) -> &Vec<String>;
  fn ttl(&self) -> Option<u32>;
  fn proxied(&self) -> &Option<bool>;
  fn r#type(&self) -> &String;
  fn comment(&self) -> Option<&String>;
}

/// Constructs the configured read client without discovering zones or reading DNS.
///
/// Only Cloudflare is supported. Configuration/authentication/HTTP-client setup
/// failures stop startup; zone visibility and record-read failures occur during polling.
pub async fn provider_from_config(
  config: &Config,
) -> core::result::Result<Arc<dyn DNSClient>, DNSProviderError> {
  let dns_provider = config
    .get::<DNSProvider>("dns.provider")
    .map_err(|_| DNSProviderError::NoProviderSpecified)?;

  match dns_provider {
    DNSProvider::CloudFlare => Ok(Arc::new(
      providers::cloudflare::CloudFlareClient::from_config(config)?,
    )),
  }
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
pub fn provider_plain_http(config: &Config) -> result::Result<bool, ConfigError> {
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
  ParseError(#[from] crate::validators::ValidationError),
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

/// Read-only provider contract used by finite reconciliation.
///
/// Implementations must not expose mutations through observation reads. Successful
/// empty results mean absence only after the requested read fully succeeds.
#[async_trait]
pub trait DNSClient: Send + Sync {
  /// Reads only the requested DNS names. Provider/zone failures must remain errors,
  /// not successful empty observations, so polling can retain stale observations.
  async fn to_records(&self, subdomains: &[Subdomain]) -> Result<Vec<Box<dyn ToDNSRecord + Send>>>;

  /// Explicit provider fields accepted even when supplied as false or empty text.
  ///
  /// The default Cloudflare fields are ttl, proxied and comment. `NoDelete` belongs
  /// to application policy and is deliberately not a provider field.
  fn supported_fields(&self) -> &'static [&'static str] {
    &["ttl", "proxied", "comment"]
  }

  /// Stable provider label for validation diagnostics.
  fn provider_name(&self) -> &str {
    "cloudflare"
  }

  /// The provider's required TTL for an otherwise unspecified proposed create.
  /// This is explanatory create-only data, never a requested update field.
  /// The default is Cloudflare's automatic TTL; implementations can return no default.
  fn proposed_create_ttl(&self) -> Option<u32> {
    Some(providers::cloudflare::CLOUDFLARE_DEFAULT_TTL)
  }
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

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
#[serde(try_from = "String")]
pub enum DNSProvider {
  CloudFlare,
}

impl Display for DNSProvider {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(
      f,
      "{}",
      match &self {
        DNSProvider::CloudFlare => "cloudflare",
      }
    )
  }
}

impl TryFrom<String> for DNSProvider {
  type Error = DNSProviderError;

  fn try_from(value: String) -> result::Result<Self, Self::Error> {
    match value.to_ascii_lowercase().as_str() {
      "cloudflare" => Ok(Self::CloudFlare),
      s => Err(DNSProviderError::NoSuchProvider(s.to_string())),
    }
  }
}
