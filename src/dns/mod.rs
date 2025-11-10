pub(crate) mod providers;

use crate::ddns::model::{DNSRecord, IPAddress, Subdomain};
use anyhow::Context;
use async_trait::async_trait;
use config::Config;
use indexmap::IndexMap;
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use std::fmt::Display;
use std::result;
use std::sync::Arc;
use thiserror::Error;

pub type Result<T> = core::result::Result<T, DNSClientError>;

pub trait ToDNSRecord {
  // const TABLE_NAME: &'static str = "records";
  fn id(&self) -> &str;
  fn name(&self) -> &str;
  fn content(&self) -> &str;
  fn tags(&self) -> &Vec<String>;
  fn ttl(&self) -> Option<u32>;
  fn proxied(&self) -> &Option<bool>;
  fn r#type(&self) -> &String;
  fn comment(&self) -> Option<&String>;
  fn table(&self) -> &'static str;
}

pub async fn provider_from_config(
  config: &Config,
) -> core::result::Result<Arc<dyn DNSClient>, DNSProviderError> {
  let dns_provider: &DNSProvider = &config
    .get::<DNSProvider>("dns.provider")
    .map_err(|_| DNSProviderError::NoProviderSpecified)?;

  match dns_provider {
    DNSProvider::CloudFlare => {
      todo!()
    }
  }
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

#[async_trait]
pub trait DNSClient: Send + Sync {
  // fn ensure(&self, record: &DNSRecord) -> Result<(), DNSClientError>;
  // fn ensure_list(&self, list: &[DNSRecord]) -> Result<(), DNSClientError>;
  /// Fetches a list of subdomains from the DNS provider and returns something intellegible
  /// by the DNS Controller.
  /// **warning**: while implementing this method make sure you DO NOT perform a GET on a whole zone,
  /// as this application is designed to only handle domains and zones involved. Data that's not needed
  /// for this purpose MUST NOT be fetched from the provider. E.g.: if the zones is `domain.com` and the domain is `my.domain.com`, DO NOT fetch all
  /// the records for `domain.com`, jusr `my.domain.com`!
  async fn to_records(&self, subdomains: &[Subdomain]) -> Result<Vec<Box<dyn ToDNSRecord + Send>>>;
  async fn create(
    &self,
    subdomains: &[(Subdomain, IPAddress)],
  ) -> Result<Vec<Box<dyn ToDNSRecord + Send>>>;
}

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
  #[error("Missing authentication data for method '{auth_type}' against '{dns_provider}'")]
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
        DNSProvider::CloudFlare => "cloudflare".to_string(),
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
