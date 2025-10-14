use std::fmt::Display;
use std::result;
use std::sync::Arc;
use anyhow::Context;
use async_trait::async_trait;
use thiserror::Error;
use reqwest::StatusCode;
use serde::Deserialize;
use config::Config;
use indexmap::IndexMap;
use crate::{CloudFlareClient, CloudflareAuth};
use crate::ddns::model::{IPAddress, Subdomain};
use crate::ddns::ToDNSRecord;

pub type Result<T> = core::result::Result<T, DNSClientError>;

pub struct ProviderConfig {
  server: String,
  auth: ProviderAuth
}

struct ProviderAuth {
  r#type: ProviderAuthKind
}

pub enum ProviderAuthKind {
  /// One token per zones
  Zones {
    zones: IndexMap<String, String>
  },
  GlobalApiKey(String)
}


pub async fn provider_from_config(config: &Config) -> core::result::Result<Arc<dyn DNSClient>, DNSProviderError> {
  let dns_provider: &DNSProvider = &config.get::<DNSProvider>("dns.provider")
    .map_err(|_| DNSProviderError::NoProviderSpecified)?;

  match dns_provider {
    DNSProvider::CloudFlare => {
      let auth = CloudflareAuth::try_from(config)?;
      let client = CloudFlareClient::new(auth).fetch_zones().await
        .map_err(|e| DNSProviderError::ClientBuildError {
          provider: "cloudflare".into(),
          error: e
        })?;
      Ok(Arc::new(client))
    }
  }
}

#[derive(Debug, Error)]
pub enum DNSProviderError {
  #[error("No supported DNS providers were found in the configuration")]
  NoSupportedProviders,
  #[error("Different configurations for different DNS providers found in the configuration, only one at a time is supported")]
  ConflictingProvidersConfig,
  #[error("No DNS provider was specified in the configuration")]
  NoProviderSpecified,
  #[error("Provider `{0}` is not supported")]
  NoSuchProvider(String),
  #[error("Missing config key `{key}` for provider `{provider}`")]
  MissingConfig {
    provider: String,
    key: String
  },
  #[error("Error building client for provider {provider}: {error}")]
  ClientBuildError {
    provider: String,
    #[source]
    error: DNSClientError
  }
}

#[async_trait]
pub trait DNSClient: Send + Sync {
  // fn ensure(&self, record: &DNSRecord) -> Result<(), DNSClientError>;
  // fn ensure_list(&self, list: &[DNSRecord]) -> Result<(), DNSClientError>;
  async fn to_records(
    &self,
    subdomains: &[Subdomain],
  ) -> Result<Vec<Box<dyn ToDNSRecord + Send>>>;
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
  ErrorsInResponse{
    method: reqwest::Method,
    url: String,
    errors: Vec<String>
  },
  #[error("Got bad status code ({status_code}) from `{method} {url}`")]
  BadStatusCode {
    method: reqwest::Method,
    url: String,
    status_code: StatusCode,
  },
}

/// Authentication Errors for the DNS Server
#[derive(Debug, Error)]
pub enum AuthError {
  #[error("Missing authentication type for DNS Server '{dns_provider}'")]
  DNSMissingAuthType { dns_provider: String },
  #[error("Missing authentication data for method '{auth_type}' against '{dns_provider}'")]
  DNSMissingAuthConfig { dns_provider: String, auth_type: String },
  #[error("Invalid credentials for DNS server '{dns_provider}'")]
  DNSInvalidCredentials { dns_provider: String, url: String, method: reqwest::Method }
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
#[serde(try_from = "String")]
pub enum DNSProvider {
  CloudFlare,
}

impl Display for DNSProvider {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(f, "{}", match &self {
      DNSProvider::CloudFlare => "cloudflare".to_string(),
    })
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
