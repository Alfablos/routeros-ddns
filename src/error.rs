use crate::dns::{AuthError, DNSClientError};
use crate::{parser, validators};
use thiserror::Error;

/// Config-related errors
#[derive(Debug, Error)]
pub enum ConfigError {
  #[error("Failed to read config key '{key}': {source}")]
  KeyError {
    key: String,
    #[source]
    source: validators::ValidationError,
  },
  #[error("Failed to parse \"{offending}\": {source}")]
  ParseError {
    offending: String,
    #[source]
    source: parser::ParseError,
  },
}

#[derive(Debug, Error)]
pub enum DatabaseError {}

#[derive(Debug, Error)]
pub enum AppError {
  #[error("Configuration error: {source}")]
  ConfigError {
    #[source]
    #[from]
    source: ConfigError,
  },
  #[error("Authentication error: {source}")]
  AuthError {
    #[source]
    #[from]
    source: AuthError,
  },
  #[error("HTTP error: {source}")]
  HTTPClientError {
    #[source]
    #[from]
    source: reqwest::Error,
  },
  #[error("Database error: {source}")]
  DatabaseError {
    #[source]
    #[from]
    source: DatabaseError,
  },
  #[error("DNS client error: {source}")]
  DNSClientError {
    #[source]
    #[from]
    source: DNSClientError,
  },
  #[error("DNS provider error: {source}")]
  DNSProviderError {
    #[source]
    #[from]
    source: crate::dns::DNSProviderError,
  },
  #[error("DNS controller error: {source}")]
  DNSControllerError {
    #[source]
    #[from]
    source: crate::ddns::DDNSControllerError,
  }
}
