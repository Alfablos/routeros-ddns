use reqwest::StatusCode;
use thiserror::Error;
use crate::{parser, validators};


/// Config-related errors
#[derive(Debug, Error)]
pub enum ConfigError {
  #[error("Failed to read config key '{key}': {source}")]
  KeyError {
    key: String,
    #[source]
    source: validators::Error,
  },
  #[error("Failed to parse \"{offending}\": {source}")]
  ParseError {
    offending: String,
    #[source]
    source: parser::ParseError,
  }
}

/// Authentication Errors for
/// * DNS Server
/// * RouterOS
#[derive(Debug, Error)]
pub enum AuthError {
  #[error("Missing authentication type for DNS Server '{dns_server}'")]
  DNSMissingAuthType { dns_server: String },
  #[error("Missing authentication data for method '{auth_type}' against DNS Server '{dns_server}'")]
  DNSMissingAuthConfig { dns_server: String, auth_type: String },
  #[error("Invalid credentials for DNS server '{dns_server}'")]
  DNSInvalidCredentials { dns_server: String, url: String, method: reqwest::Method }
}

#[derive(Debug, Error)]
pub enum DatabaseError {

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


#[derive(Debug, Error)]
pub enum AppError {
  #[error("Configuration error: {source}")]
  ConfigError {
    #[source]
    #[from]
    source: ConfigError
  },
  #[error("Authentication error: {source}")]
  AuthError {
    #[source]
    #[from]
    source: AuthError
  },
  #[error("HTTP error: {source}")]
  HTTPClientError {
    #[source]
    #[from]
    source: reqwest::Error
  },
  #[error("Database error: {source}")]
  DatabaseError {
    #[source]
    #[from]
    source: DatabaseError
  },
  #[error("DNS client error: {source}")]
  DNSClientError {
    #[source]
    #[from]
    source: DNSClientError
  }
}

