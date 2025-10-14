use std::fmt::Display;
use async_trait::async_trait;
use thiserror::Error;
use reqwest::StatusCode;
use crate::ddns::model::{IPAddress, Subdomain};
use crate::ddns::ToDNSRecord;

pub type Result<T> = core::result::Result<T, DNSClientError>;


#[async_trait]
pub trait DNSClient {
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