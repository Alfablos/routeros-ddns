use thiserror::Error;
use crate::validators;

pub type Result<T> = std::result::Result<T, AppError>;

/// Config-related errors
#[derive(Debug, Error)]
pub enum ConfigError {
  #[error("Failed to read config key '{key}': {source}")]
  KeyError {
    key: String,
    #[source]
    source: validators::Error,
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
}

#[derive(Debug, Error)]
pub enum HTTPError {

}

#[derive(Debug, Error)]
pub enum DatabaseError {

}

#[derive(Debug, Error)]
pub enum AppError {
  #[error("Configuration error: {source}")]
  ConfigError {
    #[source]
    #[from]
    source: ConfigError
  }
}

