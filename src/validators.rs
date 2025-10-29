use crate::validators;
use config::ConfigError;
use lazy_static::lazy_static;
use regex::Regex;
use std::fmt::{Debug, Display, Formatter};
use std::sync::LazyLock;
use thiserror::Error;

pub use domains::*;

static EMAIL_REGEX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^([a-z0-9_+]([a-z0-9_+.]*[a-z0-9_+])?)@([a-z0-9]+([\-\.]{1}[a-z0-9]+)*\.[a-z]{2,6})").unwrap());
static MAPPING_REGEX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r".+:[^<]+").unwrap());

pub fn validate_email(email: &str) -> Result<(), ValidationError> {
  if EMAIL_REGEX.is_match(email) {
    return Ok(());
  } else {
    return Err(ValidationError::InvalidString(format!(
      "Invalid email: {}",
      email
    )));
  }
}


pub fn validate_colon_mapping(colon_mapping: &str) -> Result<(), ValidationError> {
  if MAPPING_REGEX.is_match(colon_mapping) {
    Ok(())
  } else {
    Err(ValidationError::InvalidMapping(format!(
      "Mapping {} did not match regex `(.+):(.+)`.",
      colon_mapping
    )))
  }
}

#[derive(Debug, Error)]
pub enum ValidationError {
  #[error("Validation error: {0}")]
  InvalidMapping(String), // mapping
  #[error("Validation error: {0}")]
  InvalidString(String),  // email, domain
  #[error("Validation error: {0}")]
  MissingData(&'static str),
  #[error("Validation error: {0}")]
  InvalidDomain(String, String)
}


impl From<ValidationError> for ConfigError {
  fn from(value: validators::ValidationError) -> Self {
    ConfigError::Message(format!(
      "Unable to parse configuration: {}",
      value.to_string()
    ))
  }
}




mod domains {
  use std::sync::LazyLock;
  use regex::Regex;
  use super::ValidationError;

  static DOMAIN_REGEX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,6}$").unwrap());

  pub(super) fn best_zone_for_domain<'zd>(domain: &str, zones: &'zd [&'zd str]) -> Result<Option<&'zd str>, ValidationError> {
    let mut matching_zones: Vec<&str> = Vec::with_capacity(zones.len());
    for zone in zones {
      if is_domain_in_zone(domain, zone)? {
        matching_zones.push(zone);
      }
    }
    Ok(matching_zones
      .into_iter()
    .max_by_key(|z| z.len()))
  }

  pub(super) fn is_domain_in_zone(domain: &str, zone: &str) -> Result<bool, ValidationError> {
    let domain = normalize_domain(domain)?;
    let zone = normalize_domain(zone)?;
    if domain == zone {
      return Ok(true);
    }
    Ok(domain.ends_with(&format!(".{}", zone)))
  }

  fn is_valid_label(label: &str) -> bool {
    ! label.is_empty()
      && ! (label.starts_with('-') || label.ends_with('-'))
      && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
      && label.len() <= 63
  }

  pub(super) fn validate_domain(domain: &str) -> Result<(), ValidationError> {
    // No empty domains
    if domain.is_empty() {
      return Err(ValidationError::InvalidDomain(domain.to_string(), "Domain is empty".to_string()))
    }
    // No lengthy domain beyond threshold
    if domain.len() > 253 {
      return Err(ValidationError::InvalidDomain(domain.to_string(), "Domain is too long".to_string()))
    }
    // Label validation
    for sub in domain.split('.') {
      if ! is_valid_label(sub) {
        return Err(ValidationError::InvalidDomain(domain.to_string(), "Invalid label in domain".to_string()))
      }
    }

    if ! DOMAIN_REGEX.is_match(domain) {
      return Err(ValidationError::InvalidDomain(domain.to_string(), r"Domain does not match regex `^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,6}$`".to_string()))
    }

     Ok(())
  }

  pub(super) fn normalize_domain(domain: &str) -> Result<String, ValidationError> {
    // No leading/trailing whitespaces
    let domain = domain.trim();
    // No ending '.'
    let domain = domain.trim_end_matches('.');
    // Lowercase
    let domain = domain.to_lowercase();

    validate_domain(&domain)?;
    Ok(domain)
  }
}