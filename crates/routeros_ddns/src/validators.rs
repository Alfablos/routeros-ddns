//! Input validation shared by the parser and the providers.
//!
//! [`domains`] validates and normalizes DNS names; [`validate_email`] checks the
//! account email of a provider credential.

use regex::Regex;
use std::sync::LazyLock;
use thiserror::Error;

static EMAIL_REGEX: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(r"^([a-z0-9_+]([a-z0-9_+.]*[a-z0-9_+])?)@([a-z0-9]+([\-\.]{1}[a-z0-9]+)*\.[a-z]{2,6})")
    .unwrap()
});

/// Check that `email` begins with a lowercase account email: a local part, `@`,
/// and a domain with a 2 to 6 letter top-level label. Only the start is
/// anchored, so text after a valid address is not checked.
pub fn validate_email(email: &str) -> Result<(), ValidationError> {
  if EMAIL_REGEX.is_match(email) {
    Ok(())
  } else {
    Err(ValidationError::InvalidString(format!(
      "Invalid email: {}",
      email
    )))
  }
}

/// Why a value failed validation. The message repeats the value, so never
/// validate a secret with these functions.
#[derive(Debug, Error)]
pub enum ValidationError {
  /// A string, for example an email, does not have the required form.
  #[error("Validation error: {0}")]
  InvalidString(String),
  /// A DNS name is invalid: the name, then the reason.
  #[error("Validation error: {0}")]
  InvalidDomain(String, String),
}

/// DNS-name validation and normalization.
pub mod domains {
  use super::ValidationError;
  use regex::Regex;
  use std::sync::LazyLock;

  static DOMAIN_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$").unwrap()
  });

  fn is_valid_label(label: &str) -> bool {
    !(label.is_empty() || label.starts_with('-') || label.ends_with('-'))
      && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
      && label.len() <= 63
  }

  /// Check a fully qualified name as written: at most 253 characters, labels of
  /// 1 to 63 letters, digits or inner hyphens, at least two labels, and an
  /// alphabetic top-level label. It does not trim or lowercase; see
  /// [`normalize_domain`].
  pub fn validate_domain(domain: &str) -> Result<(), ValidationError> {
    // No empty domains
    if domain.is_empty() {
      return Err(ValidationError::InvalidDomain(
        domain.to_string(),
        "Domain is empty".to_string(),
      ));
    }
    // No lengthy domain beyond threshold
    if domain.len() > 253 {
      return Err(ValidationError::InvalidDomain(
        domain.to_string(),
        "Domain is too long".to_string(),
      ));
    }
    // Label validation
    for sub in domain.split('.') {
      if !is_valid_label(sub) {
        return Err(ValidationError::InvalidDomain(
          domain.to_string(),
          "Invalid label in domain".to_string(),
        ));
      }
    }

    if !DOMAIN_REGEX.is_match(domain) {
      return Err(ValidationError::InvalidDomain(
        domain.to_string(),
        "Invalid fully qualified domain name".to_string(),
      ));
    }

    Ok(())
  }

  /// The comparison form of a DNS name: trimmed, without trailing dots, and
  /// lowercased, then validated. `HOME.Example.com.` becomes `home.example.com`.
  pub fn normalize_domain(domain: &str) -> Result<String, ValidationError> {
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
