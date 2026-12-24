//! Input validation shared by the parser and the providers.
//!
//! [`domains`] validates and normalizes DNS names; [`validate_email`] checks the
//! account email of a provider credential.

use regex::Regex;
use std::sync::LazyLock;
use thiserror::Error;

static EMAIL_REGEX: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(
    r"^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$",
  )
  .expect("EMAIL_REGEX is a valid static regex")
});

/// Check that the entire `email` string is a valid account email address:
/// a non-empty local part, `@`, and a multi-label domain name with no trailing
/// text.
pub fn validate_email(email: &str) -> Result<(), ValidationError> {
  if EMAIL_REGEX.is_match(email) {
    Ok(())
  } else {
    Err(ValidationError::InvalidString(format!(
      "Invalid email: {email}"
    )))
  }
}

/// Why a value failed validation. The message repeats the value, so never
/// validate a secret with these functions.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ValidationError {
  /// A string, for example an email, does not have the required form.
  #[error("Validation error: {0}")]
  InvalidString(String),
  /// A DNS name is invalid: the name, then the reason.
  #[error("Validation error for domain `{0}`: {1}")]
  InvalidDomain(String, String),
}

/// DNS-name validation and normalization.
pub mod domains {
  use super::ValidationError;

  fn is_valid_label(label: &str) -> bool {
    !(label.is_empty() || label.starts_with('-') || label.ends_with('-'))
      && label.len() <= 63
      && label
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
  }

  /// Check a fully qualified name as written: at most 253 characters, labels of
  /// 1 to 63 letters, digits or inner hyphens, at least two labels, and an
  /// alphabetic top-level label of 2 to 63 letters. It does not trim or
  /// lowercase; see [`normalize_domain`].
  pub fn validate_domain(domain: &str) -> Result<(), ValidationError> {
    if domain.is_empty() {
      return Err(ValidationError::InvalidDomain(
        domain.to_string(),
        "Domain is empty".to_string(),
      ));
    }
    // RFC 1035 limits a full DNS name to 253 ASCII characters.
    if domain.len() > 253 {
      return Err(ValidationError::InvalidDomain(
        domain.to_string(),
        "Domain is too long".to_string(),
      ));
    }

    let mut label_count = 0usize;
    let mut tld = "";
    for label in domain.split('.') {
      if !is_valid_label(label) {
        return Err(ValidationError::InvalidDomain(
          domain.to_string(),
          "Invalid label in domain".to_string(),
        ));
      }
      label_count += 1;
      tld = label;
    }

    if label_count < 2 {
      return Err(ValidationError::InvalidDomain(
        domain.to_string(),
        "Domain must contain at least two labels".to_string(),
      ));
    }

    if tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_alphabetic()) {
      return Err(ValidationError::InvalidDomain(
        domain.to_string(),
        "Top-level label must be 2 to 63 ASCII letters".to_string(),
      ));
    }

    Ok(())
  }

  /// Returns the normalized comparison form of a DNS name: trimmed of
  /// surrounding whitespace, stripped of trailing dots, lowercased, and
  /// validated. For example, `"HOME.Example.com."` becomes `"home.example.com"`.
  pub fn normalize_domain(domain: &str) -> Result<String, ValidationError> {
    let domain = domain.trim();
    let domain = domain.trim_end_matches('.');
    let domain = domain.to_lowercase();

    validate_domain(&domain)?;
    Ok(domain)
  }
}

#[cfg(test)]
mod tests {
  use super::domains::{normalize_domain, validate_domain};
  use super::{ValidationError, validate_email};

  #[test]
  fn invalid_domain_display_includes_specific_failure_reason() {
    let empty = validate_domain("").unwrap_err();
    assert!(matches!(empty, ValidationError::InvalidDomain(_, _)));
    assert!(empty.to_string().contains("Domain is empty"), "{empty}");

    let too_long = validate_domain(&format!("{}.example.com", "a".repeat(250))).unwrap_err();
    assert!(
      too_long.to_string().contains("Domain is too long"),
      "{too_long}"
    );

    let bad_label = validate_domain("-bad.example.com").unwrap_err();
    assert!(
      bad_label.to_string().contains("Invalid label in domain"),
      "{bad_label}"
    );

    let single_label = validate_domain("localhost").unwrap_err();
    assert!(
      single_label
        .to_string()
        .contains("Domain must contain at least two labels"),
      "{single_label}"
    );

    let bad_tld = validate_domain("home.example.123").unwrap_err();
    assert!(
      bad_tld
        .to_string()
        .contains("Top-level label must be 2 to 63 ASCII letters"),
      "{bad_tld}"
    );
  }

  #[test]
  fn domain_validation_and_normalization_check_edge_cases() {
    assert_eq!(
      normalize_domain("  HOME.Example.com. ").unwrap(),
      "home.example.com"
    );
    assert!(validate_domain("a-1.b2.example.co").is_ok());
    assert!(validate_domain("example.a").is_err());
    assert!(validate_domain("example..com").is_err());
    assert!(validate_domain(".example.com").is_err());
    assert!(validate_domain("example.com.").is_err());
    assert!(validate_domain(&format!("{}.com", "a".repeat(64))).is_err());
    assert!(validate_domain(&format!("{}.com", "a".repeat(63))).is_ok());
  }

  #[test]
  fn validate_email_accepts_valid_addresses_and_rejects_trailing_garbage() {
    for valid in [
      "user@example.com",
      "User.Name+tag@sub.example.technology",
      "ops_1@a-b.co.uk",
    ] {
      assert!(validate_email(valid).is_ok(), "expected valid: {valid}");
    }

    for invalid in [
      "user@example.com trailing garbage",
      "user@example.com\n",
      " leading@example.com",
      "invalid-email",
      "user@localhost",
      "@example.com",
      "user@",
      "user@-example.com",
      "user@example..com",
    ] {
      assert!(
        validate_email(invalid).is_err(),
        "expected invalid: {invalid}"
      );
    }
  }
}
