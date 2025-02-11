use lazy_static::lazy_static;
use regex::Regex;
use std::fmt::{Debug, Display, Formatter};
use config::ConfigError;
use crate::validators;

lazy_static! {
    static ref EMAIL_REGEX: Regex = Regex::new(r"^([a-z0-9_+]([a-z0-9_+.]*[a-z0-9_+])?)@([a-z0-9]+([\-\.]{1}[a-z0-9]+)*\.[a-z]{2,6})").unwrap();
    static ref DOMAIN_REGEX: Regex = Regex::new(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,6}$").unwrap();

    // Matches the las ':'. ':' in an interface name is legal in RouterOS
    pub static ref MAPPING_REGEX: Regex = Regex::new(r"(.+):(.+)").unwrap();
}

pub fn validate_email(email: &str) -> Result<(), Error> {
    if EMAIL_REGEX.is_match(email) {
        return Ok(());
    } else {
        return Err(Error::StringValidationError(format!(
            "Invalid email: {}",
            email
        )));
    }
}

pub fn is_valid_domain(domain: &str) -> Result<(), Error> {
    if DOMAIN_REGEX.is_match(domain) {
        Ok(())
    } else {
        Err(Error::StringValidationError(format!(
            "Invalid domain: {}",
            domain
        )))
    }
}

pub fn validate_colon_mapping(colon_mapping: &str) -> Result<(), Error> {
    if MAPPING_REGEX.is_match(colon_mapping) {
        Ok(())
    } else {
        Err(Error::MappingValidationError(format!(
            "Mapping {} did not match regex `(.+):(.+)`.",
            colon_mapping
        )))
    }
}

#[derive(Debug)]
pub enum Error {
    MappingValidationError(String), // mapping
    StringValidationError(String),  // email, domain
    MissingDataError(&'static str),
}

impl Display for Error {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::MappingValidationError(s) => write!(f, "Validation error: {}", s),
            Error::StringValidationError(s) => write!(f, "Validation error: {}", s),
            Error::MissingDataError(s) => write!(f, "Validation error: {}", s),
        }
    }
}

impl std::error::Error for Error {}

impl From<Error> for ConfigError {
    fn from(value: validators::Error) -> Self {
        ConfigError::Message(format!(
            "Unable to parse configuration: {}",
            value.to_string()
        ))
    }
}
