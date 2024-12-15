
use lazy_static::lazy_static;
use regex::Regex;

lazy_static! {
    static ref EMAIL_REGEX: Regex = Regex::new(r"^([a-z0-9_+]([a-z0-9_+.]*[a-z0-9_+])?)@([a-z0-9]+([\-\.]{1}[a-z0-9]+)*\.[a-z]{2,6})").unwrap();
    static ref DOMAIN_REGEX: Regex = Regex::new(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,6}$").unwrap();
    
    // Matches the las ':'. ':' in an interface name is legal in RouterOS
    pub static ref MAPPING_REGEX: Regex = Regex::new(r"(.+):(.+)").unwrap();
}

pub fn validate_email(email: &str) -> Result<(), String> {
    if EMAIL_REGEX.is_match(email) {
        return Ok(());
    } else {
        return Err(format!("Invalid email: {}", email));
    }
}

pub fn is_valid_domain(domain: &str) -> Result<(), String> {
    if DOMAIN_REGEX.is_match(domain) {
        return Ok(());
    } else {
        return Err(format!("Invalid domain: {}", domain));
    }
}

pub fn validate_colon_mapping(colon_mapping: &str) -> Result<(), String> {
    if MAPPING_REGEX.is_match(colon_mapping) {
        Ok(())
    } else {
        Err(format!("Mapping {} did not match regex `(.+):(.+)`.", colon_mapping))
    }
}
