//! A client to update DNS records without relying on routes

use std::fmt::{Debug, Display, Formatter};
use std::str::FromStr;
use config::ConfigError;
use serde::Deserialize;


pub mod routeros;
mod ddns;
pub mod cloudflare;
mod validators;
pub mod configuration;

pub mod utils;
pub mod errors;
pub use cloudflare::CloudflareAuthCconfig;


pub const DDNS_ANNOTATION_TAG_STR: &str = "ddns:";
const CLOUDFLARE_AUTH_GLOBAL_API_KEY: &str = "global_api_key";
const CLOUDFLARE_AUTH_API_TOKEN: &str = "api_token";


pub fn de_bool_from_str<'de, D>(deserializer: D) -> Result<bool, D::Error>
where D: serde::Deserializer<'de>
{
    let s = String::deserialize(deserializer)?;
    bool::from_str(&s).map_err(serde::de::Error::custom)
}


impl From<errors::ParseError> for ConfigError {
    fn from(value: errors::ParseError) -> Self {
        ConfigError::Message(format!("Unable to parse configuration: {}", value.0))
    }
}