//! A client to update DNS records without relying on routes

use std::fmt::{write, Debug, Display, Formatter};
use std::str::FromStr;

mod cloudflare;
pub mod configuration;
pub mod db;
pub mod ddns;
mod http;
mod parser;
pub mod routeros;
mod utils;
pub mod validators;

pub use utils::StringMapping;

pub use cloudflare::{
  auth::{CloudflareAuth, CloudflareAuthType},
  CFRecord, CloudFlareClient, CloudflareCliCconfig,
};
pub use configuration::cli::CLIConfig;
pub use http::{HClient, HTTPClient, HTTPClientError};

pub const DDNS_ANNOTATION_TAG_STR: &str = "ddns:";
pub const CLOUDFLARE_AUTH_GLOBAL_API_KEY: &str = "global_api_key";
pub const CLOUDFLARE_AUTH_API_TOKEN: &str = "api_token";


#[derive(Debug)]
pub enum Error {
  DNSError(String),
  HTTPError(http::HTTPClientError)
}

impl Display for Error {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    match &self {
      Error::DNSError(s) => write!(f, "{s}"),
      Error::HTTPError(h) => write!(f, "{h}")
    }
  }
}

impl std::error::Error for Error {}

impl From<HTTPClientError> for Error {
  fn from(value: HTTPClientError) -> Self {
    Self::HTTPError(value)
  }
}

impl From<cloudflare::auth::Error> for Error {
  fn from(value: cloudflare::auth::Error) -> Self {
    Self::DNSError(value.to_string())
  }
}