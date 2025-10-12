//! A client to update DNS records without relying on routes

use std::fmt::{write, Debug, Display, Formatter};
use std::str::FromStr;

mod error;
pub (crate) use error::{AppError, ConfigError, AuthError, HTTPError, DatabaseError};
mod cloudflare;
pub mod configuration;
pub mod db;
pub mod ddns;
mod http;
mod parser;
pub mod routeros;
mod utils;
pub mod validators;
pub mod dns_client;
pub use dns_client::DNSClient;
pub use crate::error::DNSClientError;

pub use utils::StringMapping;

pub use cloudflare::{
  api,
  auth::{CloudflareAuth, CloudflareAuthType},
  CloudFlareClient, CloudflareCliCconfig,
};
pub use configuration::cli::CLIConfig;
pub use http::{HTTPClient, HTTPClientError};

pub use ddns::model::DNSRecord;

pub const DDNS_ANNOTATION_TAG_STR: &str = "ddns:";
pub const CLOUDFLARE_AUTH_GLOBAL_API_KEY: &str = "global_api_key";
pub const CLOUDFLARE_AUTH_API_TOKEN: &str = "api_token";

#[derive(Debug)]
pub enum Error {
  DNSError(DNSClientError),
  HTTPError(http::HTTPClientError),
}

impl Display for Error {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    match &self {
      Error::DNSError(s) => write!(f, "{s}"),
      Error::HTTPError(h) => write!(f, "{h}"),
    }
  }
}

impl std::error::Error for Error {}
