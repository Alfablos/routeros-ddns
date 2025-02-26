//! A client to update DNS records without relying on routes

use std::fmt::{Debug, Display};
use std::str::FromStr;

mod cloudflare;
pub mod configuration;
mod http;
pub mod routeros;
pub mod validators;
mod utils;
mod ddns;
mod parser;
pub mod db;

pub use utils::StringMapping;

pub use cloudflare::{
  auth::{CloudflareAuth, CloudflareAuthType},
  CloudFlareClient, CloudflareCliCconfig,
};
pub use configuration::cli::CLIConfig;
pub use http::{HClient, HTTPClient, HTTPClientError};

pub const DDNS_ANNOTATION_TAG_STR: &str = "ddns:";
pub const CLOUDFLARE_AUTH_GLOBAL_API_KEY: &str = "global_api_key";
pub const CLOUDFLARE_AUTH_API_TOKEN: &str = "api_token";
pub const DB_INTERFACES_TABLE: &str = "interfaces";

pub trait SurrealId {
  const TABLE_NAME: &'static str;
}
