//! A client to update DNS records without relying on routes

use std::fmt::{Debug, Display, Formatter};
use std::str::FromStr;


pub mod routeros;
mod ddns;
mod cloudflare;
pub mod validators;
pub mod configuration;
mod http;
pub mod utils;

pub use http::{HTTPClient, HTTPClientError, HClient};
pub use configuration::cli::CLIConfig;
pub use cloudflare::{
    CloudflareCliCconfig,
    auth::{
        CloudflareAuth,
        CloudflareAuthType
    },
    CloudFlareClient
};


pub const DDNS_ANNOTATION_TAG_STR: &str = "ddns:";
pub const CLOUDFLARE_AUTH_GLOBAL_API_KEY: &str = "global_api_key";
pub const CLOUDFLARE_AUTH_API_TOKEN: &str = "api_token";


pub trait SurrealId {
    const TABLE_NAME: &'static str;
}