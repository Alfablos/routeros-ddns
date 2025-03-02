use base64::Engine;
use clap::Args;
use indexmap::IndexMap;
use reqwest::Method;
use serde::Deserialize;
use std::fmt::{Debug, Display, Formatter, Write};
use std::str::FromStr;

mod address;
mod auth;
mod client;
mod interface;

const ROS_API_INTERFACE_PATH: &str = "/rest/interface";
const ROS_API_ADDRESS_PATH: &str = "/rest/ip/address";

use crate::parser::DomainParserError;
pub use auth::ROSAuth;
pub use client::ROSClient;

#[derive(Args)]
#[group(multiple = true)]
pub struct RouterOSCliConfig {
  #[arg(long, value_name = "ADDRESS:PORT", aliases = ["ros-endpoint"])]
  pub routeros_endpoint: Option<String>,
  #[arg(long, value_name = "STRING", aliases = ["routeros-user", "ros-user", "ros-username"])]
  pub routeros_username: Option<String>,
  #[arg(long, value_name = "STRING", aliases = ["routeros-pass", "ros-pass", "ros-password"])]
  pub routeros_password: Option<String>,
  #[arg(long, value_name = "BOOL", aliases = ["no-annotations"], default_value = "false")]
  pub ignore_annotations: bool,
}

impl From<&RouterOSCliConfig> for IndexMap<String, String> {
  fn from(value: &RouterOSCliConfig) -> Self {
    let mut map: IndexMap<String, String> = IndexMap::new();

    if let Some(endpoint) = value.routeros_endpoint.clone() {
      map.insert("routeros_endpoint".to_string(), endpoint);
    }
    if let Some(username) = value.routeros_username.clone() {
      map.insert("routeros_username".to_string(), username);
    }
    if let Some(password) = value.routeros_password.clone() {
      map.insert("routeros_password".to_string(), password);
    }

    map
  }
}

#[derive(Debug)]
pub enum Error {
  HTTPClientError {
    source: reqwest::Error,
    url: String,
    method: Method,
  },
  HTTPClientBuildError(String),
  DatabaseError(surrealdb::Error),
  DeserializationError(serde_json::Error),
  UnimplementedMethod(Method),
  UnimplementedProtocol(String),
  AuthenticationError(reqwest::Error),
  ROSApiError {
    source: reqwest::Error,
    path: String,
    method: Method,
  },
  ROSInterfaceError(interface::Error),
  DuplicateInterfaceNameDetectedError(String),
  DuplicateAddressPerInterface(String),
  InterfaceNotFoundError(String),
  AddressNotFoundForInterfaceError(String),
  InternalError(String),
  ParseError(DomainParserError),
}

impl Display for Error {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    match self {
      Error::HTTPClientError {
        url,
        method,
        source,
      } => write!(
        f,
        "Failed to {} {}: {}",
        method.as_str(),
        url,
        source.to_string()
      ),
      Error::ROSApiError {
        source,
        path,
        method,
      } => write!(
        f,
        "Failed to call RouterOS API: {} {} - {}",
        method.as_str(),
        path,
        source.to_string()
      ),
      Error::DeserializationError(err) => {
        writeln!(f, "Failed to deserialize ROS interface: {}", err)
      }
      Error::UnimplementedMethod(method) => {
        write!(f, "Unimplemented method for RouterOS client: {}", method)
      }
      Error::AuthenticationError(source) => write!(f, "Authentication error: {}", source),
      Error::UnimplementedProtocol(protocol) => write!(
        f,
        "Unimplemented protocol for RouterOS client: {}. Only HTTPS is supported",
        protocol
      ),
      Error::HTTPClientBuildError(source) => write!(f, "HTTP client build error: {}", source),
      Error::ROSInterfaceError(source) => write!(f, "RouterOS interface error: {}", source),
      Error::DuplicateInterfaceNameDetectedError(ifname) => {
        write!(f, "Duplicate interface name detected: {}", ifname)
      }
      Error::DuplicateAddressPerInterface(ifname) => write!(
        f,
        "More than one address registered for interface {}. Not supported",
        ifname
      ),
      Error::InterfaceNotFoundError(ifname) => {
        write!(f, "Interface {} was not found on the router", ifname)
      }
      Error::AddressNotFoundForInterfaceError(interface) => {
        write!(f, "An IP address was not found for interface {}", interface)
      }
      Error::InternalError(source) => write!(f, "Internal error: {}", source),
      Error::DatabaseError(e) => write!(f, "Database error: {e}"),
      Error::ParseError(e) => write!(f, "Parse error: {e}"),
    }
  }
}

impl std::error::Error for Error {}

impl From<surrealdb::Error> for Error {
  fn from(serr: surrealdb::Error) -> Self {
    Error::DatabaseError(serr)
  }
}
