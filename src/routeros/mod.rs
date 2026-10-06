use clap::Args;
use indexmap::IndexMap;
use reqwest::Method;
use thiserror::Error;

mod address;
mod auth;
mod client;
mod interface;

const ROS_API_INTERFACE_PATH: &str = "/rest/interface";
const ROS_API_ADDRESS_PATH: &str = "/rest/ip/address";

pub use auth::ROSAuth;
pub use client::ROSClient;

#[derive(Args)]
#[group(multiple = true)]
pub struct RouterOSCliConfig {
  #[arg(long, value_name = "PROTOCOL://ADDRESS:PORT", aliases = ["ros-endpoint"])]
  pub routeros_endpoint: Option<String>,
  #[arg(long, value_name = "STRING", aliases = ["routeros-username", "ros-user", "ros-username"])]
  pub routeros_user: Option<String>,
  #[arg(long, value_name = "STRING", aliases = ["routeros-pass", "ros-pass", "ros-password"])]
  pub routeros_password: Option<String>,
  #[arg(long, value_name = "BOOLEAN", aliases = ["no-annotations"])]
  pub ignore_annotations: Option<bool>,
}

impl From<&RouterOSCliConfig> for IndexMap<String, String> {
  fn from(value: &RouterOSCliConfig) -> Self {
    let mut map = IndexMap::new();
    if let Some(endpoint) = &value.routeros_endpoint {
      map.insert("routeros_endpoint".into(), endpoint.clone());
    }
    if let Some(username) = &value.routeros_user {
      map.insert("routeros_user".into(), username.clone());
    }
    if let Some(password) = &value.routeros_password {
      map.insert("routeros_password".into(), password.clone());
    }
    map
  }
}

#[derive(Debug, Error)]
pub enum Error {
  #[error("Failed to {method} {url}: {source}")]
  HTTPClientError {
    source: reqwest::Error,
    url: String,
    method: Method,
  },
  #[error("HTTP client build error: {0}")]
  HTTPClientBuildError(String),
  #[error("Failed to decode RouterOS response for {method} {path}: {source}")]
  ROSApiError {
    source: reqwest::Error,
    path: String,
    method: Method,
  },
  #[error("Duplicate interface name detected: {0}")]
  DuplicateInterfaceNameDetectedError(String),
  #[error("Invalid RouterOS annotation: {0}")]
  ParseError(crate::parser::ParseError),
}
