use reqwest::Method;
use thiserror::Error;

mod address;
mod auth;
mod client;
mod interface;
mod transport;

const ROS_API_INTERFACE_PATH: &str = "/rest/interface";
const ROS_API_ADDRESS_PATH: &str = "/rest/ip/address";

pub use auth::ROSAuth;
pub use client::ROSClient;
pub use transport::ROSTransport;

#[derive(Debug, Error)]
pub enum Error {
  #[error("Invalid RouterOS transport configuration: {0}")]
  TransportConfig(String),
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
