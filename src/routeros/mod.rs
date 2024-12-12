use std::collections::HashMap;
use std::fmt::{Debug, Display, Formatter, Write};
use std::marker::PhantomData;
use std::str::FromStr;
use base64::Engine;
use reqwest::{Client as HttpClient, Method, Response};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use log::debug;
use serde::{Deserialize, Serialize};




use crate::DDNS_ANNOTATION_TAG_STR;

mod interface;
mod address;
mod client;
mod auth;

use interface::ROSInterface;
use crate::routeros::Error::{HTTPClientError, ROSApiError};
use crate::routeros::interface::{NoDomains, WithDomains};

const ROS_API_INTERFACE_PATH: &str = "/rest/interface";
const ROS_API_ADDRESS_PATH: &str = "/rest/ip/address";

pub use client::ROSClient;
pub use auth::ROSAuth;


pub fn report_err<E: std::error::Error>(error: E) -> String {

    let mut error_src = error.source();
    let mut s = format!("{}", error);

    while let Some(src) = error_src {
        let _ = write!(s, "\n\ncaused by: {}", src);
        error_src = src.source();
    }

    s
}


#[derive(Debug)]
pub enum Error {
    HTTPClientError{
        source: reqwest::Error,
        url: String,
        method: Method,
    },
    HTTPClientBuildError(String),
    DeserializationError(serde_json::Error),
    UnimplementedMethod(Method),
    UnimplementedProtocol(String),
    AuthenticationError(reqwest::Error),
    ROSApiError{
        source: reqwest::Error,
        path: String,
        method: Method,
    },
    ROSInterfaceError(interface::Error),
    DuplicateInterfaceNameDetectedError(String),
    DuplicateAddressPerInterface(String),
    InternalError(String),
}

impl Display for Error {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::HTTPClientError {
                url, method, source
            } => write!(f, "Failed to {} {}: {}", method.as_str(), url, source.to_string()),
            Error::ROSApiError {
                source, path, method
            } => write!(f, "Failed to call RouterOS API: {} {} - {}", method.as_str(), path, source.to_string()),
            Error::DeserializationError(err) => writeln!(f, "Failed to deserialize ROS interface: {}", err),
            Error::UnimplementedMethod(method) => write!(f, "Unimplemented method for RouterOS client: {}", method),
            Error::AuthenticationError(source) => write!(f, "Authentication error: {}", source),
            Error::UnimplementedProtocol(protocol) => write!(f, "Unimplemented protocol for RouterOS client: {}. Only HTTPS is supported", protocol),
            Error::HTTPClientBuildError(source) => write!(f, "HTTP client build error: {}", source),
            Error::ROSInterfaceError(source) => write!(f, "RouterOS interface error: {}", source),
            Error::DuplicateInterfaceNameDetectedError(ifname) => write!(f, "Duplicate interface name detected: {}", ifname),
            Error::DuplicateAddressPerInterface(ifname) => write!(f, "More than one address registered for interface {}. Not supported", ifname),
            Error::InternalError(source) => write!(f, "Internal error: {}", source),
        }
    }
}

impl std::error::Error for Error {}


fn de_bool_from_str<'de, D>(deserializer: D) -> Result<bool, D::Error>
where D: serde::Deserializer<'de>
{
    let s = String::deserialize(deserializer)?;
    bool::from_str(&s).map_err(serde::de::Error::custom)
}