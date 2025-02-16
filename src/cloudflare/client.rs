use std::collections::HashMap;
use std::fmt::{write, Display, Formatter};
use std::io::ErrorKind;
use std::marker::PhantomData;
use std::str::FromStr;
use crate::cloudflare::auth;
use crate::validators;

use auth::{CloudflareAuth, NoZones, WithZones, Zone};
use reqwest::{Client, Error, IntoUrl, Method, Response, StatusCode};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde::Serialize;
use serde_json::Value;
use crate::http::HClient;


const CLOUDFLARE_API_BASE: &str = "";


use crate::cloudflare::api::{CFRecordResponse, CFResponse};

pub struct CloudFlareClient<Z: Zone, C: HClient> {
    inner: C,
    auth: CloudflareAuth<Z>,
    phantom_data: PhantomData<Z>
}

impl<C> CloudFlareClient<NoZones, C>
{
    pub fn new(inner: C, auth: CloudflareAuth<NoZones>) -> Self {
        Self {
            auth,
            inner,
            phantom_data: Default::default()
        }
    }

    pub async fn consolidate(mut self) -> CloudFlareClient<WithZones> {
        let auth_with_zones = self.auth.clone().build_zones(&self).await.unwrap();
        CloudFlareClient {
            auth: auth_with_zones,
            inner: self.inner,
            phantom_data: Default::default()
        }
    }

    pub fn with_client<Z: Zone>(auth: CloudflareAuth<NoZones>, client: C) -> Self {
        Self { auth, inner: client, phantom_data: Default::default() }
    }

    // pub async fn list_records() ->
}



#[derive(Debug)]
pub enum CFClientError {
    RequestError {
        status_code: Option<StatusCode>,
        url: Option<reqwest::Url>,
        from_builder: bool,
        from_status: bool,
        from_timeout: bool,
        from_request: bool,
        from_body: bool,
        from_decode: bool
    },
    ValidationParseError(validators::Error),
    UrlParseError(String),
    SerdeError(serde_json::Error),
    PaginationError(Vec<String>)
}



impl Display for CFClientError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            CFClientError::RequestError { status_code, url, from_builder, from_status, from_timeout, from_request, from_body, from_decode } => {
                write!(f, "Request error: ")?;
                let status_code = if let Some(status) = status_code {
                    status.as_str()
                } else {
                    "Unknown"
                };

                let url = if let Some(url) = url {
                    url.as_str()
                } else {
                    "Unknown"
                };
                
                write!(f, "status code: {}, ", status_code)?;
                write!(f, "url: {} | ", url)?;
                write!(f, "caused by: ")?;
                if *from_builder {
                    write!(f, "builder")?;
                }
                if *from_status {
                    write!(f, "status")?;
                }
                if *from_timeout {
                    write!(f, "timeout")?;
                }
                if *from_request {
                    write!(f, "malformed request")?;
                }
                if *from_body {
                    write!(f, "body")?;
                }
                if *from_decode {
                    write!(f, "decoding error")?;
                }
                write!(f, ".")
            }
            CFClientError::ValidationParseError(e) => write!(f, "{}", e.to_string()),
            CFClientError::SerdeError(e) => write!(f, "{}", e.to_string()),
            CFClientError::UrlParseError(e) => write!(f, "Unable to parse url: {}", e.to_string()),
            CFClientError::PaginationError(v) => {
                write!(f, "Server returned errors:\n")?;
                for e in v {
                    write!(f, "  {e}\n")?
                }
                write!(f, "")
            }
        }
    }
}

impl std::error::Error for CFClientError {}

impl From<validators::Error> for CFClientError {
    fn from(value: validators::Error) -> Self {
        Self::ValidationParseError(value)
    }
}

impl From<reqwest::Error> for CFClientError {
    fn from(re: Error) -> Self {
        Self::RequestError {
            status_code: re.status(),
            url: re.url().as_deref().map(|url| url.clone()),
            from_builder: re.is_builder(),
            from_status: re.is_status(),
            from_timeout: re.is_timeout(),
            from_request: re.is_request(),
            from_body: re.is_body(),
            from_decode: re.is_decode(),
        }
    }
}

impl From<serde_json::Error> for CFClientError {
    fn from(se: serde_json::Error) -> Self {
        Self::SerdeError(se)
    }
}

impl From<url::ParseError> for CFClientError {
    fn from(value: url::ParseError) -> Self {
        Self::UrlParseError(value.to_string())
    }
}