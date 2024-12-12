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
use interface::ROSInterface;
use crate::routeros::Error::{HTTPClientError, ROSApiError};
use crate::routeros::interface::{NoDomains, WithDomains};

pub struct ROSAuth {
    address: String,
    username: String,
    password: String,
}

impl ROSAuth {
    pub fn new(address: String, username: String, password: String) -> ROSAuth {
        ROSAuth { address, username, password }
    }
}



pub struct ROSClient {
    endpoint: String,
    client: HttpClient
}

impl ROSClient {
    pub async fn get_ip_mapping() {}
}

impl ROSClient {
    
    
    pub async fn get_interface_mapping(&self) -> HashMap<String, Vec<String>> {
        let mut mapping: HashMap<String, Vec<String>> = HashMap::new();
        
        for interface in self.get_interfaces()
            .await.unwrap()
            .into_iter() {
            if interface.domains().len() != 0 {
                let _ = mapping.insert(interface.name(), interface.domains());
            }
        }
        
        mapping
    }
    
    pub(crate) async fn get_interfaces(&self) -> Result<Vec<ROSInterface<WithDomains>>, Error> {
        let resp = self.call(
            Method::GET,
            "/interface",
            None as Option<&str>,
        ).await?;
        
        let text = resp.text().await;
        if text.is_err() { return Err(ROSApiError {
            source: text.unwrap_err(),
            path: "/rest/interfaces".to_string(),
            method: Method::GET,
        }); }
        
        let interfaces_no_domain = serde_json::from_str::<Vec<ROSInterface<NoDomains>>>(&text.unwrap())
            .map_err(|e| Error::DeserializationError(e))?;
        
        let mut interfaces_with_domains: Vec<ROSInterface<WithDomains>> = vec![];
        
        for interface_no_domain in interfaces_no_domain {
            let with_domains = interface_no_domain
                .parse_domains()
                .map_err(|e| Error::ROSInterfaceError(e))?;
            
            interfaces_with_domains.push(with_domains);
        }
        
        Ok(interfaces_with_domains)
    }
    
    async fn call<T: Serialize + ?Sized>(&self, method: Method, path: impl AsRef<str>, data: Option<&T>) -> Result<Response, Error> {
        let url = self.endpoint.clone() + path.as_ref();
        match method {
            Method::GET => self
                .client
                .get(&url)
                .send()
                .await
                .map_err(|e| Error::HTTPClientError {
                    source: e,
                    url,
                    method,
                }),

            Method::POST => {
                let mut req = self.client
                    .post(&url);

                if let Some(data) = data {
                    req = req.json(data)
                }
                
                let resp = req.send().await;
                if resp.is_err() {
                    Err(Error::HTTPClientError {
                        source:resp.unwrap_err(),
                        url,
                        method,
                    })

                } else {
                    resp
                        .map_err(|e| Error::HTTPClientError {
                            source: e,
                            url,
                            method,
                        })
                }

            },

            _ => Err(Error::UnimplementedMethod(Method::POST))
        }
    }
}

impl<'c> TryFrom<ROSAuth> for ROSClient {
    type Error = Error;

    fn try_from(value: ROSAuth) -> Result<ROSClient, Self::Error> {
        if !value.address.starts_with("https://") {
            return Err(Error::UnimplementedProtocol("HTTP".into()));
        }

        let mut header_map = HeaderMap::new();

        let base64_auth = BASE64_STANDARD.encode(value.username.to_owned() + ":" + value.password.as_str());
        let auth_header_value_string = "Basic ".to_owned() + &base64_auth;
        let mut auth_header = HeaderValue::from_str(&auth_header_value_string).unwrap();
        auth_header.set_sensitive(false);

        header_map.insert(AUTHORIZATION, auth_header);
        header_map.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));


        let endpoint = value.address.trim_end_matches("/").to_owned() + "/rest";
        let client = HttpClient::builder()
            .https_only(true)
            .danger_accept_invalid_certs(true)
            .default_headers(header_map)
            .build()
            .map_err(|e| Error::HTTPClientBuildError(e.to_string()))?;

        Ok(Self { endpoint, client })
    }
}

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
    ROSInterfaceError(interface::Error)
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