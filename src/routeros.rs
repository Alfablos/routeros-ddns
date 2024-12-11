use std::fmt::{Debug, Display, Formatter, Write};
use std::str::FromStr;
use base64::Engine;
use reqwest::{Client as HttpClient, Method, Response};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use log::debug;
use serde::{Deserialize, Serialize};




use crate::DDNS_ANNOTATION_TAG_STR;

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
    pub async fn get_interfaces(&self) -> Result<Vec<RouterOSInterface>, String> {
        let resp = self.call(
            Method::GET,
            "/interface",
            None as Option<&str>,
        ).await?;
        let text = resp.text().await;
        if text.is_err() { return Err(report_err(text.unwrap_err())); }

        serde_json::from_str::<Vec<RouterOSInterface>>(&text.unwrap())
            .map_err(|e| format!("Interface deserialization failed: {e}"))
    }
    pub async fn call<T: Serialize + ?Sized>(&self, method: Method, path: impl AsRef<str>, data: Option<&T>) -> Result<Response, String> {
        match method {
            Method::GET => self
                .client
                .get(self.endpoint.clone() + path.as_ref())
                .send()
                .await
                .map_err(|e| e.to_string()),

            Method::POST => {
                let mut req = self.client
                    .post(self.endpoint.clone() + path.as_ref());

                if let Some(data) = data {
                    req = req.json(data)
                }

                debug!("{:?}", req);
                let resp = req.send().await;
                if resp.is_err() {
                    Err(report_err(resp.unwrap_err()))

                } else {
                    resp.map_err(|e| e.to_string())
                }

            },

            _ => Err("Unimplemented method".to_owned())
        }
    }
}

impl<'c> TryFrom<ROSAuth> for ROSClient {
    type Error = String;

    fn try_from(value: ROSAuth) -> Result<ROSClient, Self::Error> {
        if !value.address.starts_with("https://") {
            return Err("address must start with 'https://'".to_string());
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
            .map_err(|err| err.to_string())?;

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

#[derive(Debug, Deserialize)]
pub struct RouterOSInterface {
    #[serde(rename = ".id")]
    id:         String,
    name:       String,
    comment:    Option<String>,
    #[serde(deserialize_with = "de_bool_from_str")]
    disabled: bool,
    #[serde(deserialize_with = "de_bool_from_str")]
    running: bool
}


impl RouterOSInterface {
    pub fn id(&self) -> &str { &self.id }
    pub fn name(&self) -> &str { &self.name }
    pub fn comment(&self) -> Option<&str> {
        self.comment.as_deref()
    }
    pub fn is_available(&self) -> bool {
        ! self.disabled && self.running
    }
    pub fn get_ddns_in_comment(&self) -> Result<Vec<&str>, Error> {
        if self.comment.is_none() { return Ok(vec![]) }
        
        // Check each space-separated element for `ddns:` as starter. The SEPARATOR is SPACE
        // It covers as comment:
        // - ddns:my.domain.com
        // - ddns:my.domain.com,my.other.domain.com
        // - some cool info in the comment ddns:m.y.domain.com,mydomain.com and other stuff
        let domains = self.comment
            .as_deref()
            .unwrap()
            // Separator is space
            .split(' ')
            // Only interested in lines starting with DDNS_ANNOTATION_TAG after splitting
            .filter(|line| line.starts_with(DDNS_ANNOTATION_TAG_STR))
            // Get rid of punctuation in cases such as a comment like `bla bla bla ddns:this.domain.com, and other stuff
            // Or `ddns:my.domain.com. This interface is very important
            .map(|line| line.trim_end_matches(|c: char| c.is_ascii_punctuation()))
            // We no longer need the DDNS_ANNOTATION_TAG
            .map(|line| line.trim_start_matches(DDNS_ANNOTATION_TAG_STR))
            // for case `ddns:one.domain.com,two.domain.com,three.domain.com we need to flatten nested vectors
            .flat_map(|line| line.split(','))
            .collect::<Vec<&str>>();
        
        if ! self.is_available() {
            return Err(Error::DisabledOrStoppedInterfaceError {
                interface_name: self.name.clone(),
                domains
            })
        }
        
        Ok(domains)
    }
}

#[derive(Debug)]
pub enum Error<'d> {
    DisabledOrStoppedInterfaceError {
        interface_name: String,
        domains: Vec<&'d str>
    }
}

impl<'d> Display for Error<'d> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::DisabledOrStoppedInterfaceError {
                interface_name, domains
            } => writeln!(f, "Interface `{}` is either disabled or stopped. Associated DNS records cannot be created/updated: {}", interface_name, domains.join(", ")),
        }
    }
}

impl std::error::Error for Error<'_> {}


fn de_bool_from_str<'de, D>(deserializer: D) -> Result<bool, D::Error>
where D: serde::Deserializer<'de>
{
    let s = String::deserialize(deserializer)?;
    bool::from_str(&s).map_err(serde::de::Error::custom)
}