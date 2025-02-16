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


const CLOUDFLARE_API_BASE: &str = "";


use crate::cloudflare::api::{CFRecordResponse, CFResponse};

pub struct CloudFlareClient<Z: Zone> {
    inner: reqwest::Client,
    auth: CloudflareAuth<Z>,
    phantom_data: PhantomData<Z>
}

impl CloudFlareClient<NoZones>
{
    pub fn new(auth: CloudflareAuth<NoZones>) -> Self {
        Self {
            auth,
            inner: reqwest::Client::new(),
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

    pub fn with_client<Z: Zone>(auth: CloudflareAuth<NoZones>, client: reqwest::Client) -> Self {
        Self { auth, inner: client, phantom_data: Default::default() }
    }

    // pub async fn list_records() ->
}


impl<Z> CloudFlareClient<Z>
where Z: Zone
{
    pub async fn paginate<T, U>(
        &self,
        url: impl IntoUrl + Clone,
        method: reqwest::Method,
        mut params: HashMap<String, String>,
        headers: HashMap<String, String>,
        data: Option<&T>
    ) -> Result<Vec<serde_json::Value>, CFClientError>
    where
        T: serde::Serialize,
        U: IntoUrl
    {
        use serde_json::Value;
        let mut resp_v = self.with_params(
            url.clone(),
            &method,
            &params,
            &headers,
            data
        )
            .await?;
        
        let mut page: u32 = serde_json::from_value(resp_v["result_info"]["page"].clone())?;
        let mut total_pages: u32 = serde_json::from_value(resp_v["result_info"]["total_pages"].clone())?;
        let errors: Vec<Value> = serde_json::from_value(resp_v["errors"].clone())?;

        let mut resps: Vec<serde_json::Value> = Vec::with_capacity(total_pages as usize);


        if errors.len() > 0 {
            log::error!("{:?}", errors.iter().map(|e| e.to_string()).collect::<Vec<String>>().join("\n"));
            return Err(CFClientError::PaginationError(errors.into_iter()
                .map(|e| e.to_string())
                .collect()))
        }
        resps.push(resp_v);

        if total_pages > 1 {
            while page <= total_pages {
                let _ = params.insert("page".to_string(), (page + 1).to_string());
                resps.push(self.with_params(url.clone(), &method, &params, &headers, data).await?);
                page += 1;
            }
        }

        Ok(resps)
    }

    async fn with_params<T, U>
    (
        &self,
        url: U,
        method: &reqwest::Method,
        params: &HashMap<String, String>,
        headers: &HashMap<String, String>,
        data: Option<&T>
    )
        -> Result<serde_json::Value, CFClientError>
    where
        T: serde::Serialize,
        U: IntoUrl
    {
        let url = reqwest::Url::parse_with_params(url.as_str(), params)?;
        Ok(self.call_to_value(url, method, headers, data).await?)
    }

    async fn call_to_value<T: serde::Serialize>
    (
        &self,
        url: impl IntoUrl,
        method: &Method,
        headers: &HashMap<String, String>,
        data: Option<&T>
    ) -> Result<serde_json::Value, CFClientError> {
        let response = self.call(url, method, &headers, data)
            .await?
            .json::<serde_json::Value>()
            .await?;
        serde_json::to_value(&response)
            .map_err(|e| e.into())
    }

    async fn call<T: serde::Serialize>
    (
        &self,
        url: impl IntoUrl,
        method: &Method,
        headers: &HashMap<String, String>,
        data: Option<&T>
    ) -> reqwest::Result<Response>
    where
        T: Serialize
    {
        let headers: HeaderMap = headers.into_iter()
            .map(|(k, v)| (HeaderName::from_str(k).unwrap(), HeaderValue::from_str(v).unwrap()))
            .collect();
        let mut request = self.inner.request(method.clone(), url.into_url()?)
        .headers(headers.into());
        
        if let Some(d) = data {
            request = request.json(d);
        }
        
        request.send().await
    }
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