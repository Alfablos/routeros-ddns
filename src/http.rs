use crate::ddns::DNSClientError;
use crate::validators;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::{Error, IntoUrl, Method, Response, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::{Display, Formatter};
use std::str::FromStr;
use thiserror::Error;
use tokio::net::unix::uid_t;

pub trait HClientError: std::error::Error {}

pub trait HClient {
  type E: HClientError;
  async fn paginate<T: serde::Serialize, U: AsRef<str>, S: AsRef<str>>(
    &self,
    url: U,
    method: S,
    params: HashMap<String, String>,
    headers: HashMap<&str, String>,
    data: Option<&T>,
  ) -> Result<Vec<serde_json::Value>, Self::E>;
}

#[derive(Debug, Clone)]
pub struct HTTPClient {
  inner: reqwest::Client,
}

impl HClient for HTTPClient {
  type E = HTTPClientError;

  async fn paginate<T: serde::Serialize, U: AsRef<str>, S: AsRef<str>>(
    &self,
    url: U,
    method: S,
    mut params: HashMap<String, String>,
    headers: HashMap<&str, String>,
    data: Option<&T>,
  ) -> Result<Vec<serde_json::Value>, Self::E> {
    use serde_json::Value;

    let method = reqwest::Method::from_str(method.as_ref()).expect("Couldn't parse HTTP method from string. This is a bug!");

    let resp_v = self
      .with_params(url.as_ref(), &method, &params, &headers, data)
      .await?;

    let success = resp_v["success"].as_bool().unwrap();
    let errors: Vec<Value> = serde_json::from_value(resp_v["errors"].clone())?;
    if !success {
      return Err(HTTPClientError::PaginationError(
        errors.into_iter().map(|e| e.to_string()).collect(),
      ));
    }

    let mut page: u32 = serde_json::from_value(resp_v["result_info"]["page"].clone())?;
    let total_pages: u32 = serde_json::from_value(resp_v["result_info"]["total_pages"].clone())?;

    let mut resps: Vec<serde_json::Value> = Vec::with_capacity(total_pages as usize);

    if errors.len() > 0 {
      log::error!(
        "{:?}",
        errors
          .iter()
          .map(|e| e.to_string())
          .collect::<Vec<String>>()
          .join("\n")
      );
      return Err(HTTPClientError::PaginationError(
        errors.into_iter().map(|e| e.to_string()).collect(),
      ));
    }
    resps.push(resp_v);

    if total_pages > 1 {
      while page <= total_pages {
        let _ = params.insert("page".to_string(), (page + 1).to_string());
        resps.push(
          self
            .with_params(url.as_ref(), &method, &params, &headers, data)
            .await?,
        );
        page += 1;
      }
    }
    Ok(resps)
  }
}

impl HTTPClient {
  pub fn new(client: reqwest::Client) -> Self {
    Self { inner: client }
  }

  async fn with_params<T, U>(
    &self,
    url: U,
    method: &reqwest::Method,
    params: &HashMap<String, String>,
    headers: &HashMap<&str, String>,
    data: Option<&T>,
  ) -> Result<serde_json::Value, HTTPClientError>
  where
    T: serde::Serialize,
    U: AsRef<str>,
  {
    let url = reqwest::Url::parse_with_params(url.as_ref(), params)?;
    Ok(self.call_to_value(url, method, headers, data).await?)
  }

  pub async fn with_params_to<T, U, R>(
    &self,
    url: U,
    method: &reqwest::Method,
    params: &HashMap<String, String>,
    headers: &HashMap<&str, String>,
    data: Option<&T>,
  ) -> Result<R, HTTPClientError>
  where
    T: serde::Serialize,
    U: AsRef<str>,
    R: DeserializeOwned,
  {
    let url = reqwest::Url::parse_with_params(url.as_ref(), params)?;
    Ok(self.call_to::<T, R>(url, method, headers, data).await?)
  }

  pub async fn call_to<T: serde::Serialize, R: DeserializeOwned>(
    &self,
    url: impl IntoUrl + Clone,
    method: &Method,
    headers: &HashMap<&str, String>,
    data: Option<&T>,
  ) -> Result<R, HTTPClientError> {
    let resp = self.call(url.clone(), method, headers, data).await?;
    if resp.status() != StatusCode::OK {
      return Err(HTTPClientError::RequestError {
        status_code: Some(resp.status()),
        url: Some(url.as_str().to_string()),
        from_builder: false,
        from_status: true,
        from_timeout: false,
        from_request: false,
        from_body: false,
        from_decode: false,
      });
    }
    resp.json::<R>().await.map_err(|e| e.into())
  }

  pub async fn call_to_value<T: serde::Serialize>(
    &self,
    url: impl IntoUrl,
    method: &Method,
    headers: &HashMap<&str, String>,
    data: Option<&T>,
  ) -> Result<serde_json::Value, HTTPClientError> {
    self
      .call(url, method, &headers, data)
      .await?
      .json::<serde_json::Value>()
      .await
      .map_err(|e| e.into())
    // serde_json::to_value(&response).map_err(|e| e.into())
  }

  pub async fn call<T: serde::Serialize>(
    &self,
    url: impl IntoUrl,
    method: &Method,
    headers: &HashMap<&str, String>,
    data: Option<&T>,
  ) -> reqwest::Result<Response>
  where
    T: Serialize,
  {
    let headers: HeaderMap = headers
      .into_iter()
      .map(|(k, v)| {
        (
          HeaderName::from_str(k).unwrap(),
          HeaderValue::from_str(v).unwrap(),
        )
      })
      .collect();
    let mut request = self
      .inner
      .request(method.clone(), url.into_url()?)
      .headers(headers.into());

    if let Some(d) = data {
      request = request.json(d);
    }

    request.send().await
  }
}

#[derive(Debug, Error)]
pub enum HTTPClientError {
  RequestError {
    status_code: Option<StatusCode>,
    url: Option<String>,
    from_builder: bool,
    from_status: bool,
    from_timeout: bool,
    from_request: bool,
    from_body: bool,
    from_decode: bool,
  },
  ValidationParseError(validators::Error),
  UrlParseError(String),
  SerdeError(serde_json::Error),
  PaginationError(Vec<String>),
  ErrorsInResponse(Vec<String>),
}

impl HClientError for HTTPClientError {}

impl Display for HTTPClientError {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    match self {
      HTTPClientError::RequestError {
        status_code,
        url,
        from_builder,
        from_status,
        from_timeout,
        from_request,
        from_body,
        from_decode,
      } => {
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
          write!(f, "request status ")?;
        }
        if *from_timeout {
          write!(f, "request timeout ")?;
        }
        if *from_request {
          write!(f, "malformed request ")?;
        }
        if *from_body {
          write!(f, "body ")?;
        }
        if *from_decode {
          write!(f, "decoding error ")?;
        }
        write!(f, ".")
      }
      HTTPClientError::ValidationParseError(e) => write!(f, "{}", e.to_string()),
      HTTPClientError::SerdeError(e) => write!(f, "{}", e.to_string()),
      HTTPClientError::UrlParseError(e) => write!(f, "Unable to parse url: {}", e.to_string()),
      HTTPClientError::PaginationError(v) => {
        write!(f, "Server returned errors:\n")?;
        for e in v {
          write!(f, "  {e}\n")?
        }
        write!(f, "")
      }
      HTTPClientError::ErrorsInResponse(v) => write!(
        f,
        "Response succeded but the following errors were returned: {}",
        v.join(", ")
      ),
    }
  }
}

impl From<validators::Error> for HTTPClientError {
  fn from(value: validators::Error) -> Self {
    Self::ValidationParseError(value)
  }
}

impl From<reqwest::Error> for HTTPClientError {
  fn from(re: Error) -> Self {
    Self::RequestError {
      status_code: re.status(),
      url: re.url().as_deref().map(|url| url.to_string()),
      from_builder: re.is_builder(),
      from_status: re.is_status(),
      from_timeout: re.is_timeout(),
      from_request: re.is_request(),
      from_body: re.is_body(),
      from_decode: re.is_decode(),
    }
  }
}

impl From<serde_json::Error> for HTTPClientError {
  fn from(se: serde_json::Error) -> Self {
    Self::SerdeError(se)
  }
}

impl From<url::ParseError> for HTTPClientError {
  fn from(value: url::ParseError) -> Self {
    Self::UrlParseError(value.to_string())
  }
}

impl From<HTTPClientError> for DNSClientError {
  fn from(value: HTTPClientError) -> Self {
    Self::HTTPError(value)
  }
}
