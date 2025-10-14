use crate::api::{CFBatchResponse, CFRecordRequest, CFZonesResponse, CloudflareResult};
use crate::cloudflare::api::{CFRecordResponse, CFResponse};
use crate::cloudflare::{auth, CLOUDFLARE_DEFAULT_TTL, CLOUDFLARE_ZONES_BASEURL};
use crate::ddns::{IPAddress, Subdomain, ToDNSRecord};
use crate::dns::{DNSClient, DNSClientError};
use crate::error::AppError;
use crate::utils::ipversion_to_type;
use crate::{CloudflareAuthType, DNSRecord};
use async_trait::async_trait;
use auth::{CloudflareAuth, NoZones, WithZones, Zone};
use reqwest::{IntoUrl, Method, Response, StatusCode};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fmt::{Display, Formatter};
use std::marker::PhantomData;
use std::str::FromStr;
use indexmap::IndexMap;
use reqwest::Client as HTTPClient;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde::de::{DeserializeOwned, Error as DeError};
use serde::Serialize;
use surrealdb::{Connection, Error, RecordId, Surreal};
use thiserror::__private17::AsDynError;
use crate::cloudflare::auth::ZoneAuth;
use crate::dns::Result;


#[derive(Debug, Clone)]
pub struct CloudFlareClient<Z: Zone> {
  inner: HTTPClient,
  auth: CloudflareAuth<Z>,
  phantom_data: PhantomData<Z>,
}

/// Basic HTTP client implementation for CloudFlare
impl<Z: Zone> CloudFlareClient<Z> {
  pub(crate) async fn paginate<T: serde::Serialize, U: AsRef<str>, S: AsRef<str>>(
    &self,
    url: U,
    method: S,
    mut params: HashMap<String, String>,
    headers: HashMap<&str, String>,
    data: Option<&T>,
  ) -> Result<Vec<serde_json::Value>> {
    use serde_json::Value;

    let method = reqwest::Method::from_str(method.as_ref()).expect("Couldn't parse HTTP method from string. This is a bug!");

    let resp_v = self
      .with_params(url.as_ref(), &method, &params, &headers, data)
      .await?;

    let Some(success) = resp_v["success"].as_bool() else {
      return Err(DNSClientError::UnexpectedResponse(resp_v.to_string()).into())
    };
    let Some(errors) = resp_v.get("errors") else {
      return Err(DNSClientError::UnexpectedResponse(resp_v.to_string()).into())
    };

    let errors: Vec<Value> = serde_json::from_value(errors.clone())
      .map_err(|e| DNSClientError::DeserializationError(e))?;

    if errors.len() > 0 {
      log::error!(
        "{:?}",
        errors
          .iter()
          .map(|e| e.to_string())
          .collect::<Vec<String>>()
          .join("\n")
      );
      return Err(DNSClientError::ErrorsInResponse {
        method,
        url: url.as_ref().to_string(),
        errors: errors.into_iter().map( | e| e.to_string()).collect(),
      }.into());
    }

    /// Ignoring success, since if it's false there's at least one error
    // if !success {
    //   return Err(HTTPClientError::PaginationError(
    //     errors.into_iter().map(|e| e.to_string()).collect(),
    //   ));
    // }

    let mut page: u32 = serde_json::from_value(resp_v["result_info"]["page"].clone())
      .map_err(DNSClientError::DeserializationError)?;
    let total_pages: u32 = serde_json::from_value(resp_v["result_info"]["total_pages"].clone())
      .map_err(DNSClientError::DeserializationError)?;

    let mut resps: Vec<serde_json::Value> = Vec::with_capacity(total_pages as usize);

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


  async fn with_params<T, U>(
    &self,
    url: U,
    method: &reqwest::Method,
    params: &HashMap<String, String>,
    headers: &HashMap<&str, String>,
    data: Option<&T>,
  ) -> Result<serde_json::Value>
  where
    T: serde::Serialize,
    U: AsRef<str>,
  {
    let url = reqwest::Url::parse_with_params(url.as_ref(), params)
      .map_err(|e| DNSClientError::ParseError(format!("Couldn't parse url `{}`: {e}", url.as_ref().to_string())))?;
    Ok(self.call_to_value(url, method, headers, data).await?)
  }

  pub async fn with_params_to<T, U, R>(
    &self,
    url: U,
    method: &reqwest::Method,
    params: &HashMap<String, String>,
    headers: &HashMap<&str, String>,
    data: Option<&T>,
  ) -> Result<R>
  where
    T: serde::Serialize,
    U: AsRef<str>,
    R: DeserializeOwned,
  {
    let url = reqwest::Url::parse_with_params(url.as_ref(), params)
      .map_err(|e| DNSClientError::ParseError(format!("Couldn't parse url `{}`: {e}", url.as_ref().to_string())))?;
    Ok(self.call_to::<T, R>(url, method, headers, data).await?)
  }

  pub async fn call_to<T: serde::Serialize, R: DeserializeOwned>(
    &self,
    url: impl IntoUrl + Clone,
    method: &Method,
    headers: &HashMap<&str, String>,
    data: Option<&T>,
  ) -> Result<R> {
    let resp = self.call(url.clone(), method, headers, data).await?;
    let status = resp.status();
    if status != StatusCode::OK {
      return Err(DNSClientError::BadStatusCode {
        method: method.clone(),
        url: url.into_url()?.to_string(),
        status_code: status
      }.into())
    }
    resp.json::<R>().await.map_err(|e| e.into())
  }

  pub async fn call_to_value<T: serde::Serialize>(
    &self,
    url: impl IntoUrl,
    method: &Method,
    headers: &HashMap<&str, String>,
    data: Option<&T>,
  ) -> Result<Value> {
    self
      .call(url, method, &headers, data)
      .await
      .map_err(DNSClientError::HTTPClientError)?
      .json::<Value>()
      .await
      // Even though reqwest::Error wraps the deserialization error,
      // we want it to appear for what it is (a deserialization error) for
      // easier troubleshooting
      .map_err(|e: reqwest::Error| {
        if e.is_request() { // Let's exclude a request problem
          DNSClientError::HTTPClientError(e)
        }
        else if e.is_body() { // .is_body() errors if the error is caused EITHER by the request or the response
          DNSClientError::DeserializationError(serde_json::error::Error::custom("Unable to deserialize Cloudflare's response body"))
        } else {
          DNSClientError::HTTPClientError(e)
        }
      })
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

impl CloudFlareClient<NoZones> {
  pub fn new(auth: CloudflareAuth<NoZones>) -> Self {
    Self {
      auth,
      inner: reqwest::Client::new(),
      phantom_data: Default::default(),
    }
  }
  fn new_with_zones(inner: HTTPClient, auth: CloudflareAuth<WithZones>) -> CloudFlareClient<WithZones> {
    CloudFlareClient {
      auth,
      inner,
      phantom_data: Default::default()
    }
  }
  pub async fn fetch_zones(&mut self) -> Result<CloudFlareClient<WithZones>> {
    match self.auth.auth_type() {
      CloudflareAuthType::GlobalApiKey => self.zones_for_global_api_key().await,
      CloudflareAuthType::ApiToken => self.with_zones_for_api_token().await
    }
  }

  async fn zones_for_global_api_key(&mut self) -> Result<CloudFlareClient<WithZones>> {
    log::info!("Auhtenticating agains Cloudflare using the Global API Key.");
    let auth = self.auth.zone_mappings().get("global_api_key")
      .expect("The Cloudflare global API key should be stored here by now. This is a bug!"); // Actually the global_api_key
    let headers = self.auth.auth_headers(None);
    let resp_pages = self
      .paginate::<(), &str, &str>(
        CLOUDFLARE_ZONES_BASEURL,
        "GET",
        HashMap::new(),
        headers,
        None as Option<&()>,
      )
      .await?;

    let mut map: IndexMap<String, ZoneAuth> = IndexMap::new();
    for page in resp_pages {
      let zones: CFResponse<CFZonesResponse> =
        serde_json::from_value(page).map_err(|e| DNSClientError::DeserializationError(e))?;
      for zone in zones.result() {
        let name = zone.name();
        let id = zone.id();
        map.insert(
          name.to_string(),
          ZoneAuth::new(Some(id.to_string()), auth.api_token().to_string()),
        );
      }
    }

    let auth = self.auth.clone().insert_zone_mapping(map);
    Ok(CloudFlareClient::new_with_zones(
      self.inner.clone(),
      auth
    ))
  }

  async fn with_zones_for_api_token(&mut self) -> Result<CloudFlareClient<WithZones>> {
    log::info!("Auhtenticating agains Cloudflare using API tokens.");
    let mut map: IndexMap<String, ZoneAuth> = IndexMap::new();
    for (name, auth) in self.auth.zone_mappings() {
      let headers = self.auth.auth_headers(Some(&auth));
      let query: HashMap<String, String> =
        HashMap::from([("name.equal".to_string(), name.clone())]);
      let resp = self
        .with_params_to::<(), &str, CFResponse<CFZonesResponse>>(
          CLOUDFLARE_ZONES_BASEURL,
          &Method::GET,
          &query.into(),
          &headers,
          None as Option<&()>,
        )
        .await?;
      
      if !resp.errors().is_empty() {
        return Err(DNSClientError::ErrorsInResponse {
          method: Method::GET,
          url: CLOUDFLARE_ZONES_BASEURL.to_string(),
          errors: resp.errors().to_vec(),
        }.into());
      }
      
      if resp.result().is_empty() {
        return Err(DNSClientError::ZoneNotFound(name.to_string()).into());
      }
      let id = resp.result().get(0).unwrap().id();
      map.insert(
        name.to_string(),
        ZoneAuth::new(Some(id.to_string()), auth.api_token().to_string()),
      );
    }
    let auth = self.auth.clone().insert_zone_mapping(map);
    Ok(CloudFlareClient::new_with_zones(
      self.inner.clone(),
      auth
    ))
  }
}

#[async_trait]
impl DNSClient for CloudFlareClient<WithZones> {
  async fn to_records(
    &self,
    subdomains: &[Subdomain],
  ) -> Result<Vec<Box<dyn ToDNSRecord + Send>>> {
    let mut records: Vec<Box<dyn ToDNSRecord + Send>> = Vec::with_capacity(subdomains.len());
    let mapping = subdomains.iter().map(|s| s.name()).collect::<Vec<&str>>();

    for (zone_id, subdomains_vs) in self.map_subdomains(&mapping)? {
      let url = CLOUDFLARE_ZONES_BASEURL.to_string() + &format!("/{}/dns_records", zone_id);
      // This should allow for a single list operation
      let mut params: Vec<(&str, &str)> = subdomains_vs
        .iter()
        .map(|s| ("name.exact", s.as_str()))
        .collect();
      params.push(("match", "any"));
      let url = reqwest::Url::parse_with_params(&url, &params).unwrap();
      log::debug!(target: "subdomains_to_records", "Requesting url `{url}`");
      let headers = self.auth.auth_headers(Some(
        self.auth.auth_for(subdomains_vs.get(0).unwrap()).unwrap(),
      ));
      let resp = self
        .paginate(
          url,
          Method::GET,
          HashMap::new(),
          headers,
          None as Option<&()>,
        )
        .await?;

      for page in resp {
        let cf_resp = serde_json::from_value::<CFResponse<CFRecordResponse>>(page)
          .map_err(|e| DNSClientError::DeserializationError(e))?;
        let cf_records = cf_resp.result();
        records.extend(
          cf_records
            .into_iter()
            .filter(|r| ["A", "AAAA"].contains(&r.r#type()))
            .map(|r| Box::new(r.clone()) as Box<dyn ToDNSRecord + Send>)
            .collect::<Vec<Box<dyn ToDNSRecord + Send>>>(),
        );
      }
    }
    Ok(records)
  }

  async fn create(
    &self,
    subdomains: &[(Subdomain, IPAddress)],
  ) -> Result<Vec<Box<dyn ToDNSRecord + Send>>> {
    // Maps subdomains names to subdomain => address
    let sub_mapping: HashMap<&str, (&Subdomain, &IPAddress)> = subdomains
      .iter()
      .map(|(sub, ip)| (sub.name(), (sub, ip)))
      .collect();

    let mut records: Vec<Box<dyn ToDNSRecord + Send>> = Vec::with_capacity(subdomains.len());

    // One request per zone
    for (zone_id, subdomains_vs) in self.map_subdomains(
      sub_mapping
        .keys()
        .map(|k| k.clone())
        .collect::<Vec<&str>>()
        .as_ref(),
    )? {
      let url = reqwest::Url::from_str(
        (CLOUDFLARE_ZONES_BASEURL.to_string() + &format!("/{}/dns_records", zone_id)).as_str(),
      )
      .map_err(|e| {
        DNSClientError::ParseError(format!("Unable to build url with zone id `{zone_id}`: {e}"))
      });

      let requests: Vec<CFRecordRequest> = subdomains_vs
        .iter()
        .map(|s| (&sub_mapping).get(s.as_str()).unwrap())
        .map(|(sub, address)| {
          let s_config = sub.config();
          CFRecordRequest {
            id: None,
            content: address.content().to_string(),
            comment: s_config.and_then(|c| c.comment().and_then(|comm| Some(comm.to_string()))),
            name: sub.name().to_string(),
            proxied: s_config.and_then(|c| c.proxied().clone()),
            tags: vec![], // No tags on newly created records
            ttl: s_config
              .and_then(|c| c.ttl().clone())
              .unwrap_or(CLOUDFLARE_DEFAULT_TTL),
            r#type: ipversion_to_type(address.version()).to_string(),
          }
        })
        .collect();

      let req = json! ({
        "posts": requests,
      });

      let url = CLOUDFLARE_ZONES_BASEURL.to_string() + &format!("/{}/dns_records/batch", zone_id);
      let headers = self.auth.auth_headers(Some(
        self.auth.auth_for(subdomains_vs.get(0).unwrap()).unwrap(),
      ));
      // let resp: CFBatchResponse<CFRecordResponse> = self.inner.with_params_to::<Value, String, CFBatchResponse<CFRecordResponse>>(
      //   url,
      //   &Method::POST,
      //   &HashMap::new(),
      //   &headers,
      //   Some(&req)
      // ).await?;

      let resp = self
        .call(&url, &Method::POST, &headers, Some(&req))
        .await?
        .text()
        .await?;

      println!("{resp}");

      let resp: CFBatchResponse<CFRecordResponse> = serde_json::from_str(&resp).unwrap();
      
      if !resp.errors().is_empty() {
        return Err(DNSClientError::ErrorsInResponse {
          method: Method::POST,
          url: url.to_string(),
          errors: resp.errors().to_vec(),
        }.into())
      }
      
      let cf_records = resp.result().posts();
      if let Some(cf_records) = cf_records {
        records.extend(
          cf_records
            .into_iter()
            .map(|r| Box::new(r.clone()) as Box<dyn ToDNSRecord + Send>)
            .collect::<Vec<Box<dyn ToDNSRecord + Send>>>(),
        )
      }
    }
    Ok(records)
  }
}

impl CloudFlareClient<WithZones> {
  /// Returns a mapping subdomain => zone id from a list of subdomains
  fn map_subdomains(
    &self,
    subdomains: &[&str],
  ) -> Result<HashMap<String, Vec<String>>> {
    let mut sz_mapping: HashMap<String, Vec<String>> = HashMap::new();

    for sub in subdomains {
      // First check if we have credentials
      let Some(auth) = self.auth.auth_for(sub) else {
        return Err(DNSClientError::ZoneNotFound(format!(
          "No zone auth found for record {}",
          sub
        )).into());
      };
      sz_mapping
        .entry(auth.zone_id().expect("Zone ID should be present in auth for subdomain {sub}. This is a bug!").to_string())
        .and_modify(|domains| domains.push(sub.to_string()))
        .or_insert(vec![sub.to_string()]);
    }
    Ok(sz_mapping)
  }
}
