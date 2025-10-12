use crate::api::{CFBatchResponse, CFRecordRequest, CFZonesResponse, CloudflareResult};
use crate::cloudflare::api::{CFRecordResponse, CFResponse};
use crate::cloudflare::{auth, CLOUDFLARE_DEFAULT_TTL, CLOUDFLARE_ZONES_BASEURL};
use crate::ddns::{IPAddress, Subdomain, ToDNSRecord};
use crate::dns_client::DNSClient;
use crate::error::{AppError, DNSClientError};
use crate::http::HTTPClient;
use crate::utils::ipversion_to_type;
use crate::{CloudflareAuthType, DNSRecord, HTTPClientError};
use async_trait::async_trait;
use auth::{CloudflareAuth, NoZones, WithZones, Zone};
use reqwest::{Method, StatusCode};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fmt::{Display, Formatter};
use std::marker::PhantomData;
use std::str::FromStr;
use indexmap::IndexMap;
use surrealdb::{Connection, Error, RecordId, Surreal};
use crate::cloudflare::auth::ZoneAuth;

#[derive(Debug, Clone)]
pub struct CloudFlareClient<Z: Zone> {
  inner: HTTPClient,
  auth: CloudflareAuth<Z>,
  phantom_data: PhantomData<Z>,
}

impl CloudFlareClient<NoZones> {
  pub fn new(inner: HTTPClient, auth: CloudflareAuth<NoZones>) -> Self {
    Self {
      auth,
      inner,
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
  pub async fn fetch_zones(&mut self) -> Result<CloudFlareClient<WithZones>, AppError> {
    match self.auth.auth_type() {
      CloudflareAuthType::GlobalApiKey => self.zones_for_global_api_key().await,
      CloudflareAuthType::ApiToken => self.with_zones_for_api_token().await
    }
  }

  async fn zones_for_global_api_key(&mut self) -> Result<CloudFlareClient<WithZones>, AppError> {
    log::info!("Auhtenticating agains Cloudflare using the Global API Key.");
    let auth = self.auth.zone_mappings().get("global_api_key")
      .expect("The Cloudflare global API key should be stored here by now. This is a bug!"); // Actually the global_api_key
    let headers = self.auth.auth_headers(None);
    let resp_pages = self.inner
      .paginate::<(), &str, &str>(
        CLOUDFLARE_ZONES_BASEURL,
        "GET",
        HashMap::new(),
        headers,
        None as Option<&()>,
      )
      .await
      .map_err(|e| match &e {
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
          let sc = status_code.unwrap_or(StatusCode::IM_A_TEAPOT);
          match sc {
            StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED => crate::error::AuthError::DNSInvalidCredentials {
              dns_server: "cloudflare".to_string(),
              url: CLOUDFLARE_ZONES_BASEURL.into(),
              method: Method::GET,
            }.into(),
            _ => crate::error::HTTPError::BadStatusCode {
              status_code: sc.into(),
              method: Method::GET,
              url: CLOUDFLARE_ZONES_BASEURL.into(),
              source: e,
            }.into()
          }
        }
        _ => crate::error::HTTPError::BadStatusCode {
          status_code: 0,
          method: Method::GET,
          url: CLOUDFLARE_ZONES_BASEURL.into(),
          source: e,
        }.into(),
      })?;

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

    let auth = self.auth.insert_zone_mapping(map);
    Ok(CloudFlareClient::new_with_zones(
      self.inner.clone(),
      auth
    ))
  }

  async fn with_zones_for_api_token(&mut self) -> Result<CloudFlareClient<WithZones>, AppError> {
    log::info!("Auhtenticating agains Cloudflare using API tokens.");
    let mut map: IndexMap<String, ZoneAuth> = IndexMap::new();
    for (name, auth) in self.auth.zone_mappings() {
      let headers = self.auth.auth_headers(Some(&auth));
      let query: HashMap<String, String> =
        HashMap::from([("name.equal".to_string(), name.clone())]);
      let resp = self.inner
        .with_params_to::<(), &str, CFResponse<CFZonesResponse>>(
          CLOUDFLARE_ZONES_BASEURL,
          &Method::GET,
          &query.into(),
          &headers,
          None as Option<&()>,
        )
        .await
        .map_err(|e| match &e {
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
            let sc = status_code.unwrap_or(StatusCode::IM_A_TEAPOT);
            match sc {
              StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED => DNSClientError::AuthError(
                format!("Unable to authenticate against Cloudflare: {e}"),
              ),
              _ => DNSClientError::HTTPError(e),
            }
          }
          _ => DNSClientError::HTTPError(e),
        })?;
      if !resp.success() {
        return Err(HTTPClientError::ErrorsInResponse(resp.errors().to_vec()).into());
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
    let auth = self.auth.insert_zone_mapping(map);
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
  ) -> Result<Vec<Box<dyn ToDNSRecord + Send>>, DNSClientError> {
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
        .inner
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
  ) -> Result<Vec<Box<dyn ToDNSRecord + Send>>, DNSClientError> {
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
        .inner
        .call(url, &Method::POST, &headers, Some(&req))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();

      println!("{resp}");

      let resp: CFBatchResponse<CFRecordResponse> = serde_json::from_str(&resp).unwrap();

      let cf_records = if resp.success() {
        resp.result().posts()
      } else {
        return Err(DNSClientError::HTTPError(
          HTTPClientError::ErrorsInResponse(resp.errors().to_vec()),
        ));
      };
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
  ) -> Result<HashMap<String, Vec<String>>, DNSClientError> {
    let mut sz_mapping: HashMap<String, Vec<String>> = HashMap::new();

    for sub in subdomains {
      // First check if we have credentials
      if let Some(auth) = self.auth.auth_for(sub) {
        sz_mapping
          .entry(auth.zone_id().unwrap().to_string())
          .and_modify(|domains| domains.push(sub.to_string()))
          .or_insert(vec![sub.to_string()]);
      } else {
        return Err(DNSClientError::ZoneNotFound(format!(
          "No zone auth found for record {}",
          sub
        )));
      }
    }
    Ok(sz_mapping)
  }
}
