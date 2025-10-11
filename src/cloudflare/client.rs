use crate::api::{CFBatchResponse, CFRecordRequest, CloudflareResult};
use crate::cloudflare::api::{CFRecordResponse, CFResponse};
use crate::cloudflare::{auth, CLOUDFLARE_DEFAULT_TTL, CLOUDFLARE_ZONES_BASEURL};
use crate::ddns::{DNSClient, DNSClientError, IPAddress, Subdomain, ToDNSRecord};
use crate::http::HTTPClient;
use crate::utils::ipversion_to_type;
use crate::{DNSRecord, HClient, HTTPClientError};
use async_trait::async_trait;
use auth::{CloudflareAuth, NoZones, WithZones, Zone};
use reqwest::Method;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fmt::{Display, Formatter};
use std::marker::PhantomData;
use std::str::FromStr;
use surrealdb::{Connection, Error, RecordId, Surreal};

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
  pub async fn consolidate(&self) -> Result<CloudFlareClient<WithZones>, DNSClientError> {
    Ok(CloudFlareClient {
      auth: self.auth.clone().build_zones(&self.inner).await?,
      inner: self.inner.clone(),
      phantom_data: Default::default(),
    })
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
