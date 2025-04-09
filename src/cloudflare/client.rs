use crate::cloudflare::api::{CFRecordResponse, CFResponse};
use crate::cloudflare::{auth, CLOUDFLARE_DEFAULT_TTL, CLOUDFLARE_ZONES_BASEURL};
use crate::db::SurrealId;
use crate::ddns::{DNSClient, DNSClientError, IPAddress, Subdomain, ToDNSRecord};
use crate::http::HTTPClient;
use crate::{DNSRecord, HClient};
use async_trait::async_trait;
use auth::{CloudflareAuth, NoZones, WithZones, Zone};
use reqwest::Method;
use std::collections::HashMap;
use std::fmt::{Display, Formatter};
use std::marker::PhantomData;
use std::sync::Arc;
use serde_json::json;
use surrealdb::rpc::format::cbor::res;
use surrealdb::{Connection, Error, RecordId, Surreal};
use crate::api::CFRecordRequest;
use crate::utils::ipversion_to_type;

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
    let mut sz_mapping: HashMap<String, Vec<String>> = HashMap::new();
    let mut records: Vec<Box<dyn ToDNSRecord + Send>> = Vec::with_capacity(subdomains.len());

    for sub in subdomains {
      // First check if we have credentials
      if let Some(auth) = self.auth.auth_for(sub.name()) {
        sz_mapping
          .entry(auth.zone_id().unwrap().to_string())
          .and_modify(|domains| domains.push(sub.name().to_string()))
          .or_insert(vec![sub.name().to_string()]);
      } else {
        return Err(DNSClientError::ZoneNotFound(format!(
          "No zone found for record {}",
          sub.name()
        )));
      }
    }

    for (zone_id, subdomains_vs) in sz_mapping {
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

  async fn create(&self, subdomains: &[(Subdomain, IPAddress)]) -> Result<Vec<Box<dyn ToDNSRecord + Send>>, DNSClientError> {
    let mut to_create: Vec<CFRecordRequest> = Vec::with_capacity(subdomains.len());
    
    for (sub, address) in subdomains {
      let config = sub.config();
      to_create.push(CFRecordRequest {
        id: None,
        content: address.content().to_string(),
        comment: config.and_then(|c| c.comment().and_then(|comm| Some(comm.to_string()))),
        name: sub.name().to_string(),
        proxied: config.and_then(|c| c.proxied().clone()),
        tags: vec![],   // tags are supported on existing records but are not while creating new ones since it's a paid feature
        ttl: config.and_then(|c| c.ttl().clone()).unwrap_or(CLOUDFLARE_DEFAULT_TTL),
        r#type: ipversion_to_type(address.version()),
      })
    }
    
    let req = json! ({
      "posts": to_create,
    });
    let url = CLOUDFLARE_ZONES_BASEURL.to_string() + &format!("/{}/dns_records", zone_id);
    let resp = self.inner.paginate()
    
    todo!()
  }
}
