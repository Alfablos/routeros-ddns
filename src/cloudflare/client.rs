use crate::cloudflare::api::{CFRecord, CFRecordResponse, CFResponse};
use crate::cloudflare::{auth, CLOUDFLARE_ZONES_BASEURL};
use crate::db::SurrealId;
use crate::ddns::{DNSClientError, Subdomain};
use crate::http::HTTPClient;
use crate::{DNSRecord, HClient};
use auth::{CloudflareAuth, NoZones, WithZones, Zone};
use reqwest::Method;
use std::collections::HashMap;
use std::fmt::{Display, Formatter};
use std::marker::PhantomData;
use std::sync::Arc;
use surrealdb::rpc::format::cbor::res;
use surrealdb::{Connection, Error, Surreal};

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

  pub async fn consolidate(self) -> Result<CloudFlareClient<WithZones>, DNSClientError> {
    Ok(CloudFlareClient {
      auth: self.auth.clone().build_zones(&self.inner).await?,
      inner: self.inner,
      phantom_data: Default::default(),
    })
  }

  // pub async fn list_records() ->
}

impl CloudFlareClient<WithZones> {
  pub async fn to_records(
    &self,
    subdomains: &[Subdomain],
  ) -> Result<Vec<DNSRecord>, DNSClientError> {
    let mut sz_mapping: HashMap<String, Vec<String>> = HashMap::new();
    let mut records: Vec<DNSRecord> = Vec::with_capacity(subdomains.len());

    for sub in subdomains {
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

    for (zone_id, subdomains) in sz_mapping {
      let url = CLOUDFLARE_ZONES_BASEURL.to_string() + &format!("/{}/dns_records", zone_id);
      // This should allow for a single list operation
      let mut params: Vec<(&str, &str)> = subdomains
        .iter()
        .map(|s| ("name.exact", s.as_str()))
        .collect();
      params.push(("match", "any"));
      let url = reqwest::Url::parse_with_params(&url, &params).unwrap();
      log::debug!(target: "subdomains_to_records", "Requesting url `{url}`");
      let headers = self.auth.auth_headers(Some(
        self.auth.auth_for(subdomains.get(0).unwrap()).unwrap(),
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
        let cf_records: Vec<&CFRecordResponse> = cf_records
          .into_iter()
          .filter(|r| ["A", "AAAA"].contains(&r.r#type()))
          .collect();
        records.extend(
          cf_records
            .into_iter()
            .map(|r| r.clone().into())
            .collect::<Vec<DNSRecord>>(),
        )
      }
    }

    Ok(records)
  }
}
