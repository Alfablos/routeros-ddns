use crate::cloudflare::api::{CFRecord, CFRecordResponse, CFResponse};
use crate::cloudflare::{auth, CLOUDFLARE_ZONES_BASEURL};
use crate::db::SurrealId;
use crate::ddns::{DNSClient, DNSClientError, DNSClientNoInit, Subdomain};
use crate::http::HTTPClient;
use crate::{DNSRecord, HClient};
use auth::{CloudflareAuth, NoZones, WithZones, Zone};
use reqwest::Method;
use std::collections::HashMap;
use std::fmt::{Display, Formatter};
use std::marker::PhantomData;
use std::sync::Arc;
use surrealdb::rpc::format::cbor::res;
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


  // pub async fn list_records() ->
}

impl DNSClientNoInit for CloudFlareClient<NoZones> {
  type Output = CloudFlareClient<WithZones>;

  async fn consolidate(&self) -> Result<Self::Output, DNSClientError> {
    Ok(CloudFlareClient {
      auth: self.auth.clone().build_zones(&self.inner).await?,
      inner: self.inner.clone(),
      phantom_data: Default::default(),
    })
  }
}

impl DNSClient for CloudFlareClient<WithZones> {
  type Output = Vec<CFRecordResponse>;

  async fn to_records(
    &self,
    subdomains: &[Subdomain],
  ) -> Result<Vec<CFRecordResponse>, DNSClientError> {
    let mut sz_mapping: HashMap<String, Vec<String>> = HashMap::new();
    let mut records: Vec<CFRecordResponse> = Vec::with_capacity(subdomains.len());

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
        records.extend(cf_records
            .into_iter()
            .filter(|r| ["A", "AAAA"].contains(&r.r#type()))
            .map(|r| r.clone())
            .collect::<Vec<CFRecordResponse>>());

      }
    }

    Ok(records)
  }
}
