use crate::cloudflare::auth;
use std::fmt::{Display, Formatter};
use std::marker::PhantomData;

use crate::cloudflare::api::CFRecord;
use crate::http::HTTPClient;
use auth::{CloudflareAuth, NoZones, WithZones, Zone};

#[derive(Debug)]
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

  pub async fn consolidate(mut self) -> Result<CloudFlareClient<WithZones>, crate::Error> {
    let auth_with_zones = self.auth.clone().build_zones(&self.inner).await?;
    Ok(CloudFlareClient {
      auth: auth_with_zones,
      inner: self.inner,
      phantom_data: Default::default(),
    })
  }

  // pub async fn list_records() ->
}

impl CloudFlareClient<WithZones> {
  pub fn upsert(&self, record: CFRecord) -> Result<(), CloudflareClientError> {
    // let zones = self.auth.zones();

    todo!()
  }
}

#[derive(Debug)]
pub enum CloudflareClientError {
  NoZoneForRecord(String),
}

impl Display for CloudflareClientError {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    match self {
      CloudflareClientError::NoZoneForRecord(n) => {
        write!(f, "No associated zone found for record name {n}")
      }
    }
  }
}

impl std::error::Error for CloudflareClientError {}
