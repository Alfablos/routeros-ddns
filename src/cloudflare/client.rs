use crate::cloudflare::auth;
use std::fmt::{Display, Formatter};
use std::marker::PhantomData;
use std::sync::Arc;
use surrealdb::{Connection, Error, Surreal};
use crate::cloudflare::api::CFRecord;
use crate::http::HTTPClient;
use auth::{CloudflareAuth, NoZones, WithZones, Zone};
use crate::db::SurrealId;
use crate::ddns::Subdomain;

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
    Ok(CloudFlareClient {
      auth: self.auth.clone().build_zones(&self.inner).await?,
      inner: self.inner,
      phantom_data: Default::default(),
    })
  }

  // pub async fn list_records() ->
}

impl CloudFlareClient<WithZones> {
  pub async fn listen<C: Connection>(&self, db: Arc<Surreal<C>>) -> Result<(), CloudflareClientError> {
    
    
    
    use tokio::time::{self, Duration};
    loop {
      let subdomains = self.get_enabled_subdomains(Arc::clone(&db)).await?;
      subdomains.into_iter()
          .for_each(|s| println!("{s}"));
      
      time::sleep(Duration::from_secs(1)).await
    }
  }
  
  pub async fn get_enabled_subdomains<C: Connection>(&self, db: Arc<Surreal<C>>) -> Result<Vec<Subdomain>, CloudflareClientError> {
    db.query(r#"SELECT * FROM type::table($t) WHERE enabled == true"#) // Just 'enabled' means "the field exists", but not for booleans. Using this syntax in case they change the impl.
        .bind(("t", Subdomain::TABLE_NAME))
        .await?
        .take::<Vec<Subdomain>>(0)
        .map_err(|e| e.into())
  }

}

#[derive(Debug)]
pub enum CloudflareClientError {
  NoZoneForRecord(String),
  DBError(surrealdb::Error)
}

impl Display for CloudflareClientError {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    match self {
      CloudflareClientError::NoZoneForRecord(n) => {
        write!(f, "No associated zone found for record name {n}")
      }
      CloudflareClientError::DBError(e) => write!(f, "Database error: {e}")
    }
  }
}

impl std::error::Error for CloudflareClientError {}

impl From<surrealdb::Error> for CloudflareClientError {
  fn from(value: Error) -> Self {
    Self::DBError(value)
  }
}