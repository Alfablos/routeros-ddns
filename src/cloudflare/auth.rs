use super::{CloudFlareClient, CLOUDFLARE_ZONES_BASEURL};
use crate::cloudflare::api::{CFResponse, CFZonesResponse, CloudflareResult};
use config::{Config, ConfigError, Map, Value, ValueKind};
use indexmap::IndexMap;
use reqwest::header::HeaderValue;
use reqwest::{Method, StatusCode, Url};
use serde::de::IntoDeserializer;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::HashMap;
use std::fmt::{format, Display, Formatter};
use std::marker::PhantomData;
use std::ops::Deref;
use std::str::FromStr;
use surrealdb::rpc::format::cbor::res;
use surrealdb::sql::value;
use anyhow::Context as _;
use serde_json::to_string;
use crate::dns::{DNSClientError, DNSProvider, DNSProviderError};
use crate::error::AppError;
/* AUTH */

pub trait Zone {}

#[derive(Debug)]
pub struct WithZones {}
impl Zone for WithZones {}

#[derive(Debug, Clone)]
pub struct NoZones {}
impl Zone for NoZones {}

/// Higher level
#[derive(Clone, Debug, Serialize)]
pub enum CloudflareAuthType {
  GlobalApiKey,
  ApiToken,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ZoneAuth {
  id: Option<String>,
  api_token: String,
}

impl From<ZoneAuth> for config::Value {
  fn from(zone_auth: ZoneAuth) -> Self {
    Value::new(None, config::ValueKind::from(Map::from(zone_auth)))
  }
}

impl From<ZoneAuth> for IndexMap<String, String> {
  fn from(zone_auth: ZoneAuth) -> Self {
    let mut z: Map<String, String> = Map::new();
    let _ = z.insert("id".into(), zone_auth.id.unwrap_or_default());
    let _ = z.insert("api_token".into(), zone_auth.api_token);
    z
  }
}

impl ZoneAuth {
  pub fn new(id: Option<String>, api_token: String) -> Self {
    Self { id, api_token }
  }
  pub fn zone_id(&self) -> Option<&str> {
    self.id.as_deref()
  }
  pub fn api_token(&self) -> &str {
    &self.api_token
  }
}

#[derive(Serialize, Debug, Clone)]
pub struct CloudflareAuth<Z: Zone> {
  auth_type: CloudflareAuthType,
  zone_mapping: IndexMap<String, ZoneAuth>,
  phantom_data_zone: PhantomData<Z>,
}

impl<Z: Zone> CloudflareAuth<Z> {
  pub fn new(
    auth_type: CloudflareAuthType,
    zone_mapping: IndexMap<String, ZoneAuth>,
  ) -> CloudflareAuth<NoZones> {
    CloudflareAuth {
      auth_type,
      zone_mapping,
      phantom_data_zone: PhantomData::default(),
    }
  }
  pub fn auth_headers(&self, auth: Option<&ZoneAuth>) -> HashMap<&str, String> {
    match self.auth_type {
      CloudflareAuthType::GlobalApiKey => {
        let mut headers: HashMap<&str, String> = HashMap::with_capacity(2);
        let auth = self.zone_mapping.get("global_api_key").unwrap(); // Actually the global_api_key
        headers.insert("X-Auth-Key", format!("{}", auth.api_token.clone()));
        headers.insert("X-Auth-Email", auth.id.clone().unwrap());
        headers
      }
      CloudflareAuthType::ApiToken => HashMap::from([(
        "Authorization",
        "Bearer ".to_string() + &auth.unwrap().api_token.as_str(),
      )]) as HashMap<&str, String>,
    }
  }
  pub fn zone_mappings(&self) -> &IndexMap<String, ZoneAuth> {
    &self.zone_mapping
  }
}


impl<'v, Z> From<CloudflareAuth<Z>> for IndexMap<String, config::Value>
where
  Z: Zone,
{
  fn from(value: CloudflareAuth<Z>) -> Self {
    let mut map: Map<String, Value> = Map::new();
    match value.auth_type {
      CloudflareAuthType::GlobalApiKey => {
        let _ = map.insert("type".into(), config::Value::from("global_api_key"));
        let _ = map.insert(
          "email".into(),
          config::Value::from(
            value
              .zone_mapping
              .get_index(0)
              .unwrap()
              .1
              .clone()
              .id
              .unwrap(),
          ),
        );
        log::trace!("Writing 'global_api_key into config");
        let _ = map.insert(
          "global_api_key".into(),
          config::Value::from(value.zone_mapping.get_index(0).unwrap().1.clone().api_token),
        );
      }
      CloudflareAuthType::ApiToken => {
        let _ = map.insert("type".into(), config::Value::from("api_token"));
        let zones = value.zone_mapping;
        for (zone_name, zone_auth) in zones.into_iter() {
          let _ = map.insert(zone_name, config::Value::from(zone_auth));
        }
      }
    }
    map
  }
}

impl TryFrom<&Config> for CloudflareAuth<NoZones> {
  type Error = DNSProviderError;

  fn try_from(c: &Config) -> Result<Self, Self::Error> {
    let Ok(auth) = c.get_table("dns.auth") else {
      return Err(DNSProviderError::MissingConfig { provider: DNSProvider::CloudFlare.to_string(), key: "dns.auth".into() });
    };
    let Some(auth_type) = auth.get("type") else {
      return Err(DNSProviderError::MissingConfig { provider: DNSProvider::CloudFlare.to_string(), key: "dns.auth.type".into() });
    };

    match auth_type.to_string().as_str() {
      "global_api_key" => {
        let Some(email) = auth.get("email") else {
          return Err(DNSProviderError::MissingConfig { provider: DNSProvider::CloudFlare.to_string(), key: "dns.auth.email".into() });
        };
         let email = email.to_string();

        let Some(zones) = auth.get("zones") else {
          return Err(DNSProviderError::MissingConfig { provider: DNSProvider::CloudFlare.to_string(), key: "dns.auth.zones".into() })
        };
        let zones: HashMap<String, String> = zones.clone().try_deserialize()
          .expect("Cannot parse config key `dns.auth.zones` for the Cloudflare provider as a table.");

        let Some(first_zone) = zones.iter().next() else {
          return Err(DNSProviderError::MissingConfig { provider: DNSProvider::CloudFlare.to_string(), key: "dns.auth.zones.{}".into() })
        };

        let zone = ZoneAuth {
          id: Some(email.clone()),
          api_token: first_zone.0.into(),
        };
        let mut zone_mapping: IndexMap<String, ZoneAuth> = IndexMap::new();
        let _ = zone_mapping.insert("global_api_key".to_string(), zone);
        Ok(CloudflareAuth {
          auth_type: CloudflareAuthType::GlobalApiKey,
          zone_mapping,
          phantom_data_zone: PhantomData::default(),
        })
      }
      "api_token" => {
        let mut zone_mapping: IndexMap<String, ZoneAuth> = IndexMap::new();
        for (zone_name, token) in auth.get_range(1..).unwrap() {
          let zone_auth: ZoneAuth = ZoneAuth::new(None, token.to_string());
          let _ = zone_mapping.insert(zone_name.into(), zone_auth);
        }
        Ok(CloudflareAuth {
          auth_type: CloudflareAuthType::ApiToken,
          zone_mapping,
          phantom_data_zone: PhantomData::default(),
        })
      }
      _ => unreachable!(),
    }
  }
}

impl CloudflareAuth<NoZones> {
  pub fn insert_zone(
    &mut self,
    zone_name: impl AsRef<str>,
    api_token: impl AsRef<str>,
  ) -> Result<(), DNSClientError> {
    if self.zone_mapping.get(zone_name.as_ref()).is_some() {
      return Err(DNSClientError::DuplicatedZone(
        zone_name.as_ref().to_string(),
      ));
    }

    self.zone_mapping.insert(
      zone_name.as_ref().to_string(),
      ZoneAuth {
        id: None,
        api_token: api_token.as_ref().to_string(),
      },
    );

    Ok(())
  }
  
  pub fn insert_zone_mapping(mut self, map: IndexMap<String, ZoneAuth>) -> CloudflareAuth<WithZones> {
    self.zone_mapping = map;
    CloudflareAuth {
      auth_type: self.auth_type,
      zone_mapping: self.zone_mapping,
      phantom_data_zone: PhantomData::default(),
    }
  }

  pub fn auth_type(&self) -> CloudflareAuthType {
    self.auth_type.clone()
  }
}

impl CloudflareAuth<WithZones> {
  pub fn zone_mapping(&self) -> &IndexMap<String, ZoneAuth> {
    &self.zone_mapping
  }
  pub fn auth_for(&self, domain: &str) -> Option<&ZoneAuth> {
    let mut possible: IndexMap<&String, &ZoneAuth> = self
      .zone_mapping
      .iter()
      .filter(|(zone_name, _)| domain.ends_with(zone_name.as_str()))
      .collect();
    match possible.len() {
      0 => None,
      1 => Some(possible.get_index(0).unwrap().1),
      n => {
        // Return the most specific match
        possible.sort_by(|k1, _, k2, _| k1.chars().count().cmp(&k2.chars().count()));
        Some(possible.first().unwrap().1)
      }
    }
  }
}
