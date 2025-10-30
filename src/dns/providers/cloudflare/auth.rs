use super::CLOUDFLARE_ZONES_BASEURL;
use crate::dns::providers::ZoneAuth;
use crate::dns::providers::{Auth, AuthMethod, Provider};
use crate::dns::{DNSClientError, DNSProvider, DNSProviderError};
use crate::error::AppError;
use anyhow::Context as _;
use config::{Config, ConfigError, Map, Value, ValueKind};
use indexmap::IndexMap;
use reqwest::header::HeaderValue;
use reqwest::{Method, StatusCode, Url};
use serde::de::IntoDeserializer;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::to_string;
use std::collections::HashMap;
use std::fmt::{Display, Formatter, format};
use std::marker::PhantomData;
use std::ops::Deref;
use std::str::FromStr;
use surrealdb::rpc::format::cbor::res;
use surrealdb::sql::value;

/* AUTH */

pub trait Zone {}

#[derive(Debug)]
pub struct WithZones {}
impl Zone for WithZones {}

#[derive(Debug, Clone)]
pub struct NoZones {}
impl Zone for NoZones {}

#[derive(Serialize, Debug, Clone)]
pub struct CloudflareAuth<Z: Zone> {
  auth_type: AuthMethod,
  zone_mapping: IndexMap<String, ZoneAuth>,
  #[serde(skip)]
  _phantom_data_zone: PhantomData<Z>,
}

impl<Z> Auth for CloudflareAuth<Z>
where
  Z: Zone,
{
  fn zones(&self) -> Vec<String> {
    self
      .zone_mapping
      .values()
      .map(|zone_auth| {
        zone_auth
          .id
          .as_ref()
          .expect(
            "The code shouldn't try to get a zone ID before it's been fetched from Cloudflare",
          )
          .clone()
      })
      .collect::<Vec<String>>()
  }

  fn zone_mapping(&self) -> HashMap<String, String> {
    self
      .zone_mapping
      .iter()
      .map(|(zone_name, zone_auth)| (zone_name.clone(), zone_auth.api_token.clone()))
      .collect()
  }

  // fn to_headers(&self, auth: Option<&ZoneAuth>) -> crate::dns::providers::Result<HashMap<&'static str, std::string::String>> {
  //   match self.auth_type {
  //     AuthType::GlobalApiKey(api_key_auth) => {
  //       let (email, key) = api_key_auth.split_once(':').unwrap();
  //       let mut headers: HashMap<&str, String> = HashMap::with_capacity(2);
  //       headers.insert("X-Auth-Key", key.into());
  //       headers.insert("X-Auth-Email", email.into());
  //       Ok(headers)
  //     }
  //     AuthType::ZonesApiToken { zones } => {
  //       let auth = auth.expect("`to_headers` auth method called without specifying a zone in an API token auth use case.");
  //       let token = auth.api_token;
  //       Ok(HashMap::from([(
  //         "Authorization",
  //         "Bearer ".to_string() + &token,
  //       )]))
  //     }
  //   }
  // }

  fn r#type(&self) -> &AuthMethod {
    &self.auth_type
  }
}

impl<Z: Zone> CloudflareAuth<Z> {
  pub fn new(
    auth_type: AuthMethod,
    zone_mapping: IndexMap<String, ZoneAuth>,
  ) -> CloudflareAuth<NoZones> {
    CloudflareAuth {
      auth_type,
      zone_mapping,
      _phantom_data_zone: PhantomData::default(),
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

  pub fn insert_zone_mapping(
    mut self,
    map: IndexMap<String, ZoneAuth>,
  ) -> CloudflareAuth<WithZones> {
    self.zone_mapping = map;
    CloudflareAuth {
      auth_type: self.auth_type,
      zone_mapping: self.zone_mapping,
      _phantom_data_zone: PhantomData::default(),
    }
  }

  pub fn auth_type(&self) -> AuthMethod {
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
