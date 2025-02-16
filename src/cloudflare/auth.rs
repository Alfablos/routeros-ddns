use std::collections::HashMap;
use std::fmt::{Display, Formatter};
use std::marker::PhantomData;
use std::str::FromStr;
use config::{Config, ConfigError, Map, Value, ValueKind};
use indexmap::IndexMap;
use reqwest::{Method, Url};
use reqwest::header::HeaderValue;
use serde::de::IntoDeserializer;
use serde::{Deserialize, Deserializer, Serialize};
use surrealdb::sql::value;
use crate::cloudflare::api::{CFResponse, CFZonesResponse, CloudflareResult};
use crate::cloudflare::client::CFClientError;
use super::CloudFlareClient;

/* AUTH */

// pub trait CFAuth: Zone {}
// pub struct GlobalApiKey;
// impl CFAuth for GlobalApiKey {}
// impl Zone for GlobalApiKey {}
// pub struct APIToken;
// impl CFAuth for APIToken {}
// impl Zone for APIToken {}

pub trait Zone {}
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
    api_token: String
}


impl From<ZoneAuth> for config::Value {
    fn from(zone_auth: ZoneAuth) -> Self {
        Value::new(
            None,
            config::ValueKind::from(Map::from(zone_auth))
        )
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
}


#[derive(Serialize, Debug, Clone)]
pub struct CloudflareAuth<Z: Zone> {
    auth_type: CloudflareAuthType,
    zone_mapping: IndexMap<String, ZoneAuth>,
    phantom_data_zone: PhantomData<Z>
}


impl<Z: Zone> CloudflareAuth<Z> {
    pub fn new(auth_type: CloudflareAuthType, zone_mapping: IndexMap<String, ZoneAuth>) -> CloudflareAuth<NoZones> {
        CloudflareAuth { auth_type, zone_mapping, phantom_data_zone: PhantomData::default() }
    }
}


// impl CloudflareAuth<APIToken, WithZones> {
//     pub fn for_zone(&self, zone: impl AsRef<str>) -> Result<(String, String), Error>  {
//         &self.map.get(zone.as_ref()).ok_or(Error::ZoneNotFound)?;
//         Ok(("", "").into())
//     }
// }

impl<'v, Z> From<CloudflareAuth<Z>> for IndexMap<String, config::Value>
where
    Z: Zone,
{
    fn from(value: CloudflareAuth<Z>) -> Self {
        let mut map: Map<String, Value> = Map::new();
        match value.auth_type {
            CloudflareAuthType::GlobalApiKey => {
                let _ = map.insert("type".into(), config::Value::from("global_api_key"));
                let _ = map.insert("email".into(), config::Value::from(value.zone_mapping.get_index(0).unwrap().1.clone().id.unwrap()));
                log::trace!("Writing 'global_api_key into config");
                let _ = map.insert("global_api_key".into(), config::Value::from(value.zone_mapping.get_index(0).unwrap().1.clone().api_token));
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
    type Error = config::ConfigError;

    fn try_from(c: &Config) -> Result<Self, Self::Error> {
        let auth = c.get_table("cloudflare_authentication")?;
        let auth_type = auth.get("type")
            .ok_or(ConfigError::Message("Unable to build CloudflareAuth from Config: missing 'type' field in cloudflare_authentication".to_string()))?
            .to_string();
        match auth_type.as_ref() {
            "global_api_key" => {
                let email = auth.get("email").unwrap().to_string();
                let key = auth.get("global_api_key").unwrap().to_string();
                let zone = ZoneAuth { id: Some(email.clone()), api_token: key };
                let mut zone_mapping: IndexMap<String, ZoneAuth> = IndexMap::new();
                let _ = zone_mapping.insert("global_api_key".to_string(), zone);
                Ok(CloudflareAuth {
                    auth_type: CloudflareAuthType::GlobalApiKey,
                    zone_mapping,
                    phantom_data_zone: PhantomData::default()
                })
            }
            "api_token" => {
                let mut zone_mapping: IndexMap<String, ZoneAuth> = IndexMap::new();
                for (zone_name, zone_auth) in auth.get_range(1..).unwrap() {
                    let zone_auth: ZoneAuth = zone_auth.clone().try_deserialize()
                        .map_err(|e| ConfigError::Message(format!("Unable to deserialize zone authentication for {zone_name}: '{e}'")))?;
                    let _ = zone_mapping.insert(zone_name.into(), zone_auth);
                }
                Ok(CloudflareAuth {
                    auth_type: CloudflareAuthType::ApiToken,
                    zone_mapping,
                    phantom_data_zone: PhantomData::default()
                })
            }
            _ => unreachable!()
        }
    }
}


impl CloudflareAuth<NoZones> {
    pub fn insert_zone_mapping(&mut self, zone_name: impl AsRef<str>, api_token: impl AsRef<str>) -> Result<(), Error> {
        if self.zone_mapping.get(zone_name.as_ref()).is_some() {
            return Err(Error::DuplicatedZone);
        }

        self.zone_mapping.insert(zone_name.as_ref().to_string(), ZoneAuth {
            id: None,
            api_token: api_token.as_ref().to_string()
        });

        Ok(())
    }

    pub async fn build_zones(mut self, http_client: &CloudFlareClient<NoZones>) -> Result<CloudflareAuth<WithZones>, CFClientError> {
        let url = "https://api.cloudflare.com/client/v4/zones";
        let mut headers: HashMap<String, String> = HashMap::with_capacity(2);
        match self.auth_type {
            CloudflareAuthType::GlobalApiKey => {
                let auth = self.zone_mapping.get("global_api_key").unwrap();     // Actually the global_api_key
                headers.insert("X-Auth-Key".to_string(), format!("{}", auth.api_token.clone()));
                headers.insert("X-Auth-Email".to_string(), auth.id.clone().unwrap());
                let resp_pages = http_client.paginate::<(), &str>(
                    url,
                    reqwest::Method::GET,
                    HashMap::new(),
                    headers,
                    None as Option<&()>
                ).await;
                let resp_pages = resp_pages.unwrap();
                let mut map: IndexMap<String, ZoneAuth> = IndexMap::new();
                for page in resp_pages  {
                    let zones: CFResponse<CFZonesResponse> = serde_json::from_value(page).unwrap();
                    for zone in zones.result() {
                        map.extend(IndexMap::<String, ZoneAuth>::from(zone))
                    }
                }
                return Ok(CloudflareAuth { auth_type: self.auth_type, zone_mapping: map, phantom_data_zone: Default::default() })
            },
            CloudflareAuthType::ApiToken => {
                // TODO: unimplemented
                unimplemented!()
            }
        }

        // for (zone, auth) in &self.zone_mapping {
        // 
        // }
        // 
        // Ok(())
    }
    // pub fn finalize
}

impl From<&CFZonesResponse> for IndexMap<String, ZoneAuth> {
    fn from(value: &CFZonesResponse) -> Self {
        let mut zones: IndexMap<String, ZoneAuth> = IndexMap::new();
        let id = value.id().to_string();
        let name = value.name().to_string();
        zones.insert(name.clone(), ZoneAuth::new(Some(id), name));
        zones
    }
}


#[derive(Debug)]
pub enum Error {
    ZoneNotFound,
    DuplicatedZone,
    ParseError
}

impl Display for Error {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::ZoneNotFound => write!(f, "No auth for zone found"),
            Error::DuplicatedZone => write!(f, "Zone already exists in mappings"),
            Error::ParseError => write!(f, "Error parsing authentication data from given structure.")
        }
    }
}

impl std::error::Error for Error {}

