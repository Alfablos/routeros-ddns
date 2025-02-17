
use clap::{Args, Parser};
use config::{ConfigError, Map};
use std::fmt::Display;
use std::str::FromStr;
use indexmap::IndexMap;
use crate::{utils::StringMapping, validators, validators::validate_email};



pub mod auth;
mod client;
mod api;

use auth::{CloudflareAuth, CloudflareAuthType, NoZones, Zone, ZoneAuth};
pub use client::CloudFlareClient;

/* CLI */

#[derive(Args, Clone)]
#[group(multiple = false)]
pub struct CloudflareCliCconfig {
    /// A single mapping between an email and a Global API Key. Discouraged, prefer API token authentication. See https://developers.cloudflare.com/fundamentals/api/get-started/keys/ for more information.
    #[arg(
        long,
        value_name = "EMAIL:API_KEY",
        visible_aliases = ["cf-global-api-credentials", "cf-global-credentials"]
    )]
    pub cloudflare_global_api_key_credentials: Option<String>,

    /// Repeatable. Mapping between A ZONE NAME and an API token with (read and) write access to that zone.
    /// For clarifications about what a zone is and how it differs from a record see: https://www.cloudflare.com/it-it/learning/dns/glossary/dns-zone
    #[arg(
        long,
        value_name = "ZONE_NAME:API_TOKEN",
        visible_aliases = ["cf-api-token-credentials", "cf-token-map"]
    )]
    pub cloudflare_api_token_credentials: Vec<String>,
}

impl TryFrom<CloudflareCliCconfig> for IndexMap<String, String> {
    type Error = validators::Error;
    fn try_from(value: CloudflareCliCconfig) -> Result<Self, Self::Error> {
        let mut map: IndexMap<String, String> = IndexMap::new();
        let api_token = CloudflareCliCconfig::api_token_from_list(&value.cloudflare_api_token_credentials);
        let global_api_key = if let Some(s) = value.cloudflare_global_api_key_credentials {
            Ok(CloudflareCliCconfig::global_from_str(&s)?)
        } else {
            Err(validators::Error::MissingDataError("No Cloudflare credentials specified"))
        };
        api_token
            .or(global_api_key)
    }
}

impl CloudflareCliCconfig {
    pub fn global_from_str(s: &str) -> Result<Map<String, String>, validators::Error> {
        let mut map: Map<String, String> = Map::new();
        let pair = StringMapping::with_separator(s, ':')?;
        validate_email(pair.key())?;
        let _ = map.insert("type".into(), "global_api_key".into());
        let _ = map.insert("email".to_string(), pair.key().to_string());
        let _ = map.insert("global_api_key".to_string(), pair.value().to_string());
        Ok(map)
    }

    pub fn api_token_from_list(list: &Vec<String>) -> Result<Map<String, String>, validators::Error> {
        let mut map: Map<String, String> = Map::new();
        let _ = map.insert("type".into(), "api_token".into());
        for pair in list {
            let pair = StringMapping::with_separator(&pair, ':')?;
            map.insert(pair.key().to_string(), pair.value().to_string());
        }
        Ok(map)
    }
}


impl CloudflareCliCconfig {
    pub fn auth<Z: Zone>(self) -> Result<CloudflareAuth<NoZones>, validators::Error> {
        // API token credentials take precedence over global API key credentials
        match self.cloudflare_api_token_credentials.len() {
            1.. => {
                let map = Self::api_token_from_list(
                   &self.cloudflare_api_token_credentials,
                )?;
                
                let mut zone_mapping: IndexMap<String, ZoneAuth> = IndexMap::with_capacity(map.len());
                map
                    .into_iter()
                    .for_each(|(zone, api_token)| {
                        let _ = zone_mapping.insert(zone, ZoneAuth::new(None, api_token) );
                    });
                
                Ok(CloudflareAuth::<NoZones>::new(CloudflareAuthType::ApiToken, zone_mapping))
            }
            0 => {
                if self.cloudflare_global_api_key_credentials.is_none() {
                    return Err(validators::Error::MissingDataError(
                        "No Cloudflare credentials specified",
                    ));
                }
                let map = Self::global_from_str(&self.cloudflare_global_api_key_credentials.unwrap())?;
                let (email, api_key) = map.get_index(1).unwrap();
                let mut zone_mapping: IndexMap<String, ZoneAuth> = IndexMap::with_capacity(1);
                let _ = zone_mapping.insert("global_api_key".into(), ZoneAuth::new(Some(email.to_string()), api_key.to_string()));
                
                Ok(CloudflareAuth::<NoZones>::new(CloudflareAuthType::GlobalApiKey, zone_mapping))
            }
        }
    }
}



// impl TryInto<Map<String, String>> for CloudflareCliCconfig {
//     type Error = ParseError;
//
//     fn try_into(self) -> Result<Map<String, String>, Self::Error> {
//         // The first key of the map is the authentication type.
//         // If type is global api key, only one additional key-value is needed,
//         // to store the email:global_api_key mapping. Use map.get_range(1).
//         // If the type is api_token read to end with map.get_range(1..)
//         let auth_type = (! self.cloudflare_api_token_credentials.is_empty())
//             .then_some(CLOUDFLARE_AUTH_API_TOKEN)
//             .or(Some(CLOUDFLARE_AUTH_GLOBAL_API_KEY)).unwrap();
//
//         Ok(match auth_type {
//             CLOUDFLARE_AUTH_GLOBAL_API_KEY => Self::global_from_str(&self.cloudflare_global_api_key_credentials.as_ref().unwrap())?,
//             CLOUDFLARE_AUTH_API_TOKEN => Self::api_token_from_list(&self.cloudflare_api_token_credentials)?,
//             _ => unreachable!()
//         })
//     }
// }
//

