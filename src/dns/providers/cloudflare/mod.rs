use crate::{
  CLIConfig, StringMapping,
  validators::{self, validate_email},
};
use clap::builder::Str;
use clap::{Args, Parser};
use config::{Config, ConfigError, Map, Value, ValueKind};
use indexmap::IndexMap;
use std::arch::x86_64::_blci_u32;
use std::collections::HashMap;
use std::fmt::Display;
use std::marker::PhantomData;
use std::str::FromStr;

pub(super) mod api;
pub mod auth;
// pub (super) mod client;
use config;

use crate::dns::DNSProviderError;
use auth::{CloudflareAuth, NoZones, Zone};
// use crate::dns::providers::cloudflare::client::CloudFlareClient;
use crate::dns::providers::{Auth, AuthType, ConfigBuilder, Provider};

pub(super) const CLOUDFLARE_ZONES_BASEURL: &str = "https://api.cloudflare.com/client/v4/zones";
pub(super) const CLOUDFLARE_DEFAULT_TTL: u32 = 1;

pub(crate) struct CloudflareProvider<Z: Zone> {
  // client: CloudFlareClient<Z>,
  _phantom: PhantomData<Z>,
}

// impl<Z: Zone> CloudflareProvider<Z> {
//   pub fn new(auth: CloudflareAuth<Z>) -> Self {
//     Self {
//       client: CloudFlareClient::new(auth),
//     }
//   }
// }

/*
  API token mapping should result in:
  {
    "auth": {
      "type": "api_token",
      "zones": {
        "mydomain.com": "a-long-token",
        "yourdomain.com": "another-long-token",
        "hisdomain.com": "yet-another-long-token"
      }
    }
  }
  while global API key mapping should result in:
  {
    "auth": {
      "type": "global_api_key",
      "email": "me@gmail.com",
      "key": "the-global-api-key",
      "zones": {
        "mydomain.com": "the-global-api-key",
        "yourdomain.com": "the-global-api-key",
        "hisdomain.com": "the-global-api-key"
      }
    }
  }
*/
/// Parses CLI flags and environment to try and build a Cloudflare-compatible config.
impl<Z: crate::dns::providers::cloudflare::auth::Zone> ConfigBuilder for CloudflareProvider<Z> {
  type C = ValueKind;

  fn parse_config(
    cli_config: Option<&CLIConfig>,
    env_config: HashMap<String, String>,
  ) -> crate::dns::providers::Result<Self::C> {
    let mut auth_mapping: HashMap<String, String> = HashMap::new();

    fn fill_hashmap(opt: Option<HashMap<String, String>>, hm: &mut HashMap<String, String>) {
      if let Some(h) = opt {
        hm.extend(h)
      }
    }

    let cli_api_token_credentials = cli_config.and_then(|c| c.get_api_token_credentials());
    fill_hashmap(cli_api_token_credentials, &mut auth_mapping);
    let env_api_token_credentials = env_config
      .get("")
      .and_then(|s| Some(s.split_once(":").unwrap()))
      .into_iter()
      .map(|(k, v)| Some((k.to_string(), v.to_string())))
      .collect::<Option<HashMap<String, String>>>();
    fill_hashmap(env_api_token_credentials, &mut auth_mapping);

    if !auth_mapping.is_empty() {
      return Ok(
        AuthData {
          r#type: "api_token".to_string(),
          zones: Default::default(),
        }
        .into(),
      );
    }

    let cli_global_api_credentials = cli_config.and_then(|c| c.get_global_api_key_credentials());
    let env_global_api_credentials = env_config
      .get("DNS_PROVIDER_GLOBAL_API_KEY")
      .and_then(|s| Some(s.split_once(":").unwrap()))
      .into_iter()
      .map(|(k, v)| Some((k.to_string(), v.to_string())))
      .collect::<Option<HashMap<String, String>>>();

    // if cli_global_api_credentials.or(env_global_api_credentials).is_none() {
    //   return Err()
    // }

    log::error!("shouldn't have got here");
    std::process::exit(0);
  }
}

struct AuthData {
  r#type: String,
  zones: IndexMap<String, String>,
}

impl Into<ValueKind> for AuthData {
  fn into(self) -> ValueKind {
    let mut map: IndexMap<String, config::Value> = IndexMap::new();

    map.insert("type".to_string(), self.r#type.into());
    map.insert("a".to_string(), self.zones.into());
    map.into()
  }
}

// impl<Z> Provider for CloudflareProvider<Z>
// where
//   Z: Zone
// {
//   fn auth<A: Auth>(&self) -> &A {
//     &self.client.auth()
//   }
//
//   fn parse_auth(lines: &[String]) -> HashMap<String, String> {
//
//   }
// }
