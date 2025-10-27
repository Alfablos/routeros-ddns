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
use std::env::VarError;
use std::fmt::Display;
use std::marker::PhantomData;
use std::str::FromStr;

pub(super) mod api;
pub mod auth;
// pub (super) mod client;
use config;
use config::builder::DefaultState;
use crate::dns::DNSProviderError;
use auth::{CloudflareAuth, NoZones, Zone};
use crate::ddns::{Interface, Subdomain};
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
    mappings: &HashMap<Interface, Vec<Subdomain>>
  ) -> crate::dns::providers::Result<Self::C> {

    if mappings.is_empty() {
      return Err(DNSProviderError::NotEnoughData("error while building cloudflare authentication. No mapping between interfaces and domains have been provided via env or CLI, I can't validate authentication data against an empty list of domains.".into()))
    }

    let mut auth_mapping: HashMap<String, String> = HashMap::new();

    let fill_hashmap = |opt| {
      if let Some(h) = opt {
        // extend() OVERWRITES k, v pairs!
        auth_mapping.extend(h)
      }
    };

    // tries to split the content of the DNS_PROVIDER_API_TOKEN_MAPPING env variable into k, v pairs of `zone:token`, trimming spaces if any
    // Example: DNS_PROVIDER_API_TOKEN_MAPPING="my.domain.com:abcdefg,your.domain.com:hijklmnop, test.example.com:qrstuvz" becomes:
    // {
    //   "my.domain.com": "abcdefg",
    //   "your.domain.com": "hijklmnop",
    //   "test.example.com": "qrstuvz"
    // }
    let env_api_token_credentials = if let Some(env_mapping) = std::env::var("DNS_PROVIDER_API_TOKEN_MAPPING").ok() {
      let each = env_mapping.split(",");
      let mut map = HashMap::new();
      for kv in each {
        let validation = validators::validate_colon_mapping(kv);
        if validation.is_err() {
          return Err(DNSProviderError::ParseError {
            offending: kv.to_string(),
            error: validation.unwrap_err(),
          })
        }
        let split = kv.split_once(':').expect("Already validated");
        if let Some(already) = map.insert(split.0.to_string(), split.1.to_string()) {
          return Err(DNSProviderError::ConflictingProvidersConfig)
        }
      }
      Some(map)
    } else {
      None
    };

    fill_hashmap(env_api_token_credentials);

    let cli_api_token_credentials = cli_config.and_then(|c| c.get_api_token_credentials());
    fill_hashmap(cli_api_token_credentials);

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
    fill_hashmap(cli_global_api_credentials);

    let env_global_api_credentials = std::env::var("DNS_PROVIDER_GLOBAL_API_KEY")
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
    map.insert("auth".to_string(), self.zones.into());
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
