use crate::dns::DNSProviderError;
use crate::dns::providers::cloudflare::auth::{CloudflareAuth, NoZones, Zone};
use crate::validators::validate_email;
use crate::{CLIConfig, StringMapping, validators};
use async_trait::async_trait;
use clap::Args;
use config::{self, ValueKind};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use crate::configuration::Source;
use crate::ddns::{Interface, Subdomain};

pub(crate) mod cloudflare;

pub type Result<T> = core::result::Result<T, DNSProviderError>;

#[async_trait]
pub trait Provider: ConfigBuilder {
  fn auth<A: Auth>(&self) -> &A;
  // fn sync(&self) -> Result<(), anyhow::Error>;
  /// Parses the given lines as a hashmap of <zone_name>:<token>
  fn parse_auth(lines: &[String]) -> HashMap<String, String>;
}

pub trait Auth {
  fn zones(&self) -> Vec<String>;
  fn zone_mapping(&self) -> HashMap<String, String>;
  // fn to_headers(&self, auth: Option<&ZoneAuth>) -> Result<HashMap<&'static str, String>>;
  fn r#type(&self) -> &AuthMethod;
}

pub trait ConfigBuilder {
  // Logical binding, just an associated function
  fn parse_config(
    cli_config: Option<&CLIConfig>,
    mappings: &HashMap<Interface, Vec<Subdomain>>
  ) -> Result<AuthData>;
}



#[derive(Debug, Clone, Serialize)]
pub enum AuthMethod {
  /// One token per zone
  ZonesApiToken(HashMap<String, String>),
  GlobalApiKey {
    email: Option<String>,
    key: String,
  },
}


pub struct AuthData {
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


#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ZoneAuth {
  id: Option<String>,
  api_token: String,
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

pub enum Providers {
  Cloudflare,
}
/* CLI */

#[derive(Args, Clone, Debug)]
#[group(multiple = false)]
pub(crate) struct ProviderCliAuth {
  /// A single mapping between an email and a Global API Key.
  #[arg(
        long,
        value_name = "EMAIL:API_KEY",
        visible_aliases = ["global-api-credentials", "global-credentials", "api-key"]
  )]
  pub global_api_key_credentials: Option<String>,

  /// Repeatable. Mapping between A ZONE NAME and an API token with (read and) write access to that zone.
  #[arg(
        long,
        value_name = "ZONE_NAME:API_TOKEN",
        visible_aliases = ["api-token-credentials", "token-map"]
  )]
  pub api_token_credentials: Vec<String>,
}
