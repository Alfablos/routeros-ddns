use crate::CLIConfig;
use crate::ddns::{Interface, Subdomain};
use crate::dns::DNSProviderError;
use clap::Args;
use config::ValueKind;
use indexmap::IndexMap;
use std::collections::HashMap;

pub(crate) mod cloudflare;

pub type Result<T> = core::result::Result<T, DNSProviderError>;

pub trait ConfigBuilder {
  // Logical binding, just an associated function
  fn parse_config(
    cli_config: Option<&CLIConfig>,
    mappings: &HashMap<Interface, Vec<Subdomain>>,
    env: &impl Fn(&str) -> std::result::Result<String, std::env::VarError>,
  ) -> Result<AuthData>;
}

pub struct AuthData {
  r#type: String,
  zones: IndexMap<String, String>,
}

impl From<AuthData> for ValueKind {
  fn from(auth: AuthData) -> Self {
    let mut map: IndexMap<String, config::Value> = IndexMap::new();

    map.insert("type".to_string(), auth.r#type.into());
    map.insert("zones".to_string(), auth.zones.into());
    map.into()
  }
}

#[derive(Args, Clone)]
#[group(multiple = false)]
pub(crate) struct ProviderCliAuth {
  /// A single mapping between an email and a Global API Key.
  #[arg(
        long,
        value_name = "EMAIL:API_KEY",
        visible_aliases = ["global-api-credentials", "global-credentials", "api-key"]
  )]
  pub global_api_key_credentials: Option<String>,

  /// Repeatable. Mapping between a zone name and an API token with Zone Read and DNS Read access.
  #[arg(
        long,
        value_name = "ZONE_NAME:API_TOKEN",
        visible_aliases = ["api-token-credentials", "token-map"]
  )]
  pub api_token_credentials: Vec<String>,
}

impl std::fmt::Debug for ProviderCliAuth {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("ProviderCliAuth")
      .field(
        "global_api_key_credentials",
        &self.global_api_key_credentials.is_some(),
      )
      .field("api_token_credentials", &self.api_token_credentials.len())
      .finish()
  }
}
