//! Provider credential options and their conversion into configuration values.
//!
//! Temporary: Cloudflare-specific options stay here until RD-61 replaces them
//! with `--provider-credentials` and one opaque value parsed by the provider.

use crate::configuration::cli::CLIConfig;
use clap::Args;
use config::ValueKind;
use indexmap::IndexMap;
use routeros_ddns_providers::cloudflare::{DNSProviderError, credentials_from_inputs};

/// Merged provider authentication: method name and credential per scope.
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

/// Cloudflare credentials from the CLI options and the environment.
pub fn cloudflare_auth(
  cli: Option<&CLIConfig>,
  env: &impl Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<AuthData, DNSProviderError> {
  let cli_auth = cli.and_then(|config| config.provider_auth.as_ref());
  let input = credentials_from_inputs(
    cli_auth.and_then(|auth| auth.global_api_key_credentials.as_deref()),
    cli_auth
      .map(|auth| auth.api_token_credentials.as_slice())
      .unwrap_or(&[]),
    env,
  )?;
  Ok(AuthData {
    r#type: input.method,
    zones: input.zones,
  })
}

#[derive(Args, Clone)]
#[group(multiple = false)]
pub struct ProviderCliAuth {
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
