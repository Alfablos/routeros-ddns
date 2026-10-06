use crate::CLIConfig;
use crate::ddns::{Interface, Subdomain};
use crate::dns::providers::{AuthData, ConfigBuilder};
use crate::dns::{AuthError, DNSProviderError};
use crate::validators;
use auth::{Zone, invalid_auth, normalize_zone, split_credentials};
use indexmap::IndexMap;
use std::collections::HashMap;
use std::env::VarError;
use std::marker::PhantomData;

mod api;
pub mod auth;
mod client;
pub(crate) use client::CloudFlareClient;

pub(crate) const CLOUDFLARE_DEFAULT_TTL: u32 = 1;
const CLOUDFLARE_BASEURL: &str = "https://api.cloudflare.com/client/v4/";

pub(crate) struct CloudflareProvider<Z: Zone> {
  _phantom: PhantomData<Z>,
}

fn environment_credentials(
  name: &str,
  env: &impl Fn(&str) -> Result<String, VarError>,
) -> Result<Option<String>, DNSProviderError> {
  match env(name) {
    Ok(value) => Ok(Some(value)),
    Err(VarError::NotPresent) => Ok(None),
    Err(VarError::NotUnicode(_)) => Err(invalid_auth("Credentials must be valid UTF-8")),
  }
}

fn token_mappings<'a>(
  mappings: impl Iterator<Item = &'a str>,
) -> Result<IndexMap<String, String>, DNSProviderError> {
  let mut zones = IndexMap::new();
  for mapping in mappings {
    let (zone, token) = split_credentials(mapping)?;
    let zone = normalize_zone(zone)?;
    if zones.insert(zone.clone(), token.to_string()).is_some() {
      return Err(DNSProviderError::AuthConfigError {
        provider: "cloudflare".into(),
        error: AuthError::DuplicatedZone(zone),
      });
    }
  }
  Ok(zones)
}

impl<Z: Zone> ConfigBuilder for CloudflareProvider<Z> {
  fn parse_config(
    cli_config: Option<&CLIConfig>,
    _mappings: &HashMap<Interface, Vec<Subdomain>>,
    env: &impl Fn(&str) -> Result<String, VarError>,
  ) -> crate::dns::providers::Result<AuthData> {
    let env_global = environment_credentials("DNS_PROVIDER_GLOBAL_API_KEY_MAPPING", env)?;
    let env_tokens = environment_credentials("DNS_PROVIDER_API_TOKEN_MAPPING", env)?;
    let cli_auth = cli_config.and_then(|config| config.provider_auth.as_ref());
    let cli_global = cli_auth.and_then(|auth| auth.global_api_key_credentials.as_deref());
    let cli_tokens = cli_auth
      .map(|auth| auth.api_token_credentials.as_slice())
      .unwrap_or(&[]);
    let has_global = cli_global.is_some() || env_global.is_some();
    let has_tokens = !cli_tokens.is_empty() || env_tokens.is_some();

    if has_global && has_tokens {
      return Err(DNSProviderError::AuthConfigError {
        provider: "cloudflare".into(),
        error: AuthError::ConflictingAuthConfig(
          "Global API keys and per-zone API tokens cannot be combined".into(),
        ),
      });
    }
    if let Some(credentials) = cli_global.or(env_global.as_deref()) {
      let (email, key) = split_credentials(credentials)?;
      validators::validate_email(email)
        .map_err(|_| invalid_auth("Invalid global API key email"))?;
      return Ok(AuthData {
        r#type: "global_api_key".into(),
        zones: IndexMap::from([("global".into(), format!("{email}:{key}"))]),
      });
    }
    if has_tokens {
      let mut zones = match env_tokens.as_deref() {
        Some(mapping) => token_mappings(mapping.split(','))?,
        None => IndexMap::new(),
      };
      // CLI values override matching environment zones; duplicates within either source fail.
      zones.extend(token_mappings(cli_tokens.iter().map(String::as_str))?);
      return Ok(AuthData {
        r#type: "api_token".into(),
        zones,
      });
    }
    Err(DNSProviderError::AuthConfigError {
      provider: "cloudflare".into(),
      error: AuthError::MissingAuth {
        dns_provider: "cloudflare".into(),
      },
    })
  }
}
