//! Cloudflare DNS provider.
//!
//! [`CloudFlareClient`] implements [`routeros_ddns::provider::Provider`] with
//! GET-only reads; writes return "not implemented yet" until RD-64.

use auth::{invalid_auth, normalize_zone, split_credentials};
use indexmap::IndexMap;
use routeros_ddns::validators;
use std::env::VarError;

mod api;
mod auth;
mod client;
mod errors;
pub use client::CloudFlareClient;
pub use errors::{AuthError, DNSClientError, DNSProviderError, provider_plain_http};

pub(crate) const CLOUDFLARE_DEFAULT_TTL: u32 = 1;
const CLOUDFLARE_BASEURL: &str = "https://api.cloudflare.com/client/v4/";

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

/// Cloudflare credentials gathered from command-line and environment inputs.
///
/// `method` is `global_api_key` (one `global` entry, `email:key`) or
/// `api_token` (one normalized zone per entry). Temporary: RD-61 replaces this
/// with one opaque credential value parsed by `FromStr`.
pub struct CredentialInput {
  /// Authentication method name.
  pub method: String,
  /// Credential per scope (`global` or a zone name); secret values.
  pub zones: IndexMap<String, String>,
}

/// Merge Cloudflare credentials from the CLI and the environment.
///
/// Global keys and tokens cannot be combined. A CLI global key replaces the
/// environment one; CLI tokens override environment tokens for the same zone.
/// Duplicate zones within one source are errors. No message contains a secret.
pub fn credentials_from_inputs(
  cli_global: Option<&str>,
  cli_tokens: &[String],
  env: &impl Fn(&str) -> Result<String, VarError>,
) -> Result<CredentialInput, DNSProviderError> {
  let env_global = environment_credentials("DNS_PROVIDER_GLOBAL_API_KEY_MAPPING", env)?;
  let env_tokens = environment_credentials("DNS_PROVIDER_API_TOKEN_MAPPING", env)?;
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
    validators::validate_email(email).map_err(|_| invalid_auth("Invalid global API key email"))?;
    return Ok(CredentialInput {
      method: "global_api_key".into(),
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
    return Ok(CredentialInput {
      method: "api_token".into(),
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
