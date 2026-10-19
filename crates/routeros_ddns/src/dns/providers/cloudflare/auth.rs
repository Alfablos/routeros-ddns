use crate::dns::{AuthError, DNSClientError, DNSProviderError};
use crate::validators;
use config::Config;
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use std::collections::BTreeMap;

pub trait Zone {}
pub struct NoZones;
impl Zone for NoZones {}

// Credentials live only in sensitive HTTP headers, never Debug or serialized state.
pub(super) enum CloudflareAuth {
  Global(HeaderMap),
  Tokens(BTreeMap<String, HeaderMap>),
}

pub(super) fn invalid_auth(message: &str) -> DNSProviderError {
  DNSProviderError::AuthConfigError {
    provider: "cloudflare".into(),
    error: AuthError::MissingAuthConfig {
      dns_provider: "cloudflare".into(),
      auth_type: "configured credentials".into(),
      message: message.into(),
    },
  }
}

pub(super) fn normalize_zone(zone: &str) -> Result<String, DNSProviderError> {
  validators::domains::normalize_domain(zone)
    .map_err(|_| invalid_auth("Invalid DNS zone in authentication mapping"))
}

pub(super) fn split_credentials(mapping: &str) -> Result<(&str, &str), DNSProviderError> {
  let (identity, secret) = mapping
    .split_once(':')
    .ok_or_else(|| invalid_auth("Credentials must use an identity:secret mapping"))?;
  let (identity, secret) = (identity.trim(), secret.trim());
  if identity.is_empty() || secret.is_empty() || secret.contains(':') {
    return Err(invalid_auth(
      "Credentials require a nonempty identity and secret",
    ));
  }
  Ok((identity, secret))
}

fn sensitive_header(value: &str) -> Result<HeaderValue, DNSProviderError> {
  let mut header = HeaderValue::from_str(value)
    .map_err(|_| invalid_auth("Credentials contain invalid HTTP header characters"))?;
  header.set_sensitive(true);
  Ok(header)
}

impl CloudflareAuth {
  pub(super) fn from_config(config: &Config) -> Result<Self, DNSProviderError> {
    let method = config
      .get_string("dns.auth.type")
      .map_err(|_| invalid_auth("Missing authentication method"))?;
    let zones = config
      .get::<BTreeMap<String, String>>("dns.auth.zones")
      .map_err(|_| invalid_auth("Missing authentication mapping"))?;
    match method.as_str() {
      "global_api_key" => {
        if zones.len() != 1 {
          return Err(invalid_auth(
            "Global API key requires one global credential mapping",
          ));
        }
        let value = zones
          .get("global")
          .ok_or_else(|| invalid_auth("Missing global API key credential mapping"))?;
        let (email, key) = split_credentials(value)?;
        validators::validate_email(email)
          .map_err(|_| invalid_auth("Invalid global API key email"))?;
        let mut headers = HeaderMap::new();
        headers.insert("X-Auth-Email", sensitive_header(email)?);
        headers.insert("X-Auth-Key", sensitive_header(key)?);
        Ok(Self::Global(headers))
      }
      "api_token" => {
        if zones.is_empty() {
          return Err(invalid_auth("At least one zone token is required"));
        }
        let mut tokens = BTreeMap::new();
        for (zone, token) in zones {
          let zone = normalize_zone(&zone)?;
          if token.is_empty() || token.trim() != token || token.contains(':') {
            return Err(invalid_auth("Invalid zone API token"));
          }
          let mut headers = HeaderMap::new();
          headers.insert(AUTHORIZATION, sensitive_header(&format!("Bearer {token}"))?);
          if tokens.insert(zone.clone(), headers).is_some() {
            return Err(DNSProviderError::AuthConfigError {
              provider: "cloudflare".into(),
              error: AuthError::DuplicatedZone(zone),
            });
          }
        }
        Ok(Self::Tokens(tokens))
      }
      _ => Err(invalid_auth("Unsupported Cloudflare authentication method")),
    }
  }

  pub(super) fn for_name(&self, name: &str) -> Result<(Option<&str>, &HeaderMap), DNSClientError> {
    match self {
      Self::Global(headers) => Ok((None, headers)),
      Self::Tokens(tokens) => tokens
        .iter()
        .filter(|(zone, _)| name_in_zone(name, zone))
        .max_by_key(|(zone, _)| zone.len())
        .map(|(zone, headers)| (Some(zone.as_str()), headers))
        .ok_or_else(|| DNSClientError::ZoneNotFound(format!("no configured token for {name}"))),
    }
  }
}

pub(super) fn name_in_zone(name: &str, zone: &str) -> bool {
  name == zone
    || name
      .strip_suffix(zone)
      .is_some_and(|prefix| prefix.ends_with('.'))
}
