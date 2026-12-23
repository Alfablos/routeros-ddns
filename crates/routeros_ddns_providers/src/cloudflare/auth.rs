use super::errors::{AuthError, DNSClientError, DNSProviderError};
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use routeros_ddns::validators;
use std::collections::BTreeMap;
use std::str::FromStr;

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
  crate::http::sensitive_header(value)
    .map_err(|_| invalid_auth("Credentials contain invalid HTTP header characters"))
}

/// Cloudflare credentials, parsed from one opaque value with [`str::parse`].
///
/// The value is a comma-separated list of entries, each `METHOD:IDENTITY:SECRET`:
///
/// | Method | Example | Meaning |
/// | --- | --- | --- |
/// | `global` | `global:operator@example.com:KEY` | One Global API Key for the whole account. |
/// | `token` | `token:example.com:TOKEN,token:example.net:TOKEN2` | One API token per zone, with Zone Read and DNS Read access (plus DNS Edit for writes). |
///
/// The two methods cannot be combined, a global key appears once, and each zone
/// appears once. Every record uses the token of its most specific enclosing zone.
///
/// <div class="warning">
///
/// The value contains secrets. `rosddns` reads it from the
/// `ROSDDNS_DNS_PROVIDER_CREDENTIALS` environment variable or the configuration
/// file (`provider.credentials` or `provider.credentials_file`), never from a
/// command-line flag, because every local user can read a process's command
/// line. The credentials are kept in sensitive HTTP headers; `Debug` shows only
/// the method and zones, and parse errors never repeat the value.
///
/// </div>
pub struct CloudflareAuth {
  inner: Inner,
}

enum Inner {
  Global(HeaderMap),
  Tokens(BTreeMap<String, HeaderMap>),
}

impl std::fmt::Debug for CloudflareAuth {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match &self.inner {
      Inner::Global(_) => f
        .debug_struct("CloudflareAuth::Global")
        .finish_non_exhaustive(),
      Inner::Tokens(tokens) => f
        .debug_struct("CloudflareAuth::Tokens")
        .field("zones", &tokens.keys().collect::<Vec<_>>())
        .finish_non_exhaustive(),
    }
  }
}

impl FromStr for CloudflareAuth {
  type Err = DNSProviderError;

  fn from_str(value: &str) -> Result<Self, Self::Err> {
    let mut global = None;
    let mut tokens = BTreeMap::new();
    for entry in value.split(',').map(str::trim) {
      if entry.is_empty() {
        return Err(invalid_auth(
          "Empty credential entry; expected global:EMAIL:KEY or token:ZONE:TOKEN",
        ));
      }
      let (method, mapping) = entry
        .split_once(':')
        .ok_or_else(|| invalid_auth("Credential entries must start with global: or token:"))?;
      match method.trim() {
        "global" => {
          if global.is_some() {
            return Err(invalid_auth("Only one global API key can be supplied"));
          }
          let (email, key) = split_credentials(mapping)?;
          validators::validate_email(email)
            .map_err(|_| invalid_auth("Invalid global API key email"))?;
          let mut headers = HeaderMap::new();
          headers.insert("X-Auth-Email", sensitive_header(email)?);
          headers.insert("X-Auth-Key", sensitive_header(key)?);
          global = Some(headers);
        }
        "token" => {
          let (zone, token) = split_credentials(mapping)?;
          let zone = normalize_zone(zone)?;
          let mut headers = HeaderMap::new();
          headers.insert(AUTHORIZATION, sensitive_header(&format!("Bearer {token}"))?);
          if tokens.insert(zone.clone(), headers).is_some() {
            return Err(DNSProviderError::AuthConfigError {
              provider: "cloudflare".into(),
              error: AuthError::DuplicatedZone(zone),
            });
          }
        }
        _ => {
          return Err(invalid_auth(
            "Unsupported Cloudflare authentication method; use global or token",
          ));
        }
      }
    }
    match (global, tokens.is_empty()) {
      (Some(_), false) => Err(DNSProviderError::AuthConfigError {
        provider: "cloudflare".into(),
        error: AuthError::ConflictingAuthConfig(
          "Global API keys and per-zone API tokens cannot be combined".into(),
        ),
      }),
      (Some(headers), true) => Ok(Self {
        inner: Inner::Global(headers),
      }),
      (None, false) => Ok(Self {
        inner: Inner::Tokens(tokens),
      }),
      (None, true) => Err(invalid_auth("No Cloudflare credentials were supplied")),
    }
  }
}

impl CloudflareAuth {
  /// Authentication method: `global_api_key` or `api_token`. Not secret.
  pub fn method(&self) -> &'static str {
    match self.inner {
      Inner::Global(_) => "global_api_key",
      Inner::Tokens(_) => "api_token",
    }
  }

  pub(super) fn for_name(&self, name: &str) -> Result<(Option<&str>, &HeaderMap), DNSClientError> {
    match &self.inner {
      Inner::Global(headers) => Ok((None, headers)),
      Inner::Tokens(tokens) => tokens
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
