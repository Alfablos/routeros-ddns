//! DNS provider selection, credential validation, request limits, durations,
//! and client construction.

use super::{ConfigError, RawConfig, Result, root_bundle_from_raw, transport};
use routeros_ddns::ddns::state::ProviderMetadata;
use routeros_ddns::provider::{RequestLimit, RequestLimits};
use routeros_ddns::transport::TransportPolicy;
use routeros_ddns_providers::cloudflare::{CloudFlareClient, CloudflareAuth, DNSProviderError};
use secrecy::{ExposeSecret, SecretString};
use std::fmt::Display;
use std::num::NonZeroU32;
use std::time::Duration;

/// Default retention window for write history entries (30 days).
pub(crate) const DEFAULT_HISTORY_RETENTION: Duration = Duration::from_secs(30 * 86_400);

/// DNS provider selected by `--provider`, `ROSDDNS_DNS_PROVIDER`, or
/// `[provider] name`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DNSProvider {
  /// Cloudflare, from `routeros_ddns_providers`.
  CloudFlare,
}

impl Display for DNSProvider {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::CloudFlare => f.write_str("cloudflare"),
    }
  }
}

impl TryFrom<&str> for DNSProvider {
  type Error = DNSProviderError;

  fn try_from(value: &str) -> std::result::Result<Self, Self::Error> {
    match value.to_ascii_lowercase().as_str() {
      "cloudflare" => Ok(Self::CloudFlare),
      other => Err(DNSProviderError::NoSuchProvider(other.to_owned())),
    }
  }
}

impl TryFrom<String> for DNSProvider {
  type Error = DNSProviderError;

  fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
    Self::try_from(value.as_str())
  }
}

/// Parse the configured DNS provider name.
pub(crate) fn parse_provider(name: Option<&str>) -> Result<DNSProvider> {
  let name = name.ok_or_else(|| ConfigError::Message("No DNS provider was specified".into()))?;
  DNSProvider::try_from(name).map_err(|error| ConfigError::Message(error.to_string()))
}

/// Validate that opaque provider credentials are present and parse cleanly
/// under the selected provider.
pub(crate) fn validate_credentials(
  provider: DNSProvider,
  raw: Option<&str>,
) -> Result<SecretString> {
  let raw = raw.ok_or_else(|| {
    ConfigError::Message(
      "ROSDDNS_DNS_PROVIDER_CREDENTIALS is required; it holds the provider credentials (the configuration file can hold them as provider.credentials or provider.credentials_file)".into(),
    )
  })?;
  match provider {
    DNSProvider::CloudFlare => {
      let _: CloudflareAuth = raw
        .parse()
        .map_err(|error: DNSProviderError| ConfigError::Message(error.to_string()))?;
    }
  }
  Ok(SecretString::from(raw.to_owned()))
}

/// Provider metadata from a raw configuration (lowercased provider name only).
pub fn provider_metadata(config: &RawConfig) -> Result<ProviderMetadata> {
  let name = config
    .dns
    .provider
    .as_deref()
    .ok_or_else(|| ConfigError::Message("No DNS provider was specified".into()))?;
  Ok(ProviderMetadata::new(name))
}

/// Construct the configured DNS provider client from a [`RawConfig`] without
/// discovering zones or contacting the provider API.
///
/// Validates the provider name, opaque credentials, provider transport policy,
/// and request limits before creating the HTTP client.
pub fn provider_from_config(
  config: &RawConfig,
) -> std::result::Result<CloudFlareClient, DNSProviderError> {
  let provider = config
    .dns
    .provider
    .as_deref()
    .ok_or(DNSProviderError::NoProviderSpecified)
    .and_then(DNSProvider::try_from)?;
  let invalid = DNSProviderError::NotEnoughData;
  let credentials = config
    .dns
    .credentials
    .as_deref()
    .ok_or_else(|| invalid("ROSDDNS_DNS_PROVIDER_CREDENTIALS is required".into()))?;
  let root_bundle = root_bundle_from_raw(config).map_err(|error| invalid(error.to_string()))?;
  let transport = transport::resolve_provider_transport(
    config.dns.endpoint.as_deref(),
    &config.provider_transport,
    root_bundle,
  )
  .map_err(|error| invalid(error.to_string()))?;
  let limits = parse_request_limits(config.provider_rate_limit.as_deref())
    .map_err(|error| invalid(error.to_string()))?;
  build_provider(
    provider,
    &SecretString::from(credentials.to_owned()),
    config.dns.endpoint.as_deref(),
    transport,
    limits,
  )
}

/// Build the DNS provider client from already-validated configuration fields.
pub(crate) fn build_provider(
  provider: DNSProvider,
  credentials: &SecretString,
  endpoint: Option<&str>,
  transport: TransportPolicy,
  limits: RequestLimits,
) -> std::result::Result<CloudFlareClient, DNSProviderError> {
  match provider {
    DNSProvider::CloudFlare => {
      let auth: CloudflareAuth = credentials.expose_secret().parse()?;
      CloudFlareClient::new(auth, endpoint, transport)?.with_request_limits(limits)
    }
  }
}

/// Parse provider request limits (`off` or comma-separated `REQUESTS/DURATION`).
pub(crate) fn parse_request_limits(raw: Option<&str>) -> Result<RequestLimits> {
  let Some(value) = raw else {
    return Ok(RequestLimits::Declared);
  };
  let invalid = |reason: &str| {
    ConfigError::Message(format!(
      "--provider-rate-limit / ROSDDNS_PROVIDER_RATE_LIMIT must be REQUESTS/DURATION (for example 1200/5m), repeated for several limits, or off; got {value:?}: {reason}"
    ))
  };
  let parts: Vec<&str> = value.split(',').map(str::trim).collect();
  if parts.contains(&"off") {
    return if parts.len() == 1 {
      Ok(RequestLimits::Off)
    } else {
      Err(invalid("off cannot be combined with limits"))
    };
  }
  let mut limits = Vec::with_capacity(parts.len());
  for part in parts {
    let (requests, duration) = part
      .split_once('/')
      .ok_or_else(|| invalid(&format!("{part:?} has no `/`")))?;
    let requests = requests.parse::<NonZeroU32>().map_err(|_| {
      invalid(&format!(
        "{requests:?} is not a positive number of requests"
      ))
    })?;
    let per = positive_duration(duration).map_err(|reason| invalid(&reason))?;
    limits.push(RequestLimit { requests, per });
  }
  Ok(RequestLimits::Custom(limits))
}

/// Parse an optional provider read interval (`20s`, `1m`, etc.).
pub(crate) fn parse_provider_read_interval(raw: Option<&str>) -> Result<Option<Duration>> {
  let Some(value) = raw else {
    return Ok(None);
  };
  positive_duration(value.trim()).map(Some).map_err(|reason| {
    ConfigError::Message(format!(
      "--provider-read-interval / ROSDDNS_PROVIDER_READ_INTERVAL must be a duration such as 20s or 1m; got {value:?}: {reason}"
    ))
  })
}

/// Parse history retention (`m`, `h`, or `d`), defaulting to 30 days.
pub(crate) fn parse_history_retention(raw: Option<&str>) -> Result<Duration> {
  let Some(value) = raw else {
    return Ok(DEFAULT_HISTORY_RETENTION);
  };
  let invalid = |reason: &str| {
    ConfigError::Message(format!(
      "--history-retention / ROSDDNS_HISTORY_RETENTION must be a duration in minutes, hours or days, such as 30d or 12h; got {value:?}: {reason}"
    ))
  };
  let text = value.trim();
  if !(text.ends_with('m') || text.ends_with('h') || text.ends_with('d')) || text.ends_with("ms") {
    return Err(invalid("use the unit m, h or d"));
  }
  positive_duration(text).map_err(|reason| invalid(&reason))
}

/// Parse a positive integer paired with unit `ms`, `s`, `m`, `h`, or `d`.
fn positive_duration(text: &str) -> std::result::Result<Duration, String> {
  let digits = text.trim_end_matches(|character: char| character.is_ascii_alphabetic());
  let amount: u64 = digits
    .parse()
    .map_err(|_| format!("{text:?} is not a duration such as 5m"))?;
  let duration = match &text[digits.len()..] {
    "ms" => Duration::from_millis(amount),
    "s" => Duration::from_secs(amount),
    "m" => Duration::from_secs(amount.saturating_mul(60)),
    "h" => Duration::from_secs(amount.saturating_mul(3600)),
    "d" => Duration::from_secs(amount.saturating_mul(86_400)),
    unit => {
      return Err(format!(
        "unknown duration unit {unit:?}; use ms, s, m, h or d"
      ));
    }
  };
  if duration.is_zero() {
    return Err("the duration must be longer than zero".into());
  }
  Ok(duration)
}
