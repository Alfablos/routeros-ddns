//! Cloudflare GET-only observations with per-read zone discovery.
//!
//! Authentication is either one global email/API-key header set or normalized
//! zone-to-bearer-token mappings, never both. Token selection uses the longest
//! label-boundary suffix covering each requested name; there is no credential
//! fallback when that token lacks access or its zone cannot be discovered.
//! Zone discovery is deferred until reads so temporary visibility failures become
//! observations that polling can retry, not construction-time cached absence.
//!
//! See [provider-read lifecycle](../../../../../../architecture.html#provider-reads)
//! and [transport limits](../../../../../../operator-guide.html#transport-security).

use super::api::{CFRecordResponse, CFResponse, CFZone};
use super::auth::CloudflareAuth;
use super::errors::{DNSClientError, DNSProviderError, Result};
use super::{CLOUDFLARE_BASEURL, CLOUDFLARE_DEFAULT_TTL};
use reqwest::header::HeaderMap;
use reqwest::{Client, Method, Url};
use routeros_ddns::ddns::state::RecordKey;
use routeros_ddns::provider::{
  NewRecord, Provider, ProviderError, ProviderRecord, ReadResult, RecordChange, RecordId,
  SettingKind, SettingSpec, SettingValue,
};
use routeros_ddns::transport::{TransportError, TransportPolicy};
use routeros_ddns::validators;
use serde::de::DeserializeOwned;
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::time::Duration;

/// Read-only HTTP client; credentials remain in sensitive authentication headers.
pub struct CloudFlareClient {
  inner: Client,
  auth: CloudflareAuth,
  zones_url: Url,
}

impl CloudFlareClient {
  /// Build the client locally, without network discovery.
  ///
  /// `endpoint` defaults to Cloudflare's API base; a custom HTTP(S) base URL with a
  /// host is accepted for controlled fixtures, and its path is preserved. URL
  /// credentials, query and fragment are rejected. Endpoint validation is not a
  /// host allowlist: a custom endpoint receives the credentials.
  ///
  /// `transport` is checked against the endpoint before anything else (see
  /// [`TransportPolicy`]): an extra CA is added to the normal roots, unverified TLS
  /// keeps HTTPS, and plain HTTP needs [`TransportPolicy::Http`].
  ///
  /// <div class="warning">
  ///
  /// An `http://` endpoint sends the credentials without encryption, and
  /// [`TransportPolicy::Unverified`] lets anyone on the path impersonate Cloudflare.
  /// `rosddns` selects them only with `--allow-provider-http` or
  /// `--skip-provider-tls-verify`, and prints a warning.
  ///
  /// </div>
  ///
  /// Redirects are disabled and each request has a 30-second timeout. There is no
  /// retry, backoff or rate limiter yet (RD-67); polling owns the next attempt.
  pub fn new(
    auth: CloudflareAuth,
    endpoint: Option<&str>,
    transport: TransportPolicy,
  ) -> std::result::Result<Self, DNSProviderError> {
    let endpoint = Url::parse(endpoint.unwrap_or(CLOUDFLARE_BASEURL))
      .map_err(|_| Self::build_error("Invalid dns.endpoint URL"))?;
    if !matches!(endpoint.scheme(), "https" | "http")
      || endpoint.host_str().is_none()
      || !endpoint.username().is_empty()
      || endpoint.password().is_some()
      || endpoint.query().is_some()
      || endpoint.fragment().is_some()
    {
      return Err(Self::build_error(
        "dns.endpoint must be an HTTP(S) base URL without credentials, query, or fragment",
      ));
    }
    // Refuse a forbidden transport before this client can send credentials.
    transport
      .validate_endpoint(&endpoint)
      .map_err(|error| match error {
        TransportError::HttpNotPermitted => Self::build_error(
          "The DNS provider endpoint uses http://, which sends provider credentials without TLS encryption; plain HTTP requires an explicit permission",
        ),
        error => Self::build_error(&error.to_string()),
      })?;
    let base = format!("{}/", endpoint.as_str().trim_end_matches('/'));
    let zones_url = Url::parse(&base)
      .and_then(|url| url.join("zones"))
      .map_err(|_| Self::build_error("Invalid dns.endpoint base path"))?;
    let builder = Client::builder()
      .redirect(reqwest::redirect::Policy::none())
      .timeout(Duration::from_secs(30));
    let inner = apply_transport(builder, &transport)
      .map_err(|error| Self::build_error(&error.to_string()))?
      .build()
      .map_err(|error| DNSProviderError::ClientBuildError {
        provider: "cloudflare".into(),
        error: DNSClientError::HTTPClientError(error.without_url()),
      })?;
    Ok(Self {
      inner,
      auth,
      zones_url,
    })
  }

  /// Keep configuration diagnostics static so malformed secret-bearing input is
  /// not echoed through a URL parser's error text.
  fn build_error(message: &str) -> DNSProviderError {
    DNSProviderError::ClientBuildError {
      provider: "cloudflare".into(),
      error: DNSClientError::ParseError(message.into()),
    }
  }

  /// Collect every page or fail the whole read; partial pages cannot prove absence.
  ///
  /// Sends GET with page/per_page=50. Requires successful HTTP status, valid JSON,
  /// success=true, no API errors, a result list and pagination metadata. Returned
  /// page numbers and total-page counts must agree across the read; an empty
  /// zero-page result is allowed. Network errors omit URLs, JSON errors omit bodies,
  /// and API diagnostics expose numeric codes only, not echoed credential text.
  async fn paginate<R: DeserializeOwned>(&self, url: Url, headers: &HeaderMap) -> Result<Vec<R>> {
    let mut page = 1;
    let mut total_pages = None;
    let mut results = Vec::new();
    loop {
      // There is intentionally no general-purpose request method or mutation body.
      let response = self
        .inner
        .get(url.clone())
        .headers(headers.clone())
        .query(&[("page", page), ("per_page", 50)])
        .send()
        .await
        .map_err(|error| DNSClientError::HTTPClientError(error.without_url()))?;
      if !response.status().is_success() {
        return Err(DNSClientError::BadStatusCode {
          method: Method::GET,
          url: url.to_string(),
          status_code: response.status(),
        });
      }
      let response = response.json::<CFResponse<R>>().await.map_err(|_| {
        DNSClientError::UnexpectedResponse("Invalid Cloudflare response JSON".into())
      })?;
      if !response.success || !response.errors.is_empty() {
        // Error bodies can echo submitted credentials. Numeric API codes are safe to report.
        let mut errors: Vec<String> = response
          .errors
          .iter()
          .map(
            |error| match error.get("code").and_then(serde_json::Value::as_u64) {
              Some(code) => format!("Cloudflare API error {code}"),
              None => "Cloudflare reported an error without a numeric code".into(),
            },
          )
          .collect();
        if errors.is_empty() {
          errors.push("Cloudflare reported success=false without error details".into());
        }
        return Err(DNSClientError::ErrorsInResponse {
          method: Method::GET,
          url: url.to_string(),
          errors,
        });
      }
      let result = response.result.ok_or_else(|| {
        DNSClientError::UnexpectedResponse("Cloudflare response has no result list".into())
      })?;
      let info = response.result_info.ok_or_else(|| {
        DNSClientError::UnexpectedResponse("Cloudflare response has no pagination metadata".into())
      })?;
      if info.page != page
        || (info.total_pages == 0 && !result.is_empty())
        || (info.total_pages > 0 && info.total_pages < page)
        || total_pages.is_some_and(|total| total != info.total_pages)
      {
        return Err(DNSClientError::UnexpectedResponse(
          "Cloudflare returned inconsistent pagination metadata".into(),
        ));
      }
      results.extend(result);
      total_pages = Some(info.total_pages);
      if page >= info.total_pages {
        return Ok(results);
      }
      page += 1;
    }
  }
}

/// Apply a transport policy to a `reqwest` client builder.
///
/// Same rules as the RouterOS client in the core library; the duplication is
/// accepted so that no public `reqwest` helper ties the core API to `reqwest`
/// versions (RD-43).
fn apply_transport(
  builder: reqwest::ClientBuilder,
  transport: &TransportPolicy,
) -> std::result::Result<reqwest::ClientBuilder, TransportError> {
  let mut builder = builder.https_only(!matches!(transport, TransportPolicy::Http));
  if let Some(pem) = transport.ca_pem()? {
    let certificates =
      reqwest::Certificate::from_pem_bundle(&pem).map_err(|_| TransportError::CaInvalid)?;
    if certificates.is_empty() {
      return Err(TransportError::CaInvalid);
    }
    builder = builder.tls_certs_merge(certificates);
  }
  if matches!(transport, TransportPolicy::Unverified) {
    builder = builder.tls_danger_accept_invalid_certs(true);
  }
  Ok(builder)
}

/// Settings Cloudflare accepts besides name, address and TTL.
const SETTINGS: &[SettingSpec] = &[
  SettingSpec {
    key: "proxied",
    kind: SettingKind::Bool,
    create_default: Some(SettingValue::Bool(false)),
  },
  SettingSpec {
    key: "comment",
    kind: SettingKind::Text { clearable: true },
    create_default: None,
  },
];

impl CloudFlareClient {
  /// Look up one zone by its exact name; `None` when these credentials see no such zone.
  ///
  /// Uses `GET /zones?name=<zone>`. It never lists the account's zones (privacy rule
  /// of the provider contract), so a global API key costs one request per candidate.
  async fn zone_by_name(
    &self,
    zone: &str,
    headers: &HeaderMap,
  ) -> std::result::Result<Option<CFZone>, ProviderError> {
    let mut url = self.zones_url.clone();
    url.query_pairs_mut().append_pair("name", zone);
    let zones: Vec<CFZone> = self
      .paginate(url, headers)
      .await
      .map_err(|error| classify(error, Some(zone)))?;
    let mut matching = Vec::new();
    for mut candidate in zones {
      candidate.name = validators::domains::normalize_domain(&candidate.name)
        .map_err(|_| ProviderError::Other("Cloudflare returned an invalid zone name".into()))?;
      if candidate.id.is_empty() {
        return Err(ProviderError::Other(
          "Cloudflare returned an empty zone ID".into(),
        ));
      }
      if candidate.name == zone {
        matching.push(candidate);
      }
    }
    match matching.len() {
      0 => Ok(None),
      1 => Ok(matching.pop()),
      _ => Err(ProviderError::Other(
        format!("Ambiguous Cloudflare zone {zone}").into(),
      )),
    }
  }

  /// Find the zone that contains `name`, trying the longest candidate first.
  ///
  /// With a token the zone is the configured one. With a global API key each
  /// parent name with at least two labels is looked up by name until one exists;
  /// `cache` keeps the answers of this read, so names in one zone share lookups.
  async fn zone_for(
    &self,
    name: &str,
    configured: Option<&str>,
    headers: &HeaderMap,
    cache: &mut BTreeMap<String, Option<CFZone>>,
  ) -> std::result::Result<CFZone, ProviderError> {
    let candidates: Vec<String> = match configured {
      Some(zone) => vec![zone.to_string()],
      None => {
        let labels: Vec<&str> = name.split('.').collect();
        (0..labels.len().saturating_sub(1))
          .map(|start| labels[start..].join("."))
          .collect()
      }
    };
    for candidate in candidates {
      if !cache.contains_key(&candidate) {
        let zone = self.zone_by_name(&candidate, headers).await?;
        cache.insert(candidate.clone(), zone);
      }
      if let Some(Some(zone)) = cache.get(&candidate) {
        return Ok(CFZone {
          id: zone.id.clone(),
          name: zone.name.clone(),
        });
      }
    }
    Err(ProviderError::AccessDenied {
      zone: configured.map(str::to_string),
      detail: format!("no Cloudflare zone visible to these credentials contains {name}"),
    })
  }

  /// Read the exact-name A records of one name in one zone.
  async fn records_for(
    &self,
    key: &RecordKey,
    zone: &CFZone,
    headers: &HeaderMap,
  ) -> std::result::Result<Vec<ProviderRecord>, ProviderError> {
    let mut url = self.zones_url.clone();
    url
      .path_segments_mut()
      .map_err(|_| ProviderError::Other("Invalid Cloudflare zones URL".into()))?
      .push(&zone.id)
      .push("dns_records");
    url
      .query_pairs_mut()
      .append_pair("name.exact", key.name())
      .append_pair("type", "A")
      .append_pair("match", "all");
    let found: Vec<CFRecordResponse> = self
      .paginate(url, headers)
      .await
      .map_err(|error| classify(error, Some(&zone.name)))?;
    let mut records = Vec::new();
    for record in found {
      if record.r#type() != "A"
        || !record
          .name()
          .trim_end_matches('.')
          .eq_ignore_ascii_case(key.name())
      {
        continue;
      }
      let address = record.content().parse::<Ipv4Addr>();
      let (false, Ok(address)) = (record.id().is_empty(), address) else {
        return Err(ProviderError::Other(
          format!("Invalid Cloudflare A record for {}", key.name()).into(),
        ));
      };
      let mut settings = BTreeMap::new();
      if let Some(proxied) = record.proxied() {
        settings.insert("proxied".to_string(), SettingValue::Bool(*proxied));
      }
      if let Some(comment) = record.comment() {
        settings.insert("comment".to_string(), SettingValue::Text(comment.clone()));
      }
      records.push(ProviderRecord {
        id: RecordId::new(format!("{}/{}", zone.id, record.id())),
        key: key.clone(),
        address: address.into(),
        ttl: record.ttl(),
        settings,
      });
    }
    Ok(records)
  }
}

/// Classify a Cloudflare failure by who can fix it (see [`ProviderError`]).
///
/// The detail never contains a credential: request URLs carry zone IDs and names,
/// credentials travel only in sensitive headers, and response bodies are not quoted.
fn classify(error: DNSClientError, zone: Option<&str>) -> ProviderError {
  let detail = error.to_string();
  match &error {
    DNSClientError::BadStatusCode { status_code, .. } => match status_code.as_u16() {
      401 => ProviderError::CredentialsRejected { detail },
      403 => ProviderError::AccessDenied {
        zone: zone.map(str::to_string),
        detail,
      },
      429 | 500..=599 => ProviderError::Temporary {
        detail,
        retry_after: None,
      },
      400 | 422 => ProviderError::InvalidRequest { detail },
      _ => ProviderError::Other(detail.into()),
    },
    DNSClientError::HTTPClientError(_) => ProviderError::Temporary {
      detail,
      retry_after: None,
    },
    DNSClientError::ZoneNotFound(_) => ProviderError::AccessDenied {
      zone: zone.map(str::to_string),
      detail,
    },
    _ => ProviderError::Other(detail.into()),
  }
}

/// Error for the write methods until they are implemented and tested (RD-64).
/// The application never calls them in this version.
fn not_implemented() -> ProviderError {
  ProviderError::Other("Cloudflare writes are not implemented yet".into())
}

impl Provider for CloudFlareClient {
  fn name(&self) -> &str {
    "cloudflare"
  }

  /// Reads the exact-name A records of each requested name.
  ///
  /// Names are grouped by the credential that covers them: the longest
  /// label-boundary token zone, or the global API key. Zones are looked up by
  /// name (`GET /zones?name=`), never listed. Each failure stays with the names it
  /// affects: a rejected token fails only the names in its zone, a name no
  /// credential covers fails as [`ProviderError::AccessDenied`], and the other
  /// names are still read. Multiple valid records for one name are all returned;
  /// the controller reports them as ambiguous instead of choosing one.
  async fn read(&self, names: &[RecordKey]) -> std::result::Result<ReadResult, ProviderError> {
    let mut result = ReadResult::default();
    let mut groups: BTreeMap<Option<&str>, (&HeaderMap, BTreeSet<RecordKey>)> = BTreeMap::new();
    for key in names {
      if key.ip_version() != 4 {
        result.failures.insert(
          key.clone(),
          ProviderError::InvalidRequest {
            detail: format!(
              "Cloudflare reads support IPv4 (A records) only: {}",
              key.name()
            ),
          },
        );
        continue;
      }
      match self.auth.for_name(key.name()) {
        Ok((zone, headers)) => {
          groups
            .entry(zone)
            .or_insert_with(|| (headers, BTreeSet::new()))
            .1
            .insert(key.clone());
        }
        Err(error) => {
          result.failures.insert(key.clone(), classify(error, None));
        }
      }
    }
    for (configured, (headers, keys)) in groups {
      let mut cache = BTreeMap::new();
      for key in keys {
        let records = match self
          .zone_for(key.name(), configured, headers, &mut cache)
          .await
        {
          Ok(zone) => self.records_for(&key, &zone, headers).await,
          Err(error) => Err(error),
        };
        match records {
          Ok(records) => result.records.extend(records),
          Err(error) => {
            result.failures.insert(key, error);
          }
        }
      }
    }
    Ok(result)
  }

  async fn create(
    &self,
    _record: &NewRecord,
  ) -> std::result::Result<ProviderRecord, ProviderError> {
    Err(not_implemented())
  }

  async fn update(
    &self,
    _id: &RecordId,
    _change: &RecordChange,
  ) -> std::result::Result<ProviderRecord, ProviderError> {
    Err(not_implemented())
  }

  async fn delete(&self, _id: &RecordId) -> std::result::Result<(), ProviderError> {
    Err(not_implemented())
  }

  fn settings(&self) -> &[SettingSpec] {
    SETTINGS
  }

  /// Cloudflare accepts 1 ("automatic") or 30 to 86400 seconds; 30 to 59 seconds
  /// require an Enterprise plan, which this check cannot see.
  fn validate_ttl(&self, ttl: u32) -> std::result::Result<(), ProviderError> {
    if ttl == 1 || (30..=86400).contains(&ttl) {
      Ok(())
    } else {
      Err(ProviderError::InvalidSetting {
        key: "ttl".into(),
        detail: format!("Cloudflare accepts 1 (automatic) or 30 to 86400 seconds, not {ttl}"),
      })
    }
  }

  fn default_ttl(&self) -> Option<u32> {
    Some(CLOUDFLARE_DEFAULT_TTL)
  }
}
