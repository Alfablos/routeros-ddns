//! Cloudflare DNS client for exact-name A record reads and create, update,
//! delete, and batch writes.
//!
//! Authentication uses either a single global email and API key or per-zone
//! bearer tokens, never both. When using tokens, each requested record uses the
//! token whose configured zone is the longest matching DNS suffix for that
//! record name; if that token lacks access or its zone cannot be found, the
//! client does not fall back to another token. Zone IDs are looked up during
//! reads rather than during client construction, so temporary Cloudflare
//! visibility or network failures are retried on later polling cycles instead of
//! being cached as missing zones at startup.
//!
//! See [provider-read lifecycle](../../../../../../architecture.html#provider-reads)
//! and [transport limits](../../../../../../operator-guide.html#transport-security).

use super::api::{CFBatchResult, CFRecordResponse, CFResponse, CFSingleResponse, CFZone};
use super::auth::CloudflareAuth;
use super::errors::{DNSClientError, DNSProviderError, Result};
use super::{
  CLOUDFLARE_BASEURL, CLOUDFLARE_DEFAULT_TTL, PROVIDER_DISPLAY, PROVIDER_NAME, declared_limits,
};
use crate::http::{self, ClientBuildError, RequestGate, retry_after};
use reqwest::header::HeaderMap;
use reqwest::{Client, Method, Url};
use routeros_ddns::ddns::state::RecordKey;
use routeros_ddns::provider::{
  Change, ChangeOutcome, NewRecord, Provider, ProviderError, ProviderRecord, ReadResult,
  RecordChange, RecordId, RequestLimit, RequestLimits, RequestPlan, SettingChange, SettingKind,
  SettingSpec, SettingValue, WriteCheck,
};
use routeros_ddns::telemetry;
use routeros_ddns::transport::{TransportError, TransportPolicy};
use routeros_ddns::validators;
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::time::Duration;
use tracing::Instrument;
use tracing::field::Empty;

/// Cloudflare v4 HTTP client; credentials remain in sensitive authentication headers.
pub struct CloudFlareClient {
  inner: Client,
  auth: CloudflareAuth,
  zones_url: Url,
  /// Zone names by zone identifier, learned from zone lookups; chooses the token
  /// for updates and deletes, which know only the zone identifier.
  zone_names: Mutex<BTreeMap<String, String>>,
  /// Request limits, `Retry-After` blocks and retries for every request.
  gate: RequestGate,
}

/// Each request's timeout. The 429 check also counts requests admitted this long
/// before a window, because they can still reach Cloudflare inside it.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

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
  /// Redirects are disabled and each request has a 30-second timeout. Requests
  /// respect Cloudflare's documented limits, `Retry-After` and a bounded retry
  /// policy; see [`Self::with_request_limits`] to change the limits.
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
    let inner = http::build_client(&transport, REQUEST_TIMEOUT).map_err(|error| match error {
      ClientBuildError::Transport(error) => Self::build_error(&error.to_string()),
      ClientBuildError::Http(error) => DNSProviderError::ClientBuildError {
        provider: "cloudflare".into(),
        error: DNSClientError::HTTPClientError(error),
      },
    })?;
    Ok(Self {
      inner,
      auth,
      zones_url,
      zone_names: Mutex::new(BTreeMap::new()),
      gate: RequestGate::new(
        PROVIDER_NAME,
        PROVIDER_DISPLAY,
        declared_limits(),
        &RequestLimits::Declared,
        REQUEST_TIMEOUT,
      )
      .map_err(|error| Self::build_error(&error))?,
    })
  }

  /// Replace the request limits, which default to Cloudflare's documented ones:
  /// 1,200 requests per 5 minutes per user or token and 200 per second per IP.
  ///
  /// Every request waits until it fits every limit in any sliding window, exactly;
  /// a limit only delays requests, it never fails them. [`RequestLimits::Off`]
  /// sends requests as fast as the cycle asks.
  ///
  /// <div class="warning">
  ///
  /// Whatever the choice, the client always honours HTTP 429 and `Retry-After`,
  /// and retries a temporary failure at most 3 times in total. Cloudflare counts
  /// the requests of every client of the same account, and this client sees only
  /// its own: when other tools use the account, choose a lower limit. An HTTP 429
  /// that our own count cannot explain is logged as a warning that says so.
  ///
  /// </div>
  pub fn with_request_limits(
    mut self,
    limits: RequestLimits,
  ) -> std::result::Result<Self, DNSProviderError> {
    self.gate = RequestGate::new(
      PROVIDER_NAME,
      PROVIDER_DISPLAY,
      declared_limits(),
      &limits,
      REQUEST_TIMEOUT,
    )
    .map_err(|error| Self::build_error(&error))?;
    Ok(self)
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
      // A GET can always be repeated, so the gate may retry it.
      let body = self
        .gate
        .run(true, |attempt| {
          let request = self
            .inner
            .get(url.clone())
            .headers(headers.clone())
            .query(&[("page", page), ("per_page", 50)]);
          send_attempt(request, Method::GET, &url, attempt)
        })
        .await?;
      let response: CFResponse<R> = decode(&body)?;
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

/// The longest record comment Cloudflare accepts on every plan: the Free-plan
/// limit, in characters (paid plans allow 500).
const COMMENT_LIMIT: usize = 100;

/// First label of the write-check TXT record, `_rosddns-write-check.<zone>`.
const WRITE_CHECK_LABEL: &str = "_rosddns-write-check";

/// Text of the write-check TXT record.
const WRITE_CHECK_CONTENT: &str = "rosddns write check; safe to delete";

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
      1 => {
        let zone = matching.pop().expect("one match");
        self
          .zone_names
          .lock()
          .unwrap()
          .insert(zone.id.clone(), zone.name.clone());
        Ok(Some(zone))
      }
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
      records.push(record_from(&zone.id, key, &record)?);
    }
    Ok(records)
  }
}

/// Send one attempt of a Cloudflare request through the shared HTTP layer,
/// read its body in full, and turn non-success statuses into
/// [`DNSClientError::BadStatusCode`].
async fn send_attempt(
  request: reqwest::RequestBuilder,
  method: Method,
  url: &Url,
  attempt: u32,
) -> Result<Vec<u8>> {
  let template = url_template(url);
  let response = http::send_attempt(request, &method, url, &template, attempt)
    .await
    .map_err(DNSClientError::HTTPClientError)?;
  checked(method, url, response)
}

/// The span of one record write: `action` is `create`, `update` or `delete`.
/// The record name and the zone are recorded when they are known; a delete
/// knows only the record identifier, which is not recorded.
fn write_span(action: &'static str) -> tracing::Span {
  tracing::info_span!(
    "rosddns.provider.write",
    rosddns.record.action = action,
    rosddns.record.name = Empty,
    rosddns.record.type = "A",
    rosddns.zone = Empty,
    error.type = Empty,
    otel.status_code = Empty,
  )
}

/// Mark a write span as failed with the kind of the provider error.
fn record_write_error<T>(span: &tracing::Span, result: &std::result::Result<T, ProviderError>) {
  if let Err(error) = result {
    telemetry::record_error(span, telemetry::provider_error_type(error));
  }
}

/// Emit a failed `rosddns.provider.record.read` span for a name rejected before
/// any zone read starts (for example an unsupported IP version or an uncovered
/// zone).
fn emit_local_read_error(key: &RecordKey, error: &ProviderError) {
  let record_type = match key.ip_version() {
    4 => "A",
    6 => "AAAA",
    _ => "unknown",
  };
  let span = tracing::info_span!(
    "rosddns.provider.record.read",
    rosddns.record.name = key.name(),
    rosddns.record.type = record_type,
    rosddns.zone = Empty,
    error.type = Empty,
    otel.status_code = Empty,
  );
  span.in_scope(|| telemetry::record_error(&span, telemetry::provider_error_type(error)));
}

/// Emit a failed `rosddns.provider.write` span for a change rejected locally
/// while preparing a zone batch.
fn emit_local_write_error(
  action: &'static str,
  zone_name: &str,
  record_name: Option<&str>,
  error: &ProviderError,
) {
  let span = write_span(action);
  span.record("rosddns.zone", zone_name);
  if let Some(name) = record_name {
    span.record("rosddns.record.name", name);
  }
  span.in_scope(|| telemetry::record_error(&span, telemetry::provider_error_type(error)));
}

/// The path of a Cloudflare API URL with its identifiers replaced by names, for
/// example `/client/v4/zones/{zone_id}/dns_records/{dns_record_id}`.
fn url_template(url: &Url) -> String {
  let mut template = String::new();
  let mut previous = "";
  for segment in url.path_segments().into_iter().flatten() {
    let part = match previous {
      "zones" => "{zone_id}",
      "dns_records" if segment != "batch" => "{dns_record_id}",
      _ => segment,
    };
    template.push('/');
    template.push_str(part);
    previous = segment;
  }
  template
}

/// Turn an unsuccessful status into [`DNSClientError::BadStatusCode`], with any
/// `Retry-After` value and Cloudflare error messages from the body.
fn checked(method: Method, url: &Url, response: http::HttpResponse) -> Result<Vec<u8>> {
  if response.status.is_success() {
    return Ok(response.body);
  }
  let retry_after = retry_after(&response.headers);
  let messages = error_messages(&response.body);
  Err(DNSClientError::BadStatusCode {
    method,
    url: url.to_string(),
    status_code: response.status,
    retry_after,
    messages,
  })
}

/// Decode a successful Cloudflare response body. When the JSON does not have the
/// expected shape, the error says why (for example ``missing field `name` at
/// line 1 column 312``). Cloudflare responses carry no credentials, so the
/// reason can be shown as it is.
fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T> {
  serde_json::from_slice(body).map_err(|error| {
    DNSClientError::UnexpectedResponse(format!("Invalid Cloudflare response JSON: {error}"))
  })
}

/// Cloudflare's `errors[].code` and `errors[].message` from an error body: at
/// most 5 pairs, each message cut at 300 characters. A body that is not
/// Cloudflare's JSON envelope gives none; no other part of it is kept.
fn error_messages(body: &[u8]) -> Vec<(u64, String)> {
  let Ok(body) = serde_json::from_slice::<Value>(body) else {
    return Vec::new();
  };
  let Some(errors) = body.get("errors").and_then(Value::as_array) else {
    return Vec::new();
  };
  errors
    .iter()
    .filter_map(|error| {
      let code = error.get("code")?.as_u64()?;
      let message = error.get("message").and_then(Value::as_str).unwrap_or("");
      Some((code, message.chars().take(300).collect()))
    })
    .take(5)
    .collect()
}

/// Classify a Cloudflare failure by who can fix it (see [`ProviderError`]).
///
/// The category comes from the status code only, never from the message text.
/// The detail never contains a credential: request URLs carry zone IDs and names,
/// credentials travel only in sensitive headers, and of a response body only
/// Cloudflare's own `errors[].code` and `errors[].message` are quoted, as
/// received (see [`DNSClientError::BadStatusCode`]).
pub(super) fn classify(error: DNSClientError, zone: Option<&str>) -> ProviderError {
  let detail = error.to_string();
  match &error {
    DNSClientError::BadStatusCode {
      status_code,
      retry_after,
      ..
    } => match status_code.as_u16() {
      401 => ProviderError::CredentialsRejected { detail },
      403 => ProviderError::AccessDenied {
        zone: zone.map(str::to_string),
        detail,
      },
      429 | 500..=599 => ProviderError::Temporary {
        detail,
        retry_after: *retry_after,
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

/// Convert a Cloudflare A record into a [`ProviderRecord`] for `key`.
fn record_from(
  zone_id: &str,
  key: &RecordKey,
  record: &CFRecordResponse,
) -> std::result::Result<ProviderRecord, ProviderError> {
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
  Ok(ProviderRecord {
    id: RecordId::new(format!("{zone_id}/{}", record.id())),
    key: key.clone(),
    address: address.into(),
    ttl: record.ttl(),
    settings,
  })
}

/// Copy a cached `Result<(), ProviderError>` so multiple keys in the same zone
/// share one write check outcome.
fn clone_unit_result(
  result: &std::result::Result<(), ProviderError>,
) -> std::result::Result<(), ProviderError> {
  match result {
    Ok(()) => Ok(()),
    Err(error) => Err(duplicate(error)),
  }
}

/// Copy an error so that every change of a failed batch can report it.
fn duplicate(error: &ProviderError) -> ProviderError {
  match error {
    ProviderError::CredentialsRejected { detail } => ProviderError::CredentialsRejected {
      detail: detail.clone(),
    },
    ProviderError::AccessDenied { zone, detail } => ProviderError::AccessDenied {
      zone: zone.clone(),
      detail: detail.clone(),
    },
    ProviderError::NotFound { id } => ProviderError::NotFound { id: id.clone() },
    ProviderError::InvalidRequest { detail } => ProviderError::InvalidRequest {
      detail: detail.clone(),
    },
    ProviderError::InvalidSetting { key, detail } => ProviderError::InvalidSetting {
      key: key.clone(),
      detail: detail.clone(),
    },
    ProviderError::Temporary {
      detail,
      retry_after,
    } => ProviderError::Temporary {
      detail: detail.clone(),
      retry_after: *retry_after,
    },
    other => ProviderError::Other(other.to_string().into()),
  }
}

/// Split a Cloudflare [`RecordId`] (`zone_id/record_id`) into its two parts.
fn split_id(id: &RecordId) -> std::result::Result<(&str, &str), ProviderError> {
  match id.as_str().split_once('/') {
    Some((zone, record)) if !zone.is_empty() && !record.is_empty() && !record.contains('/') => {
      Ok((zone, record))
    }
    _ => Err(ProviderError::InvalidRequest {
      detail: format!("{id} is not a Cloudflare record identifier (zone_id/record_id)"),
    }),
  }
}

/// Classify a write failure: like [`classify`], plus 404 for a known record means
/// the record no longer exists.
fn classify_write(
  error: DNSClientError,
  zone: Option<&str>,
  id: Option<&RecordId>,
) -> ProviderError {
  match (&error, id) {
    (DNSClientError::BadStatusCode { status_code, .. }, Some(id))
      if status_code.as_u16() == 404 =>
    {
      ProviderError::NotFound { id: id.clone() }
    }
    _ => classify(error, zone),
  }
}

/// JSON fields for a record's settings. `Remove` becomes `null`, which removes the
/// value at Cloudflare; an empty string is never sent.
fn settings_json(
  settings: impl Iterator<Item = (String, Option<SettingValue>)>,
  body: &mut serde_json::Map<String, Value>,
) -> std::result::Result<(), ProviderError> {
  for (key, value) in settings {
    let json = match (key.as_str(), value) {
      ("proxied", Some(SettingValue::Bool(value))) => Value::Bool(value),
      ("comment", Some(SettingValue::Text(text))) if !text.is_empty() => Value::String(text),
      ("comment", None) => Value::Null,
      (key, value) => {
        return Err(ProviderError::InvalidSetting {
          key: key.to_string(),
          detail: format!("Cloudflare cannot set {key} to {value:?}"),
        });
      }
    };
    body.insert(key, json);
  }
  Ok(())
}

fn create_body(record: &NewRecord) -> std::result::Result<Value, ProviderError> {
  if !record.address.is_ipv4() || record.key.ip_version() != 4 {
    return Err(ProviderError::InvalidRequest {
      detail: format!(
        "Cloudflare writes support IPv4 (A records) only: {}",
        record.key.name()
      ),
    });
  }
  let mut body = serde_json::Map::new();
  body.insert("type".into(), "A".into());
  body.insert("name".into(), record.key.name().into());
  body.insert("content".into(), record.address.to_string().into());
  if let Some(ttl) = record.ttl {
    body.insert("ttl".into(), ttl.into());
  }
  settings_json(
    record
      .settings
      .iter()
      .map(|(key, value)| (key.clone(), Some(value.clone()))),
    &mut body,
  )?;
  Ok(Value::Object(body))
}

fn patch_body(
  change: &RecordChange,
) -> std::result::Result<serde_json::Map<String, Value>, ProviderError> {
  let mut body = serde_json::Map::new();
  if let Some(address) = change.address {
    if !address.is_ipv4() {
      return Err(ProviderError::InvalidRequest {
        detail: "Cloudflare writes support IPv4 (A records) only".into(),
      });
    }
    body.insert("content".into(), address.to_string().into());
  }
  if let Some(ttl) = change.ttl {
    body.insert("ttl".into(), ttl.into());
  }
  settings_json(
    change.settings.iter().map(|(key, change)| {
      (
        key.clone(),
        match change {
          SettingChange::Set(value) => Some(value.clone()),
          SettingChange::Remove => None,
        },
      )
    }),
    &mut body,
  )?;
  Ok(body)
}

/// One delete entry queued for a zone batch, with its original index and record identifier.
struct BatchDelete<'a> {
  index: usize,
  record_id: &'a str,
  body: Value,
}

/// One patch entry queued for a zone batch, with its original index and record identifier.
struct BatchPatch<'a> {
  index: usize,
  record_id: &'a str,
  body: Value,
}

/// One create entry queued for a zone batch, with its original index and normalized DNS name.
struct BatchPost<'a> {
  index: usize,
  key: &'a RecordKey,
  normalized_name: String,
  body: Value,
}

/// Validated changes ready to be sent in one `/zones/{zone_id}/dns_records/batch` call.
struct PreparedBatch<'a> {
  deletes: Vec<BatchDelete<'a>>,
  patches: Vec<BatchPatch<'a>>,
  posts: Vec<BatchPost<'a>>,
  /// Indices of the valid changes included in this batch, in caller order.
  indices: Vec<usize>,
}

impl PreparedBatch<'_> {
  fn is_empty(&self) -> bool {
    self.indices.is_empty()
  }

  fn request_body(&self) -> Value {
    serde_json::json!({
      "deletes": self.deletes.iter().map(|item| &item.body).collect::<Vec<_>>(),
      "patches": self.patches.iter().map(|item| &item.body).collect::<Vec<_>>(),
      "posts": self.posts.iter().map(|item| &item.body).collect::<Vec<_>>(),
    })
  }
}

/// Build the batch payload for one zone, recording any per-change build error
/// directly on its outcome slot (and on a failed `rosddns.provider.write` span)
/// without aborting the valid changes in that zone.
fn prepare_zone_batch<'a>(
  zone_name: &str,
  changes: &'a [Change],
  indices: &[usize],
  outcomes: &mut [Option<ChangeOutcome>],
) -> PreparedBatch<'a> {
  let (mut deletes, mut patches, mut posts) = (Vec::new(), Vec::new(), Vec::new());
  let mut batch_indices = Vec::with_capacity(indices.len());
  for &index in indices {
    match &changes[index] {
      Change::Delete(id) => match split_id(id) {
        Ok((_, record_id)) => {
          deletes.push(BatchDelete {
            index,
            record_id,
            body: serde_json::json!({"id": record_id}),
          });
          batch_indices.push(index);
        }
        Err(error) => {
          emit_local_write_error("delete", zone_name, None, &error);
          outcomes[index] = Some(Err(error));
        }
      },
      Change::Update(id, change) => match split_id(id).and_then(|(_, record_id)| {
        patch_body(change).map(|mut body| {
          body.insert("id".into(), record_id.into());
          (record_id, Value::Object(body))
        })
      }) {
        Ok((record_id, body)) => {
          patches.push(BatchPatch {
            index,
            record_id,
            body,
          });
          batch_indices.push(index);
        }
        Err(error) => {
          emit_local_write_error("update", zone_name, None, &error);
          outcomes[index] = Some(Err(error));
        }
      },
      Change::Create(record) => match create_body(record).and_then(|body| {
        let normalized_name =
          validators::domains::normalize_domain(record.key.name()).map_err(|_| {
            ProviderError::InvalidRequest {
              detail: format!("Invalid Cloudflare record name: {}", record.key.name()),
            }
          })?;
        Ok((normalized_name, body))
      }) {
        Ok((normalized_name, body)) => {
          posts.push(BatchPost {
            index,
            key: &record.key,
            normalized_name,
            body,
          });
          batch_indices.push(index);
        }
        Err(error) => {
          emit_local_write_error("create", zone_name, Some(record.key.name()), &error);
          outcomes[index] = Some(Err(error));
        }
      },
    }
  }
  PreparedBatch {
    deletes,
    patches,
    posts,
    indices: batch_indices,
  }
}

/// Match a Cloudflare batch response back to the requested changes by record
/// identity (identifier for deletes and patches, normalized name for posts).
///
/// Any length mismatch, missing expected entry, duplicate entry, or invalid
/// identifier/name fails the whole batch cleanly without cross-wiring any record.
fn decode_batch_result(
  zone_id: &str,
  batch: &PreparedBatch<'_>,
  result: &CFBatchResult,
) -> std::result::Result<Vec<(usize, ChangeOutcome)>, ProviderError> {
  let mismatch = |reason: &str| {
    ProviderError::Other(
      format!("Cloudflare batch result does not match the request: {reason}").into(),
    )
  };
  if result.deletes.len() != batch.deletes.len()
    || result.patches.len() != batch.patches.len()
    || result.posts.len() != batch.posts.len()
  {
    return Err(mismatch("response counts differ from the request"));
  }

  let mut decoded = Vec::with_capacity(batch.indices.len());

  // Verify returned delete identifiers whenever Cloudflare includes them.
  if result.deletes.iter().any(|deleted| deleted.id.is_some()) {
    let mut returned_deletes: BTreeSet<&str> = BTreeSet::new();
    for deleted in &result.deletes {
      let Some(id) = deleted.id.as_deref().filter(|id| !id.is_empty()) else {
        return Err(mismatch("missing or empty record identifier in deletes"));
      };
      if !returned_deletes.insert(id) {
        return Err(mismatch("duplicate record identifier in deletes"));
      }
    }
    for expected in &batch.deletes {
      if !returned_deletes.remove(expected.record_id) {
        return Err(mismatch("missing expected record identifier in deletes"));
      }
    }
    if !returned_deletes.is_empty() {
      return Err(mismatch("unexpected record identifier in deletes"));
    }
  }
  for expected in &batch.deletes {
    decoded.push((expected.index, Ok(None)));
  }

  // Match patched records by record identifier rather than array position.
  let mut returned_patches: BTreeMap<&str, &CFRecordResponse> = BTreeMap::new();
  for record in &result.patches {
    if record.id().is_empty() || returned_patches.insert(record.id(), record).is_some() {
      return Err(mismatch(
        "missing or duplicate record identifier in patches",
      ));
    }
  }
  for expected in &batch.patches {
    let Some(record) = returned_patches.remove(expected.record_id) else {
      return Err(mismatch("missing expected record identifier in patches"));
    };
    let normalized = validators::domains::normalize_domain(record.name())
      .map_err(|_| mismatch("invalid record name in patches"))?;
    let key = RecordKey::new(normalized, 4);
    decoded.push((expected.index, record_from(zone_id, &key, record).map(Some)));
  }
  if !returned_patches.is_empty() {
    return Err(mismatch("unexpected record identifier in patches"));
  }

  // Match created records by normalized DNS name and verify every returned
  // identifier is present and unique so managed IDs cannot be cross-wired.
  let mut returned_posts: BTreeMap<String, &CFRecordResponse> = BTreeMap::new();
  let mut post_ids: BTreeSet<&str> = BTreeSet::new();
  for record in &result.posts {
    if record.id().is_empty() || !post_ids.insert(record.id()) {
      return Err(mismatch("missing or duplicate record identifier in posts"));
    }
    let normalized = validators::domains::normalize_domain(record.name())
      .map_err(|_| mismatch("invalid record name in posts"))?;
    if returned_posts.insert(normalized, record).is_some() {
      return Err(mismatch("duplicate record name in posts"));
    }
  }
  for expected in &batch.posts {
    let Some(record) = returned_posts.remove(&expected.normalized_name) else {
      return Err(mismatch("missing expected record name in posts"));
    };
    decoded.push((
      expected.index,
      record_from(zone_id, expected.key, record).map(Some),
    ));
  }
  if !returned_posts.is_empty() {
    return Err(mismatch("unexpected record name in posts"));
  }

  Ok(decoded)
}

impl CloudFlareClient {
  /// Send one write request and decode a single-object `result`.
  ///
  /// Like [`Self::paginate`], error bodies are not quoted: only numeric API codes
  /// are reported, because Cloudflare can echo submitted values.
  async fn send<R: DeserializeOwned>(
    &self,
    method: Method,
    url: Url,
    headers: &HeaderMap,
    body: Option<&Value>,
  ) -> Result<R> {
    // A POST (create, batch) may have been applied before a timeout or a 5xx, so
    // only PATCH and DELETE are repeated after one; every write is retried on 429.
    let repeatable = method != Method::POST;
    let body = self
      .gate
      .run(repeatable, |attempt| {
        let mut request = self
          .inner
          .request(method.clone(), url.clone())
          .headers(headers.clone());
        if let Some(body) = body {
          request = request.json(body);
        }
        send_attempt(request, method.clone(), &url, attempt)
      })
      .await?;
    let response: CFSingleResponse<R> = decode(&body)?;
    if !response.success || !response.errors.is_empty() {
      return Err(DNSClientError::ErrorsInResponse {
        method,
        url: url.to_string(),
        errors: response
          .errors
          .iter()
          .map(|error| match error.get("code").and_then(Value::as_u64) {
            Some(code) => format!("Cloudflare API error {code}"),
            None => "Cloudflare reported an error without a numeric code".into(),
          })
          .collect(),
      });
    }
    response
      .result
      .ok_or_else(|| DNSClientError::UnexpectedResponse("Cloudflare response has no result".into()))
  }

  /// URL of `zones/{zone_id}/dns_records[/{record}]`.
  fn records_url(&self, zone_id: &str, tail: &[&str]) -> std::result::Result<Url, ProviderError> {
    let mut url = self.zones_url.clone();
    {
      let mut segments = url
        .path_segments_mut()
        .map_err(|_| ProviderError::Other("Invalid Cloudflare zones URL".into()))?;
      segments.push(zone_id).push("dns_records");
      for segment in tail {
        segments.push(segment);
      }
    }
    Ok(url)
  }

  /// Credentials and zone name for a zone identifier seen earlier.
  ///
  /// A global API key covers every zone. A token is chosen by zone name, which the
  /// client learns from zone lookups; an update or delete before any read or create
  /// in that zone therefore fails with [`ProviderError::AccessDenied`]. The library
  /// always reads a record before it changes it.
  fn zone_access(&self, zone_id: &str) -> std::result::Result<(String, HeaderMap), ProviderError> {
    let name = self.zone_names.lock().unwrap().get(zone_id).cloned();
    let lookup = name.clone().unwrap_or_default();
    match (self.auth.for_name(&lookup), name) {
      (Ok((None, headers)), name) => Ok((name.unwrap_or_default(), headers.clone())),
      (Ok((Some(_), headers)), Some(name)) => Ok((name, headers.clone())),
      _ => Err(ProviderError::AccessDenied {
        zone: None,
        detail: format!("Cloudflare zone {zone_id} has not been looked up; read the record first"),
      }),
    }
  }

  /// The write check of one zone; see [`Provider::check_writes`].
  async fn check_zone_writes(
    &self,
    zone: &CFZone,
    headers: &HeaderMap,
  ) -> std::result::Result<(), ProviderError> {
    let name = format!("{WRITE_CHECK_LABEL}.{}", zone.name);
    let mut url = self.records_url(&zone.id, &[])?;
    url
      .query_pairs_mut()
      .append_pair("name.exact", &name)
      .append_pair("type", "TXT")
      .append_pair("match", "all");
    let found: Vec<CFRecordResponse> = self
      .paginate(url, headers)
      .await
      .map_err(|error| classify(error, Some(&zone.name)))?;
    let mut probes: Vec<String> = found
      .iter()
      .filter(|record| {
        record.r#type() == "TXT"
          && record
            .name()
            .trim_end_matches('.')
            .eq_ignore_ascii_case(&name)
      })
      .map(|record| record.id().to_string())
      .collect();
    if probes.is_empty() {
      let body = serde_json::json!({
        "type": "TXT",
        "name": name,
        "content": format!("\"{WRITE_CHECK_CONTENT}\""),
      });
      let url = self.records_url(&zone.id, &[])?;
      let created: CFRecordResponse = self
        .send(Method::POST, url, headers, Some(&body))
        .await
        .map_err(|error| classify_write(error, Some(&zone.name), None))?;
      probes.push(created.id().to_string());
    }
    for id in probes {
      let url = self.records_url(&zone.id, &[&id])?;
      self
        .send::<Value>(Method::DELETE, url, headers, None)
        .await
        .map_err(|error| classify_write(error, Some(&zone.name), None))?;
    }
    Ok(())
  }

  /// Zone and credentials of a new record's name, reusing `cache` across
  /// lookups within the same call.
  async fn zone_for_new(
    &self,
    key: &RecordKey,
    cache: &mut BTreeMap<String, Option<CFZone>>,
  ) -> std::result::Result<(CFZone, HeaderMap), ProviderError> {
    let (configured, headers) = self
      .auth
      .for_name(key.name())
      .map_err(|error| classify(error, None))?;
    let zone = self
      .zone_for(key.name(), configured, headers, cache)
      .await?;
    Ok((zone, headers.clone()))
  }

  /// Send `POST /zones/{zone_id}/dns_records` with a validated body and decode
  /// the created record.
  async fn send_create(
    &self,
    zone: &CFZone,
    headers: &HeaderMap,
    key: &RecordKey,
    body: &Value,
  ) -> std::result::Result<ProviderRecord, ProviderError> {
    let url = self.records_url(&zone.id, &[])?;
    let created: CFRecordResponse = self
      .send(Method::POST, url, headers, Some(body))
      .await
      .map_err(|error| classify_write(error, Some(&zone.name), None))?;
    record_from(&zone.id, key, &created)
  }

  /// Create an A record while reusing `cache` for zone discovery.
  async fn create_with_cache(
    &self,
    record: &NewRecord,
    cache: &mut BTreeMap<String, Option<CFZone>>,
  ) -> std::result::Result<ProviderRecord, ProviderError> {
    let span = write_span("create");
    span.record("rosddns.record.name", record.key.name());
    let result = async {
      let body = create_body(record)?;
      let (zone, headers) = self.zone_for_new(&record.key, cache).await?;
      span.record("rosddns.zone", zone.name.as_str());
      self.send_create(&zone, &headers, &record.key, &body).await
    }
    .instrument(span.clone())
    .await;
    record_write_error(&span, &result);
    result
  }

  /// Create an A record in an already resolved zone without repeating zone discovery.
  async fn create_in_zone(
    &self,
    record: &NewRecord,
    zone: &CFZone,
    headers: &HeaderMap,
  ) -> std::result::Result<ProviderRecord, ProviderError> {
    let span = write_span("create");
    span.record("rosddns.record.name", record.key.name());
    span.record("rosddns.zone", zone.name.as_str());
    let result = async {
      let body = create_body(record)?;
      self.send_create(zone, headers, &record.key, &body).await
    }
    .instrument(span.clone())
    .await;
    record_write_error(&span, &result);
    result
  }

  /// Run each change as its own request in caller order, sharing `zone_cache`
  /// across creates in the same zone.
  async fn apply_sequential(
    &self,
    changes: &[Change],
    zone_cache: &mut BTreeMap<String, Option<CFZone>>,
  ) -> Vec<ChangeOutcome> {
    let mut outcomes = Vec::with_capacity(changes.len());
    for change in changes {
      outcomes.push(match change {
        Change::Create(record) => self.create_with_cache(record, zone_cache).await.map(Some),
        Change::Update(id, change) => self.update(id, change).await.map(Some),
        Change::Delete(id) => self.delete(id).await.map(|()| None),
      });
    }
    outcomes
  }
}

impl Provider for CloudFlareClient {
  fn name(&self) -> &str {
    super::PROVIDER_NAME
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
        let error = ProviderError::InvalidRequest {
          detail: format!(
            "Cloudflare reads support IPv4 (A records) only: {}",
            key.name()
          ),
        };
        emit_local_read_error(key, &error);
        result.failures.insert(key.clone(), error);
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
          let error = classify(error, None);
          emit_local_read_error(key, &error);
          result.failures.insert(key.clone(), error);
        }
      }
    }
    for (configured, (headers, keys)) in groups {
      // One span per credential: a token covers one zone, the global API key
      // every zone, so its span has no zone.
      let zone_span = tracing::info_span!(
        "rosddns.provider.zone.read",
        rosddns.zone = configured,
        rosddns.record.count = telemetry::count(keys.len()),
      );
      async {
        let mut cache = BTreeMap::new();
        for key in keys {
          let span = tracing::info_span!(
            "rosddns.provider.record.read",
            rosddns.record.name = key.name(),
            rosddns.record.type = "A",
            rosddns.zone = Empty,
            error.type = Empty,
            otel.status_code = Empty,
          );
          let records = async {
            let zone = self
              .zone_for(key.name(), configured, headers, &mut cache)
              .await?;
            span.record("rosddns.zone", zone.name.as_str());
            self.records_for(&key, &zone, headers).await
          }
          .instrument(span.clone())
          .await;
          match records {
            Ok(records) => result.records.extend(records),
            Err(error) => {
              telemetry::record_error(&span, telemetry::provider_error_type(&error));
              result.failures.insert(key, error);
            }
          }
        }
      }
      .instrument(zone_span)
      .await;
    }
    Ok(result)
  }

  /// Create an A record with `POST /zones/{zone_id}/dns_records`.
  ///
  /// An omitted TTL lets Cloudflare apply its automatic TTL (1). Settings are
  /// `proxied` and `comment`; a cleared comment is left out, never sent empty.
  async fn create(&self, record: &NewRecord) -> std::result::Result<ProviderRecord, ProviderError> {
    let mut cache = BTreeMap::new();
    self.create_with_cache(record, &mut cache).await
  }

  /// Change only the given fields with `PATCH /zones/{zone_id}/dns_records/{id}`.
  ///
  /// `SettingChange::Remove` of `comment` sends `"comment": null`. A record that
  /// no longer exists (HTTP 404) returns [`ProviderError::NotFound`].
  async fn update(
    &self,
    id: &RecordId,
    change: &RecordChange,
  ) -> std::result::Result<ProviderRecord, ProviderError> {
    let span = write_span("update");
    let result = async {
      let (zone_id, record_id) = split_id(id)?;
      let body = Value::Object(patch_body(change)?);
      let (zone, headers) = self.zone_access(zone_id)?;
      span.record("rosddns.zone", zone.as_str());
      let url = self.records_url(zone_id, &[record_id])?;
      let updated: CFRecordResponse = self
        .send(Method::PATCH, url, &headers, Some(&body))
        .await
        .map_err(|error| classify_write(error, Some(&zone), Some(id)))?;
      let key = RecordKey::new(updated.name().trim_end_matches('.'), 4);
      span.record("rosddns.record.name", key.name());
      record_from(zone_id, &key, &updated)
    }
    .instrument(span.clone())
    .await;
    record_write_error(&span, &result);
    result
  }

  /// Delete with `DELETE /zones/{zone_id}/dns_records/{id}`; HTTP 404 returns
  /// [`ProviderError::NotFound`], which the library treats as success.
  async fn delete(&self, id: &RecordId) -> std::result::Result<(), ProviderError> {
    let span = write_span("delete");
    let result = async {
      let (zone_id, record_id) = split_id(id)?;
      let (zone, headers) = self.zone_access(zone_id)?;
      span.record("rosddns.zone", zone.as_str());
      let url = self.records_url(zone_id, &[record_id])?;
      self
        .send::<Value>(Method::DELETE, url, &headers, None)
        .await
        .map_err(|error| classify_write(error, Some(&zone), Some(id)))?;
      Ok(())
    }
    .instrument(span.clone())
    .await;
    record_write_error(&span, &result);
    result
  }

  /// Apply changes with one `POST /zones/{zone_id}/dns_records/batch` per zone.
  ///
  /// <div class="warning">
  ///
  /// Cloudflare runs a batch in its own order: deletes, then patches, then posts,
  /// whatever the order of `changes`. A batch is used only when that order cannot
  /// change the result, that is when no record identifier appears twice, no
  /// created record name appears twice, and every new record's zone is known;
  /// otherwise the changes run one by one, in order.
  /// Cloudflare applies a batch all or nothing: when one change fails, none is
  /// applied, and the batch returns the first error. So that one refused value or
  /// externally deleted record does not fail every record of the zone, a batch
  /// refused with 400, 404 or 422 is sent again one change per request; each
  /// change then gets its own outcome (including `NotFound` for missing records),
  /// and the extra requests go through the limiter. Any other failed batch
  /// (401, 403, 429, 5xx, network) reports its error for each of its changes,
  /// and the library re-reads the affected names before writing again.
  ///
  /// </div>
  async fn apply(
    &self,
    changes: &[Change],
  ) -> std::result::Result<Vec<ChangeOutcome>, ProviderError> {
    let mut seen_ids = BTreeSet::new();
    let mut seen_create_names = BTreeSet::new();
    let mut zones: BTreeMap<String, (CFZone, HeaderMap, Vec<usize>)> = BTreeMap::new();
    let mut zone_cache: BTreeMap<String, Option<CFZone>> = BTreeMap::new();
    let mut batchable = true;

    // Group changes by zone while checking that Cloudflare's batch execution order
    // (deletes, then patches, then posts) cannot alter the outcome or make returned
    // records ambiguous.
    for (index, change) in changes.iter().enumerate() {
      let zone = match change {
        Change::Create(record) => {
          if let Ok(normalized) = validators::domains::normalize_domain(record.key.name())
            && !seen_create_names.insert(normalized)
          {
            batchable = false;
            break;
          }
          self.zone_for_new(&record.key, &mut zone_cache).await.ok()
        }
        Change::Update(id, _) | Change::Delete(id) => {
          if !seen_ids.insert(id.clone()) {
            batchable = false;
            break;
          }
          split_id(id)
            .and_then(|(zone_id, _)| {
              self.zone_access(zone_id).map(|(name, headers)| {
                (
                  CFZone {
                    id: zone_id.into(),
                    name,
                  },
                  headers,
                )
              })
            })
            .ok()
        }
      };
      match zone {
        Some((zone, headers)) => zones
          .entry(zone.id.clone())
          .or_insert_with(|| (zone, headers, Vec::new()))
          .2
          .push(index),
        None => {
          batchable = false;
          break;
        }
      }
    }
    if !batchable {
      return Ok(self.apply_sequential(changes, &mut zone_cache).await);
    }

    let mut outcomes: Vec<Option<ChangeOutcome>> = changes.iter().map(|_| None).collect();
    for (zone, headers, indices) in zones.into_values() {
      // Build each change independently so one invalid setting fails only its
      // own slot while healthy changes in the same zone still run as a batch.
      let batch = prepare_zone_batch(&zone.name, changes, &indices, &mut outcomes);
      if batch.is_empty() {
        continue;
      }

      let body = batch.request_body();
      let span = tracing::info_span!(
        "rosddns.provider.batch",
        rosddns.zone = zone.name.as_str(),
        rosddns.change.creates = telemetry::count(batch.posts.len()),
        rosddns.change.updates = telemetry::count(batch.patches.len()),
        rosddns.change.deletes = telemetry::count(batch.deletes.len()),
        error.type = Empty,
        otel.status_code = Empty,
      );
      let url = match self.records_url(&zone.id, &["batch"]) {
        Ok(url) => url,
        Err(error) => {
          telemetry::record_error(&span, telemetry::provider_error_type(&error));
          return Err(error);
        }
      };
      match self
        .send::<CFBatchResult>(Method::POST, url, &headers, Some(&body))
        .instrument(span.clone())
        .await
      {
        Ok(result) => match decode_batch_result(&zone.id, &batch, &result) {
          Ok(decoded) => {
            for (index, outcome) in decoded {
              outcomes[index] = Some(outcome);
            }
          }
          Err(error) => {
            telemetry::record_error(&span, "invalid_response");
            for &index in &batch.indices {
              outcomes[index] = Some(Err(duplicate(&error)));
            }
          }
        },
        // A 400/422 refusal is usually one bad value, and a 404 means at least
        // one referenced record was deleted externally. Cloudflare applied
        // nothing, so the valid batch changes go again one by one: each failure
        // (including NotFound) stays with its change and the rest are applied.
        Err(DNSClientError::BadStatusCode { status_code, .. })
          if matches!(status_code.as_u16(), 400 | 404 | 422) =>
        {
          // The batch span ends refused; the writes sent one by one are its children.
          telemetry::record_error(&span, status_code.as_str());
          async {
            for &index in &batch.indices {
              outcomes[index] = Some(match &changes[index] {
                Change::Create(record) => {
                  self.create_in_zone(record, &zone, &headers).await.map(Some)
                }
                Change::Update(id, change) => self.update(id, change).await.map(Some),
                Change::Delete(id) => self.delete(id).await.map(|()| None),
              });
            }
          }
          .instrument(span.clone())
          .await;
        }
        Err(error) => {
          let error = classify(error, Some(&zone.name));
          telemetry::record_error(&span, telemetry::provider_error_type(&error));
          for &index in &batch.indices {
            outcomes[index] = Some(Err(duplicate(&error)));
          }
        }
      }
    }
    Ok(
      outcomes
        .into_iter()
        .map(|outcome| outcome.expect("every change belongs to one zone"))
        .collect(),
    )
  }

  fn settings(&self) -> &[SettingSpec] {
    SETTINGS
  }

  /// Parse `proxied` as `true`/`false`, and check a `comment` against the
  /// limits every Cloudflare plan accepts.
  ///
  /// <div class="warning">
  ///
  /// A comment may have at most 100 characters, the Free-plan
  /// limit (paid plans allow 500), and no line break. The client cannot see the
  /// account's plan, so it applies the lowest limit to every account. To keep a
  /// longer comment on a paid plan, do not declare `comment`: undeclared settings
  /// are never changed.
  ///
  /// </div>
  fn parse_setting(
    &self,
    key: &str,
    raw: &str,
  ) -> std::result::Result<SettingValue, ProviderError> {
    let invalid = |detail: String| ProviderError::InvalidSetting {
      key: key.to_string(),
      detail,
    };
    match key {
      "proxied" => raw
        .parse()
        .map(SettingValue::Bool)
        .map_err(|_| invalid(format!("expected true or false, got {raw:?}"))),
      "comment" if raw.chars().count() > COMMENT_LIMIT => Err(invalid(format!(
        "at most {COMMENT_LIMIT} characters, the limit of Cloudflare's Free plan (paid plans allow 500), got {}; to keep a longer comment, do not declare it here and manage it in Cloudflare",
        raw.chars().count()
      ))),
      "comment" if raw.contains(['\n', '\r']) => Err(invalid(
        "Cloudflare does not accept a line break in a comment".into(),
      )),
      "comment" => Ok(SettingValue::Text(raw.to_string())),
      _ => Err(invalid(format!(
        "not a setting of provider cloudflare, got {raw:?}"
      ))),
    }
  }

  /// Accept 1 ("automatic") or 60 to 86400 seconds.
  ///
  /// <div class="warning">
  ///
  /// Cloudflare allows 30 to 59 seconds only on Enterprise plans. The client
  /// cannot see the plan, so it refuses them on every account: a refused TTL is
  /// then a configuration error before the first request, not a write failure
  /// in every cycle.
  ///
  /// </div>
  fn validate_ttl(&self, ttl: u32) -> std::result::Result<(), ProviderError> {
    if ttl == 1 || (60..=86400).contains(&ttl) {
      Ok(())
    } else {
      Err(ProviderError::InvalidSetting {
        key: "ttl".into(),
        detail: format!(
          "Cloudflare accepts 1 (automatic) or 60 to 86400 seconds, not {ttl}; 30 to 59 need an Enterprise plan, which this application does not support"
        ),
      })
    }
  }

  fn default_ttl(&self) -> Option<u32> {
    Some(CLOUDFLARE_DEFAULT_TTL)
  }

  /// Check, without a request, that a credential covers each name: a global API
  /// key covers every name; with tokens, a name outside every configured zone is
  /// [`ProviderError::AccessDenied`]. Rejected tokens and denied zones show up in
  /// the first read, with their own category.
  async fn check_credentials(
    &self,
    names: &[RecordKey],
  ) -> std::result::Result<BTreeMap<RecordKey, ProviderError>, ProviderError> {
    Ok(
      names
        .iter()
        .filter(|key| self.auth.for_name(key.name()).is_err())
        .map(|key| {
          (
            key.clone(),
            ProviderError::AccessDenied {
              zone: None,
              detail: format!(
                "no Cloudflare credentials are configured for a zone containing {}; add a `token:ZONE:TOKEN` entry for its zone to ROSDDNS_DNS_PROVIDER_CREDENTIALS",
                key.name()
              ),
            },
          )
        })
        .collect(),
    )
  }

  /// Cloudflare's documented limits, or the ones set with
  /// [`CloudFlareClient::with_request_limits`]; empty when the limiter is off.
  fn request_budget(&self) -> Vec<RequestLimit> {
    self.gate.limits()
  }

  /// Prove write access once per zone of `names` with the TXT record
  /// `_rosddns-write-check.<zone>`: read it; delete a leftover of an interrupted
  /// run; otherwise create it and delete it again.
  ///
  /// <div class="warning">
  ///
  /// This writes to every zone of the declared names at each start: one read and
  /// at most two writes per zone. Only that name is read or changed. A name
  /// whose zone cannot be found is left out: its reads already report why.
  ///
  /// </div>
  async fn check_writes(
    &self,
    names: &[RecordKey],
  ) -> std::result::Result<WriteCheck, ProviderError> {
    let mut failures = BTreeMap::new();
    let mut token_groups: BTreeMap<&str, (&HeaderMap, Vec<RecordKey>)> = BTreeMap::new();
    let mut global_keys: Option<(&HeaderMap, Vec<RecordKey>)> = None;

    // Group names by configured credential before making network calls so
    // zone lookups and local auth failures run inside their zone span.
    for key in names {
      match self.auth.for_name(key.name()) {
        Ok((Some(configured), headers)) => {
          token_groups
            .entry(configured)
            .or_insert_with(|| (headers, Vec::new()))
            .1
            .push(key.clone());
        }
        Ok((None, headers)) => {
          global_keys
            .get_or_insert_with(|| (headers, Vec::new()))
            .1
            .push(key.clone());
        }
        Err(error) => {
          let error = classify(error, None);
          let span = tracing::info_span!(
            "rosddns.provider.zone.write_check",
            rosddns.zone = Empty,
            error.type = Empty,
            otel.status_code = Empty,
          );
          span.in_scope(|| telemetry::record_error(&span, telemetry::provider_error_type(&error)));
          failures.insert(key.clone(), error);
        }
      }
    }

    let mut zone_cache: BTreeMap<String, Option<CFZone>> = BTreeMap::new();
    let mut checked_zones: BTreeMap<String, std::result::Result<(), ProviderError>> =
      BTreeMap::new();

    for (configured, (headers, keys)) in token_groups {
      let Some(first) = keys.first() else {
        continue;
      };
      let span = tracing::info_span!(
        "rosddns.provider.zone.write_check",
        rosddns.zone = configured,
        error.type = Empty,
        otel.status_code = Empty,
      );
      let checked = async {
        let zone = self
          .zone_for(first.name(), Some(configured), headers, &mut zone_cache)
          .await?;
        if let Some(previous) = checked_zones.get(&zone.id) {
          return clone_unit_result(previous);
        }
        let result = self.check_zone_writes(&zone, headers).await;
        checked_zones.insert(zone.id.clone(), clone_unit_result(&result));
        result
      }
      .instrument(span.clone())
      .await;
      if let Err(error) = checked {
        telemetry::record_error(&span, telemetry::provider_error_type(&error));
        for key in keys {
          failures.insert(key, duplicate(&error));
        }
      }
    }

    if let Some((headers, keys)) = global_keys {
      for key in keys {
        let span = tracing::info_span!(
          "rosddns.provider.zone.write_check",
          rosddns.zone = Empty,
          error.type = Empty,
          otel.status_code = Empty,
        );
        let checked = async {
          let zone = self
            .zone_for(key.name(), None, headers, &mut zone_cache)
            .await?;
          span.record("rosddns.zone", zone.name.as_str());
          if let Some(previous) = checked_zones.get(&zone.id) {
            return clone_unit_result(previous);
          }
          let result = self.check_zone_writes(&zone, headers).await;
          checked_zones.insert(zone.id.clone(), clone_unit_result(&result));
          result
        }
        .instrument(span.clone())
        .await;
        if let Err(error) = checked {
          telemetry::record_error(&span, telemetry::provider_error_type(&error));
          failures.insert(key, error);
        }
      }
    }

    Ok(WriteCheck::Checked(failures))
  }

  /// 20 seconds: with the declared 1,200 requests per 5 minutes, a cycle can
  /// then spend up to 80 requests.
  fn read_interval(&self) -> Duration {
    Duration::from_secs(20)
  }

  /// An upper bound of the requests `plan` sends, retries not included.
  ///
  /// - Each read costs one records request, plus one zone lookup per candidate zone
  ///   not looked up yet in the same plan: the configured zone of a token, or every
  ///   parent name for a global API key (the real read stops at the first match).
  /// - Writes cost one batch request per zone when [`Provider::apply`] can batch
  ///   them (no record identifier twice), otherwise one request per change; a new
  ///   record's zone lookups count like a read's, and a new record whose zone is
  ///   not known yet counts as a zone of its own.
  fn estimate_requests(&self, plan: &RequestPlan<'_>) -> u32 {
    let mut lookups = BTreeSet::new();
    let mut count: usize = 0;
    let mut look_up = |name: &str, count: &mut usize| -> Option<String> {
      let candidates: Vec<String> = match self.auth.for_name(name) {
        Ok((Some(zone), _)) => vec![zone.to_string()],
        Ok((None, _)) => {
          let labels: Vec<&str> = name.split('.').collect();
          (0..labels.len().saturating_sub(1))
            .map(|start| labels[start..].join("."))
            .collect()
        }
        Err(_) => Vec::new(),
      };
      for candidate in &candidates {
        if lookups.insert(candidate.clone()) {
          *count += 1;
        }
      }
      // Only a token names the zone for sure.
      (candidates.len() == 1).then(|| candidates[0].clone())
    };
    for key in plan.reads {
      look_up(key.name(), &mut count);
      count += 1;
    }
    let mut ids = BTreeSet::new();
    let mut create_names = BTreeSet::new();
    let mut batchable = true;
    let mut zones = BTreeSet::new();
    for (index, change) in plan.writes.iter().enumerate() {
      match change {
        Change::Create(record) => {
          if let Ok(normalized) = validators::domains::normalize_domain(record.key.name()) {
            batchable &= create_names.insert(normalized);
          }
          let zone = look_up(record.key.name(), &mut count);
          zones.insert(zone.map_or_else(|| format!("new:{index}"), |zone| format!("name:{zone}")));
        }
        Change::Update(id, _) | Change::Delete(id) => {
          batchable &= ids.insert(id.clone());
          let zone = split_id(id)
            .map(|(zone, _)| zone.to_string())
            .unwrap_or_default();
          let name = self.zone_names.lock().unwrap().get(&zone).cloned();
          zones.insert(name.map_or_else(|| format!("id:{zone}"), |name| format!("name:{name}")));
        }
      }
    }
    count += if batchable {
      zones.len()
    } else {
      plan.writes.len()
    };
    u32::try_from(count).unwrap_or(u32::MAX)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn duplicate_preserves_every_provider_error_variant() {
    let id = RecordId::new("zone-1/rec-1");
    let cases = [
      ProviderError::CredentialsRejected {
        detail: "bad token".into(),
      },
      ProviderError::AccessDenied {
        zone: Some("example.com".into()),
        detail: "forbidden".into(),
      },
      ProviderError::NotFound { id: id.clone() },
      ProviderError::InvalidRequest {
        detail: "bad payload".into(),
      },
      ProviderError::InvalidSetting {
        key: "comment".into(),
        detail: "empty comment".into(),
      },
      ProviderError::Temporary {
        detail: "rate limited".into(),
        retry_after: Some(Duration::from_secs(5)),
      },
      ProviderError::Other("unexpected".into()),
    ];

    assert!(matches!(
      duplicate(&cases[0]),
      ProviderError::CredentialsRejected { ref detail } if detail == "bad token"
    ));
    assert!(matches!(
      duplicate(&cases[1]),
      ProviderError::AccessDenied { zone: Some(ref zone), ref detail }
        if zone == "example.com" && detail == "forbidden"
    ));
    assert!(matches!(
      duplicate(&cases[2]),
      ProviderError::NotFound { id: ref got } if got == &id
    ));
    assert!(matches!(
      duplicate(&cases[3]),
      ProviderError::InvalidRequest { ref detail } if detail == "bad payload"
    ));
    assert!(matches!(
      duplicate(&cases[4]),
      ProviderError::InvalidSetting { ref key, ref detail }
        if key == "comment" && detail == "empty comment"
    ));
    assert!(matches!(
      duplicate(&cases[5]),
      ProviderError::Temporary { ref detail, retry_after: Some(wait) }
        if detail == "rate limited" && wait == Duration::from_secs(5)
    ));
    assert!(matches!(
      duplicate(&cases[6]),
      ProviderError::Other(ref message) if message.to_string() == "unexpected"
    ));
  }

  #[derive(Clone, Debug)]
  struct RecordedSpan {
    name: &'static str,
    parent: Option<&'static str>,
    fields: BTreeMap<String, String>,
  }

  #[derive(Default)]
  struct FieldRecorder(BTreeMap<String, String>);

  impl tracing::field::Visit for FieldRecorder {
    fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
      self.0.insert(field.name().to_string(), value.to_string());
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
      self.0.insert(field.name().to_string(), value.to_string());
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
      self.0.insert(field.name().to_string(), value.to_string());
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
      self
        .0
        .insert(field.name().to_string(), format!("{value:?}"));
    }
  }

  struct ActiveSpan {
    name: &'static str,
    parent: Option<&'static str>,
    refs: usize,
    recorder: FieldRecorder,
  }

  struct SpanCollector {
    next_id: std::sync::atomic::AtomicU64,
    active: Mutex<std::collections::HashMap<u64, ActiveSpan>>,
    stack: Mutex<Vec<u64>>,
    finished: std::sync::Arc<Mutex<Vec<RecordedSpan>>>,
  }

  impl SpanCollector {
    fn new() -> (Self, std::sync::Arc<Mutex<Vec<RecordedSpan>>>) {
      let finished = std::sync::Arc::new(Mutex::new(Vec::new()));
      (
        Self {
          next_id: std::sync::atomic::AtomicU64::new(1),
          active: Mutex::new(std::collections::HashMap::new()),
          stack: Mutex::new(Vec::new()),
          finished: std::sync::Arc::clone(&finished),
        },
        finished,
      )
    }
  }

  impl tracing::Subscriber for SpanCollector {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
      true
    }

    fn new_span(&self, attrs: &tracing::span::Attributes<'_>) -> tracing::span::Id {
      let id = self
        .next_id
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
      let mut recorder = FieldRecorder::default();
      attrs.record(&mut recorder);
      let parent_id = if let Some(parent) = attrs.parent() {
        Some(parent.into_u64())
      } else if attrs.is_contextual() {
        self.stack.lock().unwrap().last().copied()
      } else {
        None
      };
      let mut active = self.active.lock().unwrap();
      let parent = parent_id.and_then(|pid| active.get(&pid).map(|span| span.name));
      active.insert(
        id,
        ActiveSpan {
          name: attrs.metadata().name(),
          parent,
          refs: 1,
          recorder,
        },
      );
      tracing::span::Id::from_u64(id)
    }

    fn record(&self, span: &tracing::span::Id, values: &tracing::span::Record<'_>) {
      if let Some(entry) = self.active.lock().unwrap().get_mut(&span.into_u64()) {
        values.record(&mut entry.recorder);
      }
    }

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, _event: &tracing::Event<'_>) {}

    fn enter(&self, span: &tracing::span::Id) {
      self.stack.lock().unwrap().push(span.into_u64());
    }

    fn exit(&self, span: &tracing::span::Id) {
      let mut stack = self.stack.lock().unwrap();
      if let Some(pos) = stack.iter().rposition(|&id| id == span.into_u64()) {
        stack.remove(pos);
      }
    }

    fn clone_span(&self, id: &tracing::span::Id) -> tracing::span::Id {
      if let Some(entry) = self.active.lock().unwrap().get_mut(&id.into_u64()) {
        entry.refs += 1;
      }
      id.clone()
    }

    fn try_close(&self, id: tracing::span::Id) -> bool {
      let mut active = self.active.lock().unwrap();
      let key = id.into_u64();
      if let Some(entry) = active.get_mut(&key) {
        entry.refs = entry.refs.saturating_sub(1);
        if entry.refs > 0 {
          return false;
        }
      }
      if let Some(entry) = active.remove(&key) {
        self.finished.lock().unwrap().push(RecordedSpan {
          name: entry.name,
          parent: entry.parent,
          fields: entry.recorder.0,
        });
      }
      true
    }
  }

  fn test_client(endpoint: &str) -> CloudFlareClient {
    CloudFlareClient::new(
      "token:test.example:unit-test-token".parse().unwrap(),
      Some(endpoint),
      TransportPolicy::Http,
    )
    .unwrap()
    .with_request_limits(RequestLimits::Off)
    .unwrap()
  }

  #[tokio::test]
  async fn local_read_and_write_validation_failures_record_error_spans() {
    let client = test_client("http://127.0.0.1:1/client/v4");
    client
      .zone_names
      .lock()
      .unwrap()
      .insert("zone-test".into(), "test.example".into());

    let (collector, finished) = SpanCollector::new();
    let _guard = tracing::subscriber::set_default(collector);

    // 1. Local read failures: unsupported IPv6 and uncovered domain.
    let read_result = client
      .read(&[
        RecordKey::new("v6.test.example", 6),
        RecordKey::new("other.unconfigured.example", 4),
      ])
      .await
      .unwrap();
    assert_eq!(read_result.failures.len(), 2);

    // 2. Local batch validation failure inside `apply` (invalid setting on an update).
    let outcomes = client
      .apply(&[Change::Update(
        RecordId::new("zone-test/rec-1"),
        RecordChange {
          settings: BTreeMap::from([(
            "tags".to_string(),
            SettingChange::Set(SettingValue::Text("bad".into())),
          )]),
          ..RecordChange::default()
        },
      )])
      .await
      .unwrap();
    assert!(matches!(
      outcomes[0],
      Err(ProviderError::InvalidSetting { .. })
    ));

    // 3. Direct update and delete with malformed record identifiers.
    assert!(matches!(
      client
        .update(&RecordId::new("malformed-id"), &RecordChange::default())
        .await,
      Err(ProviderError::InvalidRequest { .. })
    ));
    assert!(matches!(
      client.delete(&RecordId::new("malformed-id")).await,
      Err(ProviderError::InvalidRequest { .. })
    ));

    let spans = finished.lock().unwrap();
    let read_spans: Vec<&RecordedSpan> = spans
      .iter()
      .filter(|span| span.name == "rosddns.provider.record.read")
      .collect();
    assert_eq!(read_spans.len(), 2, "{spans:?}");
    assert_eq!(
      read_spans[0].fields.get("error.type").map(String::as_str),
      Some("invalid_request")
    );
    assert_eq!(
      read_spans[0]
        .fields
        .get("otel.status_code")
        .map(String::as_str),
      Some("error")
    );
    assert_eq!(
      read_spans[1].fields.get("error.type").map(String::as_str),
      Some("access_denied")
    );
    assert_eq!(
      read_spans[1]
        .fields
        .get("otel.status_code")
        .map(String::as_str),
      Some("error")
    );

    let write_spans: Vec<&RecordedSpan> = spans
      .iter()
      .filter(|span| span.name == "rosddns.provider.write")
      .collect();
    assert_eq!(write_spans.len(), 3, "{spans:?}");
    assert_eq!(
      write_spans[0].fields.get("error.type").map(String::as_str),
      Some("invalid_setting")
    );
    assert_eq!(
      write_spans[0]
        .fields
        .get("rosddns.zone")
        .map(String::as_str),
      Some("test.example")
    );
    assert_eq!(
      write_spans[0]
        .fields
        .get("otel.status_code")
        .map(String::as_str),
      Some("error")
    );
    for span in &write_spans[1..] {
      assert_eq!(
        span.fields.get("error.type").map(String::as_str),
        Some("invalid_request")
      );
      assert_eq!(
        span.fields.get("otel.status_code").map(String::as_str),
        Some("error")
      );
    }
  }

  #[tokio::test]
  async fn check_writes_runs_zone_lookup_inside_zone_span_and_records_errors() {
    use std::io::{BufRead, BufReader, Write};

    // One-shot server returning HTTP 401 on GET /client/v4/zones so zone_for
    // fails deterministically without retries.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
      let (mut stream, _) = listener.accept().unwrap();
      {
        let mut reader = BufReader::new(&mut stream);
        let mut line = String::new();
        loop {
          line.clear();
          match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) if line == "\r\n" || line == "\n" => break,
            Ok(_) => {}
          }
        }
      }
      let body = b"{\"success\":false,\"errors\":[{\"code\":10000,\"message\":\"Auth error\"}]}";
      let response = format!(
        "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
      );
      stream.write_all(response.as_bytes()).unwrap();
      stream.write_all(body).unwrap();
      stream.flush().unwrap();
    });

    let client = test_client(&format!("http://{addr}/client/v4"));
    let (collector, finished) = SpanCollector::new();
    let _guard = tracing::subscriber::set_default(collector);

    let WriteCheck::Checked(failures) = client
      .check_writes(&[
        RecordKey::new("a.test.example", 4),
        RecordKey::new("b.uncovered.example", 4),
      ])
      .await
      .unwrap()
    else {
      panic!("Cloudflare supports check_writes");
    };
    server.join().unwrap();

    assert_eq!(failures.len(), 2);
    let spans = finished.lock().unwrap();
    let http_span = spans
      .iter()
      .find(|span| span.name == "http.client.request")
      .expect("zone lookup HTTP span");
    assert_eq!(
      http_span.parent,
      Some("rosddns.provider.zone.write_check"),
      "zone lookup HTTP span must run inside rosddns.provider.zone.write_check: {spans:?}"
    );

    let zone_spans: Vec<&RecordedSpan> = spans
      .iter()
      .filter(|span| span.name == "rosddns.provider.zone.write_check")
      .collect();
    assert_eq!(zone_spans.len(), 2, "{spans:?}");
    assert!(
      zone_spans.iter().any(|span| {
        span.fields.get("rosddns.zone").map(String::as_str) == Some("test.example")
          && span.fields.get("error.type").map(String::as_str) == Some("credentials_rejected")
          && span.fields.get("otel.status_code").map(String::as_str) == Some("error")
      }),
      "{zone_spans:?}"
    );
    assert!(
      zone_spans.iter().any(|span| {
        !span.fields.contains_key("rosddns.zone")
          && span.fields.get("error.type").map(String::as_str) == Some("access_denied")
          && span.fields.get("otel.status_code").map(String::as_str) == Some("error")
      }),
      "{zone_spans:?}"
    );
  }
}
