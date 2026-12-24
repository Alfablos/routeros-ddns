//! Cloudflare HTTP wire transport, response decoding, error classification, and
//! OpenTelemetry span helpers.

use super::api::{CFResponse, CFSingleResponse};
use super::client::CloudFlareClient;
use super::errors::{DNSClientError, Result};
use crate::http::{self, retry_after};
use reqwest::header::HeaderMap;
use reqwest::{Method, Url};
use routeros_ddns::ddns::state::RecordKey;
use routeros_ddns::provider::{ProviderError, RecordId};
use routeros_ddns::telemetry;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tracing::field::Empty;

impl CloudFlareClient {
  /// Collect every page or fail the whole read; partial pages cannot prove absence.
  ///
  /// Sends GET with `page` and `per_page=50`. Requires a successful HTTP status,
  /// valid JSON, `success=true`, no API errors, a result list, and consistent
  /// pagination metadata across all pages; an empty zero-page result is allowed.
  /// Network errors omit URLs, JSON errors omit bodies, and API diagnostics
  /// expose numeric codes only, not echoed credential text.
  pub(super) async fn paginate<R: DeserializeOwned>(
    &self,
    url: Url,
    headers: &HeaderMap,
  ) -> Result<Vec<R>> {
    let mut page = 1;
    let mut total_pages = None;
    let mut results = Vec::new();
    loop {
      // A GET can always be repeated, so the gate may retry transient failures.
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
        return Err(DNSClientError::ErrorsInResponse {
          method: Method::GET,
          url: url.to_string(),
          errors: api_error_codes(&response.errors),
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

  /// Send one write request and decode a single-object `result`.
  ///
  /// Like [`Self::paginate`], error bodies are not quoted: only numeric API codes
  /// are reported, because Cloudflare can echo submitted values.
  pub(super) async fn send<R, B>(
    &self,
    method: Method,
    url: Url,
    headers: &HeaderMap,
    body: Option<&B>,
  ) -> Result<R>
  where
    R: DeserializeOwned,
    B: Serialize + ?Sized,
  {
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
        errors: api_error_codes(&response.errors),
      });
    }
    response
      .result
      .ok_or_else(|| DNSClientError::UnexpectedResponse("Cloudflare response has no result".into()))
  }

  /// Build the URL of `zones/{zone_id}/dns_records[/{tail...}]`.
  pub(super) fn records_url(
    &self,
    zone_id: &str,
    tail: &[&str],
  ) -> std::result::Result<Url, ProviderError> {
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
}

/// Extract only numeric API error codes from a `success=false` envelope so
/// echoed credentials or sensitive values are never included in diagnostics.
fn api_error_codes(raw_errors: &[Value]) -> Vec<String> {
  let mut errors: Vec<String> = raw_errors
    .iter()
    .map(|error| match error.get("code").and_then(Value::as_u64) {
      Some(code) => format!("Cloudflare API error {code}"),
      None => "Cloudflare reported an error without a numeric code".into(),
    })
    .collect();
  if errors.is_empty() {
    errors.push("Cloudflare reported success=false without error details".into());
  }
  errors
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

/// Classify a write failure: like [`classify`], plus 404 for a known record means
/// the record no longer exists.
pub(super) fn classify_write(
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

/// Copy a cached `Result<(), ProviderError>` so multiple keys in the same zone
/// share one write check outcome.
pub(super) fn clone_unit_result(
  result: &std::result::Result<(), ProviderError>,
) -> std::result::Result<(), ProviderError> {
  match result {
    Ok(()) => Ok(()),
    Err(error) => Err(duplicate(error)),
  }
}

/// Copy an error so that every change of a failed batch can report it.
pub(super) fn duplicate(error: &ProviderError) -> ProviderError {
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

/// The span of one record write: `action` is `create`, `update` or `delete`.
/// The record name and the zone are recorded when they are known; a delete
/// knows only the record identifier, which is not recorded.
pub(super) fn write_span(action: &'static str) -> tracing::Span {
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
pub(super) fn record_write_error<T>(
  span: &tracing::Span,
  result: &std::result::Result<T, ProviderError>,
) {
  if let Err(error) = result {
    telemetry::record_error(span, telemetry::provider_error_type(error));
  }
}

/// Emit a failed `rosddns.provider.record.read` span for a name rejected before
/// any zone read starts (for example an unsupported IP version or an uncovered
/// zone).
pub(super) fn emit_local_read_error(key: &RecordKey, error: &ProviderError) {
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
pub(super) fn emit_local_write_error(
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

#[cfg(test)]
mod tests {
  use super::*;
  use std::time::Duration;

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
}
