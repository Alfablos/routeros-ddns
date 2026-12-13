//! Span and metric helpers shared by the library, the built-in providers and the
//! executable.
//!
//! The library creates spans with `tracing`; it installs no subscriber and
//! exports nothing. A program that installs one (the `rosddns` executable with
//! its `otlp` feature) receives a span tree for each cycle, rooted at
//! `rosddns.cycle`. The [observability guide](../../../observability.html#spans)
//! shows the span tree and its attributes.
//!
//! Names follow the OpenTelemetry semantic conventions where one exists, for
//! example the HTTP client span of [`http_client_span`]. Other names use the
//! `rosddns.` prefix. A span never holds a credential, a header value, a URL
//! query or a response body; DNS names and zone names are allowed, because the
//! operator declares them.
//!
//! A failed operation sets `otel.status_code = "error"` and a short
//! `error.type`, never the error text: error texts can quote what a server sent.
//!
//! [`metrics`] holds the metric helpers. A provider that records a metric of its
//! own uses the [`opentelemetry`] crate re-exported here. With another version of
//! that crate it would reach another global meter provider, which nobody
//! installs, and its metrics would be lost without an error.

pub mod metrics;

/// The OpenTelemetry API, in the version this library records its metrics with.
pub use opentelemetry;

use crate::provider::ProviderError;
use opentelemetry_semantic_conventions::attribute::{
  ERROR_TYPE, HTTP_REQUEST_METHOD, HTTP_REQUEST_RESEND_COUNT, HTTP_RESPONSE_STATUS_CODE,
  SERVER_ADDRESS, SERVER_PORT, URL_TEMPLATE,
};
use tracing::Span;
use tracing::field::Empty;

/// A span for one HTTP request attempt, following the OpenTelemetry HTTP client
/// conventions.
///
/// `template` is the path with its variable parts replaced by names, such as
/// `/client/v4/zones/{zone_id}/dns_records`; it is the low-cardinality form of
/// the path and never includes the query. The span is named
/// `<method> <template>` and has the kind `client`. `attempt` counts from 1;
/// attempts after the first set `http.request.resend_count`.
///
/// Record the result with [`record_http_status`] or [`record_error`].
pub fn http_client_span(
  method: &str,
  address: &str,
  port: Option<u16>,
  template: &str,
  attempt: u32,
) -> Span {
  let span = tracing::info_span!(
    "http.client.request",
    otel.name = format!("{method} {template}"),
    otel.kind = "client",
    { HTTP_REQUEST_METHOD } = method,
    { SERVER_ADDRESS } = address,
    { SERVER_PORT } = Empty,
    { URL_TEMPLATE } = template,
    { HTTP_REQUEST_RESEND_COUNT } = Empty,
    { HTTP_RESPONSE_STATUS_CODE } = Empty,
    { ERROR_TYPE } = Empty,
    otel.status_code = Empty,
  );
  if let Some(port) = port {
    span.record(SERVER_PORT, i64::from(port));
  }
  if attempt > 1 {
    span.record(HTTP_REQUEST_RESEND_COUNT, i64::from(attempt - 1));
  }
  span
}

/// Record the HTTP status of a response on a span of [`http_client_span`].
///
/// A status of 400 or above also marks the span as failed, with the status
/// code as `error.type`, as the HTTP conventions ask.
pub fn record_http_status(span: &Span, status: u16) {
  span.record(HTTP_RESPONSE_STATUS_CODE, i64::from(status));
  if status >= 400 {
    record_error(span, &status.to_string());
  }
}

/// Mark a span as failed, with a short, low-cardinality `error_type` such as
/// `timeout` or `credentials_rejected`.
///
/// The span must declare the `error.type` and `otel.status_code` fields, as the
/// spans of this library do; on another span the call records nothing.
pub fn record_error(span: &Span, error_type: &str) {
  span.record(ERROR_TYPE, error_type);
  span.record("otel.status_code", "error");
}

/// The `error.type` of a provider error: the name of its variant, such as
/// `credentials_rejected` or `temporary`.
pub fn provider_error_type(error: &ProviderError) -> &'static str {
  match error {
    ProviderError::CredentialsRejected { .. } => "credentials_rejected",
    ProviderError::AccessDenied { .. } => "access_denied",
    ProviderError::NotFound { .. } => "not_found",
    ProviderError::InvalidRequest { .. } => "invalid_request",
    ProviderError::InvalidSetting { .. } => "invalid_setting",
    ProviderError::Temporary { .. } => "temporary",
    ProviderError::Other(_) => "other",
  }
}

/// The `error.type` of a `reqwest` error without an HTTP status: `timeout`,
/// `connect`, `decode` or `_OTHER`, the conventions' value for any other case.
///
/// Not public, so that the API does not tie callers to a `reqwest` version;
/// the Cloudflare client has its own copy.
pub(crate) fn transport_error_type(error: &reqwest::Error) -> &'static str {
  if error.is_timeout() {
    "timeout"
  } else if error.is_connect() {
    "connect"
  } else if error.is_decode() {
    "decode"
  } else {
    "_OTHER"
  }
}

/// A count as a span field value.
///
/// A `usize` field reaches an OpenTelemetry span as text; an `i64` stays a
/// number, so a backend can compare and sum it.
pub fn count(value: usize) -> i64 {
  i64::try_from(value).unwrap_or(i64::MAX)
}
