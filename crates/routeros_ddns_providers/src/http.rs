//! Shared HTTP client transport, rate limiting, retries and telemetry for built-in providers.
//!
//! Every built-in provider sends its HTTP requests through this module:
//!
//! - [`build_client`] applies [`TransportPolicy`] (verified TLS with custom roots,
//!   explicit unverified TLS, or explicit plain HTTP), disables redirects and sets
//!   the request timeout.
//! - [`sensitive_header`] marks credential headers as sensitive so `reqwest` never
//!   prints them in debug output.
//! - [`RequestGate::run`] enforces sliding-window limits (`sliding_log_limiter`),
//!   shared `Retry-After` blocks, bounded retries with exponential backoff, and
//!   HTTP 429 explanation and counting (`rosddns.provider.throttled`,
//!   `rosddns.limiter.wait.duration`).
//! - [`send_attempt`] is the only place in this crate that calls
//!   `reqwest::RequestBuilder::send` (enforced by `clippy.toml`): it opens the
//!   OpenTelemetry HTTP client span (`http.client.request`), reads the full
//!   response body, and records `http.client.request.duration` for every attempt.

use reqwest::header::{HeaderMap, HeaderValue, InvalidHeaderValue};
use reqwest::{Client, Method, StatusCode, Url};
use routeros_ddns::provider::{RequestLimit, RequestLimits};
use routeros_ddns::telemetry;
use routeros_ddns::telemetry::metrics::{self, Explained};
use routeros_ddns::transport::{TransportError, TransportPolicy};
use sliding_log_limiter::{Limit, RateLimiter};
use std::future::Future;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::time::Instant;
use tracing::Instrument;

/// Attempts per request, the first one included.
pub(crate) const MAX_ATTEMPTS: u32 = 3;
/// Wait after the first failed attempt when the response gives no `Retry-After`.
pub(crate) const BACKOFF: Duration = Duration::from_secs(1);
/// Longest `Retry-After` delay the gate will wait out inside one request cycle.
///
/// A longer value (or one that would overflow `Instant`) skips blocking and
/// in-process retries so the caller receives the error immediately and polling
/// and shutdown stay responsive.
pub(crate) const MAX_RETRY_AFTER_WAIT: Duration = Duration::from_secs(60);

/// Why building the shared HTTP client failed.
pub(crate) enum ClientBuildError {
  /// The transport policy could not be turned into a TLS configuration.
  Transport(TransportError),
  /// `reqwest::ClientBuilder::build` failed; its error has no URL.
  Http(reqwest::Error),
}

/// Build a `reqwest::Client` with redirects disabled, `timeout`, and `transport`.
///
/// Installs the workspace's rustls crypto provider before building.
pub(crate) fn build_client(
  transport: &TransportPolicy,
  timeout: Duration,
) -> Result<Client, ClientBuildError> {
  routeros_ddns::transport::install_crypto_provider();
  let tls = match transport
    .rustls_config()
    .map_err(ClientBuildError::Transport)?
  {
    Some(tls) => tls,
    None => TransportPolicy::default()
      .rustls_config()
      .map_err(ClientBuildError::Transport)?
      .expect("the default policy verifies TLS"),
  };
  Client::builder()
    .redirect(reqwest::redirect::Policy::none())
    .timeout(timeout)
    .https_only(!matches!(transport, TransportPolicy::Http))
    .tls_backend_preconfigured(tls)
    .build()
    .map_err(|error| ClientBuildError::Http(error.without_url()))
}

/// Build an HTTP header value marked sensitive so `reqwest` redacts it in debug output.
#[allow(dead_code)]
pub(crate) fn sensitive_header(value: &str) -> Result<HeaderValue, InvalidHeaderValue> {
  let mut header = HeaderValue::from_str(value)?;
  header.set_sensitive(true);
  Ok(header)
}

/// What [`RequestGate::run`] needs to know about a provider's request error to
/// decide `Retry-After` blocking, 429 metrics and retries.
pub(crate) trait RequestFailure {
  /// HTTP status code when the server replied with a non-success status.
  fn status_code(&self) -> Option<u16>;
  /// Parsed `Retry-After` duration when the response supplied one.
  fn retry_after(&self) -> Option<Duration>;
  /// Whether the failure is a transport/network error without an HTTP response.
  fn is_transport(&self) -> bool;
}

/// Whether our own requests explain an HTTP 429; see [`RequestGate::explain_429`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Explanation {
  /// We had used up one of our limits.
  OwnRequests,
  /// Every limit still had room; holds the warning for the operator.
  Elsewhere(String),
  /// The limiter is off, so we have no count.
  NoCount,
}

/// How [`RequestGate`] enforces rate limits and `Retry-After` blocks.
enum LimiterMode {
  /// Sliding-window rate limiting is active; `Retry-After` blocks delegate to
  /// `RateLimiter::block_until` so tasks already waiting in `acquire` observe
  /// the block atomically before admission.
  Active(RateLimiter),
  /// Rate limiting is disabled; `Retry-After` blocks still apply through this
  /// fallback deadline.
  Off(Mutex<Option<Instant>>),
}

/// Limits, `Retry-After` blocks and retries shared by every request of one provider client.
///
/// `Retry-After` delays up to [`MAX_RETRY_AFTER_WAIT`] block every later request
/// on this gate and allow normal retries. Longer delays (or delays that would
/// overflow `Instant`) are neither waited out nor retried in-process; the gate
/// returns the error immediately so polling and shutdown stay responsive.
pub(crate) struct RequestGate {
  provider: &'static str,
  provider_display: &'static str,
  mode: LimiterMode,
  /// The request timeout; a request admitted this long before a window can still
  /// arrive at the provider inside it, so the 429 check counts it too.
  timeout: Duration,
}

impl RequestGate {
  /// A gate for `limits`; `declared` is the provider's own documented limits,
  /// used when `limits` is [`RequestLimits::Declared`], and `timeout` is the
  /// client's request timeout.
  pub(crate) fn new(
    provider: &'static str,
    provider_display: &'static str,
    declared: Vec<RequestLimit>,
    limits: &RequestLimits,
    timeout: Duration,
  ) -> Result<Self, String> {
    let limits = match limits {
      RequestLimits::Declared => declared,
      RequestLimits::Custom(limits) => limits.clone(),
      RequestLimits::Off => Vec::new(),
    };
    let mode = match limits.iter().map(|limit| limit.per).max() {
      None => LimiterMode::Off(Mutex::new(None)),
      Some(longest) => {
        let limiter_limits = limits.into_iter().map(|limit| Limit {
          requests: limit.requests,
          per: limit.per,
        });
        LimiterMode::Active(
          RateLimiter::with_history(limiter_limits, longest + timeout)
            .map_err(|error| format!("invalid {provider_display} request limit: {error}"))?,
        )
      }
    };
    Ok(Self {
      provider,
      provider_display,
      mode,
      timeout,
    })
  }

  /// The limits this gate enforces; empty when the limiter is off.
  pub(crate) fn limits(&self) -> Vec<RequestLimit> {
    match &self.mode {
      LimiterMode::Active(limiter) => limiter
        .limits()
        .iter()
        .map(|limit| RequestLimit {
          requests: limit.requests,
          per: limit.per,
        })
        .collect(),
      LimiterMode::Off(_) => Vec::new(),
    }
  }

  fn blocked_until_lock(blocked_until: &Mutex<Option<Instant>>) -> MutexGuard<'_, Option<Instant>> {
    blocked_until.lock().unwrap_or_else(PoisonError::into_inner)
  }

  /// Wait for any `Retry-After` block and, when enabled, the rate limiter.
  async fn wait_turn(&self) {
    match &self.mode {
      LimiterMode::Active(limiter) => {
        let started = Instant::now();
        limiter.acquire().await;
        metrics::record_limiter_wait(self.provider, started.elapsed());
      }
      LimiterMode::Off(blocked_until) => loop {
        let blocked = *Self::blocked_until_lock(blocked_until);
        match blocked {
          Some(until) if until > Instant::now() => tokio::time::sleep_until(until).await,
          _ => break,
        }
      },
    }
  }

  /// Send no request before `until`; a later block wins.
  ///
  /// When the rate limiter is active, the block is recorded inside the limiter
  /// itself so concurrent tasks already sleeping inside `RateLimiter::acquire`
  /// check it before they are admitted.
  fn block_until(&self, until: Instant) {
    match &self.mode {
      LimiterMode::Active(limiter) => limiter.block_until(until),
      LimiterMode::Off(blocked_until) => {
        let mut blocked = Self::blocked_until_lock(blocked_until);
        *blocked = Some(blocked.map_or(until, |current| current.max(until)));
      }
    }
  }

  /// Whether our own requests explain an HTTP 429, with the warning when they do not.
  ///
  /// Our count is exact for our requests only. It counts the last window plus the
  /// request timeout, because a request admitted that long ago can still reach
  /// the provider inside the window. The 429 is unexplained when every limit still
  /// had room; the message reports the limit with the longest window.
  pub(crate) fn explain_429(&self) -> Explanation {
    let LimiterMode::Active(limiter) = &self.mode else {
      return Explanation::NoCount;
    };
    let mut longest: Option<(Limit, usize)> = None;
    for limit in limiter.limits() {
      let Ok(sent) = limiter.admitted_within(limit.per + self.timeout) else {
        return Explanation::NoCount;
      };
      if sent >= limit.requests.get() as usize {
        return Explanation::OwnRequests;
      }
      if longest.is_none_or(|(current, _)| limit.per > current.per) {
        longest = Some((*limit, sent));
      }
    }
    let Some((limit, sent)) = longest else {
      return Explanation::NoCount;
    };
    let allowed = limit.requests.get();
    let (window, short) = window_text(limit.per);
    let provider = self.provider_display;
    Explanation::Elsewhere(format!(
      "{provider} returned HTTP 429 (too many requests), but this application sent only \
       {sent} of the {allowed} requests allowed in the last {window}. {provider} counts every \
       request made by the same user account. Another client may be using the {provider} API \
       with this account, or {provider} may have lowered its limit. Lower the limit with \
       `--provider-rate-limit`, for example `{}/{short}`.",
      (allowed / 2).max(1)
    ))
  }

  /// Send a request through the gate; see the module documentation.
  ///
  /// `repeatable` says whether a timeout, connection failure or 5xx may be retried.
  /// `send` receives the attempt number, from 1, for the span of the request.
  ///
  /// A `Retry-After` delay longer than [`MAX_RETRY_AFTER_WAIT`] (or one that
  /// overflows `Instant`) is not waited out or retried in-process: the error is
  /// returned immediately without setting a gate block.
  pub(crate) async fn run<T, E, F, Fut>(&self, repeatable: bool, mut send: F) -> Result<T, E>
  where
    E: RequestFailure,
    F: FnMut(u32) -> Fut,
    Fut: Future<Output = Result<T, E>>,
  {
    let mut attempt = 1;
    loop {
      self.wait_turn().await;
      let error = match send(attempt).await {
        Ok(value) => return Ok(value),
        Err(error) => error,
      };
      let status = error.status_code();
      let retry_after = error.retry_after();
      if status == Some(429) {
        let explained = match self.explain_429() {
          Explanation::OwnRequests => Explained::Yes,
          Explanation::Elsewhere(warning) => {
            tracing::warn!("{warning}");
            Explained::No
          }
          Explanation::NoCount => Explained::Unknown,
        };
        metrics::record_throttled(self.provider, explained);
      }
      if let Some(wait) = retry_after {
        // Refuse to sleep past `MAX_RETRY_AFTER_WAIT` (or past `Instant`'s ceiling):
        // skip `block_until` and in-process retries so neither this request nor later
        // calls in the same cycle stall polling or shutdown.
        let Some(until) = retry_after_deadline(Instant::now(), wait) else {
          return Err(error);
        };
        self.block_until(until);
      }
      let temporary = match status {
        Some(429) => true,
        Some(500..=599) => repeatable,
        None if error.is_transport() => repeatable,
        _ => false,
      };
      if !temporary || attempt >= MAX_ATTEMPTS {
        return Err(error);
      }
      if retry_after.is_none() {
        tokio::time::sleep(BACKOFF * 2u32.pow(attempt - 1)).await;
      }
      attempt += 1;
    }
  }
}

/// Compute the deadline for a `Retry-After` wait, returning `None` when `wait`
/// exceeds [`MAX_RETRY_AFTER_WAIT`] or overflows `Instant`.
fn retry_after_deadline(now: Instant, wait: Duration) -> Option<Instant> {
  if wait > MAX_RETRY_AFTER_WAIT {
    return None;
  }
  now.checked_add(wait)
}

/// A completed HTTP response whose body has been read in full.
pub(crate) struct HttpResponse {
  pub(crate) status: StatusCode,
  pub(crate) headers: HeaderMap,
  pub(crate) body: Vec<u8>,
}

/// Send one attempt of a request and read its full response body inside its
/// OpenTelemetry HTTP client span, recording `http.client.request.duration`.
///
/// `template` is the low-cardinality path template (never a query string or
/// secret). A transport error — before headers arrive or while reading a 2xx
/// body — is recorded on the span and metric and has its URL stripped with
/// `without_url()`. When a non-2xx response fails while reading its body, the
/// HTTP status and headers (including `Retry-After`) are preserved with an
/// empty body so callers keep status-based classification.
pub(crate) async fn send_attempt(
  request: reqwest::RequestBuilder,
  method: &Method,
  url: &Url,
  template: &str,
  attempt: u32,
) -> Result<HttpResponse, reqwest::Error> {
  let host = url.host_str().unwrap_or_default();
  let port = url.port_or_known_default();
  let span = telemetry::http_client_span(method.as_str(), host, port, template, attempt);
  let started = std::time::Instant::now();
  let mut status = None;
  let mut error_type = None;
  let result = async {
    #[allow(clippy::disallowed_methods)] // This module is the sanctioned HTTP layer for providers.
    let response = match request.send().await {
      Ok(response) => response,
      Err(error) => {
        let kind = transport_error_type(&error);
        telemetry::record_error(&span, kind);
        error_type = Some(kind);
        return Err(error.without_url());
      }
    };
    let response_status = response.status();
    let headers = response.headers().clone();
    telemetry::record_http_status(&span, response_status.as_u16());
    status = Some(response_status.as_u16());

    let body = match response.bytes().await {
      Ok(bytes) => bytes.to_vec(),
      Err(error) if response_status.is_success() => {
        let kind = transport_error_type(&error);
        telemetry::record_error(&span, kind);
        error_type = Some(kind);
        return Err(error.without_url());
      }
      // Keep the non-2xx status and headers (such as `Retry-After`) so callers
      // still classify 401/403/429/5xx accurately when an error body truncates.
      Err(_) => Vec::new(),
    };
    Ok(HttpResponse {
      status: response_status,
      headers,
      body,
    })
  }
  .instrument(span.clone())
  .await;
  telemetry::metrics::record_http_request(
    method.as_str(),
    host,
    port,
    template,
    status,
    error_type,
    started.elapsed(),
  );
  result
}

/// The `error.type` of a `reqwest` error without an HTTP status, following the
/// OpenTelemetry HTTP client conventions.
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

/// Seconds in a `Retry-After` header. An HTTP date or an invalid value is ignored,
/// and the normal backoff applies.
pub(crate) fn retry_after(headers: &HeaderMap) -> Option<Duration> {
  headers
    .get(reqwest::header::RETRY_AFTER)?
    .to_str()
    .ok()?
    .trim()
    .parse::<u64>()
    .ok()
    .map(Duration::from_secs)
}

/// `5 minutes`/`5m`, `1 second`/`1s`: a window for the warning and for the
/// `--provider-rate-limit` example.
fn window_text(per: Duration) -> (String, String) {
  let seconds = per.as_secs();
  let plural = |count: u64, unit: &str| {
    if count == 1 {
      format!("{count} {unit}")
    } else {
      format!("{count} {unit}s")
    }
  };
  if per.subsec_nanos() == 0 && seconds >= 3600 && seconds.is_multiple_of(3600) {
    (
      plural(seconds / 3600, "hour"),
      format!("{}h", seconds / 3600),
    )
  } else if per.subsec_nanos() == 0 && seconds >= 60 && seconds.is_multiple_of(60) {
    (plural(seconds / 60, "minute"), format!("{}m", seconds / 60))
  } else if per.subsec_nanos() == 0 {
    (plural(seconds, "second"), format!("{seconds}s"))
  } else {
    let millis = per.as_millis();
    (format!("{millis} milliseconds"), format!("{millis}ms"))
  }
}

#[cfg(test)]
mod tests;
