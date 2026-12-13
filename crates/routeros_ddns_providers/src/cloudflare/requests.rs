//! The request policy of the Cloudflare client: limits, `Retry-After` and retries.
//!
//! Every request to Cloudflare goes through [`RequestGate::run`]:
//!
//! 1. It waits until any `Retry-After` block has passed, then until the
//!    [`RateLimiter`] admits the request under every limit (exact sliding windows,
//!    see `sliding_log_limiter`). The limiter delays; it never fails a request.
//! 2. It sends the request.
//! 3. On HTTP 429 or any response with `Retry-After`, it blocks every later
//!    request until that instant, also when the limiter is off. On HTTP 429 it
//!    also checks whether our own count can explain the response (see
//!    [`RequestGate::explain_429`]) and counts it with the answer.
//! 4. It retries a temporary failure at most [`MAX_ATTEMPTS`] times in total.
//!    HTTP 429 is always retried, because Cloudflare did not process the request.
//!    A timeout, a connection failure or a 5xx is retried only for a request that
//!    can be repeated safely; a `POST` (create, batch) is not, because it may have
//!    been applied before the failure, and the library re-reads before writing again.
//!
//! Without `Retry-After`, attempt `n` waits `BACKOFF * 2^(n-1)` before the next one.
use super::errors::DNSClientError;
use routeros_ddns::provider::{RequestLimit, RequestLimits};
use routeros_ddns::telemetry::metrics::{self, Explained};
use sliding_log_limiter::RateLimiter;
use std::future::Future;
use std::num::NonZeroU32;
use std::sync::Mutex;
use std::time::Duration;
use tokio::time::Instant;

/// Attempts per request, the first one included.
pub(crate) const MAX_ATTEMPTS: u32 = 3;
/// Wait after the first failed attempt when the response gives no `Retry-After`.
pub(crate) const BACKOFF: Duration = Duration::from_secs(1);

/// Cloudflare's documented limits: 1,200 requests per 5 minutes per user or token,
/// and 200 requests per second per client IP
/// (<https://developers.cloudflare.com/fundamentals/api/reference/limits/>).
pub(crate) fn declared_limits() -> Vec<RequestLimit> {
  vec![
    RequestLimit {
      requests: NonZeroU32::new(1200).expect("non-zero"),
      per: Duration::from_secs(300),
    },
    RequestLimit {
      requests: NonZeroU32::new(200).expect("non-zero"),
      per: Duration::from_secs(1),
    },
  ]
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

/// Limits, `Retry-After` blocks and retries shared by every request of one client.
pub(crate) struct RequestGate {
  limiter: Option<RateLimiter>,
  blocked_until: Mutex<Option<Instant>>,
  /// The request timeout; a request admitted this long before a window can still
  /// arrive at Cloudflare inside it, so the 429 check counts it too.
  timeout: Duration,
}

impl RequestGate {
  /// A gate for `limits`; `timeout` is the client's request timeout.
  pub(crate) fn new(limits: &RequestLimits, timeout: Duration) -> Result<Self, String> {
    let limits = match limits {
      RequestLimits::Declared => declared_limits(),
      RequestLimits::Custom(limits) => limits.clone(),
      RequestLimits::Off => Vec::new(),
    };
    let limiter = match limits.iter().map(|limit| limit.per).max() {
      None => None,
      Some(longest) => Some(
        RateLimiter::with_history(limits, longest + timeout)
          .map_err(|error| format!("invalid Cloudflare request limit: {error}"))?,
      ),
    };
    Ok(Self {
      limiter,
      blocked_until: Mutex::new(None),
      timeout,
    })
  }

  /// The limits this gate enforces; empty when the limiter is off.
  pub(crate) fn limits(&self) -> Vec<RequestLimit> {
    self
      .limiter
      .as_ref()
      .map(|limiter| limiter.limits().to_vec())
      .unwrap_or_default()
  }

  /// Wait for any `Retry-After` block, then for the limiter.
  async fn wait_turn(&self) {
    loop {
      let blocked = *self.blocked_until.lock().expect("block lock");
      match blocked {
        Some(until) if until > Instant::now() => tokio::time::sleep_until(until).await,
        _ => break,
      }
    }
    if let Some(limiter) = &self.limiter {
      let started = Instant::now();
      limiter.acquire().await;
      metrics::record_limiter_wait(super::PROVIDER_NAME, started.elapsed());
    }
  }

  /// Send no request before `until`; a later block wins.
  fn block_until(&self, until: Instant) {
    let mut blocked = self.blocked_until.lock().expect("block lock");
    *blocked = Some(blocked.map_or(until, |current| current.max(until)));
  }

  /// Whether our own requests explain an HTTP 429, with the warning when they do not.
  ///
  /// Our count is exact for our requests only. It counts the last window plus the
  /// request timeout, because a request admitted that long ago can still reach
  /// Cloudflare inside the window. The 429 is unexplained when every limit still
  /// had room; the message reports the limit with the longest window, the one
  /// Cloudflare counts per user account.
  pub(crate) fn explain_429(&self) -> Explanation {
    let Some(limiter) = &self.limiter else {
      return Explanation::NoCount;
    };
    let mut longest: Option<(RequestLimit, usize)> = None;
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
    Explanation::Elsewhere(format!(
      "Cloudflare returned HTTP 429 (too many requests), but this application sent only \
       {sent} of the {allowed} requests allowed in the last {window}. Cloudflare counts every \
       request made by the same user account. Another client may be using the Cloudflare API \
       with this account, or Cloudflare may have lowered its limit. Lower the limit with \
       `--provider-rate-limit`, for example `{}/{short}`.",
      (allowed / 2).max(1)
    ))
  }

  /// Send a request through the gate; see the module documentation.
  ///
  /// `repeatable` says whether a timeout, connection failure or 5xx may be retried.
  /// `send` receives the attempt number, from 1, for the span of the request.
  pub(crate) async fn run<T, F, Fut>(
    &self,
    repeatable: bool,
    mut send: F,
  ) -> Result<T, DNSClientError>
  where
    F: FnMut(u32) -> Fut,
    Fut: Future<Output = Result<T, DNSClientError>>,
  {
    let mut attempt = 1;
    loop {
      self.wait_turn().await;
      let error = match send(attempt).await {
        Ok(value) => return Ok(value),
        Err(error) => error,
      };
      let (status, retry_after) = match &error {
        DNSClientError::BadStatusCode {
          status_code,
          retry_after,
          ..
        } => (Some(status_code.as_u16()), *retry_after),
        _ => (None, None),
      };
      if status == Some(429) {
        let explained = match self.explain_429() {
          Explanation::OwnRequests => Explained::Yes,
          Explanation::Elsewhere(warning) => {
            tracing::warn!("{warning}");
            Explained::No
          }
          Explanation::NoCount => Explained::Unknown,
        };
        metrics::record_throttled(super::PROVIDER_NAME, explained);
      }
      if let Some(wait) = retry_after {
        self.block_until(Instant::now() + wait);
      }
      let temporary = match (&error, status) {
        (_, Some(429)) => true,
        (_, Some(500..=599)) | (DNSClientError::HTTPClientError(_), None) => repeatable,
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

/// Seconds in a `Retry-After` header. An HTTP date or an invalid value is ignored,
/// and the normal backoff applies.
pub(crate) fn retry_after(headers: &reqwest::header::HeaderMap) -> Option<Duration> {
  headers
    .get(reqwest::header::RETRY_AFTER)?
    .to_str()
    .ok()?
    .trim()
    .parse::<u64>()
    .ok()
    .map(Duration::from_secs)
}

#[cfg(test)]
mod tests;
