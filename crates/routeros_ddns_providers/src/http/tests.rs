//! Shared HTTP request-gate checks with paused Tokio time: every wait is exact, to the millisecond.

use super::*;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

#[derive(Debug)]
struct FakeError {
  status: Option<u16>,
  retry_after: Option<Duration>,
  transport: bool,
}

impl RequestFailure for FakeError {
  fn status_code(&self) -> Option<u16> {
    self.status
  }
  fn retry_after(&self) -> Option<Duration> {
    self.retry_after
  }
  fn is_transport(&self) -> bool {
    self.transport
  }
}

fn limit(requests: u32, per: Duration) -> RequestLimit {
  RequestLimit {
    requests: NonZeroU32::new(requests).unwrap(),
    per,
  }
}

fn gate(limits: RequestLimits) -> RequestGate {
  RequestGate::new(
    "cloudflare",
    "Cloudflare",
    crate::cloudflare::declared_limits(),
    &limits,
    Duration::from_secs(30),
  )
  .unwrap()
}

fn status(code: u16, retry_after_secs: Option<u64>) -> FakeError {
  FakeError {
    status: Some(code),
    retry_after: retry_after_secs.map(Duration::from_secs),
    transport: false,
  }
}

fn transport() -> FakeError {
  FakeError {
    status: None,
    retry_after: None,
    transport: true,
  }
}

fn warning(gate: &RequestGate) -> String {
  match gate.explain_429() {
    Explanation::Elsewhere(warning) => warning,
    other => panic!("the 429 has another explanation: {other:?}"),
  }
}

async fn send_times(gate: &RequestGate, start: Instant, count: usize) -> Vec<u128> {
  let mut times = Vec::new();
  for _ in 0..count {
    gate
      .run(true, |_| {
        times.push((Instant::now() - start).as_millis());
        async { Ok::<_, FakeError>(()) }
      })
      .await
      .unwrap();
  }
  times
}

#[tokio::test(start_paused = true)]
async fn each_limit_admits_exactly_when_its_oldest_request_leaves_the_window() {
  let gate = gate(RequestLimits::Custom(vec![
    limit(3, Duration::from_secs(300)),
    limit(2, Duration::from_secs(1)),
  ]));
  let start = Instant::now();
  assert_eq!(send_times(&gate, start, 4).await, [0, 0, 1_000, 300_000]);
}

#[tokio::test(start_paused = true)]
async fn cloudflare_declared_limits_are_1200_per_5_minutes_and_200_per_second() {
  let gate = gate(RequestLimits::Declared);
  assert_eq!(
    gate.limits(),
    [
      limit(1200, Duration::from_secs(300)),
      limit(200, Duration::from_secs(1))
    ]
  );
  let start = Instant::now();
  let times = send_times(&gate, start, 1201).await;
  assert_eq!(times[199], 0);
  assert_eq!(times[200], 1_000);
  assert_eq!(times[1199], 5_000);
  assert_eq!(times[1200], 300_000);
}

#[tokio::test(start_paused = true)]
async fn retry_after_delays_the_next_request_by_exactly_its_seconds() {
  for limits in [RequestLimits::Declared, RequestLimits::Off] {
    let gate = gate(limits);
    let start = Instant::now();
    let mut attempts = Vec::new();
    gate
      .run(true, |_| {
        attempts.push((Instant::now() - start).as_millis());
        let first = attempts.len() == 1;
        async move {
          if first {
            Err(status(429, Some(2)))
          } else {
            Ok(())
          }
        }
      })
      .await
      .unwrap();
    assert_eq!(attempts, [0, 2_000]);
    let gate = Arc::new(gate);
    let before = Instant::now();
    gate.block_until(before + Duration::from_secs(2));
    let times = send_times(&gate, before, 1).await;
    assert_eq!(times, [2_000]);
  }
}

#[tokio::test(start_paused = true)]
async fn temporary_failures_are_retried_three_times_with_backoff_then_returned() {
  let gate = gate(RequestLimits::Declared);
  let start = Instant::now();
  let mut attempts = Vec::new();
  let error = gate
    .run(true, |_| {
      attempts.push((Instant::now() - start).as_millis());
      async { Err::<(), _>(status(503, None)) }
    })
    .await
    .unwrap_err();
  assert_eq!(attempts, [0, 1_000, 3_000]);
  assert_eq!(error.status, Some(503));
  assert_eq!(error.retry_after, None);

  let error = gate
    .run(true, |_| async { Err::<(), _>(status(429, Some(7))) })
    .await
    .unwrap_err();
  assert_eq!(error.status, Some(429));
  assert_eq!(error.retry_after, Some(Duration::from_secs(7)));
}

#[tokio::test(start_paused = true)]
async fn a_request_that_may_have_been_applied_is_retried_only_after_429() {
  let gate = gate(RequestLimits::Declared);
  let attempts = AtomicU32::new(0);
  gate
    .run(false, |_| {
      attempts.fetch_add(1, Ordering::SeqCst);
      async { Err::<(), _>(status(502, None)) }
    })
    .await
    .unwrap_err();
  assert_eq!(attempts.load(Ordering::SeqCst), 1);

  let attempts = AtomicU32::new(0);
  gate
    .run(false, |_| {
      attempts.fetch_add(1, Ordering::SeqCst);
      async { Err::<(), _>(status(429, None)) }
    })
    .await
    .unwrap_err();
  assert_eq!(attempts.load(Ordering::SeqCst), MAX_ATTEMPTS);
}

#[tokio::test(start_paused = true)]
async fn a_429_our_count_cannot_explain_produces_the_warning_with_the_real_numbers() {
  let gate = gate(RequestLimits::Custom(vec![
    limit(10, Duration::from_secs(300)),
    limit(5, Duration::from_secs(1)),
  ]));
  let start = Instant::now();
  send_times(&gate, start, 3).await;
  assert_eq!(
    warning(&gate),
    "Cloudflare returned HTTP 429 (too many requests), but this application sent only 3 of the \
     10 requests allowed in the last 5 minutes. Cloudflare counts every request made by the same \
     user account. Another client may be using the Cloudflare API with this account, or \
     Cloudflare may have lowered its limit. Lower the limit with `--provider-rate-limit`, for \
     example `5/5m`."
  );
  tokio::time::advance(Duration::from_secs(300 + 29)).await;
  assert!(warning(&gate).contains("sent only 3 of the 10"));
  tokio::time::advance(Duration::from_secs(1)).await;
  assert!(warning(&gate).contains("sent only 0 of the 10"));
}

#[tokio::test(start_paused = true)]
async fn a_429_at_our_own_limit_or_with_the_limiter_off_produces_no_warning() {
  let gate = gate(RequestLimits::Custom(vec![limit(
    4,
    Duration::from_secs(60),
  )]));
  send_times(&gate, Instant::now(), 4).await;
  assert_eq!(gate.explain_429(), Explanation::OwnRequests);
  let off = RequestGate::new(
    "cloudflare",
    "Cloudflare",
    Vec::new(),
    &RequestLimits::Off,
    Duration::from_secs(30),
  )
  .unwrap();
  assert!(off.limits().is_empty());
  assert_eq!(off.explain_429(), Explanation::NoCount);
}

#[test]
fn retry_after_reads_seconds_and_ignores_dates() {
  let mut headers = HeaderMap::new();
  assert_eq!(retry_after(&headers), None);
  headers.insert(reqwest::header::RETRY_AFTER, "2".parse().unwrap());
  assert_eq!(retry_after(&headers), Some(Duration::from_secs(2)));
  headers.insert(
    reqwest::header::RETRY_AFTER,
    "18446744073709551615".parse().unwrap(),
  );
  assert_eq!(retry_after(&headers), Some(Duration::from_secs(u64::MAX)));
  headers.insert(
    reqwest::header::RETRY_AFTER,
    "18446744073709551616".parse().unwrap(),
  );
  assert_eq!(retry_after(&headers), None);
  headers.insert(
    reqwest::header::RETRY_AFTER,
    "Wed, 21 Oct 2026 07:28:00 GMT".parse().unwrap(),
  );
  assert_eq!(retry_after(&headers), None);
}

#[tokio::test(start_paused = true)]
async fn retry_after_at_u64_max_does_not_panic_or_stall() {
  let mut headers = HeaderMap::new();
  headers.insert(
    reqwest::header::RETRY_AFTER,
    "18446744073709551615".parse().unwrap(),
  );
  let parsed = retry_after(&headers);
  assert_eq!(parsed, Some(Duration::from_secs(u64::MAX)));

  for limits in [RequestLimits::Declared, RequestLimits::Off] {
    let gate = gate(limits);
    let start = Instant::now();
    let mut attempts = Vec::new();
    let error = gate
      .run(true, |_| {
        attempts.push((Instant::now() - start).as_millis());
        async move {
          Err::<(), _>(FakeError {
            status: Some(429),
            retry_after: parsed,
            transport: false,
          })
        }
      })
      .await
      .unwrap_err();
    assert_eq!(attempts, [0]);
    assert_eq!(error.status, Some(429));
    assert_eq!(error.retry_after, Some(Duration::from_secs(u64::MAX)));
    assert_eq!((Instant::now() - start).as_millis(), 0);
    assert_eq!(send_times(&gate, start, 1).await, [0]);
  }
}

#[tokio::test(start_paused = true)]
async fn retry_after_above_cap_returns_immediately_without_stalling_the_gate() {
  for seconds in [MAX_RETRY_AFTER_WAIT.as_secs() + 1, 86_400] {
    let gate = gate(RequestLimits::Declared);
    let start = Instant::now();
    let mut attempts = Vec::new();
    let error = gate
      .run(true, |_| {
        attempts.push((Instant::now() - start).as_millis());
        async move { Err::<(), _>(status(429, Some(seconds))) }
      })
      .await
      .unwrap_err();
    assert_eq!(attempts, [0]);
    assert_eq!(error.status, Some(429));
    assert_eq!(error.retry_after, Some(Duration::from_secs(seconds)));
    assert_eq!((Instant::now() - start).as_millis(), 0);
    // Subsequent requests on the same gate are not stalled behind an oversized block.
    assert_eq!(send_times(&gate, start, 1).await, [0]);
  }
}

#[tokio::test(start_paused = true)]
async fn retry_after_at_cap_waits_and_retries() {
  let cap_secs = MAX_RETRY_AFTER_WAIT.as_secs();
  let cap_ms = MAX_RETRY_AFTER_WAIT.as_millis();
  let gate = gate(RequestLimits::Declared);
  let start = Instant::now();
  let mut attempts = Vec::new();
  gate
    .run(true, |_| {
      attempts.push((Instant::now() - start).as_millis());
      let first = attempts.len() == 1;
      async move {
        if first {
          Err(status(429, Some(cap_secs)))
        } else {
          Ok(())
        }
      }
    })
    .await
    .unwrap();
  assert_eq!(attempts, [0, cap_ms]);
}

#[tokio::test(start_paused = true)]
async fn transport_errors_are_retried_only_when_repeatable() {
  let gate = gate(RequestLimits::Declared);
  let start = Instant::now();
  let mut attempts = Vec::new();
  let error = gate
    .run(true, |_| {
      attempts.push((Instant::now() - start).as_millis());
      async { Err::<(), _>(transport()) }
    })
    .await
    .unwrap_err();
  assert_eq!(attempts, [0, 1_000, 3_000]);
  assert_eq!(error.status, None);
  assert!(error.transport);

  let start = Instant::now();
  let mut attempts = Vec::new();
  gate
    .run(true, |_| {
      attempts.push((Instant::now() - start).as_millis());
      let first = attempts.len() == 1;
      async move { if first { Err(transport()) } else { Ok(()) } }
    })
    .await
    .unwrap();
  assert_eq!(attempts, [0, 1_000]);

  let start = Instant::now();
  let mut attempts = Vec::new();
  let error = gate
    .run(false, |_| {
      attempts.push((Instant::now() - start).as_millis());
      async { Err::<(), _>(transport()) }
    })
    .await
    .unwrap_err();
  assert_eq!(attempts, [0]);
  assert_eq!(error.status, None);
  assert!(error.transport);
}

#[tokio::test(start_paused = true)]
async fn non_429_client_errors_are_never_retried() {
  let gate = gate(RequestLimits::Declared);
  for code in [400, 401, 403, 404, 422] {
    for repeatable in [true, false] {
      let start = Instant::now();
      let mut attempts = Vec::new();
      let error = gate
        .run(repeatable, |_| {
          attempts.push((Instant::now() - start).as_millis());
          async move { Err::<(), _>(status(code, None)) }
        })
        .await
        .unwrap_err();
      assert_eq!(attempts, [0]);
      assert_eq!(error.status, Some(code));
    }
  }
}

#[tokio::test(start_paused = true)]
async fn with_the_limiter_off_no_request_waits() {
  let gate = gate(RequestLimits::Off);
  let start = Instant::now();
  let times = send_times(&gate, start, 2_000).await;
  assert!(times.iter().all(|&time| time == 0));
}
