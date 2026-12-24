//! The wait span of the `tracing` feature, observed through an in-memory span exporter.
//!
//! These tests check what the limiter emits (span name, parent, when it is created), not
//! the OpenTelemetry crates used to observe it.
#![cfg(feature = "tracing")]

use std::num::NonZeroU32;
use std::time::Duration;

use sliding_log_limiter::{Limit, RateLimiter};
use test_support::otel::SpanCapture;
use tracing::Instrument;

fn two_per_second() -> RateLimiter {
  RateLimiter::new([Limit {
    requests: NonZeroU32::new(2).expect("non-zero"),
    per: Duration::from_secs(1),
  }])
  .expect("valid limit")
}

#[tokio::test(start_paused = true)]
async fn an_admission_without_waiting_creates_no_span() {
  let capture = SpanCapture::start();
  let limiter = two_per_second();
  limiter.acquire().await;
  limiter.acquire().await;
  assert!(capture.spans().is_empty(), "{:?}", capture.spans());
}

#[tokio::test(start_paused = true)]
async fn a_wait_for_a_slot_is_one_span_inside_the_callers_span() {
  let capture = SpanCapture::start();
  let limiter = two_per_second();
  limiter.acquire().await;
  limiter.acquire().await;
  async { limiter.acquire().await }
    .instrument(tracing::info_span!("caller"))
    .await;

  let spans = capture.spans();
  let names: Vec<&str> = spans.iter().map(|span| span.name.as_ref()).collect();
  assert_eq!(names, ["sliding_log_limiter.wait", "caller"]);
  assert_eq!(spans[0].parent_span_id, spans[1].span_context.span_id());
}
