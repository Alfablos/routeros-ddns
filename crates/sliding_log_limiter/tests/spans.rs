//! The wait span of the `tracing` feature, observed through an in-memory span exporter.
//!
//! These tests check what the limiter emits (span name, parent, when it is created), not
//! the OpenTelemetry crates used to observe it.
#![cfg(feature = "tracing")]

use std::num::NonZeroU32;
use std::time::Duration;

use opentelemetry::trace::TracerProvider as _;
use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider, SpanData};
use sliding_log_limiter::{Limit, RateLimiter};
use tracing::Instrument;
use tracing_subscriber::layer::SubscriberExt;

/// Spans finished while the returned guard lives, on this thread.
struct Capture {
  exporter: InMemorySpanExporter,
  _provider: SdkTracerProvider,
  _guard: tracing::subscriber::DefaultGuard,
}

impl Capture {
  fn start() -> Self {
    let exporter = InMemorySpanExporter::default();
    let provider = SdkTracerProvider::builder()
      .with_simple_exporter(exporter.clone())
      .build();
    let subscriber = tracing_subscriber::registry()
      .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("test")));
    Self {
      exporter,
      _provider: provider,
      _guard: tracing::subscriber::set_default(subscriber),
    }
  }

  fn spans(&self) -> Vec<SpanData> {
    self.exporter.get_finished_spans().expect("finished spans")
  }
}

fn two_per_second() -> RateLimiter {
  RateLimiter::new([Limit {
    requests: NonZeroU32::new(2).expect("non-zero"),
    per: Duration::from_secs(1),
  }])
  .expect("valid limit")
}

#[tokio::test(start_paused = true)]
async fn an_admission_without_waiting_creates_no_span() {
  let capture = Capture::start();
  let limiter = two_per_second();
  limiter.acquire().await;
  limiter.acquire().await;
  assert!(capture.spans().is_empty(), "{:?}", capture.spans());
}

#[tokio::test(start_paused = true)]
async fn a_wait_for_a_slot_is_one_span_inside_the_callers_span() {
  let capture = Capture::start();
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
