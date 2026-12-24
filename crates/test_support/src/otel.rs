//! In-memory OpenTelemetry span and metric capture for integration tests.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

pub use opentelemetry;
use opentelemetry::trace::{Status, TracerProvider as _};
use opentelemetry::{Key, KeyValue, Value};
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ScopeMetrics};
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, SdkMeterProvider};
pub use opentelemetry_sdk::trace::SpanData;
use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider};
use tracing_subscriber::Layer as _;
use tracing_subscriber::layer::SubscriberExt;

/// Serializes metric tests in the same process because OpenTelemetry's global
/// meter provider is process-wide.
static METRIC_TURN: Mutex<()> = Mutex::new(());

/// Captures OpenTelemetry spans finished on the current thread while this guard
/// is alive.
pub struct SpanCapture {
  exporter: InMemorySpanExporter,
  _provider: SdkTracerProvider,
  _guard: tracing::subscriber::DefaultGuard,
}

impl SpanCapture {
  /// Install a thread-local tracing subscriber backed by an in-memory
  /// OpenTelemetry span exporter.
  pub fn start() -> Self {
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

  /// Like [`Self::start`], but configured to record spans only without copying
  /// tracing events or error records onto span events or status.
  pub fn start_spans_only() -> Self {
    let exporter = InMemorySpanExporter::default();
    let provider = SdkTracerProvider::builder()
      .with_simple_exporter(exporter.clone())
      .build();
    let subscriber = tracing_subscriber::registry().with(
      tracing_opentelemetry::layer()
        .with_tracer(provider.tracer("test"))
        .with_error_events_to_status(false)
        .with_error_events_to_exceptions(false)
        .with_error_records_to_exceptions(false)
        .with_error_fields_to_exceptions(false)
        .with_filter(tracing_subscriber::filter::filter_fn(|metadata| {
          metadata.is_span()
        })),
    );
    Self {
      exporter,
      _provider: provider,
      _guard: tracing::subscriber::set_default(subscriber),
    }
  }

  /// Return every span finished since capture started.
  pub fn spans(&self) -> Vec<SpanData> {
    self.exporter.get_finished_spans().expect("finished spans")
  }

  /// Return finished spans after asserting that none carries tracing events or
  /// any string listed in `forbidden`.
  pub fn spans_without_secrets(&self, forbidden: &[&str]) -> Vec<SpanData> {
    let spans = self.spans();
    for span in &spans {
      assert!(
        span.events.is_empty(),
        "unexpected span events on {}: {:?}",
        span.name,
        span.events
      );
      let text = format!("{} {:?} {:?}", span.name, span.attributes, span.status);
      for secret in forbidden {
        assert!(!text.contains(secret), "{secret} in {text}");
      }
    }
    spans
  }
}

/// Return the single finished span named `name`, panicking if zero or more than
/// one span matches.
pub fn span_named<'a>(spans: &'a [SpanData], name: &str) -> &'a SpanData {
  let found = spans_named(spans, name);
  assert_eq!(found.len(), 1, "spans called {name}: {found:?}");
  found[0]
}

/// Return every finished span named `name`, in finish order.
pub fn spans_named<'a>(spans: &'a [SpanData], name: &str) -> Vec<&'a SpanData> {
  spans.iter().filter(|span| span.name == name).collect()
}

/// Return every finished span whose parent is `parent`, in finish order.
pub fn span_children<'a>(spans: &'a [SpanData], parent: &SpanData) -> Vec<&'a SpanData> {
  spans
    .iter()
    .filter(|span| span.parent_span_id == parent.span_context.span_id())
    .collect()
}

/// Look up an attribute on `span` by key.
pub fn span_attribute(span: &SpanData, key: &str) -> Option<Value> {
  span
    .attributes
    .iter()
    .find(|attribute| attribute.key == Key::new(key.to_string()))
    .map(|attribute| attribute.value.clone())
}

/// Wrap a string slice as an optional OpenTelemetry string [`Value`] for
/// concise equality assertions against [`span_attribute`].
pub fn span_text(value: &str) -> Option<Value> {
  Some(Value::from(value.to_string()))
}

/// Assert that `span` finished with an error status and `error.type` set to
/// `error_type`.
pub fn assert_span_failed(span: &SpanData, error_type: &str) {
  assert!(
    matches!(span.status, Status::Error { .. }),
    "{} status: {:?}",
    span.name,
    span.status
  );
  assert_eq!(
    span_attribute(span, "error.type"),
    Some(Value::from(error_type.to_string())),
    "{}",
    span.name
  );
}

/// Captures OpenTelemetry metrics recorded through the global meter provider
/// while this guard is alive.
pub struct MetricCapture {
  exporter: InMemoryMetricExporter,
  provider: SdkMeterProvider,
  allowed_attributes: &'static [&'static str],
  _turn: MutexGuard<'static, ()>,
}

impl MetricCapture {
  /// Acquire the process-wide metric capture lock and install an in-memory
  /// meter provider. Every recorded attribute key must appear in
  /// `allowed_attributes`.
  #[expect(
    clippy::disallowed_methods,
    reason = "a test harness installs the in-memory meter provider it reads"
  )]
  pub fn start(allowed_attributes: &'static [&'static str]) -> Self {
    let turn = METRIC_TURN.lock().unwrap_or_else(PoisonError::into_inner);
    let exporter = InMemoryMetricExporter::default();
    let provider = SdkMeterProvider::builder()
      .with_periodic_exporter(exporter.clone())
      .build();
    opentelemetry::global::set_meter_provider(provider.clone());
    Self {
      exporter,
      provider,
      allowed_attributes,
      _turn: turn,
    }
  }

  /// Flush and return every series formatted as `name [unit] key=value,…`
  /// mapped to `(value_or_count, histogram_sum)`. Panics if any attribute key
  /// is not in the allowlist passed to [`Self::start`].
  pub fn series(&self) -> BTreeMap<String, (u64, f64)> {
    self.exporter.reset();
    self.provider.force_flush().expect("flush");
    let mut series = BTreeMap::new();
    for resource in self.exporter.get_finished_metrics().expect("metrics") {
      for metric in resource.scope_metrics().flat_map(ScopeMetrics::metrics) {
        let mut add = |attributes: Vec<&KeyValue>, value: (u64, f64)| {
          let mut text: Vec<String> = attributes
            .iter()
            .map(|attribute| {
              let key = attribute.key.as_str();
              assert!(
                self.allowed_attributes.contains(&key),
                "{key} of {}",
                metric.name()
              );
              format!("{key}={}", attribute.value)
            })
            .collect();
          text.sort();
          let name = format!("{} [{}] {}", metric.name(), metric.unit(), text.join(","));
          series.insert(name.trim_end().to_string(), value);
        };
        match metric.data() {
          AggregatedMetrics::U64(MetricData::Sum(sum)) => {
            for point in sum.data_points() {
              add(point.attributes().collect(), (point.value(), 0.0));
            }
          }
          AggregatedMetrics::U64(MetricData::Gauge(gauge)) => {
            for point in gauge.data_points() {
              add(point.attributes().collect(), (point.value(), 0.0));
            }
          }
          AggregatedMetrics::F64(MetricData::Histogram(histogram)) => {
            for point in histogram.data_points() {
              add(point.attributes().collect(), (point.count(), point.sum()));
            }
          }
          _ => panic!("unexpected instrument type of {}", metric.name()),
        }
      }
    }
    series
  }

  /// Return the sorted `(series_name, value_or_count)` entries whose formatted
  /// name starts with `prefix`.
  pub fn counts(&self, prefix: &str) -> Vec<(String, u64)> {
    self
      .series()
      .into_iter()
      .filter(|(name, _)| name.starts_with(prefix))
      .map(|(name, (count, _))| (name, count))
      .collect()
  }
}

/// Convert borrowed `(&str, u64)` expectations into the owned vector shape
/// returned by [`MetricCapture::counts`].
pub fn expected_counts(series: &[(&str, u64)]) -> Vec<(String, u64)> {
  series
    .iter()
    .map(|(name, value)| (name.to_string(), *value))
    .collect()
}
