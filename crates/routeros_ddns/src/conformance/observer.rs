//! Observes the telemetry of the provider under test, without the OpenTelemetry SDK.
//!
//! [`Observer`] is the `tracing` subscriber of one run. It looks for forbidden
//! strings in the name and the fields of every span and event. Metrics reach it
//! through [`ObservedMeterProvider`], the global meter provider during a run: each
//! measurement goes to the observer whose run is being polled, so concurrent runs
//! in one process stay apart.

use crate::telemetry::metrics::ATTRIBUTES;
use opentelemetry::metrics::{
  AsyncInstrument, AsyncInstrumentBuilder, Counter, Gauge, Histogram, HistogramBuilder,
  InstrumentBuilder, InstrumentProvider, Meter, MeterProvider, ObservableCounter, ObservableGauge,
  ObservableUpDownCounter, SyncInstrument, UpDownCounter,
};
use opentelemetry::{InstrumentationScope, KeyValue};
use std::fmt::Debug;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};
use tracing_core::span::Current;

/// Records the first broken telemetry promise of one run.
pub(super) struct Observer {
  forbidden: Vec<String>,
  /// The names and addresses of the run, which no metric attribute may hold.
  records: Vec<String>,
  state: Mutex<State>,
}

#[derive(Default)]
struct State {
  /// Metadata of every span, by identifier minus one.
  spans: Vec<&'static Metadata<'static>>,
  /// The spans being polled, innermost last, for `Span::current()`.
  entered: Vec<Id>,
  secret: Option<String>,
  metric: Option<String>,
}

impl Observer {
  pub(super) fn new(forbidden: &[String], records: Vec<String>) -> Self {
    Self {
      forbidden: forbidden
        .iter()
        .filter(|secret| !secret.is_empty())
        .cloned()
        .collect(),
      records,
      state: Mutex::default(),
    }
  }

  /// Where a forbidden string appeared first, without repeating it.
  pub(super) fn secret(&self) -> Option<String> {
    self.state().secret.clone()
  }

  /// The first metric attribute that is not allowed.
  pub(super) fn metric(&self) -> Option<String> {
    self.state().metric.clone()
  }

  fn state(&self) -> MutexGuard<'_, State> {
    self.state.lock().unwrap_or_else(PoisonError::into_inner)
  }

  fn inspect(&self, text: &str, place: impl FnOnce() -> String) {
    if self
      .forbidden
      .iter()
      .any(|secret| text.contains(secret.as_str()))
    {
      self.state().secret.get_or_insert_with(place);
    }
  }

  fn metadata(&self, id: &Id) -> Option<&'static Metadata<'static>> {
    let index = usize::try_from(id.into_u64() - 1).ok()?;
    self.state().spans.get(index).copied()
  }

  /// Check the attributes of one measurement of the metric `metric`.
  fn measured(&self, metric: &str, attributes: &[KeyValue]) {
    for attribute in attributes {
      let (key, value) = (attribute.key.as_str(), attribute.value.as_str());
      self.inspect(&value, || format!("attribute {key} of metric {metric}"));
      let problem = if !ATTRIBUTES.contains(&key) {
        "is not in routeros_ddns::telemetry::metrics::ATTRIBUTES"
      } else if self
        .records
        .iter()
        .any(|record| value.contains(record.as_str()))
      {
        "holds the name or the address of a record"
      } else {
        continue;
      };
      self
        .state()
        .metric
        .get_or_insert_with(|| format!("attribute {key} of metric {metric} {problem}"));
    }
  }
}

/// Inspects the fields of one span or event.
struct Fields<'a> {
  observer: &'a Observer,
  kind: &'static str,
  name: &'static str,
}

impl Visit for Fields<'_> {
  fn record_str(&mut self, field: &Field, value: &str) {
    self.observer.inspect(value, || {
      format!("field {} of {} {}", field.name(), self.kind, self.name)
    });
  }

  fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
    self.record_str(field, &format!("{value:?}"));
  }
}

impl Subscriber for Observer {
  fn enabled(&self, _: &Metadata<'_>) -> bool {
    true
  }

  fn new_span(&self, span: &Attributes<'_>) -> Id {
    let metadata = span.metadata();
    span.record(&mut Fields {
      observer: self,
      kind: "span",
      name: metadata.name(),
    });
    let mut state = self.state();
    state.spans.push(metadata);
    Id::from_u64(state.spans.len() as u64)
  }

  fn record(&self, span: &Id, values: &Record<'_>) {
    values.record(&mut Fields {
      observer: self,
      kind: "span",
      name: self.metadata(span).map_or("", Metadata::name),
    });
  }

  fn record_follows_from(&self, _: &Id, _: &Id) {}

  fn event(&self, event: &Event<'_>) {
    event.record(&mut Fields {
      observer: self,
      kind: "event",
      name: event.metadata().name(),
    });
  }

  fn enter(&self, span: &Id) {
    self.state().entered.push(span.clone());
  }

  fn exit(&self, span: &Id) {
    let mut state = self.state();
    if let Some(index) = state.entered.iter().rposition(|entered| entered == span) {
      state.entered.remove(index);
    }
  }

  // Without it, `Span::current().record(...)` in a provider would go unseen.
  fn current_span(&self) -> Current {
    let current = self.state().entered.last().cloned();
    match current.and_then(|id| self.metadata(&id).map(|metadata| (id, metadata))) {
      Some((id, metadata)) => Current::new(id, metadata),
      None => Current::none(),
    }
  }
}

/// Make the measurements of this process reach the observer of the current run.
///
/// The suite runs in a test process; it is the program here, not a library.
#[expect(
  clippy::disallowed_methods,
  reason = "the conformance suite runs in tests and must see the provider's metrics"
)]
pub(super) fn observe_metrics() {
  opentelemetry::global::set_meter_provider(ObservedMeterProvider);
}

struct ObservedMeterProvider;

impl MeterProvider for ObservedMeterProvider {
  fn meter_with_scope(&self, _: InstrumentationScope) -> Meter {
    Meter::new(Arc::new(ObservedMeter))
  }
}

/// An instrument that only forwards its attributes to the current [`Observer`].
struct Observed(String);

impl Observed {
  fn inspect(&self, attributes: &[KeyValue]) {
    tracing::dispatcher::get_default(|dispatch| {
      if let Some(observer) = dispatch.downcast_ref::<Observer>() {
        observer.measured(&self.0, attributes);
      }
    });
  }
}

impl<T> SyncInstrument<T> for Observed {
  fn measure(&self, _: T, attributes: &[KeyValue]) {
    self.inspect(attributes);
  }
}

impl<T> AsyncInstrument<T> for Observed {
  fn observe(&self, _: T, attributes: &[KeyValue]) {
    self.inspect(attributes);
  }
}

struct ObservedMeter;

/// Methods of [`InstrumentProvider`] that build observed instruments. A callback of
/// an observable instrument runs once, when the instrument is created.
macro_rules! instruments {
  (sync { $($sync:ident $kind:ident $value:ty,)* } async { $($async:ident $observable:ident $observed:ty,)* }) => {
    $(fn $sync(&self, builder: InstrumentBuilder<'_, $kind<$value>>) -> $kind<$value> {
      $kind::new(Arc::new(Observed(builder.name.into_owned())))
    })*
    $(fn $async(
      &self,
      builder: AsyncInstrumentBuilder<'_, $observable<$observed>, $observed>,
    ) -> $observable<$observed> {
      let instrument = Observed(builder.name.into_owned());
      for callback in &builder.callbacks {
        callback(&instrument);
      }
      $observable::new()
    })*
  };
}

impl InstrumentProvider for ObservedMeter {
  instruments! {
    sync {
      u64_counter Counter u64,
      f64_counter Counter f64,
      i64_up_down_counter UpDownCounter i64,
      f64_up_down_counter UpDownCounter f64,
      u64_gauge Gauge u64,
      i64_gauge Gauge i64,
      f64_gauge Gauge f64,
    }
    async {
      u64_observable_counter ObservableCounter u64,
      f64_observable_counter ObservableCounter f64,
      i64_observable_up_down_counter ObservableUpDownCounter i64,
      f64_observable_up_down_counter ObservableUpDownCounter f64,
      u64_observable_gauge ObservableGauge u64,
      i64_observable_gauge ObservableGauge i64,
      f64_observable_gauge ObservableGauge f64,
    }
  }

  fn u64_histogram(&self, builder: HistogramBuilder<'_, Histogram<u64>>) -> Histogram<u64> {
    Histogram::new(Arc::new(Observed(builder.name.into_owned())))
  }

  fn f64_histogram(&self, builder: HistogramBuilder<'_, Histogram<f64>>) -> Histogram<f64> {
    Histogram::new(Arc::new(Observed(builder.name.into_owned())))
  }
}
