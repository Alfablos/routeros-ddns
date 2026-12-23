//! The metrics of a cycle, observed through an in-memory metric exporter.
//!
//! These tests check what the controller records (names, units, attributes and
//! values), not the OpenTelemetry crates used to observe it.

// This test uses the reference provider only, not every helper of the module.
#[allow(dead_code)]
mod support;

use opentelemetry::KeyValue;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ScopeMetrics};
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, SdkMeterProvider};
use routeros_ddns::db::SurrealStore;
use routeros_ddns::ddns::state::{Declaration, RecordKey, RouterSnapshot, Source};
use routeros_ddns::ddns::{CycleOptions, DDNSController, RouterReadError, RouterReader, Subdomain};
use routeros_ddns::provider::{
  Change, ChangeOutcome, NewRecord, Provider, ProviderError, ProviderRecord, ReadResult,
  RecordChange, RecordId, WriteCheck,
};
use routeros_ddns::telemetry::metrics::{ATTRIBUTES, StoreOperation, record_store_operation};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use support::{Breakage, MemoryProvider};

/// One test at a time: the global meter provider belongs to the whole process.
static TURN: Mutex<()> = Mutex::new(());

/// The metrics recorded while it lives.
struct Capture {
  exporter: InMemoryMetricExporter,
  provider: SdkMeterProvider,
  _turn: MutexGuard<'static, ()>,
}

impl Capture {
  #[expect(
    clippy::disallowed_methods,
    reason = "a test is a program: it installs the meter provider it reads"
  )]
  fn start() -> Self {
    let turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    let exporter = InMemoryMetricExporter::default();
    let provider = SdkMeterProvider::builder()
      .with_periodic_exporter(exporter.clone())
      .build();
    opentelemetry::global::set_meter_provider(provider.clone());
    Self {
      exporter,
      provider,
      _turn: turn,
    }
  }

  /// Every series as `name [unit] key=value,…` with its value: a sum, a gauge, or the
  /// number of measurements and their sum for a histogram. Also checks that every
  /// attribute key is an allowed one.
  fn series(&self) -> BTreeMap<String, (u64, f64)> {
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
              assert!(ATTRIBUTES.contains(&key), "{key} of {}", metric.name());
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

  /// The series whose name starts with `prefix`, without the sum of histograms.
  fn counts(&self, prefix: &str) -> Vec<(String, u64)> {
    self
      .series()
      .into_iter()
      .filter(|(name, _)| name.starts_with(prefix))
      .map(|(name, (count, _))| (name, count))
      .collect()
  }
}

fn expected(series: &[(&str, u64)]) -> Vec<(String, u64)> {
  series
    .iter()
    .map(|(name, value)| (name.to_string(), *value))
    .collect()
}

/// What the router answers in a test.
#[derive(Clone, Copy, PartialEq)]
enum Answer {
  Valid,
  UnreadableComment,
  InvalidAddresses,
}

struct Router(Answer);

impl RouterReader for Router {
  async fn annotations(&self) -> Result<Vec<Subdomain>, RouterReadError> {
    match self.0 {
      Answer::UnreadableComment => Err(RouterReadError::Invalid("bad comment".into())),
      _ => Ok(Vec::new()),
    }
  }

  async fn addresses(&self) -> Result<RouterSnapshot, RouterReadError> {
    match self.0 {
      Answer::InvalidAddresses => Err(RouterReadError::Invalid("not an address".into())),
      _ => Ok(RouterSnapshot::new(
        BTreeMap::from([("wan".to_string(), "192.0.2.10".to_string())]),
        BTreeMap::new(),
      )),
    }
  }
}

async fn controller(
  answer: Answer,
  breakage: Breakage,
) -> DDNSController<SurrealStore, Router, MemoryProvider> {
  controller_of(answer, MemoryProvider::new(breakage), &["home.example.com"]).await
}

async fn controller_of<P: Provider>(
  answer: Answer,
  provider: P,
  names: &[&str],
) -> DDNSController<SurrealStore, Router, P> {
  let mut options = CycleOptions::default();
  options.apply_changes = true;
  DDNSController::new(
    Arc::new(SurrealStore::memory().await.unwrap()),
    Arc::new(Router(answer)),
    Arc::new(provider),
    options,
    names
      .iter()
      .map(|name| Declaration::new(RecordKey::new(*name, 4), "wan", Source::CLI))
      .collect(),
  )
  .await
  .unwrap()
}

#[tokio::test]
async fn cycles_are_counted_with_their_records_writes_and_store_operations() {
  let capture = Capture::start();
  let mut controller = controller(Answer::Valid, Breakage::None).await;
  controller.sync().await.unwrap();
  assert_eq!(
    capture.counts("rosddns."),
    expected(&[
      (
        "rosddns.cycle.duration [s] rosddns.cycle.outcome=completed",
        1
      ),
      (
        "rosddns.cycles [{cycle}] rosddns.cycle.outcome=completed",
        1
      ),
      (
        "rosddns.provider.operation.duration [s] rosddns.operation.outcome=completed,rosddns.provider.name=memory,rosddns.provider.operation=apply",
        1
      ),
      (
        "rosddns.provider.operation.duration [s] rosddns.operation.outcome=completed,rosddns.provider.name=memory,rosddns.provider.operation=credentials_check",
        1
      ),
      (
        "rosddns.provider.operation.duration [s] rosddns.operation.outcome=completed,rosddns.provider.name=memory,rosddns.provider.operation=read",
        1
      ),
      (
        "rosddns.provider.operation.duration [s] rosddns.operation.outcome=unsupported,rosddns.provider.name=memory,rosddns.provider.operation=write_check",
        1
      ),
      (
        "rosddns.provider.writes [{change}] rosddns.provider.name=memory,rosddns.record.action=create,rosddns.write.outcome=applied",
        1
      ),
      (
        "rosddns.records [{record}] rosddns.record.status=blocked",
        0
      ),
      ("rosddns.records [{record}] rosddns.record.status=create", 1),
      ("rosddns.records [{record}] rosddns.record.status=delete", 0),
      (
        "rosddns.records [{record}] rosddns.record.status=left_unmanaged",
        0
      ),
      (
        "rosddns.records [{record}] rosddns.record.status=unchanged",
        0
      ),
      ("rosddns.records [{record}] rosddns.record.status=update", 0),
      (
        "rosddns.store.operation.duration [s] rosddns.store.operation=append_history",
        1
      ),
      (
        "rosddns.store.operation.duration [s] rosddns.store.operation=load",
        1
      ),
      (
        "rosddns.store.operation.duration [s] rosddns.store.operation=save",
        1
      ),
    ])
  );

  // The next cycle writes nothing, and the created record moves to `unchanged`.
  controller.sync().await.unwrap();
  let series = capture.series();
  let value = |name: &str| series[name].0;
  assert_eq!(
    value("rosddns.cycles [{cycle}] rosddns.cycle.outcome=completed"),
    2
  );
  assert_eq!(
    value("rosddns.records [{record}] rosddns.record.status=create"),
    0
  );
  assert_eq!(
    value("rosddns.records [{record}] rosddns.record.status=unchanged"),
    1
  );
  assert_eq!(capture.counts("rosddns.provider.writes")[0].1, 1);
}

#[tokio::test]
async fn a_failed_write_is_counted_with_the_kind_of_error() {
  let capture = Capture::start();
  let mut controller = controller(Answer::Valid, Breakage::ApplyDropsOutcome).await;
  controller.sync().await.unwrap();
  assert_eq!(
    capture.counts("rosddns.provider.writes"),
    expected(&[(
      "rosddns.provider.writes [{change}] error.type=other,rosddns.provider.name=memory,rosddns.record.action=create,rosddns.write.outcome=failed",
      1
    )])
  );
  // The provider returned no outcome for the change, so the whole call failed.
  assert_eq!(
    capture.series()["rosddns.provider.operation.duration [s] error.type=other,rosddns.operation.outcome=failed,rosddns.provider.name=memory,rosddns.provider.operation=apply"].0,
    1
  );
}

/// A provider with temporary failures: of every call as a whole, or only for
/// `failing.example.com`.
struct Failing {
  whole_calls: bool,
}

const FAILING: &str = "failing.example.com";

impl Failing {
  fn error() -> ProviderError {
    ProviderError::Temporary {
      detail: "out of order".to_string(),
      retry_after: None,
    }
  }

  fn failures(
    &self,
    names: &[RecordKey],
  ) -> Result<BTreeMap<RecordKey, ProviderError>, ProviderError> {
    if self.whole_calls {
      return Err(Self::error());
    }
    Ok(
      names
        .iter()
        .filter(|key| key.name() == FAILING)
        .map(|key| (key.clone(), Self::error()))
        .collect(),
    )
  }
}

impl Provider for Failing {
  fn name(&self) -> &str {
    "failing"
  }

  async fn read(&self, names: &[RecordKey]) -> Result<ReadResult, ProviderError> {
    Ok(ReadResult {
      records: Vec::new(),
      failures: self.failures(names)?,
    })
  }

  async fn create(&self, _: &NewRecord) -> Result<ProviderRecord, ProviderError> {
    Err(Self::error())
  }

  async fn update(&self, _: &RecordId, _: &RecordChange) -> Result<ProviderRecord, ProviderError> {
    Err(Self::error())
  }

  async fn delete(&self, _: &RecordId) -> Result<(), ProviderError> {
    Err(Self::error())
  }

  async fn apply(&self, changes: &[Change]) -> Result<Vec<ChangeOutcome>, ProviderError> {
    Ok(changes.iter().map(|_| Err(Self::error())).collect())
  }

  async fn check_credentials(
    &self,
    names: &[RecordKey],
  ) -> Result<BTreeMap<RecordKey, ProviderError>, ProviderError> {
    self.failures(names)
  }

  async fn check_writes(&self, names: &[RecordKey]) -> Result<WriteCheck, ProviderError> {
    self.failures(names).map(WriteCheck::Checked)
  }
}

#[tokio::test]
async fn a_provider_call_that_fails_in_part_differs_from_one_that_fails_as_a_whole() {
  for (whole_calls, attributes, operations) in [
    (
      false,
      "rosddns.operation.outcome=completed_with_errors",
      &["apply", "credentials_check", "read", "write_check"][..],
    ),
    // Nothing is written when nothing could be read.
    (
      true,
      "error.type=temporary,rosddns.operation.outcome=failed",
      &["credentials_check", "read", "write_check"][..],
    ),
  ] {
    let capture = Capture::start();
    let names = ["home.example.com", FAILING];
    let mut controller = controller_of(Answer::Valid, Failing { whole_calls }, &names).await;
    controller.sync().await.unwrap();
    let series: Vec<(String, u64)> = operations
      .iter()
      .map(|operation| {
        (
          format!(
            "rosddns.provider.operation.duration [s] {attributes},rosddns.provider.name=failing,rosddns.provider.operation={operation}"
          ),
          1,
        )
      })
      .collect();
    assert_eq!(
      capture.counts("rosddns.provider.operation.duration"),
      series
    );
  }
}

#[tokio::test]
async fn a_cycle_with_user_errors_and_a_refused_cycle_have_their_own_outcome() {
  for (answer, expected_series) in [
    (
      Answer::UnreadableComment,
      "rosddns.cycles [{cycle}] rosddns.cycle.outcome=completed_with_errors",
    ),
    (
      Answer::InvalidAddresses,
      "rosddns.cycles [{cycle}] error.type=validation,rosddns.cycle.outcome=failed",
    ),
  ] {
    let capture = Capture::start();
    let mut controller = controller(answer, Breakage::None).await;
    let finished = controller.sync().await.is_ok();
    assert_eq!(finished, answer == Answer::UnreadableComment);
    assert_eq!(
      capture.counts("rosddns.cycles"),
      expected(&[(expected_series, 1)])
    );
    // A refused cycle has no records to count.
    assert_eq!(capture.counts("rosddns.records").is_empty(), !finished);
  }
}

#[test]
fn a_failed_store_operation_has_an_error_type() {
  let capture = Capture::start();
  record_store_operation(
    StoreOperation::PruneHistory,
    false,
    Duration::from_millis(20),
  );
  assert_eq!(
    capture.series(),
    BTreeMap::from([(
      "rosddns.store.operation.duration [s] error.type=storage,rosddns.store.operation=prune_history"
        .to_string(),
      (1, 0.02)
    )])
  );
}

/// A provider whose `apply` returns `Ok(None)` for creates and updates instead
/// of returning the written record.
struct EmptyWriteOutcome {
  existing: Option<ProviderRecord>,
}

impl Provider for EmptyWriteOutcome {
  fn name(&self) -> &str {
    "empty-outcome"
  }

  async fn read(&self, names: &[RecordKey]) -> Result<ReadResult, ProviderError> {
    Ok(ReadResult {
      records: self
        .existing
        .iter()
        .filter(|record| names.contains(&record.key))
        .cloned()
        .collect(),
      failures: BTreeMap::new(),
    })
  }

  async fn create(&self, _: &NewRecord) -> Result<ProviderRecord, ProviderError> {
    unreachable!("controller writes through apply")
  }

  async fn update(&self, _: &RecordId, _: &RecordChange) -> Result<ProviderRecord, ProviderError> {
    unreachable!("controller writes through apply")
  }

  async fn delete(&self, _: &RecordId) -> Result<(), ProviderError> {
    unreachable!("controller writes through apply")
  }

  async fn apply(&self, changes: &[Change]) -> Result<Vec<ChangeOutcome>, ProviderError> {
    Ok(changes.iter().map(|_| Ok(None)).collect())
  }
}

#[tokio::test]
async fn an_empty_create_or_update_outcome_is_recorded_with_errors_not_completed() {
  // Create returning Ok(None).
  {
    let capture = Capture::start();
    let mut controller = controller_of(
      Answer::Valid,
      EmptyWriteOutcome { existing: None },
      &["home.example.com"],
    )
    .await;
    controller.sync().await.unwrap();
    assert_eq!(
      capture.counts("rosddns.provider.writes"),
      expected(&[(
        "rosddns.provider.writes [{change}] error.type=other,rosddns.provider.name=empty-outcome,rosddns.record.action=create,rosddns.write.outcome=failed",
        1
      )])
    );
    let series = capture.series();
    assert_eq!(
      series
        .get("rosddns.provider.operation.duration [s] rosddns.operation.outcome=completed_with_errors,rosddns.provider.name=empty-outcome,rosddns.provider.operation=apply")
        .map(|(count, _)| *count),
      Some(1)
    );
    assert!(
      !series.contains_key(
        "rosddns.provider.operation.duration [s] rosddns.operation.outcome=completed,rosddns.provider.name=empty-outcome,rosddns.provider.operation=apply"
      )
    );
  }

  // Update returning Ok(None) (adopts existing record with an outdated address).
  {
    let capture = Capture::start();
    let existing = ProviderRecord {
      id: RecordId::new("rec-1".to_string()),
      key: RecordKey::new("home.example.com", 4),
      address: "192.0.2.99".parse().unwrap(),
      ttl: Some(300),
      settings: BTreeMap::new(),
    };
    let mut controller = controller_of(
      Answer::Valid,
      EmptyWriteOutcome {
        existing: Some(existing),
      },
      &["home.example.com"],
    )
    .await;
    controller.sync().await.unwrap();
    assert_eq!(
      capture.counts("rosddns.provider.writes"),
      expected(&[(
        "rosddns.provider.writes [{change}] error.type=other,rosddns.provider.name=empty-outcome,rosddns.record.action=update,rosddns.write.outcome=failed",
        1
      )])
    );
    let series = capture.series();
    assert_eq!(
      series
        .get("rosddns.provider.operation.duration [s] rosddns.operation.outcome=completed_with_errors,rosddns.provider.name=empty-outcome,rosddns.provider.operation=apply")
        .map(|(count, _)| *count),
      Some(1)
    );
    assert!(
      !series.contains_key(
        "rosddns.provider.operation.duration [s] rosddns.operation.outcome=completed,rosddns.provider.name=empty-outcome,rosddns.provider.operation=apply"
      )
    );
  }
}
