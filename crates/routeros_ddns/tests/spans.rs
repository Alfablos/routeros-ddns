//! The span tree of a cycle, observed through an in-memory span exporter.
//!
//! These tests check what the controller emits (span names, parents, attributes and
//! failure status), not the OpenTelemetry crates used to observe it.

// This test uses the reference provider only, not every helper of the module.
#[allow(dead_code)]
mod support;

use std::collections::BTreeMap;
use std::sync::Arc;

use opentelemetry::trace::{SpanId, Status, TracerProvider as _};
use opentelemetry::{Key, Value};
use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider, SpanData};
use routeros_ddns::db::SurrealStore;
use routeros_ddns::ddns::state::{Declaration, RecordKey, RouterSnapshot, Source};
use routeros_ddns::ddns::{
  CycleOptions, DDNSController, DDNSControllerError, RouterReadError, RouterReader, Subdomain,
  WriteStatus,
};
use routeros_ddns::provider::{
  Change, ChangeOutcome, NewRecord, Provider, ProviderError, ProviderRecord, ReadResult,
  RecordChange, RecordId,
};
use std::sync::Mutex;
use support::{Breakage, MemoryProvider};
use tracing_subscriber::layer::SubscriberExt;

const NAME: &str = "home.example.com";

/// Spans finished while it lives, on this thread.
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

/// The only finished span called `name`.
fn span<'a>(spans: &'a [SpanData], name: &str) -> &'a SpanData {
  let found: Vec<&SpanData> = spans.iter().filter(|span| span.name == name).collect();
  assert_eq!(found.len(), 1, "spans called {name}: {found:?}");
  found[0]
}

fn attribute(span: &SpanData, key: &str) -> Option<Value> {
  span
    .attributes
    .iter()
    .find(|attribute| attribute.key == Key::new(key.to_string()))
    .map(|attribute| attribute.value.clone())
}

fn failed(span: &SpanData, error_type: &str) {
  assert!(
    matches!(span.status, Status::Error { .. }),
    "{} status: {:?}",
    span.name,
    span.status
  );
  assert_eq!(
    attribute(span, "error.type"),
    Some(Value::from(error_type.to_string())),
    "{}",
    span.name
  );
}

/// A router with one interface, `wan`, and no annotations.
struct Router {
  addresses: Mutex<Result<RouterSnapshot, RouterReadError>>,
}

impl Router {
  fn new() -> Self {
    Self {
      addresses: Mutex::new(Ok(RouterSnapshot::new(
        BTreeMap::from([("wan".to_string(), "192.0.2.10".parse().unwrap())]),
        BTreeMap::new(),
      ))),
    }
  }
}

impl RouterReader for Router {
  async fn annotations(&self) -> Result<Vec<Subdomain>, RouterReadError> {
    Ok(Vec::new())
  }

  async fn addresses(&self) -> Result<RouterSnapshot, RouterReadError> {
    match &*self.addresses.lock().unwrap() {
      Ok(snapshot) => Ok(snapshot.clone()),
      Err(RouterReadError::Read(error)) => Err(RouterReadError::Read(error.clone())),
      Err(RouterReadError::Invalid(error)) => Err(RouterReadError::Invalid(error.clone())),
      Err(other) => Err(RouterReadError::Read(other.to_string())),
    }
  }
}

async fn controller(router: Arc<Router>) -> DDNSController<SurrealStore, Router, MemoryProvider> {
  controller_with_provider(router, MemoryProvider::new(Breakage::None)).await
}

async fn controller_with_provider<P: Provider>(
  router: Arc<Router>,
  provider: P,
) -> DDNSController<SurrealStore, Router, P> {
  let options = CycleOptions::default().applying(true);
  DDNSController::new(
    Arc::new(SurrealStore::memory().await.unwrap()),
    router,
    Arc::new(provider),
    options,
    vec![Declaration::new(
      RecordKey::new(NAME, 4),
      "wan",
      Source::CLI,
    )],
  )
  .await
  .unwrap()
}

#[tokio::test]
async fn a_cycle_is_one_root_span_with_each_step_as_a_child() {
  let mut controller = controller(Arc::new(Router::new())).await;
  let capture = Capture::start();
  controller.sync().await.unwrap();
  let spans = capture.spans();

  let cycle = span(&spans, "rosddns.cycle");
  assert_eq!(cycle.parent_span_id, SpanId::INVALID);
  let id = cycle.span_context.span_id();
  for name in [
    "rosddns.router.annotations.read",
    "rosddns.provider.credentials.check",
    "rosddns.provider.write_check",
    "rosddns.router.addresses.read",
    "rosddns.provider.read",
    "rosddns.plan",
    "rosddns.provider.apply",
    "rosddns.store.save",
    "rosddns.store.history.append",
  ] {
    assert_eq!(span(&spans, name).parent_span_id, id, "parent of {name}");
    assert_eq!(span(&spans, name).status, Status::Unset, "status of {name}");
  }

  assert_eq!(
    attribute(cycle, "rosddns.cycle.applying"),
    Some(Value::Bool(true))
  );
  assert_eq!(
    attribute(cycle, "rosddns.cycle.provider_refresh"),
    Some(Value::Bool(true))
  );
  assert_eq!(
    attribute(cycle, "rosddns.cycle.records"),
    Some(Value::I64(1))
  );
  assert_eq!(
    attribute(cycle, "rosddns.cycle.errors"),
    Some(Value::I64(0))
  );
  assert_eq!(cycle.status, Status::Unset);

  let read = span(&spans, "rosddns.provider.read");
  assert_eq!(
    attribute(read, "rosddns.provider.name"),
    Some(Value::from("memory"))
  );
  assert_eq!(attribute(read, "rosddns.record.count"), Some(Value::I64(1)));
  let plan = span(&spans, "rosddns.plan");
  assert_eq!(attribute(plan, "rosddns.change.count"), Some(Value::I64(1)));
  let apply = span(&spans, "rosddns.provider.apply");
  assert_eq!(
    attribute(apply, "rosddns.change.creates"),
    Some(Value::I64(1))
  );
  assert_eq!(
    attribute(apply, "rosddns.change.updates"),
    Some(Value::I64(0))
  );
  assert_eq!(
    attribute(apply, "rosddns.change.deletes"),
    Some(Value::I64(0))
  );
  let history = span(&spans, "rosddns.store.history.append");
  assert_eq!(
    attribute(history, "rosddns.history.entries"),
    Some(Value::I64(1))
  );
}

#[tokio::test]
async fn a_cycle_without_changes_has_no_write_spans() {
  let mut controller = controller(Arc::new(Router::new())).await;
  controller.sync().await.unwrap();
  let capture = Capture::start();
  controller.poll(false).await.unwrap();
  let spans = capture.spans();

  let names: Vec<&str> = spans.iter().map(|span| span.name.as_ref()).collect();
  for absent in [
    "rosddns.provider.read",
    "rosddns.provider.apply",
    "rosddns.provider.write_check",
    "rosddns.store.save",
    "rosddns.store.history.append",
  ] {
    assert!(!names.contains(&absent), "{absent} in {names:?}");
  }
  let cycle = span(&spans, "rosddns.cycle");
  assert_eq!(
    attribute(cycle, "rosddns.cycle.provider_refresh"),
    Some(Value::Bool(false))
  );
}

#[tokio::test]
async fn a_failed_router_read_marks_its_span_and_the_cycle_goes_on() {
  let router = Arc::new(Router::new());
  *router.addresses.lock().unwrap() = Err(RouterReadError::Read("connection refused".into()));
  let mut controller = controller(router).await;
  let capture = Capture::start();
  controller.sync().await.unwrap();
  let spans = capture.spans();

  failed(span(&spans, "rosddns.router.addresses.read"), "read");
  assert_eq!(span(&spans, "rosddns.cycle").status, Status::Unset);
  // The error text stays out of the span: only its kind is recorded.
  for span in &spans {
    assert!(
      !format!("{:?}{:?}", span.attributes, span.status).contains("connection refused"),
      "{span:?}"
    );
  }
}

#[tokio::test]
async fn a_refused_cycle_marks_the_cycle_span_as_failed() {
  let router = Arc::new(Router::new());
  *router.addresses.lock().unwrap() = Err(RouterReadError::Invalid("not an address".into()));
  let mut controller = controller(router).await;
  let capture = Capture::start();
  assert!(matches!(
    controller.sync().await,
    Err(DDNSControllerError::Validation(_))
  ));
  let spans = capture.spans();

  failed(span(&spans, "rosddns.router.addresses.read"), "invalid");
  failed(span(&spans, "rosddns.cycle"), "validation");
}

#[tokio::test]
async fn an_apply_with_mismatched_outcomes_marks_the_apply_span_as_failed() {
  let mut controller = controller_with_provider(
    Arc::new(Router::new()),
    MemoryProvider::new(Breakage::ApplyDropsOutcome),
  )
  .await;
  let capture = Capture::start();
  let report = controller.sync().await.unwrap();
  let spans = capture.spans();

  assert!(matches!(
    report.records()[0].write_status(),
    Some(WriteStatus::Failed(_))
  ));
  failed(span(&spans, "rosddns.provider.apply"), "other");
}

/// A provider whose `apply` returns `Ok(None)` for creates instead of a record.
struct EmptyCreateOutcome;

impl Provider for EmptyCreateOutcome {
  fn name(&self) -> &str {
    "empty-outcome"
  }

  async fn read(&self, _: &[RecordKey]) -> Result<ReadResult, ProviderError> {
    Ok(ReadResult::default())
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
async fn an_empty_create_outcome_fails_the_write_without_marking_the_whole_apply_failed() {
  let mut controller = controller_with_provider(Arc::new(Router::new()), EmptyCreateOutcome).await;
  let capture = Capture::start();
  let report = controller.sync().await.unwrap();
  let spans = capture.spans();

  assert!(matches!(
    report.records()[0].write_status(),
    Some(WriteStatus::Failed(_))
  ));
  // Per-change errors leave the outer provider operation span unset, matching
  // per-change `Err` outcomes in `apply`, `read`, and `write_check`.
  assert_eq!(span(&spans, "rosddns.provider.apply").status, Status::Unset);
}
