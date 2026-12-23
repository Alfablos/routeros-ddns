//! The metrics of the library, the built-in providers and the executable.
//!
//! Measurements go through the OpenTelemetry API to the global meter provider.
//! The library installs none, so they are dropped until a program installs one.
//! The [observability guide](../../../../observability.html#metrics) lists every
//! metric with its unit and attributes.
//!
//! Each function looks up its instrument when it records. An instrument stays
//! bound to the meter provider that was installed when it was created, so one
//! kept from before the program installs its provider would record nothing. The
//! SDK returns the same time series for a repeated lookup.
//!
//! The core records the cycle, its records, the calls to the provider, the writes
//! and the store. A provider records what only it can see, with [`record_http_request`],
//! [`record_limiter_wait`] and [`record_throttled`].
//!
//! An attribute holds a value from a small set, because every distinct value
//! creates a new time series. It never holds the name or the address of a DNS
//! record, an identifier or an error text. The host and the port of an HTTP server
//! are allowed: a run talks to one router and to the API of its provider.
//! [`ATTRIBUTES`] lists the allowed keys.

use crate::ddns::{RecordAction, RecordReport};
use crate::provider::{Change, ChangeOutcome, ProviderError};
use crate::telemetry::provider_error_type;
use opentelemetry::KeyValue;
use opentelemetry::metrics::{Histogram, Meter};
use opentelemetry_semantic_conventions::attribute::{
  ERROR_TYPE, HTTP_REQUEST_METHOD, HTTP_RESPONSE_STATUS_CODE, SERVER_ADDRESS, SERVER_PORT,
  URL_TEMPLATE,
};
use opentelemetry_semantic_conventions::metric::HTTP_CLIENT_REQUEST_DURATION;
use std::time::Duration;

const CYCLE_OUTCOME: &str = "rosddns.cycle.outcome";
const OPERATION_OUTCOME: &str = "rosddns.operation.outcome";
const PROVIDER_NAME: &str = "rosddns.provider.name";
const PROVIDER_OPERATION: &str = "rosddns.provider.operation";
const RECORD_ACTION: &str = "rosddns.record.action";
const RECORD_STATUS: &str = "rosddns.record.status";
const STORE_OPERATION: &str = "rosddns.store.operation";
const THROTTLED_EXPLAINED: &str = "rosddns.throttled.explained";
const WRITE_OUTCOME: &str = "rosddns.write.outcome";

/// The attribute keys a metric may use.
///
/// The conformance suite fails a provider whose metrics use any other key.
pub const ATTRIBUTES: &[&str] = &[
  ERROR_TYPE,
  HTTP_REQUEST_METHOD,
  HTTP_RESPONSE_STATUS_CODE,
  SERVER_ADDRESS,
  SERVER_PORT,
  URL_TEMPLATE,
  CYCLE_OUTCOME,
  OPERATION_OUTCOME,
  PROVIDER_NAME,
  PROVIDER_OPERATION,
  RECORD_ACTION,
  RECORD_STATUS,
  STORE_OPERATION,
  THROTTLED_EXPLAINED,
  WRITE_OUTCOME,
];

/// Bucket boundaries in seconds that the HTTP conventions give for request durations.
const HTTP_SECONDS: &[f64] = &[
  0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1.0, 2.5, 5.0, 7.5, 10.0,
];
/// Bucket boundaries in seconds that the database conventions give for operations.
const STORE_SECONDS: &[f64] = &[0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0, 5.0, 10.0];
/// Bucket boundaries in seconds for cycles, provider operations and limiter waits:
/// from an idle cycle to a wait for a whole 5-minute request window.
const LONG_SECONDS: &[f64] = &[
  0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0,
];

fn meter() -> Meter {
  opentelemetry::global::meter("routeros_ddns")
}

/// A histogram of durations in seconds. The SDK's default boundaries suit
/// milliseconds, so every histogram here sets its own.
fn seconds(name: &'static str, description: &'static str, boundaries: &[f64]) -> Histogram<f64> {
  meter()
    .f64_histogram(name)
    .with_unit("s")
    .with_description(description)
    .with_boundaries(boundaries.to_vec())
    .build()
}

/// Record one HTTP request attempt as `http.client.request.duration`.
///
/// `address`, `port` and `template` are the host, the port and the low-cardinality
/// path given to [`http_client_span`](super::http_client_span). `status` is absent when no
/// response arrived. `error_type` is the kind of failure, such as `timeout`;
/// without one, a status of 400 or above becomes the `error.type`.
pub fn record_http_request(
  method: &str,
  address: &str,
  port: Option<u16>,
  template: &str,
  status: Option<u16>,
  error_type: Option<&str>,
  duration: Duration,
) {
  let mut attributes = vec![
    KeyValue::new(HTTP_REQUEST_METHOD, method.to_string()),
    KeyValue::new(SERVER_ADDRESS, address.to_string()),
    KeyValue::new(URL_TEMPLATE, template.to_string()),
  ];
  if let Some(port) = port {
    attributes.push(KeyValue::new(SERVER_PORT, i64::from(port)));
  }
  if let Some(status) = status {
    attributes.push(KeyValue::new(HTTP_RESPONSE_STATUS_CODE, i64::from(status)));
  }
  let error_type = error_type.map(str::to_string).or_else(|| {
    status
      .filter(|status| *status >= 400)
      .map(|status| status.to_string())
  });
  if let Some(error_type) = error_type {
    attributes.push(KeyValue::new(ERROR_TYPE, error_type));
  }
  seconds(
    HTTP_CLIENT_REQUEST_DURATION,
    "Duration of HTTP client requests.",
    HTTP_SECONDS,
  )
  .record(duration.as_secs_f64(), &attributes);
}

/// Record how long the provider's own rate limiter held one request, as
/// `rosddns.limiter.wait.duration`.
///
/// Record every request that passes the limiter, also one that did not wait. A
/// wait for `Retry-After` is not a limiter wait.
pub fn record_limiter_wait(provider: &str, waited: Duration) {
  seconds(
    "rosddns.limiter.wait.duration",
    "Time a provider request waited for the application's own rate limiter.",
    LONG_SECONDS,
  )
  .record(
    waited.as_secs_f64(),
    &[KeyValue::new(PROVIDER_NAME, provider.to_string())],
  );
}

/// Whether the requests of this application explain an HTTP 429.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Explained {
  /// This application had used up one of its limits.
  Yes,
  /// Every limit still had room: another client uses the same account, or the
  /// service lowered its limit.
  No,
  /// The limiter is off, so there is no count to compare with.
  Unknown,
}

/// Count one HTTP 429 response as `rosddns.provider.throttled`.
pub fn record_throttled(provider: &str, explained: Explained) {
  let explained = match explained {
    Explained::Yes => "yes",
    Explained::No => "no",
    Explained::Unknown => "unknown",
  };
  meter()
    .u64_counter("rosddns.provider.throttled")
    .with_unit("{response}")
    .with_description("HTTP 429 responses of the DNS provider.")
    .build()
    .add(
      1,
      &[
        KeyValue::new(PROVIDER_NAME, provider.to_string()),
        KeyValue::new(THROTTLED_EXPLAINED, explained),
      ],
    );
}

/// An operation of the store that keeps the application's state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreOperation {
  /// Load the state at startup.
  Load,
  /// Save the state at the end of a cycle.
  Save,
  /// Append the changes of a cycle to the history.
  AppendHistory,
  /// Remove old history entries.
  PruneHistory,
}

/// Record one store operation as `rosddns.store.operation.duration`. A failed
/// one (`succeeded` is false) has the `error.type` `storage`.
pub fn record_store_operation(operation: StoreOperation, succeeded: bool, duration: Duration) {
  let operation = match operation {
    StoreOperation::Load => "load",
    StoreOperation::Save => "save",
    StoreOperation::AppendHistory => "append_history",
    StoreOperation::PruneHistory => "prune_history",
  };
  let mut attributes = vec![KeyValue::new(STORE_OPERATION, operation)];
  if !succeeded {
    attributes.push(KeyValue::new(ERROR_TYPE, "storage"));
  }
  seconds(
    "rosddns.store.operation.duration",
    "Duration of the operations on the application's store.",
    STORE_SECONDS,
  )
  .record(duration.as_secs_f64(), &attributes);
}

/// How a cycle ended.
#[derive(Clone, Copy)]
pub(crate) enum CycleOutcome {
  /// Every record was handled, or only warnings were reported.
  Completed,
  /// The cycle finished, with problems the user must fix.
  CompletedWithErrors,
  /// The cycle was rejected as a whole, with this `error.type`.
  Failed(&'static str),
}

/// Count a cycle in `rosddns.cycles` and record `rosddns.cycle.duration`.
pub(crate) fn record_cycle(outcome: CycleOutcome, duration: Duration) {
  let (outcome, error_type) = match outcome {
    CycleOutcome::Completed => ("completed", None),
    CycleOutcome::CompletedWithErrors => ("completed_with_errors", None),
    CycleOutcome::Failed(error_type) => ("failed", Some(error_type)),
  };
  let mut attributes = vec![KeyValue::new(CYCLE_OUTCOME, outcome)];
  if let Some(error_type) = error_type {
    attributes.push(KeyValue::new(ERROR_TYPE, error_type));
  }
  meter()
    .u64_counter("rosddns.cycles")
    .with_unit("{cycle}")
    .with_description("Reconciliation cycles.")
    .build()
    .add(1, &attributes);
  seconds(
    "rosddns.cycle.duration",
    "Duration of a reconciliation cycle.",
    LONG_SECONDS,
  )
  .record(duration.as_secs_f64(), &attributes);
}

/// Set `rosddns.records` to the records of a finished cycle, by status.
///
/// Every status is set, also to 0: a gauge keeps its last value, so a status
/// that no record has any more would otherwise stay visible.
pub(crate) fn record_records(records: &[RecordReport]) {
  let gauge = meter()
    .u64_gauge("rosddns.records")
    .with_unit("{record}")
    .with_description("DNS records of the last finished cycle, by status.")
    .build();
  for (action, status) in [
    (RecordAction::Create, "create"),
    (RecordAction::Update, "update"),
    (RecordAction::Unchanged, "unchanged"),
    (RecordAction::Blocked, "blocked"),
    (RecordAction::LeftUnmanaged, "left_unmanaged"),
    (RecordAction::Delete, "delete"),
  ] {
    let count = records
      .iter()
      .filter(|record| record.action() == action)
      .count();
    gauge.record(count as u64, &[KeyValue::new(RECORD_STATUS, status)]);
  }
}

/// A call to the provider by the core.
#[derive(Clone, Copy)]
pub(crate) enum ProviderOperation {
  Read,
  Apply,
  CredentialsCheck,
  WriteCheck,
}

/// How a call to the provider ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OperationOutcome {
  /// It worked for every name or change.
  Completed,
  /// It returned an error for at least one name or change.
  CompletedWithErrors,
  /// The provider does not have this operation.
  Unsupported,
  /// It failed as a whole, with this `error.type`.
  Failed(&'static str),
}

impl OperationOutcome {
  /// The outcome of a call that returned, with or without errors for single items.
  pub(crate) fn completed(with_errors: bool) -> Self {
    if with_errors {
      Self::CompletedWithErrors
    } else {
      Self::Completed
    }
  }

  /// The outcome of a [`Provider::apply`](crate::provider::Provider::apply) call,
  /// judged as the controller judges it: a deletion of a record that is already
  /// gone worked, a create or update without a returned record failed, and
  /// without one outcome per change nothing is known to be applied.
  pub(crate) fn of_apply(
    changes: &[Change],
    applied: &Result<Vec<ChangeOutcome>, ProviderError>,
  ) -> Self {
    match applied {
      Err(error) => Self::Failed(provider_error_type(error)),
      Ok(outcomes) if outcomes.len() != changes.len() => Self::Failed("other"),
      Ok(outcomes) => {
        Self::completed(
          changes
            .iter()
            .zip(outcomes)
            .any(|(change, outcome)| match outcome {
              Ok(Some(_)) => false,
              Ok(None) => !matches!(change, Change::Delete(_)),
              Err(ProviderError::NotFound { .. }) => !matches!(change, Change::Delete(_)),
              Err(_) => true,
            }),
        )
      }
    }
  }
}

/// Record one call to the provider as `rosddns.provider.operation.duration`. The
/// duration includes the limiter waits and the retries of the provider.
pub(crate) fn record_provider_operation(
  provider: &str,
  operation: ProviderOperation,
  outcome: OperationOutcome,
  duration: Duration,
) {
  let operation = match operation {
    ProviderOperation::Read => "read",
    ProviderOperation::Apply => "apply",
    ProviderOperation::CredentialsCheck => "credentials_check",
    ProviderOperation::WriteCheck => "write_check",
  };
  let (outcome, error_type) = match outcome {
    OperationOutcome::Completed => ("completed", None),
    OperationOutcome::CompletedWithErrors => ("completed_with_errors", None),
    OperationOutcome::Unsupported => ("unsupported", None),
    OperationOutcome::Failed(error_type) => ("failed", Some(error_type)),
  };
  let mut attributes = vec![
    KeyValue::new(PROVIDER_NAME, provider.to_string()),
    KeyValue::new(PROVIDER_OPERATION, operation),
    KeyValue::new(OPERATION_OUTCOME, outcome),
  ];
  if let Some(error_type) = error_type {
    attributes.push(KeyValue::new(ERROR_TYPE, error_type));
  }
  seconds(
    "rosddns.provider.operation.duration",
    "Duration of the calls to the DNS provider.",
    LONG_SECONDS,
  )
  .record(duration.as_secs_f64(), &attributes);
}

/// Count one change sent to the provider in `rosddns.provider.writes`.
/// `error_type` is the kind of failure, absent when the change was applied.
pub(crate) fn record_write(provider: &str, change: &Change, error_type: Option<&'static str>) {
  let action = match change {
    Change::Create(_) => "create",
    Change::Update(..) => "update",
    Change::Delete(_) => "delete",
  };
  let outcome = if error_type.is_none() {
    "applied"
  } else {
    "failed"
  };
  let mut attributes = vec![
    KeyValue::new(PROVIDER_NAME, provider.to_string()),
    KeyValue::new(RECORD_ACTION, action),
    KeyValue::new(WRITE_OUTCOME, outcome),
  ];
  if let Some(error_type) = error_type {
    attributes.push(KeyValue::new(ERROR_TYPE, error_type));
  }
  meter()
    .u64_counter("rosddns.provider.writes")
    .with_unit("{change}")
    .with_description("Record changes sent to the DNS provider.")
    .build()
    .add(1, &attributes);
}

#[cfg(test)]
mod tests {
  use super::OperationOutcome;
  use crate::ddns::state::RecordKey;
  use crate::provider::{Change, NewRecord, ProviderError, RecordChange, RecordId};
  use std::collections::BTreeMap;

  #[test]
  fn a_missing_record_fails_an_update_but_not_a_deletion() {
    let id = RecordId::new("gone".to_string());
    let missing = || Ok(vec![Err(ProviderError::NotFound { id: id.clone() })]);
    assert_eq!(
      OperationOutcome::of_apply(&[Change::Delete(id.clone())], &missing()),
      OperationOutcome::Completed
    );
    assert_eq!(
      OperationOutcome::of_apply(
        &[Change::Update(id.clone(), RecordChange::default())],
        &missing()
      ),
      OperationOutcome::CompletedWithErrors
    );
  }

  #[test]
  fn an_empty_outcome_fails_a_create_or_update_but_not_a_deletion() {
    let id = RecordId::new("rec-1".to_string());
    let create = Change::Create(NewRecord {
      key: RecordKey::new("home.example.com", 4),
      address: "192.0.2.10".parse().unwrap(),
      ttl: Some(300),
      settings: BTreeMap::new(),
    });
    let update = Change::Update(id.clone(), RecordChange::default());
    let delete = Change::Delete(id);
    let empty = || Ok(vec![Ok(None)]);
    assert_eq!(
      OperationOutcome::of_apply(&[delete], &empty()),
      OperationOutcome::Completed
    );
    assert_eq!(
      OperationOutcome::of_apply(&[create], &empty()),
      OperationOutcome::CompletedWithErrors
    );
    assert_eq!(
      OperationOutcome::of_apply(&[update], &empty()),
      OperationOutcome::CompletedWithErrors
    );
  }
}
