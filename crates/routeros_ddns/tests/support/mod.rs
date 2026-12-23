//! Test support shared by the core package's integration tests.
//!
//! Shared test code stays per package (decided 2026-10-23).

use routeros_ddns::ddns::state::RecordKey;
use routeros_ddns::provider::{
  Change, ChangeOutcome, NewRecord, Provider, ProviderError, ProviderRecord, ReadResult,
  RecordChange, RecordId, SettingChange, SettingKind, SettingSpec,
};
use std::collections::BTreeMap;
use std::sync::Mutex;

/// A deliberate bug, so that tests can prove the conformance suite notices it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Breakage {
  /// Behaves correctly.
  None,
  /// `read` returns every stored record, not only the requested names.
  ReadsEverything,
  /// Each read returns a new identifier for the same record.
  UnstableIds,
  /// An update that sets only the address also resets the TTL.
  UpdateResetsTtl,
  /// `SettingChange::Remove` is ignored.
  IgnoresRemove,
  /// Deleting an unknown identifier succeeds instead of returning `NotFound`.
  DeleteUnknownSucceeds,
  /// `apply` drops the outcome of the last change.
  ApplyDropsOutcome,
  /// `NotFound` errors repeat the provider's secret.
  LeaksSecret,
  /// A span of `create` has the secret in a field.
  LeaksSecretInSpan,
  /// `create` records the secret later, on the current span.
  LeaksSecretInCurrentSpan,
  /// `create` logs the secret.
  LeaksSecretInEvent,
  /// A metric of `create` has the secret in an allowed attribute.
  LeaksSecretInMetric,
  /// A metric of `create` has an attribute key that is not allowed.
  UnknownMetricAttribute,
  /// A metric of `create` has the record name in an allowed attribute.
  RecordNameInMetric,
  /// `create` returns a functional error without any telemetry violation.
  FailsCreate,
  /// `create` attaches the secret to a span and then returns an error.
  FailsAndLeaksSecretInSpan,
  /// `create` logs the secret in an event and then returns an error.
  FailsAndLeaksSecretInEvent,
  /// `create` puts the secret in a metric attribute and then returns an error.
  FailsAndLeaksSecretInMetric,
  /// `create` emits a disallowed metric attribute key and then returns an error.
  FailsWithUnknownMetricAttribute,
  /// `create` puts the record name in a metric attribute and then returns an error.
  FailsWithRecordNameInMetric,
  /// `create` emits a disallowed metric attribute and returns an error containing the secret.
  FailsWithSecretInOutputAndUnknownMetricAttribute,
}

/// Secret that `Breakage::LeaksSecret` leaks into an error message.
pub const MEMORY_SECRET: &str = "memory-provider-secret";

/// In-memory reference provider: a map from identifier to record.
///
/// It declares one clearable text setting, `note`, and keeps every promise of
/// the provider contract unless a [`Breakage`] is selected.
pub struct MemoryProvider {
  records: Mutex<BTreeMap<RecordId, ProviderRecord>>,
  next_id: Mutex<u64>,
  reads: Mutex<u64>,
  breakage: Breakage,
}

const SETTINGS: &[SettingSpec] = &[SettingSpec {
  key: "note",
  kind: SettingKind::Text { clearable: true },
  create_default: None,
}];

impl MemoryProvider {
  pub fn new(breakage: Breakage) -> Self {
    Self {
      records: Mutex::new(BTreeMap::new()),
      next_id: Mutex::new(0),
      reads: Mutex::new(0),
      breakage,
    }
  }

  /// Records currently stored, for tests that check cleanup.
  pub fn stored(&self) -> usize {
    self.records.lock().unwrap().len()
  }

  /// The telemetry of `create`: none, unless the breakage is about telemetry.
  fn emit(&self, record: &NewRecord) {
    let count = |key: &'static str, value: &str| {
      opentelemetry::global::meter("memory")
        .u64_counter("memory.creates")
        .build()
        .add(1, &[opentelemetry::KeyValue::new(key, value.to_string())]);
    };
    match self.breakage {
      Breakage::LeaksSecretInSpan | Breakage::FailsAndLeaksSecretInSpan => {
        tracing::info_span!("memory.create", credential = MEMORY_SECRET);
      }
      Breakage::LeaksSecretInCurrentSpan => {
        tracing::info_span!("memory.create", credential = tracing::field::Empty).in_scope(|| {
          tracing::Span::current().record("credential", MEMORY_SECRET);
        });
      }
      Breakage::LeaksSecretInEvent | Breakage::FailsAndLeaksSecretInEvent => {
        tracing::debug!("creating with {MEMORY_SECRET}");
      }
      Breakage::LeaksSecretInMetric | Breakage::FailsAndLeaksSecretInMetric => {
        count("error.type", MEMORY_SECRET);
      }
      Breakage::UnknownMetricAttribute
      | Breakage::FailsWithUnknownMetricAttribute
      | Breakage::FailsWithSecretInOutputAndUnknownMetricAttribute => {
        count("memory.shard", "1");
      }
      Breakage::RecordNameInMetric | Breakage::FailsWithRecordNameInMetric => {
        count("error.type", record.key.name());
      }
      _ => {}
    }
  }

  fn not_found(&self, id: &RecordId) -> ProviderError {
    if self.breakage == Breakage::LeaksSecret {
      ProviderError::Other(format!("no record {id} for credential {MEMORY_SECRET}").into())
    } else {
      ProviderError::NotFound { id: id.clone() }
    }
  }
}

impl Provider for MemoryProvider {
  fn name(&self) -> &str {
    "memory"
  }

  async fn read(&self, names: &[RecordKey]) -> Result<ReadResult, ProviderError> {
    let reads = {
      let mut reads = self.reads.lock().unwrap();
      *reads += 1;
      *reads
    };
    let records = self
      .records
      .lock()
      .unwrap()
      .values()
      .filter(|record| self.breakage == Breakage::ReadsEverything || names.contains(&record.key))
      .cloned()
      .map(|mut record| {
        if self.breakage == Breakage::UnstableIds {
          record.id = RecordId::new(format!("{}-read-{reads}", record.id));
        }
        record
      })
      .collect();
    Ok(ReadResult {
      records,
      failures: BTreeMap::new(),
    })
  }

  async fn create(&self, record: &NewRecord) -> Result<ProviderRecord, ProviderError> {
    self.emit(record);
    match self.breakage {
      Breakage::FailsCreate
      | Breakage::FailsAndLeaksSecretInSpan
      | Breakage::FailsAndLeaksSecretInEvent
      | Breakage::FailsAndLeaksSecretInMetric
      | Breakage::FailsWithUnknownMetricAttribute
      | Breakage::FailsWithRecordNameInMetric => {
        return Err(ProviderError::Other("create failed".into()));
      }
      Breakage::FailsWithSecretInOutputAndUnknownMetricAttribute => {
        return Err(ProviderError::Other(
          format!("create failed for credential {MEMORY_SECRET}").into(),
        ));
      }
      _ => {}
    }
    let id = {
      let mut next = self.next_id.lock().unwrap();
      *next += 1;
      RecordId::new(format!("memory-{next}"))
    };
    let created = ProviderRecord {
      id: id.clone(),
      key: record.key.clone(),
      address: record.address,
      ttl: record.ttl.or(Some(300)),
      settings: record.settings.clone(),
    };
    self.records.lock().unwrap().insert(id, created.clone());
    Ok(created)
  }

  async fn update(
    &self,
    id: &RecordId,
    change: &RecordChange,
  ) -> Result<ProviderRecord, ProviderError> {
    let mut records = self.records.lock().unwrap();
    let Some(record) = records.get_mut(id) else {
      return Err(self.not_found(id));
    };
    if let Some(address) = change.address {
      record.address = address;
      if self.breakage == Breakage::UpdateResetsTtl {
        record.ttl = None;
      }
    }
    if let Some(ttl) = change.ttl {
      record.ttl = Some(ttl);
    }
    for (key, setting) in &change.settings {
      match setting {
        SettingChange::Set(value) => {
          record.settings.insert(key.clone(), value.clone());
        }
        SettingChange::Remove if self.breakage == Breakage::IgnoresRemove => {}
        SettingChange::Remove => {
          record.settings.remove(key);
        }
      }
    }
    Ok(record.clone())
  }

  async fn delete(&self, id: &RecordId) -> Result<(), ProviderError> {
    match self.records.lock().unwrap().remove(id) {
      Some(_) => Ok(()),
      None if self.breakage == Breakage::DeleteUnknownSucceeds => Ok(()),
      None => Err(self.not_found(id)),
    }
  }

  async fn apply(&self, changes: &[Change]) -> Result<Vec<ChangeOutcome>, ProviderError> {
    let mut outcomes = Vec::with_capacity(changes.len());
    for change in changes {
      outcomes.push(match change {
        Change::Create(record) => self.create(record).await.map(Some),
        Change::Update(id, change) => self.update(id, change).await.map(Some),
        Change::Delete(id) => self.delete(id).await.map(|()| None),
      });
    }
    if self.breakage == Breakage::ApplyDropsOutcome {
      outcomes.pop();
    }
    Ok(outcomes)
  }

  fn settings(&self) -> &[SettingSpec] {
    SETTINGS
  }
}
