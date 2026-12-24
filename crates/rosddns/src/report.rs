//! Structured `tracing` events for a reconciliation cycle report.
//!
//! Emits one event per changed record (or every record on the first cycle and
//! at debug level), with a level and structured fields so both stdout and OTLP
//! logs carry the same information and attach to the active `rosddns.cycle` span.

use routeros_ddns::ddns::state::ProviderRecord;
use routeros_ddns::ddns::{CycleReport, RecordAction, RecordReport, WriteStatus};
use routeros_ddns::provider::SettingValue;
use std::collections::BTreeMap;
use std::fmt::Write;

/// Emit structured `tracing` events for `report`, using [`CycleReport::diff`]
/// so unchanged cycles are suppressed the same way as in [`CycleReport::render`].
///
/// When `full` is `true` or `previous` is `None`, every record, warning, and
/// user error is emitted. Otherwise unchanged records and unchanged warnings
/// are omitted, external-change warnings always repeat, and user errors are
/// emitted immediately whenever they appear or change—while unchanged
/// repeating user errors are re-emitted only when `repeat_errors` is `true`
/// (on provider-refresh cycles in loop mode).
///
/// Call this inside the cycle's `rosddns.cycle` span (through
/// [`DDNSController::poll_with`](routeros_ddns::ddns::DDNSController::poll_with))
/// so every event carries the cycle's trace and span identifiers.
pub fn emit(report: &CycleReport, previous: Option<&CycleReport>, full: bool, repeat_errors: bool) {
  let diff = report.diff(previous, full);
  if diff.is_empty() {
    return;
  }

  // External changes are emitted on every cycle that detects them, whatever the
  // suppression state, because two writers disagree until one stops.
  for change in diff.external_changes() {
    let message = change.strip_prefix("WARNING: ").unwrap_or(change);
    tracing::warn!(external_change = true, "{message}");
  }

  // Always emit new or changed user errors immediately; throttle unchanged
  // repeating user errors to provider-refresh cycles (`repeat_errors`) unless
  // full output is requested, so loop mode does not log identical errors every
  // 5 seconds.
  let errors_changed = previous.is_none_or(|old| old.errors() != report.errors());
  if full || repeat_errors || errors_changed {
    for error in diff.errors() {
      let notice = if report.is_strict() {
        " In strict mode, this error will prevent the next start."
      } else {
        ""
      };
      let record = error.key().map(|key| key.name());
      tracing::error!(record, "{}.{notice}", error.message().trim_end_matches('.'));
    }
  }

  for warning in diff.warnings() {
    let message = warning.strip_prefix("WARNING: ").unwrap_or(warning);
    tracing::warn!("{message}");
  }
  if diff.warnings_cleared() {
    tracing::info!("Previous input/read warnings have cleared.");
  }

  if diff.is_full() && diff.records().is_empty() {
    tracing::info!("No managed or formerly managed records.");
  }

  for record in diff.records() {
    emit_record(record);
  }
}

fn emit_record(record: &RecordReport) {
  let name = record.key().name();
  let ip_version = record.key().ip_version();
  let summary = record.action_summary();
  let action = action_name(record.action());
  let write = record.write_status().map(write_name);
  let desired = record.desired();
  let interface = desired.map(|desired| desired.interface());
  let address = desired.and_then(|desired| desired.address());
  let ttl = desired.and_then(|desired| desired.ttl());
  let no_delete = desired.map(|desired| desired.no_delete());
  let settings = desired
    .map(|desired| settings_summary(desired.settings()))
    .filter(|text| !text.is_empty());
  let sources = desired
    .map(|desired| sources_summary(desired.sources()))
    .filter(|text| !text.is_empty());
  let observed = observed_summary(record);
  let adopted = record.adopted();
  let change = record.change_summary();
  let reason = record.reason();
  let error = record_error(record);

  if matches!(record.write_status(), Some(WriteStatus::Failed(_))) {
    tracing::error!(
      record = name,
      action,
      write,
      interface,
      address,
      ttl,
      no_delete,
      settings = settings.as_deref(),
      sources = sources.as_deref(),
      observed = observed.as_str(),
      adopted,
      change = change.as_deref(),
      reason,
      error,
      "{name} IPv{ip_version}: {summary}"
    );
  } else if record.action() == RecordAction::Blocked {
    tracing::warn!(
      record = name,
      action,
      write,
      interface,
      address,
      ttl,
      no_delete,
      settings = settings.as_deref(),
      sources = sources.as_deref(),
      observed = observed.as_str(),
      adopted,
      change = change.as_deref(),
      reason,
      error,
      "{name} IPv{ip_version}: {summary}"
    );
  } else {
    tracing::info!(
      record = name,
      action,
      write,
      interface,
      address,
      ttl,
      no_delete,
      settings = settings.as_deref(),
      sources = sources.as_deref(),
      observed = observed.as_str(),
      adopted,
      change = change.as_deref(),
      reason,
      error,
      "{name} IPv{ip_version}: {summary}"
    );
  }
}

fn action_name(action: RecordAction) -> &'static str {
  match action {
    RecordAction::Create => "create",
    RecordAction::Update => "update",
    RecordAction::Unchanged => "unchanged",
    RecordAction::Blocked => "blocked",
    RecordAction::LeftUnmanaged => "left_unmanaged",
    RecordAction::Delete => "delete",
  }
}

fn write_name(status: &WriteStatus) -> &'static str {
  match status {
    WriteStatus::Proposed => "proposed",
    WriteStatus::Applied => "applied",
    WriteStatus::Failed(_) => "failed",
  }
}

fn record_error(record: &RecordReport) -> Option<&str> {
  match record.write_status() {
    Some(WriteStatus::Failed(error)) => Some(error.as_str()),
    _ => record.observed().error(),
  }
}

fn settings_summary(settings: &BTreeMap<String, SettingValue>) -> String {
  let mut output = String::new();
  for (index, (key, value)) in settings.iter().enumerate() {
    if index > 0 {
      output.push_str(", ");
    }
    write!(output, "{key}={value}").expect("writing to String cannot fail");
  }
  output
}

fn sources_summary(sources: &BTreeMap<String, routeros_ddns::ddns::state::Source>) -> String {
  let mut output = String::new();
  for (index, (field, source)) in sources.iter().enumerate() {
    if index > 0 {
      output.push_str(", ");
    }
    write!(output, "{field}<-{source}").expect("writing to String cannot fail");
  }
  output
}

fn observed_summary(record: &RecordReport) -> String {
  match record.observed().value() {
    Some(records) if records.is_empty() => "none".to_string(),
    Some(records) => {
      let mut output = String::new();
      for (index, observed) in records.iter().enumerate() {
        if index > 0 {
          output.push_str("; ");
        }
        write_observed_record(&mut output, observed);
      }
      output
    }
    None => "unavailable".to_string(),
  }
}

fn write_observed_record(output: &mut String, record: &ProviderRecord) {
  write!(
    output,
    "id={}, address={}",
    record.provider_id(),
    record.address()
  )
  .expect("writing to String cannot fail");
  if let Some(ttl) = record.ttl() {
    write!(output, ", ttl={ttl}").expect("writing to String cannot fail");
  }
  for (key, value) in record.settings() {
    write!(output, ", {key}={value}").expect("writing to String cannot fail");
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::logging::{LineFormat, filter};
  use routeros_ddns::db::SurrealStore;
  use routeros_ddns::ddns::state::{Declaration, RecordKey, RouterSnapshot, Source};
  use routeros_ddns::ddns::{CycleOptions, DDNSController, RouterReadError, RouterReader};
  use routeros_ddns::provider::{
    NewRecord, Provider, ProviderError, ProviderRecord as ReturnedRecord, ReadResult, RecordChange,
    RecordId,
  };
  use std::sync::{Arc, Mutex};
  use tracing_subscriber::Layer as _;
  use tracing_subscriber::filter::LevelFilter;
  use tracing_subscriber::layer::SubscriberExt as _;

  struct FixedRouter {
    interfaces: Vec<(&'static str, Result<&'static str, &'static str>)>,
  }

  impl RouterReader for FixedRouter {
    async fn annotations(&self) -> Result<Vec<routeros_ddns::ddns::Subdomain>, RouterReadError> {
      Ok(Vec::new())
    }

    async fn addresses(&self) -> Result<RouterSnapshot, RouterReadError> {
      let mut addresses = BTreeMap::new();
      let mut unavailable = BTreeMap::new();
      for (name, status) in &self.interfaces {
        match status {
          Ok(address) => {
            addresses.insert((*name).to_string(), (*address).to_string());
          }
          Err(reason) => {
            unavailable.insert((*name).to_string(), (*reason).to_string());
          }
        }
      }
      Ok(RouterSnapshot::new(addresses, unavailable))
    }
  }

  #[derive(Default)]
  struct InMemoryProvider {
    records: Mutex<BTreeMap<RecordKey, ReturnedRecord>>,
    fail_writes: bool,
  }

  impl Provider for InMemoryProvider {
    fn name(&self) -> &'static str {
      "memory"
    }

    async fn read(&self, names: &[RecordKey]) -> Result<ReadResult, ProviderError> {
      let records = self.records.lock().unwrap();
      Ok(ReadResult {
        records: names
          .iter()
          .filter_map(|key| records.get(key).cloned())
          .collect(),
        failures: BTreeMap::new(),
      })
    }

    async fn create(&self, record: &NewRecord) -> Result<ReturnedRecord, ProviderError> {
      if self.fail_writes {
        return Err(ProviderError::Temporary {
          detail: "provider down".into(),
          retry_after: None,
        });
      }
      let stored = ReturnedRecord {
        id: RecordId::new(format!("id/{}", record.key.name())),
        key: record.key.clone(),
        address: record.address,
        ttl: record.ttl,
        settings: record.settings.clone(),
      };
      self
        .records
        .lock()
        .unwrap()
        .insert(record.key.clone(), stored.clone());
      Ok(stored)
    }

    async fn update(
      &self,
      id: &RecordId,
      change: &RecordChange,
    ) -> Result<ReturnedRecord, ProviderError> {
      let mut records = self.records.lock().unwrap();
      let Some(record) = records.values_mut().find(|record| &record.id == id) else {
        return Err(ProviderError::NotFound { id: id.clone() });
      };
      if let Some(address) = change.address {
        record.address = address;
      }
      if let Some(ttl) = change.ttl {
        record.ttl = Some(ttl);
      }
      Ok(record.clone())
    }

    async fn delete(&self, _id: &RecordId) -> Result<(), ProviderError> {
      Ok(())
    }
  }

  #[derive(Clone, Default)]
  struct Buffer(Arc<Mutex<Vec<u8>>>);

  impl std::io::Write for Buffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
      self.0.lock().unwrap().extend_from_slice(bytes);
      Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
      Ok(())
    }
  }

  fn capture(emit: impl FnOnce()) -> Vec<String> {
    colored::control::set_override(false);
    let buffer = Buffer::default();
    let writer = buffer.clone();
    let subscriber = tracing_subscriber::registry().with(
      tracing_subscriber::fmt::layer()
        .with_ansi(false)
        .event_format(LineFormat)
        .with_writer(move || writer.clone())
        .with_filter(filter(LevelFilter::INFO, &[])),
    );
    tracing::subscriber::with_default(subscriber, emit);
    let text = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
    text
      .lines()
      .map(|line| line.split_once(' ').unwrap().1.to_string())
      .collect()
  }

  #[tokio::test]
  async fn records_emit_with_matching_levels_and_unchanged_cycles_stay_silent() {
    let store = Arc::new(SurrealStore::memory().await.unwrap());
    let router = Arc::new(FixedRouter {
      interfaces: vec![
        ("wan", Ok("198.51.100.10")),
        ("down", Err("Interface down is disabled")),
      ],
    });
    let provider = Arc::new(InMemoryProvider::default());
    let mut options = CycleOptions::default();
    options.annotations = false;
    options.apply_changes = true;
    options.write_check = false;
    let declarations = vec![
      Declaration::new(RecordKey::new("ok.example.com", 4), "wan", Source::CLI),
      Declaration::new(
        RecordKey::new("blocked.example.com", 4),
        "down",
        Source::CLI,
      ),
    ];
    let mut controller = DDNSController::new(store, router, provider, options, declarations)
      .await
      .unwrap();

    let first = controller.poll(true).await.unwrap();
    let lines = capture(|| emit(&first, None, false, true));
    assert!(
      lines.iter().any(|line| {
        line.starts_with("INFO  [rosddns::report] ok.example.com IPv4: created")
          && line.contains("record=ok.example.com")
          && line.contains("action=create")
          && line.contains("write=applied")
          && line.contains("interface=wan")
          && line.contains("address=198.51.100.10")
      }),
      "{lines:#?}"
    );
    assert!(
      lines.iter().any(|line| {
        line.starts_with("WARN  [rosddns::report] blocked.example.com IPv4: blocked")
          && line.contains("action=blocked")
          && line.contains("Interface down is disabled")
      }),
      "{lines:#?}"
    );

    // Second cycle: ok.example.com is now unchanged (different from `created`),
    // then a third identical cycle emits nothing at info level.
    let second = controller.poll(true).await.unwrap();
    let third = controller.poll(true).await.unwrap();
    assert!(capture(|| emit(&third, Some(&second), false, true)).is_empty());
    // Debug (`full=true`) emits all records again.
    assert_eq!(
      capture(|| emit(&third, Some(&second), true, false)).len(),
      2
    );
  }

  #[tokio::test]
  async fn failed_writes_emit_at_error_level_on_every_cycle() {
    let store = Arc::new(SurrealStore::memory().await.unwrap());
    let router = Arc::new(FixedRouter {
      interfaces: vec![("wan", Ok("198.51.100.10"))],
    });
    let provider = Arc::new(InMemoryProvider {
      fail_writes: true,
      ..Default::default()
    });
    let mut options = CycleOptions::default();
    options.annotations = false;
    options.apply_changes = true;
    options.write_check = false;
    let declarations = vec![Declaration::new(
      RecordKey::new("fail.example.com", 4),
      "wan",
      Source::CLI,
    )];
    let mut controller = DDNSController::new(store, router, provider, options, declarations)
      .await
      .unwrap();

    let first = controller.poll(true).await.unwrap();
    let second = controller.poll(true).await.unwrap();
    // Even with `previous = Some(&first)`, a failed write is emitted every cycle.
    let lines = capture(|| emit(&second, Some(&first), false, true));
    assert!(
      lines.iter().any(|line| {
        line.starts_with("ERROR [rosddns::report] fail.example.com IPv4: create failed")
          && line.contains("write=failed")
          && line.contains("provider down")
      }),
      "{lines:#?}"
    );
  }

  #[tokio::test]
  async fn poll_with_emits_report_events_inside_the_cycle_span() {
    use tracing::Subscriber;
    use tracing_subscriber::registry::LookupSpan;

    struct SpanNameCapture(Arc<Mutex<Vec<Option<String>>>>);

    impl<S> tracing_subscriber::Layer<S> for SpanNameCapture
    where
      S: Subscriber + for<'a> LookupSpan<'a>,
    {
      fn on_event(
        &self,
        event: &tracing::Event<'_>,
        context: tracing_subscriber::layer::Context<'_, S>,
      ) {
        if event.metadata().target() == "rosddns::report" {
          let current = context
            .event_span(event)
            .map(|span| span.name().to_string());
          self.0.lock().unwrap().push(current);
        }
      }
    }

    let store = Arc::new(SurrealStore::memory().await.unwrap());
    let router = Arc::new(FixedRouter {
      interfaces: vec![("wan", Ok("198.51.100.10"))],
    });
    let provider = Arc::new(InMemoryProvider::default());
    let mut options = CycleOptions::default();
    options.annotations = false;
    options.apply_changes = true;
    options.write_check = false;
    let declarations = vec![Declaration::new(
      RecordKey::new("span.example.com", 4),
      "wan",
      Source::CLI,
    )];
    let mut controller = DDNSController::new(store, router, provider, options, declarations)
      .await
      .unwrap();

    let parents = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::registry().with(SpanNameCapture(Arc::clone(&parents)));
    let _guard = tracing::subscriber::set_default(subscriber);
    let _ = controller
      .poll_with(true, |result| {
        if let Ok(report) = result {
          emit(report, None, false, true);
        }
      })
      .await
      .unwrap();
    let parents = parents.lock().unwrap().clone();
    assert_eq!(parents, vec![Some("rosddns.cycle".to_string())]);
  }

  #[tokio::test]
  async fn external_change_emits_single_warn_event_and_repeats_on_consecutive_cycles() {
    let store = Arc::new(SurrealStore::memory().await.unwrap());
    let router = Arc::new(FixedRouter {
      interfaces: vec![("wan", Ok("198.51.100.10"))],
    });
    let provider = Arc::new(InMemoryProvider::default());
    let mut options = CycleOptions::default();
    options.annotations = false;
    options.apply_changes = true;
    options.write_check = false;
    let key = RecordKey::new("drift.example.com", 4);
    let mut controller = DDNSController::new(
      store,
      router,
      Arc::clone(&provider),
      options,
      vec![Declaration::new(key.clone(), "wan", Source::CLI)],
    )
    .await
    .unwrap();

    let first = controller.poll(true).await.unwrap();

    // Simulate an external writer changing the provider record's address.
    provider
      .records
      .lock()
      .unwrap()
      .get_mut(&key)
      .unwrap()
      .address = "198.51.100.99".parse().unwrap();
    let second = controller.poll(true).await.unwrap();
    let lines = capture(|| emit(&second, Some(&first), false, true));
    let external_warns: Vec<_> = lines
      .iter()
      .filter(|line| {
        line.starts_with("WARN  [rosddns::report]")
          && line.contains("drift.example.com was changed outside this application")
      })
      .collect();
    assert_eq!(
      external_warns.len(),
      1,
      "external change must be logged once, not twice: {lines:#?}"
    );
    assert!(
      external_warns[0].contains("external_change=true"),
      "{lines:#?}"
    );

    // A consecutive identical external change still emits exactly one WARN.
    provider
      .records
      .lock()
      .unwrap()
      .get_mut(&key)
      .unwrap()
      .address = "198.51.100.99".parse().unwrap();
    let third = controller.poll(true).await.unwrap();
    assert_eq!(third, second);
    let repeated = capture(|| emit(&third, Some(&second), false, true));
    let repeated_warns: Vec<_> = repeated
      .iter()
      .filter(|line| {
        line.starts_with("WARN  [rosddns::report]")
          && line.contains("drift.example.com was changed outside this application")
      })
      .collect();
    assert_eq!(repeated_warns.len(), 1, "{repeated:#?}");
    assert!(
      repeated_warns[0].contains("external_change=true"),
      "{repeated:#?}"
    );
  }

  #[tokio::test]
  async fn unsupported_write_check_emits_a_single_warn_event_through_report_emit() {
    colored::control::set_override(false);
    let store = Arc::new(SurrealStore::memory().await.unwrap());
    let router = Arc::new(FixedRouter {
      interfaces: vec![("wan", Ok("198.51.100.10"))],
    });
    let provider = Arc::new(InMemoryProvider::default());
    let mut options = CycleOptions::default();
    options.annotations = false;
    options.apply_changes = true;
    options.write_check = true;
    let mut controller = DDNSController::new(
      store,
      router,
      provider,
      options,
      vec![Declaration::new(
        RecordKey::new("write-check.example.com", 4),
        "wan",
        Source::CLI,
      )],
    )
    .await
    .unwrap();

    let buffer = Buffer::default();
    let writer = buffer.clone();
    let subscriber = tracing_subscriber::registry().with(
      tracing_subscriber::fmt::layer()
        .with_ansi(false)
        .event_format(LineFormat)
        .with_writer(move || writer.clone())
        .with_filter(filter(LevelFilter::INFO, &[])),
    );
    let _guard = tracing::subscriber::set_default(subscriber);
    controller
      .poll_with(true, |result| {
        if let Ok(report) = result {
          emit(report, None, false, true);
        }
      })
      .await
      .unwrap();

    let text = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
    let lines: Vec<String> = text
      .lines()
      .map(|line| line.split_once(' ').unwrap().1.to_string())
      .collect();
    let unsupported_warns: Vec<_> = lines
      .iter()
      .filter(|line| line.contains("does not support the write check"))
      .collect();
    assert_eq!(
      unsupported_warns.len(),
      1,
      "WriteCheck::Unsupported must emit one WARN event, not two: {lines:#?}"
    );
    assert!(
      unsupported_warns[0].starts_with("WARN  [rosddns::report]"),
      "{unsupported_warns:#?}"
    );
  }

  #[tokio::test]
  async fn repeating_user_errors_wait_for_provider_refresh_while_changes_emit_immediately() {
    struct MutableAnnotationRouter {
      annotation_error: Mutex<Option<String>>,
    }

    impl RouterReader for MutableAnnotationRouter {
      async fn annotations(&self) -> Result<Vec<routeros_ddns::ddns::Subdomain>, RouterReadError> {
        match self.annotation_error.lock().unwrap().clone() {
          Some(message) => Err(RouterReadError::Invalid(message)),
          None => Ok(Vec::new()),
        }
      }

      async fn addresses(&self) -> Result<RouterSnapshot, RouterReadError> {
        Ok(RouterSnapshot::new(
          BTreeMap::from([("wan".to_string(), "198.51.100.10".to_string())]),
          BTreeMap::new(),
        ))
      }
    }

    let store = Arc::new(SurrealStore::memory().await.unwrap());
    let router = Arc::new(MutableAnnotationRouter {
      annotation_error: Mutex::new(None),
    });
    let provider = Arc::new(InMemoryProvider::default());
    let mut options = CycleOptions::default();
    options.annotations = true;
    options.apply_changes = true;
    options.write_check = false;
    options.strict = true;
    let mut controller = DDNSController::new(
      store,
      Arc::clone(&router),
      provider,
      options,
      vec![Declaration::new(
        RecordKey::new("ok.example.com", 4),
        "wan",
        Source::CLI,
      )],
    )
    .await
    .unwrap();

    // Cycle 1: clean startup succeeds.
    let first = controller.poll(true).await.unwrap();
    assert!(first.errors().is_empty());

    // Cycle 2 (non-refresh): a newly appearing UserError emits immediately.
    *router.annotation_error.lock().unwrap() = Some("malformed comment v1".into());
    let second = controller.poll(false).await.unwrap();
    let lines = capture(|| emit(&second, Some(&first), false, false));
    assert!(
      lines.iter().any(|line| {
        line.starts_with("ERROR [rosddns::report]") && line.contains("malformed comment v1")
      }),
      "new user error must emit immediately on a non-refresh cycle: {lines:#?}"
    );

    // Cycle 3 (non-refresh): identical repeating UserError is suppressed.
    let third = controller.poll(false).await.unwrap();
    assert_eq!(third.errors(), second.errors());
    let suppressed = capture(|| emit(&third, Some(&second), false, false));
    assert!(
      suppressed.is_empty(),
      "unchanged repeating user error must stay silent between provider refreshes: {suppressed:#?}"
    );

    // Cycle 4 (non-refresh): a changed UserError emits immediately.
    *router.annotation_error.lock().unwrap() = Some("malformed comment v2".into());
    let fourth = controller.poll(false).await.unwrap();
    let changed = capture(|| emit(&fourth, Some(&third), false, false));
    assert!(
      changed.iter().any(|line| {
        line.starts_with("ERROR [rosddns::report]") && line.contains("malformed comment v2")
      }),
      "changed user error must emit immediately on a non-refresh cycle: {changed:#?}"
    );

    // Cycle 5 (provider refresh): identical UserError re-emits as a reminder.
    let fifth = controller.poll(true).await.unwrap();
    assert_eq!(fifth.errors(), fourth.errors());
    let refreshed = capture(|| emit(&fifth, Some(&fourth), false, true));
    assert!(
      refreshed.iter().any(|line| {
        line.starts_with("ERROR [rosddns::report]") && line.contains("malformed comment v2")
      }),
      "repeating user error must re-emit on provider refresh: {refreshed:#?}"
    );

    // Cycle 6 (non-refresh, debug/full=true): always emits.
    let debug_lines = capture(|| emit(&fifth, Some(&fourth), true, false));
    assert!(
      debug_lines.iter().any(|line| {
        line.starts_with("ERROR [rosddns::report]") && line.contains("malformed comment v2")
      }),
      "full/debug output must always emit user errors: {debug_lines:#?}"
    );

    // First cycle / strict startup (`previous = None`) always emits even with `repeat_errors = false`.
    let first_cycle_lines = capture(|| emit(&fifth, None, false, false));
    assert!(
      first_cycle_lines.iter().any(|line| {
        line.starts_with("ERROR [rosddns::report]") && line.contains("malformed comment v2")
      }),
      "first cycle must always emit user errors: {first_cycle_lines:#?}"
    );
  }
}
