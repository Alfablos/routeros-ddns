//! Comparison of desired records against provider observations, external-edit
//! detection, and write-history generation.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::net::{IpAddr, Ipv4Addr};

use super::report::{
  CreateDefaults, FieldDifference, FieldValue, RecordReport, WriteStatus, change_text,
};
use super::state::{
  self, DesiredRecord, HistoryAction, HistoryEntry, HistoryOutcome, ManagedRecord, Observation,
  ProviderRecord, RecordKey,
};
use crate::provider::{Change, NewRecord, Provider, RecordChange, SettingChange, SettingValue};

/// The fields of a managed record that differ between its last stored
/// observation (`previous`) and the current read (`current`).
///
/// Compared fields and normalization:
/// - `provider_id`: exact text, so a record deleted and created again differs;
/// - `address`: parsed as an IP address, so `192.0.2.1` and another textual
///   form of the same address are equal;
/// - `ttl`: the number; absent and present differ;
/// - `settings`: only the keys in `declared` (the provider's settings), with
///   [`SettingValue`] equality; a key present in one observation and missing in
///   the other differs. Other keys are ignored.
///
/// In each [`FieldDifference`], `observed` is the previous value and
/// `requested` the current one.
pub fn external_change(
  previous: &ProviderRecord,
  current: &ProviderRecord,
  declared: &BTreeSet<&str>,
) -> Vec<FieldDifference> {
  let text = |value: &str| FieldValue::Text(value.to_string());
  let mut differences = Vec::new();
  if previous.provider_id != current.provider_id {
    differences.push(FieldDifference {
      field: "id".into(),
      observed: text(&previous.provider_id),
      requested: text(&current.provider_id),
    });
  }
  let address = |value: &str| value.parse::<IpAddr>().ok();
  if address(&previous.address) != address(&current.address)
    || (address(&previous.address).is_none() && previous.address != current.address)
  {
    differences.push(FieldDifference {
      field: "address".into(),
      observed: text(&previous.address),
      requested: text(&current.address),
    });
  }
  if previous.ttl != current.ttl {
    let ttl = |value: Option<u32>| value.map_or(FieldValue::Absent, FieldValue::Number);
    differences.push(FieldDifference {
      field: "ttl".into(),
      observed: ttl(previous.ttl),
      requested: ttl(current.ttl),
    });
  }
  for key in declared {
    let (before, after) = (previous.settings.get(*key), current.settings.get(*key));
    if before != after {
      let value = |value: Option<&SettingValue>| value.map_or(FieldValue::Absent, FieldValue::from);
      differences.push(FieldDifference {
        field: (*key).to_string(),
        observed: value(before),
        requested: value(after),
      });
    }
  }
  differences
}

/// Warnings for managed records that changed at the provider since the last
/// stored observation, one per record, in key order.
///
/// A record is compared only when it was managed before this cycle, was read
/// successfully in this cycle (`fresh`), and has a stored successful
/// observation of exactly one record. The first cycle compares nothing. The
/// application's own write is stored as the observation, so it never warns.
pub(crate) fn external_changes(
  initialized: bool,
  managed: &BTreeMap<RecordKey, ManagedRecord>,
  previous_provider: &BTreeMap<RecordKey, Observation<Vec<ProviderRecord>>>,
  provider: &impl Provider,
  records: &[RecordReport],
  fresh: &BTreeSet<&RecordKey>,
) -> Vec<String> {
  if !initialized || fresh.is_empty() {
    return Vec::new();
  }
  let declared: BTreeSet<&str> = provider.settings().iter().map(|spec| spec.key).collect();
  let mut changes = Vec::new();
  for record in records {
    if !fresh.contains(&record.key) || !managed.contains_key(&record.key) {
      continue;
    }
    let previous = previous_provider
      .get(&record.key)
      .filter(|observation| observation.error.is_none())
      .and_then(|observation| observation.value.as_deref());
    let (Some([previous]), Some([current])) = (previous, record.observed.value.as_deref()) else {
      continue;
    };
    let differences = external_change(previous, current, &declared);
    if differences.is_empty() {
      continue;
    }
    let mut message = String::new();
    write!(
      message,
      "WARNING: {} was changed outside this application since the last provider read (",
      record.key.name
    )
    .expect("writing to String cannot fail");
    for (index, difference) in differences.iter().enumerate() {
      if index > 0 {
        message.push_str(", ");
      }
      write!(
        message,
        "{} {} -> {}",
        difference.field, difference.observed, difference.requested
      )
      .expect("writing to String cannot fail");
    }
    message.push_str("). Is another application or person also managing this record?");
    if record.change.is_some() {
      message.push_str(" This application will set it back to the declared values.");
    }
    changes.push(message);
  }
  changes
}

/// Builds the proposed [`Change::Create`] and separate [`CreateDefaults`] when
/// no provider record exists for a desired key.
pub(crate) fn create_record(
  desired: &DesiredRecord,
  address: IpAddr,
  provider: &impl Provider,
) -> (Change, CreateDefaults) {
  let defaults = CreateDefaults {
    ttl: desired
      .ttl
      .is_none()
      .then(|| provider.default_ttl())
      .flatten(),
    settings: provider
      .settings()
      .iter()
      .filter(|spec| !desired.settings.contains_key(spec.key))
      .filter_map(|spec| {
        spec
          .create_default
          .clone()
          .map(|value| (spec.key.to_string(), value))
      })
      .collect(),
  };
  // A cleared setting is left out of a new record: an empty value is never sent.
  let mut settings = defaults.settings.clone();
  for (key, value) in &desired.settings {
    if *value != SettingValue::Text(String::new()) {
      settings.insert(key.clone(), value.clone());
    }
  }
  let change = Change::Create(NewRecord {
    key: desired.key.clone(),
    address,
    ttl: desired.ttl.or(defaults.ttl),
    settings,
  });
  (change, defaults)
}

/// Computes the minimal [`RecordChange`] needed to bring `observed` into line
/// with `desired` and `address`, leaving unspecified fields untouched.
pub(crate) fn desired_change(
  observed: &ProviderRecord,
  desired: &DesiredRecord,
  address: IpAddr,
) -> RecordChange {
  let mut change = RecordChange::default();
  if observed.address.parse::<IpAddr>().ok() != Some(address) {
    change.address = Some(address);
  }
  if let Some(ttl) = desired.ttl
    && observed.ttl != Some(ttl)
  {
    change.ttl = Some(ttl);
  }
  for (key, requested) in &desired.settings {
    let current = observed.settings.get(key);
    if *requested == SettingValue::Text(String::new()) {
      // Clearing: a record without the value, or with an empty one, already matches.
      if current.is_some_and(|value| *value != SettingValue::Text(String::new())) {
        change.settings.insert(key.clone(), SettingChange::Remove);
      }
    } else if current != Some(requested) {
      change
        .settings
        .insert(key.clone(), SettingChange::Set(requested.clone()));
    }
  }
  change
}

/// Builds per-field differences from a proposed update and the record it
/// changes: address, TTL, then settings in key order.
pub(crate) fn field_differences(
  observed: &ProviderRecord,
  change: &RecordChange,
) -> Vec<FieldDifference> {
  let mut differences = Vec::new();
  if let Some(address) = change.address {
    differences.push(FieldDifference {
      field: "address".into(),
      observed: FieldValue::Text(observed.address.clone()),
      requested: FieldValue::Text(address.to_string()),
    });
  }
  if let Some(ttl) = change.ttl {
    differences.push(FieldDifference {
      field: "ttl".into(),
      observed: observed.ttl.map_or(FieldValue::Absent, FieldValue::Number),
      requested: FieldValue::Number(ttl),
    });
  }
  for (key, setting) in &change.settings {
    differences.push(FieldDifference {
      field: key.clone(),
      observed: observed
        .settings
        .get(key)
        .map_or(FieldValue::Absent, FieldValue::from),
      requested: match setting {
        SettingChange::Set(value) => FieldValue::from(value),
        SettingChange::Remove => FieldValue::Removed,
      },
    });
  }
  differences
}

/// One history entry per attempted write of a cycle, in key order: an adoption,
/// then the create, update or delete with its outcome. Unchanged and blocked
/// records add nothing: history records changes, not polls.
pub(crate) fn history_entries(records: &[RecordReport]) -> Vec<HistoryEntry> {
  let at = state::unix_millis(std::time::SystemTime::now());
  let mut entries = Vec::new();
  for record in records {
    if let Some(id) = &record.adopted {
      entries.push(HistoryEntry::new(
        at,
        record.key.clone(),
        HistoryAction::Adopt,
        format!("adopt {id}"),
        HistoryOutcome::Applied,
        None,
      ));
    }
    let (Some(change), Some(write)) = (&record.change, &record.write) else {
      continue;
    };
    let (outcome, detail) = match write {
      WriteStatus::Applied => (HistoryOutcome::Applied, None),
      WriteStatus::Failed(error) => (HistoryOutcome::Failed, Some(error.clone())),
      WriteStatus::Proposed => continue,
    };
    let action = match change {
      Change::Create(_) => HistoryAction::Create,
      Change::Update(..) => HistoryAction::Update,
      Change::Delete(_) => HistoryAction::Delete,
    };
    entries.push(HistoryEntry::new(
      at,
      record.key.clone(),
      action,
      change_text(record, change),
      outcome,
      detail,
    ));
  }
  entries
}

/// Builds a placeholder [`Change::Create`] for request-budget estimation.
pub(crate) fn placeholder_create(key: &RecordKey) -> Change {
  Change::Create(NewRecord {
    key: key.clone(),
    address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    ttl: None,
    settings: BTreeMap::new(),
  })
}
