//! Record ownership adoption, deletion authorization, cancellation, and retries.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use super::merge::InvalidDeclaration;
use super::report::{RecordAction, RecordReport, UserError};
use super::state::{
  self, Declaration, DesiredRecord, ManagedRecord, Observation, Origin, PendingDeletion,
  ProviderRecord, RecordKey,
};
use crate::provider::{Change, RecordId};

/// Cycle context needed by [`plan_deletions`].
pub(crate) struct Deletions<'a> {
  /// This cycle's annotation keys, when the annotation read succeeded.
  pub(crate) current_annotations: Option<&'a BTreeSet<&'a RecordKey>>,
  /// Last accepted annotation declarations from the previous cycle.
  pub(crate) previous_annotations: Option<&'a [Declaration]>,
  /// Refused annotations from the previous cycle.
  pub(crate) previous_invalid_annotations: &'a [InvalidDeclaration],
  /// Desired records from the previous accepted cycle (for checking `no_delete`).
  pub(crate) previous_desired: &'a [DesiredRecord],
  /// Whether a RouterOS read failed since the previous successful annotation read.
  pub(crate) router_gap: bool,
  /// Whether a RouterOS read (annotations or addresses) failed in this cycle.
  pub(crate) router_failed: bool,
  /// Whether RouterOS annotations are enabled.
  pub(crate) annotations_enabled: bool,
  /// Whether the cycle writes.
  pub(crate) applying: bool,
  /// Whether this cycle refreshed the provider (gating retries of failed deletions).
  pub(crate) refresh_provider: bool,
  /// Keys read successfully from the provider in this cycle.
  pub(crate) fresh: &'a BTreeSet<&'a RecordKey>,
}

/// Borrowed keys of annotation declarations, accepted and refused.
pub(crate) fn annotation_keys<'a>(
  annotations: Option<&'a [Declaration]>,
  invalid: &'a [InvalidDeclaration],
) -> BTreeSet<&'a RecordKey> {
  annotations
    .into_iter()
    .flatten()
    .map(|declaration| &declaration.key)
    .chain(invalid.iter().map(|declaration| &declaration.key))
    .collect()
}

/// Adopts the record of each declared name that has exactly one provider record
/// and no ownership yet, so that it is updated like a record the application
/// created.
///
/// A record another name already owns is not adopted twice: that name is
/// blocked instead. Ownership is stored only when `applying`; otherwise the
/// report says the record would be adopted.
pub(crate) fn adopt(
  managed: &mut Cow<'_, BTreeMap<RecordKey, ManagedRecord>>,
  records: &mut [RecordReport],
  applying: bool,
) {
  let now = state::unix_millis(std::time::SystemTime::now());
  // Build the provider-id -> owner index lazily only if a record is actually a
  // candidate for adoption; steady-state polls skip this allocation completely.
  let mut owners_by_id: Option<BTreeMap<String, RecordKey>> = None;
  for record in records {
    if !matches!(
      record.action,
      RecordAction::Update | RecordAction::Unchanged
    ) {
      continue;
    }
    let Some([observed]) = record.observed.value.as_deref() else {
      continue;
    };
    let id = &observed.provider_id;
    if managed
      .get(&record.key)
      .is_some_and(|existing| existing.provider_id() == id)
    {
      continue;
    }
    let owners = owners_by_id.get_or_insert_with(|| {
      let mut index = BTreeMap::new();
      for (key, existing) in managed.iter() {
        index
          .entry(existing.provider_id().to_string())
          .or_insert_with(|| key.clone());
      }
      index
    });
    if let Some(owner) = owners.get(id) {
      record.action = RecordAction::Blocked;
      record.change = None;
      record.differences.clear();
      record.reason = Some(format!(
        "Provider record {id} is already managed for {}; one record cannot be owned twice",
        owner.name
      ));
      continue;
    }
    if applying {
      managed.to_mut().insert(
        record.key.clone(),
        ManagedRecord::new(id.clone(), Origin::Adopted, now),
      );
      owners.insert(id.clone(), record.key.clone());
    }
    record.adopted = Some(id.clone());
  }
}

/// Applies the deletion rules to this cycle's records.
///
/// - A pending deletion of the previous run was cancelled at construction.
///   Once a successful read shows its record, the record is kept with a
///   warning (left unmanaged unless a declaration requires it); a successful
///   read without it just clears it; a failed read waits for the next one.
/// - An annotation removal observed in this run authorizes a deletion when no
///   RouterOS read failed since the previous successful annotation read, the
///   last effective merged `NoDelete` was `false`, no declaration requires the
///   key now, and the application manages the record. The deletion is stored
///   as pending (only when `applying`) and sent in this cycle.
/// - The first successful annotation read after a RouterOS failure is a fresh
///   baseline: a removal it reveals authorizes nothing, and every pending
///   deletion is cancelled, each with a warning.
/// - A pending deletion whose key is required again is dropped immediately.
///   The first attempt (`failed_attempts == 0`) runs right away when RouterOS
///   reads succeed; retries after a failure wait for `refresh_provider` (at
///   `provider_reads_every`) so failed deletes respect the request budget and
///   do not rewrite the database on every router poll.
/// - A managed key no declaration requires, and that is not being deleted,
///   leaves management (its `managed` row is removed; the record stays), but
///   only when this cycle's declarations are complete (the annotation read
///   succeeded, or annotations are off).
#[allow(clippy::too_many_arguments)]
pub(crate) fn plan_deletions(
  desired: &[DesiredRecord],
  provider: &BTreeMap<RecordKey, Observation<Vec<ProviderRecord>>>,
  managed: &mut Cow<'_, BTreeMap<RecordKey, ManagedRecord>>,
  pending_deletions: &mut Cow<'_, BTreeMap<RecordKey, PendingDeletion>>,
  records: &mut [RecordReport],
  cycle: Deletions<'_>,
  restart_cancelled: &mut Cow<'_, BTreeSet<RecordKey>>,
  write_errors: &mut Cow<'_, [UserError]>,
  warnings: &mut Vec<String>,
) {
  let desired_keys: BTreeSet<&RecordKey> = desired.iter().map(|record| &record.key).collect();

  // 1. Report any unfinished deletions cancelled at startup once a fresh
  //    provider read confirms whether those records still exist.
  reconcile_restart_cancelled(
    &desired_keys,
    provider,
    managed,
    cycle.fresh,
    restart_cancelled,
    warnings,
  );

  // 2. Authorize deletions for managed annotations that disappeared during
  //    this run with `NoDelete=false`, unless a RouterOS read gap occurred.
  // A RouterOS read failed since the last successful annotation read, or in
  // this cycle (for example the addresses): nothing is authorized or sent.
  let gap = cycle.router_gap || cycle.router_failed;
  let would_delete = authorize_removed_annotations(
    &desired_keys,
    managed,
    pending_deletions,
    &cycle,
    gap,
    warnings,
  );

  // 3. Cancel pending deletions after a RouterOS read gap or if a declaration
  //    reappeared, then populate `Change::Delete` for deletions ready to send.
  cancel_pending_deletions(
    &desired_keys,
    pending_deletions,
    cycle.current_annotations.is_some(),
    gap,
    write_errors,
    warnings,
  );
  schedule_deletions(
    managed,
    pending_deletions,
    &would_delete,
    records,
    gap,
    cycle.refresh_provider,
  );

  // 4. Release ownership of records that are no longer desired or pending
  //    deletion once this cycle has a complete declaration set.
  let complete = cycle.current_annotations.is_some() || !cycle.annotations_enabled;
  if complete && cycle.applying {
    release_unmanaged(&desired_keys, pending_deletions, &would_delete, managed);
  }
}

/// Resolves pending deletions cancelled across a restart once a fresh provider
/// read shows whether each record still exists.
fn reconcile_restart_cancelled(
  desired_keys: &BTreeSet<&RecordKey>,
  provider: &BTreeMap<RecordKey, Observation<Vec<ProviderRecord>>>,
  managed: &mut Cow<'_, BTreeMap<RecordKey, ManagedRecord>>,
  fresh: &BTreeSet<&RecordKey>,
  restart_cancelled: &mut Cow<'_, BTreeSet<RecordKey>>,
  warnings: &mut Vec<String>,
) {
  if restart_cancelled.is_empty() || fresh.is_empty() {
    return;
  }
  let resolved: Vec<RecordKey> = restart_cancelled
    .iter()
    .filter(|key| fresh.contains(key))
    .cloned()
    .collect();
  if resolved.is_empty() {
    return;
  }
  let cancelled = restart_cancelled.to_mut();
  for key in resolved {
    cancelled.remove(&key);
    let exists = provider
      .get(&key)
      .and_then(|observation| observation.value.as_ref())
      .is_some_and(|found| !found.is_empty());
    if !exists {
      if !desired_keys.contains(&key) && managed.contains_key(&key) {
        managed.to_mut().remove(&key);
      }
      continue;
    }
    if desired_keys.contains(&key) {
      warnings.push(format!(
        "Previous deletion of {} did not complete before shutdown. The record still exists. Automatic deletion has been cancelled to avoid service disruption; a current declaration requests this record, so it stays managed.",
        key.name
      ));
    } else {
      if managed.contains_key(&key) {
        managed.to_mut().remove(&key);
      }
      warnings.push(format!(
        "Previous deletion of {} did not complete before shutdown. The record still exists. Automatic deletion has been cancelled to avoid service disruption; no current declaration requests this record, so it will be left unmanaged.",
        key.name
      ));
    }
  }
}

/// Authorizes deletions for annotations removed between two successful reads in
/// the same run when `NoDelete=false`, returning keys that would be deleted in
/// read-only mode.
fn authorize_removed_annotations(
  desired_keys: &BTreeSet<&RecordKey>,
  managed: &BTreeMap<RecordKey, ManagedRecord>,
  pending_deletions: &mut Cow<'_, BTreeMap<RecordKey, PendingDeletion>>,
  cycle: &Deletions<'_>,
  gap: bool,
  warnings: &mut Vec<String>,
) -> BTreeSet<RecordKey> {
  let mut would_delete = BTreeSet::new();
  let (Some(current), Some(previous_annotations)) =
    (cycle.current_annotations, cycle.previous_annotations)
  else {
    return would_delete;
  };
  let previous = annotation_keys(
    Some(previous_annotations),
    cycle.previous_invalid_annotations,
  );
  // Build the previous `no_delete` lookup map lazily only if an annotation was
  // actually removed, keeping steady-state polls allocation-free.
  let mut previous_no_delete: Option<BTreeMap<&RecordKey, bool>> = None;
  for key in previous.difference(current) {
    if desired_keys.contains(key) {
      continue;
    }
    let Some(existing) = managed.get(*key) else {
      continue;
    };
    let no_delete_map = previous_no_delete.get_or_insert_with(|| {
      cycle
        .previous_desired
        .iter()
        .map(|record| (&record.key, record.no_delete))
        .collect()
    });
    if no_delete_map.get(key).is_none_or(|no_delete| *no_delete) {
      continue;
    }
    if gap {
      warnings.push(format!(
        "The annotation for {} disappeared while RouterOS could not be observed. Its DNS record will not be deleted to avoid service disruption.",
        key.name
      ));
    } else if cycle.applying {
      let provider_id = existing.provider_id().to_string();
      let now = state::unix_millis(std::time::SystemTime::now());
      pending_deletions
        .to_mut()
        .insert((*key).clone(), PendingDeletion::new(provider_id, now));
    } else {
      would_delete.insert((*key).clone());
    }
  }
  would_delete
}

/// Cancels pending deletions when a RouterOS read gap ends with a fresh
/// annotation baseline, or when a declaration requests the key again.
fn cancel_pending_deletions(
  desired_keys: &BTreeSet<&RecordKey>,
  pending_deletions: &mut Cow<'_, BTreeMap<RecordKey, PendingDeletion>>,
  has_current_annotations: bool,
  gap: bool,
  write_errors: &mut Cow<'_, [UserError]>,
  warnings: &mut Vec<String>,
) {
  if gap && has_current_annotations && !pending_deletions.is_empty() {
    let cancelled: BTreeSet<RecordKey> = std::mem::take(pending_deletions.to_mut())
      .into_keys()
      .collect();
    for key in &cancelled {
      warnings.push(format!(
        "The pending deletion of {} is cancelled: RouterOS could not be observed since it was authorized. Its DNS record will not be deleted to avoid service disruption.",
        key.name
      ));
    }
    // Drop any retained delete user-errors for deletions just cancelled.
    if write_errors.iter().any(|error| {
      error
        .key
        .as_ref()
        .is_some_and(|key| cancelled.contains(key))
    }) {
      write_errors.to_mut().retain(|error| {
        error
          .key
          .as_ref()
          .is_none_or(|key| !cancelled.contains(key))
      });
    }
  }
  if pending_deletions
    .keys()
    .any(|key| desired_keys.contains(key))
  {
    pending_deletions
      .to_mut()
      .retain(|key, _| !desired_keys.contains(key));
  }
}

/// Marks pending or previewed deletions on the corresponding [`RecordReport`]s
/// and attaches [`Change::Delete`] when ready to send.
fn schedule_deletions(
  managed: &BTreeMap<RecordKey, ManagedRecord>,
  pending_deletions: &BTreeMap<RecordKey, PendingDeletion>,
  would_delete: &BTreeSet<RecordKey>,
  records: &mut [RecordReport],
  gap: bool,
  refresh_provider: bool,
) {
  if pending_deletions.is_empty() && would_delete.is_empty() {
    return;
  }
  for record in records.iter_mut() {
    let pending = pending_deletions.get(&record.key);
    if pending.is_none() && !would_delete.contains(&record.key) {
      continue;
    }
    let provider_id = pending
      .map(|entry| entry.provider_id())
      .or_else(|| managed.get(&record.key).map(ManagedRecord::provider_id));
    let Some(provider_id) = provider_id else {
      continue;
    };
    // Run the initial deletion immediately; gate retries after a failure on
    // `refresh_provider` so retries follow `provider_reads_every`.
    let failed_attempts = pending.map_or(0, PendingDeletion::failed_attempts);
    let retry_waiting = failed_attempts > 0 && !refresh_provider;
    let sendable = !gap && !retry_waiting;
    record.action = RecordAction::Delete;
    record.reason = Some(if gap {
      "Deletion waits: RouterOS could not be read in this cycle".into()
    } else if retry_waiting {
      "Deletion waits for the next provider refresh after a failed attempt".into()
    } else {
      "The annotation was removed in this run, its last NoDelete was false, and nothing else requires the record".into()
    });
    if sendable {
      record.change = Some(Change::Delete(RecordId::new(provider_id.to_string())));
    }
  }
}

/// Drops ownership for managed keys that are neither desired nor pending
/// deletion, cloning the map only if at least one key leaves management.
fn release_unmanaged(
  desired_keys: &BTreeSet<&RecordKey>,
  pending_deletions: &BTreeMap<RecordKey, PendingDeletion>,
  would_delete: &BTreeSet<RecordKey>,
  managed: &mut Cow<'_, BTreeMap<RecordKey, ManagedRecord>>,
) {
  let has_released = managed.keys().any(|key| {
    !desired_keys.contains(key)
      && !pending_deletions.contains_key(key)
      && !would_delete.contains(key)
  });
  if has_released {
    managed.to_mut().retain(|key, _| {
      desired_keys.contains(key)
        || pending_deletions.contains_key(key)
        || would_delete.contains(key)
    });
  }
}
