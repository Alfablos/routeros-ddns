//! Pure-Rust in-memory implementation of [`Store`].
//!
//! [`MemoryStore`] keeps the current reconciliation snapshot, stored provider
//! metadata, and write history in an `Arc<RwLock<_>>` without starting any
//! external database engine. State does not survive process restart; cloning a
//! [`MemoryStore`] shares the same underlying state so callers (such as tests
//! or a future read-only API) can observe one store from multiple handles.

use super::{Error, Result, Store, StoreExport};
use crate::ddns::state::{CurrentState, HistoryAction, HistoryEntry, ProviderMetadata};
use std::collections::HashSet;
use std::fmt::{Display, Formatter};
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

/// Validation failure raised when a snapshot violates a [`Store`] uniqueness
/// invariant (for example two managed keys claiming the same provider record).
#[derive(Debug)]
struct ConstraintViolation(String);

impl Display for ConstraintViolation {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    f.write_str(&self.0)
  }
}

impl std::error::Error for ConstraintViolation {}

/// Mutable state owned by a [`MemoryStore`], guarded by a single lock so
/// snapshot replacement and provider checks are atomic.
#[derive(Default)]
struct Inner {
  state: CurrentState,
  provider: Option<ProviderMetadata>,
  history: Vec<HistoryEntry>,
}

/// Pure-Rust in-memory implementation of [`Store`].
///
/// Each [`Self::new`] call creates an isolated, empty store whose state is lost
/// when the last clone is dropped. Clones share the same underlying state,
/// matching `SurrealStore` handle semantics.
#[derive(Clone, Default)]
pub struct MemoryStore {
  inner: Arc<RwLock<Inner>>,
}

impl MemoryStore {
  /// Create a fresh, empty in-memory store.
  #[must_use]
  pub fn new() -> Self {
    Self::default()
  }

  fn read_lock(&self) -> RwLockReadGuard<'_, Inner> {
    self.inner.read().unwrap_or_else(PoisonError::into_inner)
  }

  fn write_lock(&self) -> RwLockWriteGuard<'_, Inner> {
    self.inner.write().unwrap_or_else(PoisonError::into_inner)
  }

  /// Capture a consistent portable [`StoreExport`] under a single read lock so
  /// `provider`, `state`, and `history` reflect the same instant.
  #[must_use]
  pub fn export_snapshot(&self) -> StoreExport {
    let guard = self.read_lock();
    let mut history = guard.history.clone();
    sort_history(&mut history);
    StoreExport::new(guard.provider.clone(), guard.state.clone(), history)
  }

  /// Serialize this store as pretty-printed portable JSON.
  pub fn export_json(&self) -> Result<String> {
    self.export_snapshot().to_json_pretty()
  }

  /// Export this store as pretty-printed portable JSON and write it atomically
  /// to `path`, or to [`super::DEFAULT_EXPORT_PATH`] when `path` is `None`.
  pub fn export(&self, path: Option<&Path>) -> Result<PathBuf> {
    self.export_snapshot().write_to_file(path)
  }
}

/// Check the same uniqueness invariants enforced by the SQL schema before
/// replacing the stored snapshot, so a rejected save leaves prior state intact.
fn validate_snapshot(state: &CurrentState) -> Result<()> {
  let mut declaration_keys = HashSet::with_capacity(state.declarations().len());
  for declaration in state.declarations() {
    if !declaration_keys.insert((declaration.key(), declaration.source())) {
      return Err(Error::backend(ConstraintViolation(format!(
        "duplicate declaration for {} IPv{} from {}",
        declaration.key().name(),
        declaration.key().ip_version(),
        declaration.source(),
      ))));
    }
  }

  let mut desired_keys = HashSet::with_capacity(state.desired().len());
  for desired in state.desired() {
    if !desired_keys.insert(desired.key()) {
      return Err(Error::backend(ConstraintViolation(format!(
        "duplicate desired record for {} IPv{}",
        desired.key().name(),
        desired.key().ip_version(),
      ))));
    }
  }

  let mut unmanaged_keys = HashSet::with_capacity(state.unmanaged().len());
  for key in state.unmanaged() {
    if !unmanaged_keys.insert(key) {
      return Err(Error::backend(ConstraintViolation(format!(
        "duplicate unmanaged record for {} IPv{}",
        key.name(),
        key.ip_version(),
      ))));
    }
  }

  // A provider record identifier can be owned by at most one managed key.
  let mut provider_ids = HashSet::with_capacity(state.managed().len());
  for (key, managed) in state.managed() {
    if !provider_ids.insert(managed.provider_id()) {
      return Err(Error::backend(ConstraintViolation(format!(
        "provider record {} is owned more than once (conflict at {} IPv{})",
        managed.provider_id(),
        key.name(),
        key.ip_version(),
      ))));
    }
  }

  Ok(())
}

/// Lowercase string spelling matching serialized [`HistoryAction`] order so
/// [`MemoryStore::history`] sorts identically to SQL `ORDER BY at, key.name, action`.
fn action_sort_key(action: HistoryAction) -> &'static str {
  match action {
    HistoryAction::Adopt => "adopt",
    HistoryAction::Create => "create",
    HistoryAction::Delete => "delete",
    HistoryAction::Update => "update",
  }
}

/// Sort history entries identically to SQL `ORDER BY at, key.name, action`.
fn sort_history(entries: &mut [HistoryEntry]) {
  entries.sort_by(|left, right| {
    (left.at(), left.key().name(), action_sort_key(left.action())).cmp(&(
      right.at(),
      right.key().name(),
      action_sort_key(right.action()),
    ))
  });
}

impl Store for MemoryStore {
  async fn load(&self) -> Result<CurrentState> {
    Ok(self.read_lock().state.clone())
  }

  async fn save(&self, state: &CurrentState) -> Result<()> {
    // Validate before acquiring the write lock so an invalid snapshot cannot
    // partially replace or disturb the accepted state.
    validate_snapshot(state)?;
    let snapshot = state.clone();
    self.write_lock().state = snapshot;
    Ok(())
  }

  async fn provider(&self) -> Result<Option<ProviderMetadata>> {
    Ok(self.read_lock().provider.clone())
  }

  async fn check_provider(&self, provider: &ProviderMetadata) -> Result<()> {
    let mut guard = self.write_lock();
    if guard
      .provider
      .as_ref()
      .is_some_and(|previous| previous.provider() != provider.provider())
    {
      return Err(Error::ProviderMismatch);
    }
    guard.provider = Some(provider.clone());
    Ok(())
  }

  async fn append_history(&self, entries: &[HistoryEntry]) -> Result<()> {
    if entries.is_empty() {
      return Ok(());
    }
    self.write_lock().history.extend_from_slice(entries);
    Ok(())
  }

  async fn history(&self) -> Result<Vec<HistoryEntry>> {
    let mut entries = self.read_lock().history.clone();
    sort_history(&mut entries);
    Ok(entries)
  }

  async fn prune_history(&self, before: u64) -> Result<()> {
    self
      .write_lock()
      .history
      .retain(|entry| entry.at() >= before);
    Ok(())
  }

  async fn check_writes(&self) -> Result<()> {
    Ok(())
  }
}
