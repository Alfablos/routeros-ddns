//! Portable, versioned JSON export and import built on [`Store`].
//!
//! Because every backend implements the same [`Store`] contract, one
//! backend-agnostic JSON representation covers backups, inspection of in-memory
//! state, and migration between any pair of backends without pairwise
//! converters.

use super::{Error, Result, SCHEMA_VERSION, Store};
use crate::ddns::state::{CurrentState, HistoryEntry, ProviderMetadata};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Default file path written by [`export_store_to_file`] and
/// [`StoreExport::write_to_file`] when no explicit path is supplied.
pub const DEFAULT_EXPORT_PATH: &str = "rosddns-export.json";

/// Counter appended to temporary filenames so concurrent exports in the same
/// directory never collide.
static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Portable, versioned snapshot of an entire [`Store`].
///
/// Captures the schema version, optional stored DNS provider metadata, current
/// reconciliation snapshot, and write history in a human-readable JSON layout.
/// Unknown fields are rejected on deserialization so corrupted or mistyped
/// files cannot be silently accepted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreExport {
  /// Storage schema version that produced this export ([`SCHEMA_VERSION`]).
  pub schema_version: u32,
  /// Stored DNS provider name, or `None` if no provider was recorded yet.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub provider: Option<ProviderMetadata>,
  /// Complete reconciliation snapshot (`declarations`, `desired`, observations,
  /// `unmanaged`, `managed`, and `pending_deletions`).
  pub state: CurrentState,
  /// Write history entries ordered oldest first by `(at, key.name, action)`.
  pub history: Vec<HistoryEntry>,
}

impl StoreExport {
  /// Build a portable export for the current schema version from in-memory
  /// components.
  #[must_use]
  pub fn new(
    provider: Option<ProviderMetadata>,
    state: CurrentState,
    history: Vec<HistoryEntry>,
  ) -> Self {
    Self {
      schema_version: SCHEMA_VERSION,
      provider,
      state,
      history,
    }
  }

  /// Export the full contents of `store` into a [`StoreExport`].
  pub async fn from_store<S: Store>(store: &S) -> Result<Self> {
    let provider = store.provider().await?;
    let state = store.load().await?;
    let history = store.history().await?;
    Ok(Self::new(provider, state, history))
  }

  /// Serialize this export as pretty-printed JSON with a trailing newline.
  pub fn to_json_pretty(&self) -> Result<String> {
    let mut json = serde_json::to_string_pretty(self)?;
    json.push('\n');
    Ok(json)
  }

  /// Parse and validate a portable JSON export.
  ///
  /// Rejects malformed JSON ([`Error::Serialization`]), schema versions newer
  /// than [`SCHEMA_VERSION`] ([`Error::NewerSchema`]), and older/unsupported
  /// schema versions ([`Error::IncompatibleSchema`]).
  pub fn from_json(json: &str) -> Result<Self> {
    let export: Self = serde_json::from_str(json)?;
    export.validate_version()?;
    Ok(export)
  }

  /// Write this export atomically as pretty-printed JSON to `path`, or to
  /// [`DEFAULT_EXPORT_PATH`] when `path` is `None`.
  ///
  /// The data is written to a sibling temporary file, synced to disk, and
  /// renamed into place so a crash or I/O error never leaves a half-written
  /// file at the destination.
  pub fn write_to_file(&self, path: Option<&Path>) -> Result<PathBuf> {
    let target = path
      .unwrap_or_else(|| Path::new(DEFAULT_EXPORT_PATH))
      .to_path_buf();
    let json = self.to_json_pretty()?;
    write_atomic(&target, json.as_bytes()).map_err(Error::backend)?;
    Ok(target)
  }

  /// Read, parse, and validate a portable JSON export from `path`.
  pub fn read_from_file(path: &Path) -> Result<Self> {
    let json = fs::read_to_string(path).map_err(Error::backend)?;
    Self::from_json(&json)
  }

  /// Check that `self.schema_version` matches [`SCHEMA_VERSION`].
  pub(crate) fn validate_version(&self) -> Result<()> {
    if self.schema_version > SCHEMA_VERSION {
      return Err(Error::NewerSchema {
        database: self.schema_version,
        application: SCHEMA_VERSION,
      });
    }
    if self.schema_version != SCHEMA_VERSION {
      return Err(Error::IncompatibleSchema(format!(
        "unsupported export schema version {}; expected {SCHEMA_VERSION}",
        self.schema_version
      )));
    }
    Ok(())
  }
}

/// Export the full contents of any [`Store`] as a portable [`StoreExport`].
pub async fn export_store<S: Store>(store: &S) -> Result<StoreExport> {
  StoreExport::from_store(store).await
}

/// Export any [`Store`] as pretty-printed JSON and write it atomically to
/// `path` (or [`DEFAULT_EXPORT_PATH`] when `path` is `None`).
pub async fn export_store_to_file<S: Store>(store: &S, path: Option<&Path>) -> Result<PathBuf> {
  let export = export_store(store).await?;
  export.write_to_file(path)
}

/// Import a validated [`StoreExport`] into an empty destination [`Store`].
///
/// Validates the schema version, destination emptiness, and provider
/// compatibility before mutating `store`, so incompatible or malformed imports
/// leave the destination untouched:
///
/// - Newer schema versions return [`Error::NewerSchema`].
/// - Older or unknown schema versions return [`Error::IncompatibleSchema`].
/// - A destination with a different recorded provider returns
///   [`Error::ProviderMismatch`].
/// - A destination that already holds snapshot data or history returns
///   [`Error::IncompatibleSchema`] instead of silently overwriting or
///   duplicating history entries.
/// - A snapshot violating uniqueness constraints (for example duplicate
///   `managed` provider IDs) fails during `store.save` before provider
///   metadata or history are written.
pub async fn import_store<S: Store>(store: &S, export: &StoreExport) -> Result<()> {
  // 1. Reject unsupported schema versions before touching the store.
  export.validate_version()?;

  // 2. Check existing destination contents before any write so a refused import
  //    never mutates state, provider metadata, or history.
  let existing_provider = store.provider().await?;
  if let (Some(existing), Some(incoming)) = (&existing_provider, &export.provider)
    && existing.provider() != incoming.provider()
  {
    return Err(Error::ProviderMismatch);
  }
  let existing_state = store.load().await?;
  let existing_history = store.history().await?;
  if existing_state != CurrentState::default() || !existing_history.is_empty() {
    return Err(Error::IncompatibleSchema(
      "destination store is not empty; import into a fresh store".into(),
    ));
  }
  if existing_provider.is_some() && export.provider.is_none() {
    return Err(Error::IncompatibleSchema(
      "destination store already records a provider while the export has none".into(),
    ));
  }

  // 3. Save the snapshot first so any uniqueness constraint violation rolls
  //    back cleanly before provider metadata or history are written.
  store.save(&export.state).await?;
  if let Some(provider) = &export.provider {
    store.check_provider(provider).await?;
  }
  if !export.history.is_empty() {
    store.append_history(&export.history).await?;
  }
  Ok(())
}

/// Read a portable JSON export from `path` and import it into an empty
/// destination [`Store`].
pub async fn import_store_from_file<S: Store>(store: &S, path: &Path) -> Result<()> {
  let export = StoreExport::read_from_file(path)?;
  import_store(store, &export).await
}

/// Write `bytes` to a unique sibling temporary file, sync it, and rename it
/// atomically onto `target`. Removes the temporary file if any step fails.
fn write_atomic(target: &Path, bytes: &[u8]) -> std::io::Result<()> {
  let parent = target
    .parent()
    .filter(|dir| !dir.as_os_str().is_empty())
    .unwrap_or_else(|| Path::new("."));
  let file_name = target
    .file_name()
    .and_then(|name| name.to_str())
    .unwrap_or("rosddns-export.json");
  let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
  let pid = std::process::id();
  let tmp_path = parent.join(format!(".{file_name}.{pid}.{seq}.tmp"));

  let write_result = (|| -> std::io::Result<()> {
    let mut file = OpenOptions::new()
      .write(true)
      .create_new(true)
      .open(&tmp_path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
  })();

  if let Err(err) = write_result {
    let _ = fs::remove_file(&tmp_path);
    return Err(err);
  }
  if let Err(err) = fs::rename(&tmp_path, target) {
    let _ = fs::remove_file(&tmp_path);
    return Err(err);
  }
  Ok(())
}
