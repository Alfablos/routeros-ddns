//! SurrealDB implementation of [`Store`].

use super::migration;
use super::rows::{
  KeyedRow, UnmanagedRecord, bindable, into_keyed_map, keyed_rows, positioned, take, unmanaged_rows,
};
use super::{Error, MigrationPolicy, Result, SchemaMigration, Store};
use crate::ddns::state::{
  CurrentState, HistoryEntry, ManagedRecord, Observation, PendingDeletion, ProviderMetadata,
  ProviderRecord,
};
use std::sync::Arc;
use surrealdb::Surreal;
use surrealdb::engine::any::Any;

impl From<surrealdb::Error> for Error {
  fn from(error: surrealdb::Error) -> Self {
    Self::backend(error)
  }
}

/// SurrealDB implementation of [`Store`] using one selected namespace and database.
///
/// Clones share the connection and its selected state; they do not create new
/// databases. Callers must not change that connection's selection while in use.
#[derive(Clone)]
pub struct SurrealStore {
  pub(super) db: Arc<Surreal<Any>>,
  migration: Option<SchemaMigration>,
}

impl SurrealStore {
  /// Create a fresh embedded database and initialize it through the same schema
  /// gate as external databases. Each call is isolated; keep the connection
  /// alive to simulate a restart rather than calling this again.
  pub async fn memory() -> Result<Self> {
    Self::memory_in(migration::VERSIONS).await
  }

  async fn memory_in(versions: &[migration::Version]) -> Result<Self> {
    let db = Arc::new(migration::memory().await?);
    Self::open_in(db, MigrationPolicy::Refuse, versions).await
  }

  /// Open a selected connection and refuse a database at an older schema version.
  ///
  /// The same as [`Self::open_with`] with [`MigrationPolicy::Refuse`].
  pub async fn open(db: Arc<Surreal<Any>>) -> Result<Self> {
    Self::open_with(db, MigrationPolicy::Refuse).await
  }

  /// Open a selected connection without modifying any existing unrecognized schema or data.
  /// Keeping this connection alive permits reopening an embedded database in tests.
  ///
  /// The caller must already have authenticated and selected a namespace and database.
  /// Initialization is allowed only when no tables or other unrecognized
  /// definitions exist; existing user and access definitions are allowed because
  /// external database authentication may require them.
  ///
  /// Reuse requires the exact table set, a known `ddns_schema:current` version,
  /// and matching table, field, index, and event definitions for that version. A
  /// database at an older version is migrated only when `policy` names
  /// [`super::SCHEMA_VERSION`]; [`Self::migration`] then reports it. The checks
  /// are read-only, and a refusal writes nothing.
  ///
  /// Definitions are compared with the ones the version's schema produces in a
  /// fresh embedded database. This conservative check can reject a server or SDK
  /// formatting difference or deliberate customization; it does not attempt to
  /// prove schema equivalence. Callers receive [`Error::IncompatibleSchema`]
  /// rather than an automatic repair.
  pub async fn open_with(db: Arc<Surreal<Any>>, policy: MigrationPolicy) -> Result<Self> {
    Self::open_in(db, policy, migration::VERSIONS).await
  }

  pub(super) async fn open_in(
    db: Arc<Surreal<Any>>,
    policy: MigrationPolicy,
    versions: &[migration::Version],
  ) -> Result<Self> {
    let application = migration::latest(versions);
    let migration = match migration::inspect(&db, versions).await? {
      migration::Stored::Empty => {
        migration::initialize(&db, application).await?;
        None
      }
      migration::Stored::At(number) if number == application.number => None,
      migration::Stored::At(number) => match policy {
        MigrationPolicy::MigrateTo(target) if target == application.number => {
          Some(migration::migrate(&db, versions, number).await?)
        }
        _ => {
          return Err(Error::MigrationRequired {
            database: number,
            application: application.number,
            consent: policy.consent(),
          });
        }
      },
    };
    Ok(Self { db, migration })
  }

  /// Copy a selected source into a fresh in-memory store without writing to it.
  ///
  /// Empty sources stay empty, including their schema, namespace, and database
  /// definitions. Existing sources pass the same read-only schema gate as
  /// [`Self::open`]; incompatible schema and read failures are returned
  /// without repair. Definitions and rows are copied, so
  /// [`Store::check_provider`] refuses a different provider on the result, but
  /// saves and metadata updates affect only its isolated database.
  ///
  /// A source at an older schema version is migrated in the copy without
  /// consent, so that the operator can see the effect of a migration before
  /// applying it; [`Self::migration`] reports it. A newer source is refused.
  ///
  /// The source must already be authenticated and selected. Its connection is
  /// not retained by the returned store. Copying assumes the same single-writer
  /// model as normal startup; it is not a backup of a concurrently changing DB.
  pub async fn preview(db: Arc<Surreal<Any>>) -> Result<Self> {
    Self::preview_in(db, migration::VERSIONS).await
  }

  pub(super) async fn preview_in(
    db: Arc<Surreal<Any>>,
    versions: &[migration::Version],
  ) -> Result<Self> {
    let number = match migration::inspect(&db, versions).await? {
      migration::Stored::Empty => return Self::memory_in(versions).await,
      migration::Stored::At(number) => number,
    };
    let version = migration::version(versions, number).expect("inspect returns a known version");
    let copy = Arc::new(migration::copy(&db, version).await?);
    let consent = MigrationPolicy::MigrateTo(migration::latest(versions).number);
    Self::open_in(copy, consent, versions).await
  }

  /// The migration that opening or previewing this store performed, if any.
  #[must_use]
  pub fn migration(&self) -> Option<SchemaMigration> {
    self.migration
  }
}

impl Store for SurrealStore {
  /// Read all seven snapshot tables together in one transaction; schema
  /// metadata, provider metadata, and write history are managed separately.
  ///
  /// Vector order comes from `position`; provider, managed, and pending
  /// deletion rows become keyed maps. A missing singleton router row is
  /// expected before the first save and yields `Observation::default()`
  /// (unknown), not an empty successful observation. Query failures and invalid
  /// stored shapes propagate instead of looking empty.
  async fn load(&self) -> Result<CurrentState> {
    let mut response = self
      .db
      .query(
        r#"
      BEGIN TRANSACTION;
      SELECT * OMIT id FROM declarations ORDER BY position;
      SELECT * OMIT id FROM desired ORDER BY position;
      SELECT * OMIT id FROM ONLY router_observation:current;
      SELECT * OMIT id FROM provider_observations;
      SELECT * OMIT id FROM unmanaged ORDER BY position;
      SELECT * OMIT id FROM managed;
      SELECT * OMIT id FROM pending_deletion;
      COMMIT TRANSACTION;
    "#,
      )
      .await?
      .check()?;
    // SurrealDB counts `BEGIN TRANSACTION` as statement 0, so the seven SELECT
    // results are statements 1 to 7: declarations (1), desired (2),
    // router_observation (3), provider_observations (4), unmanaged (5),
    // managed (6), and pending_deletion (7). `KeyedRow<Observation<_>>`
    // preserves both a last successful value and a later read error.
    let provider: Vec<KeyedRow<Observation<Vec<ProviderRecord>>>> = take(&mut response, 4)?;
    let unmanaged: Vec<UnmanagedRecord> = take(&mut response, 5)?;
    let managed: Vec<KeyedRow<ManagedRecord>> = take(&mut response, 6)?;
    let pending: Vec<KeyedRow<PendingDeletion>> = take(&mut response, 7)?;
    Ok(CurrentState {
      declarations: take(&mut response, 1)?,
      desired: take(&mut response, 2)?,
      router: take::<Option<_>>(&mut response, 3)?.unwrap_or_default(),
      provider: into_keyed_map(provider),
      unmanaged: unmanaged.into_iter().map(|row| row.key).collect(),
      managed: into_keyed_map(managed),
      pending_deletions: into_keyed_map(pending),
    })
  }

  /// Replace an accepted current snapshot in a single transaction.
  ///
  /// Full replacement intentionally removes rows absent from the new state.
  /// The controller, not this method, decides which stale observations and
  /// unmanaged keys remain useful. `credentials`, `ddns_schema`, and `history`
  /// are untouched. Bound values keep names and settings out of SQL text;
  /// deterministic record IDs and unique indexes use the same logical keys.
  /// Statement errors are checked as well as transport errors so a rejected
  /// replacement is not reported saved.
  async fn save(&self, state: &CurrentState) -> Result<()> {
    self
      .db
      .query(
        r#"
      BEGIN TRANSACTION;
      DELETE declarations;
      DELETE desired;
      DELETE router_observation;
      DELETE provider_observations;
      DELETE unmanaged;
      DELETE managed;
      DELETE pending_deletion;
      FOR $row IN $declarations {
        CREATE type::record('declarations', { key: $row.key, source: $row.source }) CONTENT $row;
      };
      FOR $row IN $desired {
        CREATE type::record('desired', $row.key) CONTENT $row;
      };
      CREATE router_observation:current CONTENT $router;
      FOR $row IN $provider {
        CREATE type::record('provider_observations', $row.key) CONTENT $row;
      };
      FOR $row IN $unmanaged {
        CREATE type::record('unmanaged', $row.key) CONTENT $row;
      };
      FOR $row IN $managed {
        CREATE type::record('managed', $row.key) CONTENT $row;
      };
      FOR $row IN $pending {
        CREATE type::record('pending_deletion', $row.key) CONTENT $row;
      };
      COMMIT TRANSACTION;
    "#,
      )
      .bind(("declarations", bindable(&positioned(state.declarations()))?))
      .bind(("desired", bindable(&positioned(state.desired()))?))
      .bind(("router", bindable(&state.router())?))
      .bind(("provider", bindable(&keyed_rows(state.provider()))?))
      .bind(("unmanaged", bindable(&unmanaged_rows(state))?))
      .bind(("managed", bindable(&keyed_rows(state.managed()))?))
      .bind(("pending", bindable(&keyed_rows(state.pending_deletions()))?))
      .await?
      .check()?;
    Ok(())
  }

  /// Read the stored provider name from `credentials:current`, if recorded.
  async fn provider(&self) -> Result<Option<ProviderMetadata>> {
    let mut response = self
      .db
      .query("SELECT * OMIT id FROM ONLY credentials:current;")
      .await?
      .check()?;
    take(&mut response, 0)
  }

  /// Refuse a different stored provider without erasing application state.
  ///
  /// First use records the provider name. Later calls compare only that name;
  /// a mismatch fails before any write. Credential changes need no
  /// confirmation because the provider decides access on every call.
  ///
  /// Only `credentials:current` is upserted. The read, compare, and upsert
  /// sequence assumes the module's single-writer model; it is not a
  /// multi-writer claim.
  async fn check_provider(&self, provider: &ProviderMetadata) -> Result<()> {
    let previous = self.provider().await?;
    if previous.is_some_and(|previous| previous.provider != provider.provider) {
      return Err(Error::ProviderMismatch);
    }
    self
      .db
      .query("UPSERT credentials:current CONTENT { provider: $provider };")
      .bind(("provider", provider.provider.clone()))
      .await?
      .check()?;
    Ok(())
  }

  /// Insert one row per entry in one statement; entries keep their own `at`.
  async fn append_history(&self, entries: &[HistoryEntry]) -> Result<()> {
    if entries.is_empty() {
      return Ok(());
    }
    self
      .db
      .query("FOR $row IN $entries { CREATE history CONTENT $row; };")
      .bind(("entries", bindable(&entries)?))
      .await?
      .check()?;
    Ok(())
  }

  /// Read the whole history ordered by `at`, then name and action.
  async fn history(&self) -> Result<Vec<HistoryEntry>> {
    let mut response = self
      .db
      .query("SELECT * OMIT id FROM history ORDER BY at, key.name, action;")
      .await?
      .check()?;
    take(&mut response, 0)
  }

  /// Delete the rows with `at` earlier than `before`.
  async fn prune_history(&self, before: u64) -> Result<()> {
    self
      .db
      .query("DELETE history WHERE at < $before;")
      .bind(("before", before))
      .await?
      .check()?;
    Ok(())
  }

  /// Rewrite the schema marker with its own value and commit.
  async fn check_writes(&self) -> Result<()> {
    let mut response = self
      .db
      .query("UPDATE ddns_schema:current SET version = version RETURN AFTER;")
      .await?
      .check()?;
    // A user without write permission gets no error from SurrealDB: the
    // statement just changes nothing and returns no row.
    let rows: Vec<serde_json::Value> = take(&mut response, 0)?;
    if rows.len() == 1 {
      Ok(())
    } else {
      Err(Error::WriteRefused)
    }
  }
}
