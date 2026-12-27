//! Persistence for the reconciliation loop.
//!
//! # Responsibilities and boundaries
//!
//! This module defines the backend-agnostic [`Store`] contract and [`Error`]
//! type that the reconciliation controller uses to persist application state
//! from [`crate::ddns::state`]. The controller works through [`Store`] rather
//! than queries or database record IDs: it decides which declarations are
//! current, merges source settings, marks observations stale, and computes
//! reports. Storage preserves those decisions; it does not resolve priorities
//! or contact a DNS provider.
//!
//! The built-in pure-Rust [`MemoryStore`] is always available and backs
//! [`DatabaseOptions::Memory`] with zero external database engine overhead.
//! The default-enabled `surrealdb` Cargo feature adds the external SurrealDB
//! backend (`SurrealStore`). Disabling default features compiles the core
//! contract, [`MemoryStore`], [`AnyStore`], [`open`], and [`open_preview`]
//! without pulling in SurrealDB so minimal builds (or custom [`Store`]
//! implementations) have no database-engine dependency.
//!
//! There are two different kinds of authentication here. [`AuthScope`] chooses
//! how external storage signs in to **SurrealDB**. **DNS provider** credentials
//! are not checked here: the provider decides access on every call.
//! [`ProviderMetadata`] is compared only by provider name, so a retained
//! database is not reused with a different provider.
//!
//! The [database authentication guide](../../../operator-guide.html#database-authentication)
//! gives the selection table and complete commands. The
//! [storage walkthrough](../../../architecture.html#storage) explains why
//! snapshots and policy are separated. The remainder of this module documents
//! the storage contract, schema checks and serialization details those guides
//! rely on.
//!
//! # Startup and lifetime
//!
//! 1. The caller chooses the storage with a [`DatabaseOptions`] value. The library
//!    never reads CLI flags or environment variables; `rosddns` builds the value.
//! 2. [`open`] returns [`AnyStore::Memory`] (backed by [`MemoryStore`]) for
//!    [`DatabaseOptions::Memory`], or connects to an external SurrealDB server
//!    (when compiled with the `surrealdb` feature), authenticates, selects a
//!    namespace and database, and calls `SurrealStore::open_with`.
//! 3. Opening an external SurrealDB database initializes an empty database or
//!    checks the entire existing schema without repairing it. Unknown or
//!    incompatible databases are rejected. A database at an older schema
//!    version is migrated only when the caller's [`MigrationPolicy`] names the
//!    application's version; see
//!    [Schema versions and migrations](#schema-versions-and-migrations).
//! 4. Startup calls [`Store::check_provider`] before accepting provider
//!    observations, then the controller loads state and saves accepted cycles.
//!
//! Each [`MemoryStore::new`] call creates an isolated, temporary in-memory
//! store; cloning a handle shares that state (useful in tests or for read-only
//! observers). External SurrealDB state can survive application restarts, but
//! persisted declarations are not automatically authoritative: the controller
//! replaces them with current CLI and environment input and a successful
//! annotation baseline.
//!
//! # What is stored
//!
//! The selected database is dedicated to this application. Ten ordinary tables
//! replace the old relation- and event-driven model:
//!
//! | Table | Purpose and identity | Lifetime |
//! | --- | --- | --- |
//! | `ddns_schema` | `current` holds the supported schema version. | Created during initialization; never rewritten by a cycle. |
//! | `credentials` | `current` holds the provider name, not secrets. | Updated only by the provider check. |
//! | `declarations` | One explicitly supplied declaration per `(record key, source)`. Keeps lower-priority inputs available for fallback. | Replaced by each accepted snapshot. |
//! | `desired` | One effective target per record key, with supplying sources and any blocked reason. | Replaced by each accepted snapshot. |
//! | `router_observation` | `current` holds the router address and unavailability snapshot and any read error. | Replaced by each accepted snapshot, retaining a stale value when supplied by the controller. |
//! | `provider_observations` | One lookup result per record key; its value is a list of actual provider records. | Replaced by each accepted snapshot, including retained observations for unmanaged keys. |
//! | `unmanaged` | Keys previously managed but no longer requested. Enables reporting without treating them as desired. | Replaced by each accepted snapshot; not a deletion queue. |
//! | `managed` | One row per record the application owns (created or adopted), with the provider identifier that links it to the provider record; a provider identifier can be owned only once. | Replaced by each accepted snapshot. |
//! | `pending_deletion` | One row per record key whose deletion was authorized in the current run and is not done yet, with failed attempts and the last error. | Replaced by each accepted snapshot; a restart cancels the authorization. |
//! | `history` | One row per applied or attempted write. | Appended outside the snapshot ([`Store::append_history`]) and pruned by age ([`Store::prune_history`]). |
//!
//! A **record key** is a normalized DNS name plus an IP version, not a provider's
//! assigned record ID. Provider IDs stay inside observed
//! [`ProviderRecord`](crate::ddns::state::ProviderRecord) values.
//! The schema can represent IP versions, but the current reconciler supports IPv4
//! only. The snapshot tables hold current state, not a history of past cycles
//! (write history lives separately in `history`).
//! Desired values never stand in for successful observations; there is no stored
//! "synced" flag and no database trigger that applies DNS changes.
//!
//! # Observations, missing values, and errors
//!
//! [`Observation`](crate::ddns::state::Observation) deliberately stores `value`
//! and `error` separately:
//!
//! | Value | Error | Meaning |
//! | --- | --- | --- |
//! | Absent | Absent | No observation yet. |
//! | Present | Absent | Successful observation; an empty provider list means no matching records. |
//! | Absent | Present | Read failed before any successful observation. |
//! | Present | Present | Read failed; retain the previous value as stale, not as a current target. |
//!
//! A provider failure must therefore never become an empty successful lookup.
//! Each `provider_observations` row pairs the record key with the flattened
//! `Observation` (`value` and `error` columns).
//! Optional settings on declarations and desired records have a different meaning:
//! absence means "not requested", while `false` and an empty comment remain
//! explicit requests. Defaulting or discarding those distinctions here would
//! change reconciliation.
//!
//! # Consistency, tradeoffs, and maintenance
//!
//! [`Store::save`] replaces the seven snapshot tables (all but `ddns_schema`,
//! `credentials` and `history`) in one transaction rather
//! than maintaining a second incremental reconciliation algorithm in SQL.
//! This makes omissions remove old snapshot rows and makes a failed write roll
//! back the replacement, at the cost of rewriting the complete state each cycle.
//! The SQL `DELETE`s delete application state only, never provider records.
//! [`Store::load`] reads those tables in one transaction. Provider and schema
//! metadata are deliberately outside the snapshot replacement.
//!
//! Use one application writer per selected database. Sharing the connection via
//! `Arc` is a lifetime convenience, not a multi-writer protocol: a second writer
//! can replace the first writer's snapshot, and the provider comparison followed
//! by update is not an atomic cross-process claim.
//!
//! Schema reuse is fail-closed: the version marker alone is insufficient. `open`
//! checks table names and actual definitions, including fields, indexes, events
//! and permissions, so a legacy cleanup event or missing uniqueness constraint
//! cannot silently change behavior. A database that matches no known schema
//! version is never repaired or reset; it needs a separate fresh database.
//!
//! # Schema versions and migrations
//!
//! `ddns_schema:current` holds the schema version, [`SCHEMA_VERSION`] in a
//! database this application created. When an operator keeps an external
//! database across an upgrade, the database can hold an older version. The
//! library ships the steps between versions, but it runs them only when the
//! caller asks for it with [`MigrationPolicy::MigrateTo`] and the application's
//! version. A migration rewrites a database that the operator may share or back
//! up, so it must never happen as a side effect of an upgrade or a restart.
//!
//! The caller's consent names a version instead of being a `true`/`false`
//! switch. A switch would stay valid for every later upgrade: a container that
//! restarts with the same environment, or a continuous deployment that ships a
//! newer image, would migrate again without anyone deciding it. Consent for
//! version 2 authorizes exactly the migration to version 2.
//!
//! No migration exists yet: the current schema is version 1, the first one.
//!
//! | Stored version | Policy | Result |
//! | --- | --- | --- |
//! | none (empty database) | any | The current schema is created. |
//! | same as the application | any | Opens normally; consent has no effect. |
//! | older | [`MigrationPolicy::Refuse`] | [`Error::MigrationRequired`]; nothing is written. |
//! | older | `MigrateTo` another version | [`Error::MigrationRequired`]; nothing is written. |
//! | older | `MigrateTo` the application's version | Migrated in one transaction, then opened. |
//! | newer | any | [`Error::NewerSchema`]; downgrades are not supported. |
//!
//! A migration runs every step, sets the new version marker and checks the
//! resulting definitions inside one SurrealDB transaction, and commits only when
//! the definitions match the new version exactly. A failed step or a mismatch
//! cancels the transaction, definitions included, and leaves the database at
//! its old version, unchanged ([`Error::MigrationFailed`]). Downgrades are not
//! possible, so operators back up an external database first.
//! `SurrealStore::preview` migrates its in-memory copy without consent, so the
//! operator can see the result first.
//!
//! Maintenance checks live in `tests/storage.rs` (round trips, rollback,
//! compatibility, retained-state reopening and the provider check), the
//! migration unit tests in `src/db/migration/tests.rs`, and
//! `tests/reconciliation.rs` (cycles using a real isolated store). Startup tests
//! also check that credential changes keep retained state and that a refused
//! startup leaves it unchanged.
//! External server authentication needs a separate deployment check.
//! Keep field shapes and the private database serialization structs aligned with
//! the application state types.
//! Generate the adapter documentation as well as the public API with
//! `cargo doc --no-deps --document-private-items`.

use crate::ddns::state::{CurrentState, HistoryEntry, ProviderMetadata};
use crate::transport::TransportPolicy;
use secrecy::SecretString;
use std::cmp::Ordering;
use std::fmt::{Display, Formatter};

#[cfg(feature = "surrealdb")]
mod connect;
mod memory;
#[cfg(feature = "surrealdb")]
mod migration;
mod portable;
#[cfg(feature = "surrealdb")]
mod rows;
#[cfg(feature = "surrealdb")]
mod schema;
#[cfg(feature = "surrealdb")]
mod surreal;

pub use memory::MemoryStore;
pub use portable::{
  DEFAULT_EXPORT_PATH, StoreExport, export_store, export_store_to_file, import_store,
  import_store_from_file,
};
#[cfg(feature = "surrealdb")]
pub use surreal::SurrealStore;

/// Namespace used by embedded stores and by external connections when omitted.
pub const DEFAULT_NAMESPACE: &str = "ddns";
/// Database selected within the namespace when no database name is supplied.
pub const DEFAULT_DATABASE: &str = "ddns";
/// Oldest SurrealDB server release, as `(major, minor)`, that external storage accepts.
///
/// The client library accepts servers from 3.0 to any 4.x, but a 3.0 server fails
/// this application: inside one transaction it refuses to create a record whose id
/// was just deleted, which every snapshot save does. 3.3 is the oldest release
/// that the application was checked against.
pub const MINIMUM_SERVER_VERSION: (u64, u64) = (3, 3);
/// Schema version this application reads and writes, checked alongside the
/// actual definitions. Raising it requires a new migration step; see
/// [Schema versions and migrations](self#schema-versions-and-migrations).
pub const SCHEMA_VERSION: u32 = 1;

/// Storage operations return errors to the caller; they never exit the process.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Connection, serialization, compatibility, and provider-check failures.
///
/// Schema mismatches are refusals, not requests to reset the database.
/// Configuration diagnostics intentionally omit the supplied secrets.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
  /// A storage backend connection, authentication, query, or transaction failure.
  #[error("Database error: {0}")]
  Backend(#[source] Box<dyn std::error::Error + Send + Sync>),
  /// A write changed nothing: the database user has no write permission.
  /// SurrealDB reports no error in that case, so the application checks the
  /// result of a test write ([`Store::check_writes`]).
  #[error(
    "a test write changed nothing: the database user cannot write (for example a user with the VIEWER role)"
  )]
  WriteRefused,
  /// Application state could not be converted to or from stored rows.
  #[error("State serialization error: {0}")]
  Serialization(#[from] serde_json::Error),
  /// The database matches no known schema version exactly; nothing was written.
  #[error(
    "Incompatible database: {0}; use a fresh, separate database (no repair or reset is performed)"
  )]
  IncompatibleSchema(String),
  /// The database uses an older schema version and the caller did not consent
  /// to migrating it to the application's version. Nothing was written.
  #[error(
    "the database uses schema version {database} and this application uses version {application}{}; the database was not modified",
    consent_note(*consent, *application)
  )]
  MigrationRequired {
    /// Version stored in the database.
    database: u32,
    /// Version this application reads and writes.
    application: u32,
    /// Version named by the caller's consent, if any.
    consent: Option<u32>,
  },
  /// The database uses a newer schema version than the application.
  /// Downgrades are not supported, with or without consent.
  #[error(
    "the database uses schema version {database}, newer than version {application} of this application; downgrades are not supported, use a release that supports version {database}"
  )]
  NewerSchema {
    /// Version stored in the database.
    database: u32,
    /// Version this application reads and writes.
    application: u32,
  },
  /// A migration step failed, or its result did not match the new version's
  /// definitions; the transaction was cancelled and the database is unchanged
  /// at version `from`.
  #[error(
    "migrating the database from schema version {from} to {to} failed and was cancelled; the database is unchanged at version {from}: {source}"
  )]
  MigrationFailed {
    /// Version before the attempt, still stored.
    from: u32,
    /// Version the migration aimed at.
    to: u32,
    /// The failure that cancelled the transaction.
    #[source]
    source: Box<Error>,
  },
  /// The database belongs to another DNS provider; nothing was written.
  #[error("The stored DNS provider differs from the configured provider; use a separate database")]
  ProviderMismatch,
  /// The external server runs a SurrealDB release older than
  /// [`MINIMUM_SERVER_VERSION`].
  #[error(
    "the database server runs SurrealDB {0}; this application needs SurrealDB {major}.{minor} or later",
    major = MINIMUM_SERVER_VERSION.0,
    minor = MINIMUM_SERVER_VERSION.1
  )]
  UnsupportedServer(String),
  /// The endpoint, the transport policy or the CA file cannot be used; found
  /// before any connection attempt.
  #[error("Database transport: {0}")]
  Transport(#[from] crate::transport::TransportError),
  /// The requested storage backend is not enabled in this build (for example an
  /// external SurrealDB connection when built without the `surrealdb` feature).
  #[error("Unsupported database backend: {0}")]
  UnsupportedBackend(String),
}

impl Error {
  /// Wrap a backend-specific storage failure in [`Self::Backend`].
  pub fn backend(error: impl std::error::Error + Send + Sync + 'static) -> Self {
    Self::Backend(Box::new(error))
  }
}

fn consent_note(consent: Option<u32>, application: u32) -> String {
  match consent {
    Some(consent) if consent != application => {
      format!("; the migration consent names version {consent}, not {application}")
    }
    _ => String::new(),
  }
}

/// Whether opening a store may migrate an older database.
///
/// See [Schema versions and migrations](self#schema-versions-and-migrations)
/// for every case. `rosddns` builds this value from `--migrate-db=<version>` or
/// `ROSDDNS_MIGRATE_DB=<version>`; the library never reads options itself.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MigrationPolicy {
  /// Refuse a database at an older schema version without writing to it.
  #[default]
  Refuse,
  /// Migrate an older database, but only when this names the application's
  /// version, [`SCHEMA_VERSION`]. Any other value refuses like
  /// [`Self::Refuse`], so consent left in a configuration does not authorize
  /// a later migration to another version.
  MigrateTo(u32),
}

impl MigrationPolicy {
  #[cfg(feature = "surrealdb")]
  pub(crate) fn consent(self) -> Option<u32> {
    match self {
      Self::Refuse => None,
      Self::MigrateTo(version) => Some(version),
    }
  }
}

/// A schema migration that opening or previewing a store performed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchemaMigration {
  /// Version the database had before the migration.
  pub from: u32,
  /// Version the database has now, the application's version.
  pub to: u32,
}

/// Application-facing persistence contract, independent of any database driver.
///
/// The caller validates and resolves a complete [`CurrentState`] before saving.
/// Implementations preserve optional values and keep desired and observed state
/// separate; they do not perform source merging or provider writes.
///
/// Methods return `Send` futures so that a controller generic over the store can
/// run on a multi-threaded runtime. Implementations can use `async fn`.
pub trait Store: Send + Sync {
  /// Read the current snapshot. A fresh store yields empty collections and an
  /// unknown router observation, not a fabricated successful empty router read.
  fn load(&self) -> impl Future<Output = Result<CurrentState>> + Send;
  /// Replace the complete snapshot atomically, leaving schema metadata, provider
  /// metadata, and write history intact.
  /// An error must not expose a partially replaced snapshot.
  fn save(&self, state: &CurrentState) -> impl Future<Output = Result<()>> + Send;
  /// Read the stored DNS provider metadata, or `None` when no provider has been
  /// recorded yet.
  fn provider(&self) -> impl Future<Output = Result<Option<ProviderMetadata>>> + Send;
  /// Refuse a different stored provider and, on acceptance, persist the metadata.
  ///
  /// Call before accepting provider observations. Credential changes (rotation,
  /// another token, a method change) need no confirmation; only the provider
  /// name is compared. Refusal leaves the existing metadata and snapshot untouched.
  fn check_provider(&self, provider: &ProviderMetadata) -> impl Future<Output = Result<()>> + Send;
  /// Append history entries, outside the snapshot transaction.
  ///
  /// History is not part of the snapshot: a failure here leaves the snapshot as
  /// it was, and the caller reports it instead of failing the cycle.
  fn append_history(&self, entries: &[HistoryEntry]) -> impl Future<Output = Result<()>> + Send;
  /// Every history entry, oldest first; entries of one cycle share a time and
  /// follow in name and action order.
  fn history(&self) -> impl Future<Output = Result<Vec<HistoryEntry>>> + Send;
  /// Remove the history entries recorded before `before` (milliseconds since
  /// the Unix epoch, see [`crate::ddns::state::unix_millis`]); newer ones stay.
  fn prune_history(&self, before: u64) -> impl Future<Output = Result<()>> + Send;
  /// Prove that this connection can commit a write, with a committed write
  /// that changes nothing (`UPDATE ddns_schema:current SET version = version`).
  /// SurrealDB does not report an error for a user without write permission:
  /// the write just changes nothing. So the check requires the updated row back
  /// and returns [`Error::WriteRefused`] otherwise.
  ///
  /// Call it at startup of a run that writes, before the first cycle, so that
  /// missing write permission refuses the start instead of the first save.
  /// Storage problems that appear only later (a full disk) are reported when
  /// they happen.
  fn check_writes(&self) -> impl Future<Output = Result<()>> + Send;
}

/// Concrete store returned by [`open`] and [`open_preview`].
///
/// Wraps the built-in pure-Rust [`MemoryStore`] and, when compiled with the
/// `surrealdb` Cargo feature, `SurrealStore`. Callers interact with it
/// through [`Store`] and inspect [`Self::migration`] after opening.
#[derive(Clone)]
pub enum AnyStore {
  /// Pure-Rust in-memory store; zero external database engine, state is lost on
  /// restart.
  Memory(MemoryStore),
  /// SurrealDB-backed store; available when the `surrealdb` feature is enabled.
  #[cfg(feature = "surrealdb")]
  Surreal(SurrealStore),
}

impl AnyStore {
  /// The schema migration performed when opening or previewing this store, if
  /// any. Always `None` for [`Self::Memory`].
  #[must_use]
  pub fn migration(&self) -> Option<SchemaMigration> {
    match self {
      Self::Memory(_) => None,
      #[cfg(feature = "surrealdb")]
      Self::Surreal(store) => store.migration(),
    }
  }

  /// Export this store as a portable versioned [`StoreExport`].
  ///
  /// For [`Self::Memory`], provider metadata, snapshot state, and write history
  /// are captured together under a single read lock for point-in-time consistency.
  pub async fn export_snapshot(&self) -> Result<StoreExport> {
    match self {
      Self::Memory(store) => Ok(store.export_snapshot()),
      #[cfg(feature = "surrealdb")]
      Self::Surreal(store) => export_store(store).await,
    }
  }

  /// Export this store as pretty-printed JSON.
  pub async fn export_json(&self) -> Result<String> {
    self.export_snapshot().await?.to_json_pretty()
  }

  /// Export this store as pretty-printed JSON and write it atomically to `path`,
  /// or to [`DEFAULT_EXPORT_PATH`] when `path` is `None`.
  pub async fn export(&self, path: Option<&std::path::Path>) -> Result<std::path::PathBuf> {
    self.export_snapshot().await?.write_to_file(path)
  }
}

impl Store for AnyStore {
  async fn load(&self) -> Result<CurrentState> {
    match self {
      Self::Memory(store) => store.load().await,
      #[cfg(feature = "surrealdb")]
      Self::Surreal(store) => store.load().await,
    }
  }

  async fn save(&self, state: &CurrentState) -> Result<()> {
    match self {
      Self::Memory(store) => store.save(state).await,
      #[cfg(feature = "surrealdb")]
      Self::Surreal(store) => store.save(state).await,
    }
  }

  async fn provider(&self) -> Result<Option<ProviderMetadata>> {
    match self {
      Self::Memory(store) => store.provider().await,
      #[cfg(feature = "surrealdb")]
      Self::Surreal(store) => store.provider().await,
    }
  }

  async fn check_provider(&self, provider: &ProviderMetadata) -> Result<()> {
    match self {
      Self::Memory(store) => store.check_provider(provider).await,
      #[cfg(feature = "surrealdb")]
      Self::Surreal(store) => store.check_provider(provider).await,
    }
  }

  async fn append_history(&self, entries: &[HistoryEntry]) -> Result<()> {
    match self {
      Self::Memory(store) => store.append_history(entries).await,
      #[cfg(feature = "surrealdb")]
      Self::Surreal(store) => store.append_history(entries).await,
    }
  }

  async fn history(&self) -> Result<Vec<HistoryEntry>> {
    match self {
      Self::Memory(store) => store.history().await,
      #[cfg(feature = "surrealdb")]
      Self::Surreal(store) => store.history().await,
    }
  }

  async fn prune_history(&self, before: u64) -> Result<()> {
    match self {
      Self::Memory(store) => store.prune_history(before).await,
      #[cfg(feature = "surrealdb")]
      Self::Surreal(store) => store.prune_history(before).await,
    }
  }

  async fn check_writes(&self) -> Result<()> {
    match self {
      Self::Memory(store) => store.check_writes().await,
      #[cfg(feature = "surrealdb")]
      Self::Surreal(store) => store.check_writes().await,
    }
  }
}

/// Open the configured store.
///
/// [`DatabaseOptions::Memory`] returns a fresh pure-Rust [`MemoryStore`] with
/// no external database engine; `policy` has no effect on it.
/// [`DatabaseOptions::External`] connects to an external SurrealDB server (when
/// compiled with the `surrealdb` feature), signs in at the selected scope,
/// selects the namespace and database, and applies the schema gate with
/// `policy`. Without the `surrealdb` feature, external options fail with
/// [`Error::UnsupportedBackend`].
///
/// This does not check the stored DNS provider: startup must separately call
/// [`Store::check_provider`] before the first provider observation. Connection
/// and login failures are returned without retrying or exiting the process.
/// Before connecting, [`ExternalDatabase::transport`] is checked against the
/// endpoint and its CA file is loaded; a problem is [`Error::Transport`].
pub async fn open(options: &DatabaseOptions, policy: MigrationPolicy) -> Result<AnyStore> {
  match options {
    DatabaseOptions::Memory => Ok(AnyStore::Memory(MemoryStore::new())),
    #[cfg(feature = "surrealdb")]
    DatabaseOptions::External(external) => connect::open_external(external, policy)
      .await
      .map(AnyStore::Surreal),
    #[cfg(not(feature = "surrealdb"))]
    DatabaseOptions::External(_) => {
      let _ = policy;
      Err(Error::UnsupportedBackend(
        "external SurrealDB storage requires building with the `surrealdb` feature".into(),
      ))
    }
  }
}

/// Create an isolated preview store from the configured source.
///
/// [`DatabaseOptions::Memory`] returns a fresh pure-Rust [`MemoryStore`]. For
/// [`DatabaseOptions::External`] (when compiled with the `surrealdb` feature),
/// compatible persisted state and provider metadata seed the returned isolated
/// store, migrated there when the source uses an older schema version; an empty
/// or absent source stays unmodified and yields a fresh [`MemoryStore`].
///
/// No schema initialization, snapshot save or provider metadata update is issued
/// against the configured source. Call [`Store::check_provider`] on the result
/// before observing providers; its metadata update remains isolated.
pub async fn open_preview(options: &DatabaseOptions) -> Result<AnyStore> {
  match options {
    DatabaseOptions::Memory => Ok(AnyStore::Memory(MemoryStore::new())),
    #[cfg(feature = "surrealdb")]
    DatabaseOptions::External(external) => connect::open_external_preview(external).await,
    #[cfg(not(feature = "surrealdb"))]
    DatabaseOptions::External(_) => Err(Error::UnsupportedBackend(
      "external SurrealDB storage requires building with the `surrealdb` feature".into(),
    )),
  }
}

/// Where the application keeps its state, chosen by the caller.
///
/// The library never reads CLI flags, environment variables or files: `rosddns`
/// builds this value from its options (see the
/// [database guide](../../../operator-guide.html#database-authentication)).
///
/// Example: an external server with a database-scoped user.
///
/// ```
/// use routeros_ddns::db::{AuthScope, DatabaseOptions, ExternalDatabase};
/// use routeros_ddns::transport::TransportPolicy;
/// use secrecy::SecretString;
///
/// let options = DatabaseOptions::External(ExternalDatabase {
///   endpoint: "wss://db.example:8000".into(),
///   transport: TransportPolicy::Verified { ca_cert: Some("/etc/ddns/db-ca.pem".into()), root_bundle: None },
///   scope: AuthScope::Database,
///   username: "db_user".into(),
///   password: SecretString::from("password"),
///   namespace: "ddns".into(),
///   database: "ddns".into(),
/// });
/// assert!(matches!(options, DatabaseOptions::External(_)));
/// ```
#[derive(Clone, Debug)]
pub enum DatabaseOptions {
  /// A fresh embedded in-memory database; state does not survive the process.
  Memory,
  /// An independently running SurrealDB server.
  External(ExternalDatabase),
}

/// Connection, login and location of an external SurrealDB server.
///
/// The login scope and the selected location are separate: a root user can
/// select any namespace and database, while a namespace or database user signs
/// in to the [`Self::namespace`] (and [`Self::database`]) it belongs to. The
/// password is a [`SecretString`], so `Debug` output never shows it.
#[derive(Clone, Debug)]
pub struct ExternalDatabase {
  /// Server URL, `wss://` or `ws://`, for example `wss://db.example:8000`.
  pub endpoint: String,
  /// How to secure the connection, checked against the endpoint before connecting:
  /// [`TransportPolicy::Verified`] or [`TransportPolicy::Unverified`] for
  /// `wss://`, [`TransportPolicy::Http`] for `ws://`
  /// ([`TransportPolicy::validate_websocket_endpoint`]).
  ///
  /// <div class="warning">
  ///
  /// With `ws://` the password and the stored data travel without encryption.
  ///
  /// </div>
  pub transport: TransportPolicy,
  /// Level at which the user is defined on the server.
  pub scope: AuthScope,
  /// SurrealDB user name.
  pub username: String,
  /// SurrealDB password.
  pub password: SecretString,
  /// Namespace to select, and to sign in to for namespace and database scopes.
  pub namespace: String,
  /// Database to select, and to sign in to for the database scope.
  pub database: String,
}

/// Level at which a SurrealDB user is defined.
///
/// Ordering compares scope specificity: `Database < Namespace < Root`.
/// Narrower scopes require more location names (a database user needs both a
/// namespace and a database; a namespace user needs a namespace; a root user
/// needs neither). Configuration validation compares requested scope against
/// the narrowest scope supported by the supplied names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthScope {
  /// A server-level user.
  Root,
  /// A user defined on [`ExternalDatabase::namespace`].
  Namespace,
  /// A user defined on [`ExternalDatabase::database`] inside the namespace.
  Database,
}

impl AuthScope {
  /// Configuration spelling of this login scope (`"root"`, `"namespace"`, or
  /// `"database"`).
  #[must_use]
  pub fn as_str(&self) -> &'static str {
    match self {
      Self::Root => "root",
      Self::Namespace => "namespace",
      Self::Database => "database",
    }
  }

  /// Specificity rank used by [`Ord`]: narrower scopes need more location names.
  fn rank(self) -> u8 {
    match self {
      Self::Database => 0,
      Self::Namespace => 1,
      Self::Root => 2,
    }
  }
}

impl Display for AuthScope {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    f.write_str(self.as_str())
  }
}

impl PartialOrd for AuthScope {
  fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
    Some(self.cmp(other))
  }
}

impl Ord for AuthScope {
  fn cmp(&self, other: &Self) -> Ordering {
    self.rank().cmp(&other.rank())
  }
}

impl std::str::FromStr for AuthScope {
  type Err = &'static str;

  fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
    match value {
      "root" => Ok(Self::Root),
      "namespace" => Ok(Self::Namespace),
      "database" => Ok(Self::Database),
      _ => Err("Unknown database authentication method"),
    }
  }
}
