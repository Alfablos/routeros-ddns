//! Persistence for the reconciliation loop.
//!
//! # Responsibilities and boundaries
//!
//! This module translates application state from [`crate::ddns::state`] into
//! SurrealDB records. The controller uses [`Store`] rather than queries or
//! database record IDs: it decides which declarations are current, merges source
//! settings, marks observations stale, and computes reports. Storage preserves
//! those decisions; it does not resolve priorities or contact a DNS provider.
//!
//! There are two different kinds of authentication here. [`DBAuthType`] signs in
//! to **SurrealDB**. **DNS provider** credentials are not checked here: the
//! provider decides access on every call. [`ProviderMetadata`] is compared only by
//! provider name, so a retained database is not reused with a different provider.
//!
//! Start with the [database authentication guide](../../../operator-guide.html#database-authentication)
//! for the selection table and complete commands. The
//! [storage walkthrough](../../../architecture.html#storage) explains why
//! snapshots and policy are separated. The remainder of this module documents
//! the storage contract, schema checks and serialization details those guides
//! rely on.
//!
//! # Startup and lifetime
//!
//! 1. The caller chooses the storage with a [`DatabaseOptions`] value. The library
//!    never reads CLI flags or environment variables; `rosddns` builds the value.
//! 2. [`open`] connects, authenticates when external, selects a namespace
//!    and database, and calls [`SurrealStore::open`].
//! 3. `open` initializes an empty database or checks the entire existing schema
//!    without repairing it. Unknown or incompatible databases are rejected. A
//!    database at an older schema version is migrated only when the caller's
//!    [`MigrationPolicy`] names the application's version; see
//!    [Schema versions and migrations](#schema-versions-and-migrations).
//! 4. Startup calls [`Store::check_provider`] before accepting provider
//!    observations, then the controller loads state and saves accepted cycles.
//!
//! Each [`SurrealStore::memory`] call creates an isolated, temporary database.
//! Retaining its connection permits reopening that same state in tests. External
//! state can survive application restarts, but persisted declarations are not
//! automatically authoritative: the controller replaces them with current
//! CLI/environment input and a successful annotation baseline.
//!
//! # What is stored
//!
//! The selected database is dedicated to this application. Ten ordinary tables
//! replace the old relation/event-driven model:
//!
//! | Table | Purpose and identity | Lifetime |
//! | --- | --- | --- |
//! | `ddns_schema` | `current` holds the supported schema version. | Created during initialization; never rewritten by a cycle. |
//! | `credentials` | `current` holds the provider name, not secrets. | Updated only by the provider check. |
//! | `declarations` | One explicitly supplied declaration per `(record key, source)`. Keeps lower-priority inputs available for fallback. | Replaced by each accepted snapshot. |
//! | `desired` | One effective target per record key, with supplying sources and any blocked reason. | Replaced by each accepted snapshot. |
//! | `router_observation` | `current` holds the router address/unavailability snapshot and read error. | Replaced by each accepted snapshot, retaining a stale value when supplied by the controller. |
//! | `provider_observations` | One lookup result per record key; its value is a list of actual provider records. | Replaced by each accepted snapshot, including retained observations for unmanaged keys. |
//! | `unmanaged` | Keys previously managed but no longer requested. Enables reporting without treating them as desired. | Replaced by each accepted snapshot; not a deletion queue. |
//! | `managed` | One row per record the application owns (created or adopted), with the provider identifier that links it to the provider record; a provider identifier can be owned only once. Schema version 3. | Replaced by each accepted snapshot. |
//! | `pending_deletion` | One row per record key whose deletion was authorized in the current run and is not done yet, with failed attempts and the last error. Schema version 3. | Replaced by each accepted snapshot; a restart cancels the authorization. |
//! | `history` | One row per applied or attempted write. Schema version 3. | Appended outside the snapshot ([`Store::append_history`]) and pruned by age ([`Store::prune_history`]). |
//!
//! A **record key** is normalized DNS name plus IP version, not a provider's
//! assigned record ID. Provider IDs stay inside observed [`ProviderRecord`] values.
//! The schema can represent IP versions, but the current reconciler supports IPv4
//! only. The collection of tables is a current snapshot, not a history of cycles.
//! Desired values never stand in for successful observations; there is no stored
//! "synced" flag and no trigger that applies DNS changes.
//!
//! # Observation and omission semantics
//!
//! [`Observation`] deliberately stores `value` and `error` separately:
//!
//! | Value | Error | Meaning |
//! | --- | --- | --- |
//! | Absent | Absent | No observation yet. |
//! | Present | Absent | Successful observation; an empty provider list means no matching records. |
//! | Absent | Present | Read failed before any successful observation. |
//! | Present | Present | Read failed; retain the previous value as stale, not as a current target. |
//!
//! A provider failure must therefore never become an empty successful lookup.
//! The private `ProviderObservation` struct below documents the row used by `load`.
//! Optional declaration/desired settings have a different meaning: absence means
//! "not requested", while `false` and an empty comment remain explicit requests.
//! Defaulting or discarding those distinctions here would change reconciliation.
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
//! possible, so operators back up an external database first. [`SurrealStore::preview`] migrates its in-memory copy
//! without consent, so the operator can see the result first.
//!
//! Maintenance checks live in `tests/storage.rs` (round trips, rollback,
//! compatibility, retained-state reopening and the provider check), the
//! migration unit tests in `src/db/migration/tests.rs`, and
//! `tests/reconciliation.rs` (cycles using a real isolated store). Startup tests
//! also check that credential changes keep retained state and that a refused
//! startup leaves it unchanged.
//! External server authentication needs a separate deployment check.
//! Keep field shapes and the private database serialization structs below aligned
//! with the application state types.
//! Generate the adapter documentation as well as the public API with
//! `cargo doc --no-deps --document-private-items`.
//!
use crate::ddns::state::{
  CurrentState, HistoryEntry, ManagedRecord, Observation, PendingDeletion, ProviderMetadata,
  ProviderRecord, RecordKey,
};
use crate::transport::{TransportError, TransportPolicy};
use secrecy::{ExposeSecret, SecretString};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt::{Display, Formatter};
use std::sync::Arc;
use surrealdb::IndexedResults;
use surrealdb::engine::any::{self, Any};
use surrealdb::opt::QueryResult;
use surrealdb::opt::auth::{Database, Namespace, Root, Token};
use surrealdb::{Connection, Surreal};

mod migration;

/// Namespace used by embedded stores and by external connections when omitted.
pub const DEFAULT_NAMESPACE: &str = "ddns";
/// Database selected within the namespace when no database name is supplied.
pub const DEFAULT_DATABASE: &str = "ddns";
/// Oldest SurrealDB server release, as `(major, minor)`, that external storage accepts.
///
/// The client library accepts any 3.x server, but a 3.0 server fails this
/// application: inside one transaction it refuses to create a record whose id
/// was just deleted, which every snapshot save does, and the 3.3 client cannot
/// decode its object-keyed record ids. 3.3 is the release the client library
/// and the test fixture use.
pub const MINIMUM_SERVER_VERSION: (u64, u64) = (3, 3);

/// Whether a server release `(major, minor)` is at least [`MINIMUM_SERVER_VERSION`].
fn supported_server(major: u64, minor: u64) -> bool {
  (major, minor) >= MINIMUM_SERVER_VERSION
}
/// Storage operations return errors to the caller; they never exit the process.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// SurrealDB login scope and the borrowed credentials needed for that scope.
///
/// Equality and ordering compare **scope only**, not usernames or passwords.
/// The order is database < namespace < root < memory: narrower scopes need more
/// names. Configuration validation uses it to reject a requested scope when
/// those names are missing. This is not an ordering of credential trust.
#[derive(Clone)]
pub enum DBAuthType {
  /// Embedded storage needs no sign-in and returns no authentication token.
  Memory,
  /// Server-level credentials; namespace/database selection happens afterward.
  Root(Root),
  /// Credentials scoped to a database within a namespace.
  Database(Database),
  /// Credentials scoped to a namespace, not a particular database.
  Namespace(Namespace),
}

impl DBAuthType {
  /// Configuration spelling of the scope, without exposing credential values.
  pub fn as_str(&self) -> &str {
    match self {
      Self::Memory => "memory",
      Self::Root(_) => "root",
      Self::Namespace(_) => "namespace",
      Self::Database(_) => "database",
    }
  }
  /// Sign in using this scope, or skip sign-in for embedded memory storage.
  ///
  /// The selected namespace/database is set separately by [`open`].
  pub async fn authenticate<C: Connection>(
    self,
    db: Arc<Surreal<C>>,
  ) -> surrealdb::Result<Option<Token>> {
    match self {
      Self::Memory => Ok(None),
      Self::Root(auth) => db.signin(auth).await.map(Some),
      Self::Namespace(auth) => db.signin(auth).await.map(Some),
      Self::Database(auth) => db.signin(auth).await.map(Some),
    }
  }
  /// Scope comparison order used by `Eq`/`Ord`; credential contents are ignored.
  fn rank(&self) -> u8 {
    match self {
      Self::Database(_) => 0,
      Self::Namespace(_) => 1,
      Self::Root(_) => 2,
      Self::Memory => 3,
    }
  }
}

impl Display for DBAuthType {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    f.write_str(self.as_str())
  }
}
impl PartialEq for DBAuthType {
  fn eq(&self, other: &Self) -> bool {
    self.rank() == other.rank()
  }
}
impl Eq for DBAuthType {}
impl PartialOrd for DBAuthType {
  fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
    Some(self.cmp(other))
  }
}
impl Ord for DBAuthType {
  fn cmp(&self, other: &Self) -> Ordering {
    self.rank().cmp(&other.rank())
  }
}

/// Connection, serialization, compatibility, and provider-check failures.
///
/// Schema mismatches are refusals, not requests to reset the database.
/// Configuration diagnostics intentionally omit the supplied secrets.
#[derive(Debug, thiserror::Error)]
pub enum Error {
  /// A SurrealDB connection, sign-in, query or transaction failure.
  #[error("Database error: {0}")]
  Database(#[source] Box<surrealdb::Error>),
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
}

fn consent_note(consent: Option<u32>, application: u32) -> String {
  match consent {
    Some(consent) if consent != application => {
      format!("; the migration consent names version {consent}, not {application}")
    }
    _ => String::new(),
  }
}

/// Whether [`SurrealStore::open_with`] may migrate an older database.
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
  fn consent(self) -> Option<u32> {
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

impl From<surrealdb::Error> for Error {
  fn from(error: surrealdb::Error) -> Self {
    Self::Database(Box::new(error))
  }
}

/// Application-facing persistence contract, independent of SurrealDB query types.
///
/// The caller validates and resolves a complete [`CurrentState`] before saving.
/// Implementations preserve optional values and keep desired/observed state
/// separate; they do not perform source merging or provider writes.
///
/// Methods return `Send` futures so that a controller generic over the store can
/// run on a multi-threaded runtime. Implementations can use `async fn`.
pub trait Store: Send + Sync {
  /// Read the current snapshot. A fresh store yields empty collections and an
  /// unknown router observation, not a fabricated successful empty router read.
  fn load(&self) -> impl Future<Output = Result<CurrentState>> + Send;
  /// Replace the complete snapshot atomically, leaving provider/schema metadata intact.
  /// An error must not expose a partially replaced snapshot.
  fn save(&self, state: &CurrentState) -> impl Future<Output = Result<()>> + Send;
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

/// SurrealDB implementation of [`Store`] using one selected namespace/database.
///
/// Clones share the connection and its selected state; they do not create new
/// databases. Callers must not change that connection's selection while in use.
#[derive(Clone)]
pub struct SurrealStore {
  db: Arc<Surreal<Any>>,
  migration: Option<SchemaMigration>,
}

/// Schema version this application reads and writes, checked alongside the
/// actual definitions. Raising it requires a new migration step; see
/// [Schema versions and migrations](self#schema-versions-and-migrations).
pub const SCHEMA_VERSION: u32 = 3;
/// Exact table set of schema version 3. Additional tables are rejected even if
/// empty because this store owns a dedicated database, not a subset of a shared
/// application's schema. See the module-level table guide for each table's
/// purpose/lifetime.
const TABLES: [&str; 10] = [
  "credentials",
  "ddns_schema",
  "declarations",
  "desired",
  "history",
  "managed",
  "pending_deletion",
  "provider_observations",
  "router_observation",
  "unmanaged",
];
/// Exact table set of schema versions 1 and 2.
const TABLES_V2: [&str; 7] = [
  "credentials",
  "ddns_schema",
  "declarations",
  "desired",
  "provider_observations",
  "router_observation",
  "unmanaged",
];

/// Structural representation of the application state, not business rules.
///
/// Field choices:
/// - `ddns_schema.version` identifies the expected storage contract;
///   `credentials.provider` refuses reuse with a different provider, which also
///   protects the meaning of stored provider settings.
/// - `key.name` and `key.ip_version` mirror [`RecordKey`]. SQL record IDs are
///   derived from this key (plus source for declarations); DNS-provider IDs are
///   data inside observation values, never the identity of a desired record.
/// - `position` preserves the order of Rust vectors across a database round trip.
///   It is not a timestamp, revision, or source-priority rank.
/// - `declarations.interface/source` retain where each request came from;
///   optional `ttl/no_delete` and the `settings` map retain exactly what it supplied.
///   Uniqueness on `(key, source)` allows cross-source declarations but not two
///   declarations of the same record within a source.
/// - `desired.interface/address` is the resolved target; an absent address and
///   `blocked` reason represent an unusable mapping rather than reusing an old IP.
///   `sources` maps each resolved field, provider setting keys included, to its
///   supplying source. A provider setting absent from `settings` means "not
///   requested"; `no_delete` is required because its
///   default has already been resolved in Rust. This does not enable deletion.
/// - Observation `value/error` fields implement the four states in the module
///   guide. Router `value` contains interface-to-address and unavailability maps.
///   Provider `value` is a list: one lookup can return multiple provider records,
///   and storing all of them avoids silently choosing one. A successful empty
///   list differs from an absent value or failed read.
/// - `settings` maps (declarations, desired records and each observed provider
///   record) hold provider-declared keys with native `bool`, `int` or `string`
///   values, and the schema refuses any other type. An empty string means
///   "cleared"; it is a real value, so it cannot be lost as an omission.
/// - `unmanaged` stores only a key and order. The separate provider-observation
///   table supplies any retained observed values for reporting that key.
///
/// `SCHEMAFULL` constrains the outer row shape. `FLEXIBLE` is limited to maps with
/// dynamic keys and nested observation payloads; Rust types handle their internal
/// meaning. Map value types are constrained where uniform (`sources` and the
/// `settings` maps). Unique key indexes reinforce the
/// one-row-per-logical-key rule.
/// Domain normalization, IPv4 support, source precedence, and provider capability
/// validation stay in Rust instead of being duplicated as database events.
// Only structural constraints live here. Reconciliation and source policy stay in Rust.
const SCHEMA: &str = concat!(schema_v2!(), schema_v3_tables!());

/// Schema version 2, kept unchanged because databases with it exist; the
/// migration to version 3 starts from these exact definitions.
const SCHEMA_V2: &str = schema_v2!();

/// The definitions of schema version 2, shared by [`SCHEMA_V2`] and [`SCHEMA`].
macro_rules! schema_v2 {
  () => {
    r#"
DEFINE TABLE ddns_schema TYPE NORMAL SCHEMAFULL;
DEFINE FIELD version ON ddns_schema TYPE int;
DEFINE TABLE credentials TYPE NORMAL SCHEMAFULL;
DEFINE FIELD provider ON credentials TYPE string;
DEFINE TABLE declarations TYPE NORMAL SCHEMAFULL;
DEFINE FIELD position ON declarations TYPE int;
DEFINE FIELD key ON declarations TYPE object;
DEFINE FIELD key.name ON declarations TYPE string;
DEFINE FIELD key.ip_version ON declarations TYPE int;
DEFINE FIELD interface ON declarations TYPE string;
DEFINE FIELD source ON declarations TYPE string;
DEFINE FIELD ttl ON declarations TYPE option<int>;
DEFINE FIELD no_delete ON declarations TYPE option<bool>;
DEFINE FIELD settings ON declarations TYPE object FLEXIBLE;
DEFINE FIELD settings.* ON declarations TYPE bool | int | string;
DEFINE INDEX declaration_key_source ON declarations FIELDS key, source UNIQUE;
DEFINE TABLE desired TYPE NORMAL SCHEMAFULL;
DEFINE FIELD position ON desired TYPE int;
DEFINE FIELD key ON desired TYPE object;
DEFINE FIELD key.name ON desired TYPE string;
DEFINE FIELD key.ip_version ON desired TYPE int;
DEFINE FIELD interface ON desired TYPE string;
DEFINE FIELD address ON desired TYPE option<string>;
DEFINE FIELD ttl ON desired TYPE option<int>;
DEFINE FIELD no_delete ON desired TYPE bool;
DEFINE FIELD settings ON desired TYPE object FLEXIBLE;
DEFINE FIELD settings.* ON desired TYPE bool | int | string;
DEFINE FIELD sources ON desired TYPE object FLEXIBLE;
DEFINE FIELD sources.* ON desired TYPE string;
DEFINE FIELD blocked ON desired TYPE option<string>;
DEFINE INDEX desired_key ON desired FIELDS key UNIQUE;
DEFINE TABLE router_observation TYPE NORMAL SCHEMAFULL;
DEFINE FIELD value ON router_observation TYPE option<object> FLEXIBLE;
DEFINE FIELD error ON router_observation TYPE option<string>;
DEFINE TABLE provider_observations TYPE NORMAL SCHEMAFULL;
DEFINE FIELD key ON provider_observations TYPE object;
DEFINE FIELD key.name ON provider_observations TYPE string;
DEFINE FIELD key.ip_version ON provider_observations TYPE int;
DEFINE FIELD value ON provider_observations TYPE option<array>;
DEFINE FIELD value.* ON provider_observations TYPE object FLEXIBLE;
DEFINE FIELD value.*.settings ON provider_observations TYPE object FLEXIBLE;
DEFINE FIELD value.*.settings.* ON provider_observations TYPE bool | int | string;
DEFINE FIELD error ON provider_observations TYPE option<string>;
DEFINE INDEX provider_key ON provider_observations FIELDS key UNIQUE;
DEFINE TABLE unmanaged TYPE NORMAL SCHEMAFULL;
DEFINE FIELD position ON unmanaged TYPE int;
DEFINE FIELD key ON unmanaged TYPE object;
DEFINE FIELD key.name ON unmanaged TYPE string;
DEFINE FIELD key.ip_version ON unmanaged TYPE int;
DEFINE INDEX unmanaged_key ON unmanaged FIELDS key UNIQUE;
"#
  };
}
use schema_v2;

/// The tables schema version 3 adds; also the whole version 2 to 3 step.
///
/// - `managed`: one row per owned record key with the provider identifier
///   (`provider_id`, unique: one record cannot be owned twice), `origin`
///   (`created` or `adopted`) and `since` (milliseconds since the Unix epoch).
/// - `pending_deletion`: one row per record key whose deletion is authorized in
///   the current run, with `provider_id`, `authorized_at`, `failed_attempts`
///   and the optional `last_error`.
/// - `history`: one row per applied or attempted write (`at`, `key`, `action`,
///   `change`, `outcome`, optional `detail`), indexed by `at` for pruning. It is
///   not part of the snapshot.
macro_rules! schema_v3_tables {
  () => {
    r#"
DEFINE TABLE managed TYPE NORMAL SCHEMAFULL;
DEFINE FIELD key ON managed TYPE object;
DEFINE FIELD key.name ON managed TYPE string;
DEFINE FIELD key.ip_version ON managed TYPE int;
DEFINE FIELD provider_id ON managed TYPE string;
DEFINE FIELD origin ON managed TYPE string;
DEFINE FIELD since ON managed TYPE int;
DEFINE INDEX managed_key ON managed FIELDS key UNIQUE;
DEFINE INDEX managed_provider_id ON managed FIELDS provider_id UNIQUE;
DEFINE TABLE pending_deletion TYPE NORMAL SCHEMAFULL;
DEFINE FIELD key ON pending_deletion TYPE object;
DEFINE FIELD key.name ON pending_deletion TYPE string;
DEFINE FIELD key.ip_version ON pending_deletion TYPE int;
DEFINE FIELD provider_id ON pending_deletion TYPE string;
DEFINE FIELD authorized_at ON pending_deletion TYPE int;
DEFINE FIELD failed_attempts ON pending_deletion TYPE int;
DEFINE FIELD last_error ON pending_deletion TYPE option<string>;
DEFINE INDEX pending_deletion_key ON pending_deletion FIELDS key UNIQUE;
DEFINE TABLE history TYPE NORMAL SCHEMAFULL;
DEFINE FIELD at ON history TYPE int;
DEFINE FIELD key ON history TYPE object;
DEFINE FIELD key.name ON history TYPE string;
DEFINE FIELD key.ip_version ON history TYPE int;
DEFINE FIELD action ON history TYPE string;
DEFINE FIELD change ON history TYPE string;
DEFINE FIELD outcome ON history TYPE string;
DEFINE FIELD detail ON history TYPE option<string>;
DEFINE INDEX history_at ON history FIELDS at;
"#
  };
}
use schema_v3_tables;

/// Version 2 to 3: the three new tables, empty. No existing row changes.
const STEP_2_TO_3: &str = schema_v3_tables!();

/// Schema version 1, kept unchanged because databases with it exist; the
/// migration to version 2 starts from these exact definitions.
const SCHEMA_V1: &str = r#"
DEFINE TABLE ddns_schema TYPE NORMAL SCHEMAFULL;
DEFINE FIELD version ON ddns_schema TYPE int;
DEFINE TABLE credentials TYPE NORMAL SCHEMAFULL;
DEFINE FIELD provider ON credentials TYPE string;
DEFINE FIELD method ON credentials TYPE string;
DEFINE FIELD fingerprints ON credentials TYPE object FLEXIBLE;
DEFINE FIELD fingerprints.* ON credentials TYPE string;
DEFINE TABLE declarations TYPE NORMAL SCHEMAFULL;
DEFINE FIELD position ON declarations TYPE int;
DEFINE FIELD key ON declarations TYPE object;
DEFINE FIELD key.name ON declarations TYPE string;
DEFINE FIELD key.ip_version ON declarations TYPE int;
DEFINE FIELD interface ON declarations TYPE string;
DEFINE FIELD source ON declarations TYPE string;
DEFINE FIELD ttl ON declarations TYPE option<int>;
DEFINE FIELD proxied ON declarations TYPE option<bool>;
DEFINE FIELD comment ON declarations TYPE option<string>;
DEFINE FIELD no_delete ON declarations TYPE option<bool>;
DEFINE INDEX declaration_key_source ON declarations FIELDS key, source UNIQUE;
DEFINE TABLE desired TYPE NORMAL SCHEMAFULL;
DEFINE FIELD position ON desired TYPE int;
DEFINE FIELD key ON desired TYPE object;
DEFINE FIELD key.name ON desired TYPE string;
DEFINE FIELD key.ip_version ON desired TYPE int;
DEFINE FIELD interface ON desired TYPE string;
DEFINE FIELD address ON desired TYPE option<string>;
DEFINE FIELD ttl ON desired TYPE option<int>;
DEFINE FIELD proxied ON desired TYPE option<bool>;
DEFINE FIELD comment ON desired TYPE option<string>;
DEFINE FIELD no_delete ON desired TYPE bool;
DEFINE FIELD sources ON desired TYPE object FLEXIBLE;
DEFINE FIELD sources.* ON desired TYPE string;
DEFINE FIELD blocked ON desired TYPE option<string>;
DEFINE INDEX desired_key ON desired FIELDS key UNIQUE;
DEFINE TABLE router_observation TYPE NORMAL SCHEMAFULL;
DEFINE FIELD value ON router_observation TYPE option<object> FLEXIBLE;
DEFINE FIELD error ON router_observation TYPE option<string>;
DEFINE TABLE provider_observations TYPE NORMAL SCHEMAFULL;
DEFINE FIELD key ON provider_observations TYPE object;
DEFINE FIELD key.name ON provider_observations TYPE string;
DEFINE FIELD key.ip_version ON provider_observations TYPE int;
DEFINE FIELD value ON provider_observations TYPE option<array>;
DEFINE FIELD value.* ON provider_observations TYPE object FLEXIBLE;
DEFINE FIELD error ON provider_observations TYPE option<string>;
DEFINE INDEX provider_key ON provider_observations FIELDS key UNIQUE;
DEFINE TABLE unmanaged TYPE NORMAL SCHEMAFULL;
DEFINE FIELD position ON unmanaged TYPE int;
DEFINE FIELD key ON unmanaged TYPE object;
DEFINE FIELD key.name ON unmanaged TYPE string;
DEFINE FIELD key.ip_version ON unmanaged TYPE int;
DEFINE INDEX unmanaged_key ON unmanaged FIELDS key UNIQUE;
"#;

/// Version 1 to 2: `proxied` and `comment` move into a `settings` map in
/// declarations, desired records and every stored provider observation, absent
/// values stay absent and `comment: ""` stays (it still means "cleared"); the
/// unused `credentials.method` and `credentials.fingerprints` disappear. In
/// SCHEMAFULL tables a removed field's data stays until the row is written again,
/// so each table is rewritten without the old fields.
const STEP_1_TO_2: &str = r#"
REMOVE FIELD fingerprints.* ON credentials;
REMOVE FIELD fingerprints ON credentials;
REMOVE FIELD method ON credentials;
UPDATE credentials SET method = NONE, fingerprints = NONE;
DEFINE FIELD settings ON declarations TYPE object FLEXIBLE;
DEFINE FIELD settings.* ON declarations TYPE bool | int | string;
UPDATE declarations SET settings = object::from_entries(array::filter([['proxied', proxied], ['comment', comment]], |$entry| $entry[1] != NONE));
REMOVE FIELD proxied ON declarations;
REMOVE FIELD comment ON declarations;
UPDATE declarations SET proxied = NONE, comment = NONE;
DEFINE FIELD settings ON desired TYPE object FLEXIBLE;
DEFINE FIELD settings.* ON desired TYPE bool | int | string;
UPDATE desired SET settings = object::from_entries(array::filter([['proxied', proxied], ['comment', comment]], |$entry| $entry[1] != NONE));
REMOVE FIELD proxied ON desired;
REMOVE FIELD comment ON desired;
UPDATE desired SET proxied = NONE, comment = NONE;
DEFINE FIELD value.*.settings ON provider_observations TYPE object FLEXIBLE;
DEFINE FIELD value.*.settings.* ON provider_observations TYPE bool | int | string;
UPDATE provider_observations SET value = value.map(|$record| object::extend(object::remove($record, ['proxied', 'comment']), { settings: object::from_entries(array::filter([['proxied', $record.proxied], ['comment', $record.comment]], |$entry| $entry[1] != NONE)) })) WHERE value != NONE;
"#;

/// Decode one statement result through serde.
///
/// The application's state types implement `Serialize`/`Deserialize`, not
/// SurrealDB's own value traits, so storage stays the only module that knows
/// SurrealDB. Record ids become strings here; the read-side rows ignore them.
fn take<T: DeserializeOwned>(
  response: &mut IndexedResults,
  index: impl QueryResult<surrealdb::types::Value>,
) -> Result<T> {
  let value: surrealdb::types::Value = response.take(index)?;
  Ok(serde_json::from_value(value.into_json_value())?)
}

/// Serialize a bound value, dropping `null` object entries.
///
/// serde writes an absent `Option` as `null`, but SurrealDB 3 stores `null` as
/// a value: an `option<string>` field refuses it, and it would differ from an
/// omitted field. Dropping the entry stores NONE, and reading it back yields
/// `None` again, so omission keeps its meaning.
fn bindable<T: Serialize + ?Sized>(value: &T) -> Result<serde_json::Value> {
  fn strip(value: serde_json::Value) -> serde_json::Value {
    match value {
      serde_json::Value::Object(map) => map
        .into_iter()
        .filter(|(_, value)| !value.is_null())
        .map(|(key, value)| (key, strip(value)))
        .collect(),
      serde_json::Value::Array(items) => items.into_iter().map(strip).collect(),
      other => other,
    }
  }
  Ok(strip(serde_json::to_value(value)?))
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
  /// The caller must already have authenticated and selected a namespace/database.
  /// Initialization is allowed only when no tables or other unrecognized
  /// definitions exist; existing users/access definitions are allowed because
  /// external database authentication may require them.
  ///
  /// Reuse requires the exact table set, a known `ddns_schema:current` version,
  /// and matching table/field/index/event definitions for that version. A
  /// database at an older version is migrated only when `policy` names
  /// [`SCHEMA_VERSION`]; [`Self::migration`] then reports it. The checks are
  /// read-only, and a refusal writes nothing.
  ///
  /// Definitions are compared with the ones the version's schema produces in a
  /// fresh embedded database. This conservative check can reject a server/SDK formatting
  /// difference or deliberate customization; it does not attempt to prove
  /// schema equivalence. Callers receive [`Error::IncompatibleSchema`] rather
  /// than an automatic repair.
  pub async fn open_with(db: Arc<Surreal<Any>>, policy: MigrationPolicy) -> Result<Self> {
    Self::open_in(db, policy, migration::VERSIONS).await
  }

  async fn open_in(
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
  /// Empty sources stay empty, including their schema and namespace/database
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

  async fn preview_in(db: Arc<Surreal<Any>>, versions: &[migration::Version]) -> Result<Self> {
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
  pub fn migration(&self) -> Option<SchemaMigration> {
    self.migration
  }
}

/// Read-side representation of a single `provider_observations` database row.
///
/// This is not another network response or a proposed DNS record. It pairs the
/// lookup's [`RecordKey`] with the persisted [`Observation<Vec<ProviderRecord>>`]:
/// `value` is the last successful list (possibly empty), while `error` describes
/// a failed read and makes any retained value stale. See the module's observation
/// state table for all combinations.
///
/// [`Store::load`] rebuilds the application map from these rows. The database's
/// record `id` is not read (`SELECT * OMIT id`); the explicit key is the
/// portable application identity. Omitting the id also avoids decoding
/// object-keyed record ids, which the 3.3 client cannot read from a 3.0 server.
#[derive(Deserialize)]
struct ProviderObservation {
  key: RecordKey,
  value: Option<Vec<ProviderRecord>>,
  error: Option<String>,
}

/// Read-side projection of an unmanaged row. SQL already orders by `position`;
/// only the nested key is needed to reconstruct `CurrentState::unmanaged`.
#[derive(Deserialize)]
struct UnmanagedRecord {
  key: RecordKey,
}

// The following private structs describe objects sent as query parameters, not
// additional application models. They add database-only columns to borrowed
// state before binding `CONTENT $row`, so the SQL needs no object-combination step.
// Converting them to serde_json::Value below still allocates the bound payload;
// borrowing here avoids first cloning all the application records as well.
//
// Write-side flattening only serializes our own fields, with no SurrealDB `id`.
// The read side above is separate because it never receives the `id`.

/// Add a vector index beside a declaration/desired record's fields when saving.
///
/// `serde(flatten)` makes `{ position, key, interface, ... }`, not
/// `{ position, row: { ... } }`, matching [`SCHEMA`] without adding storage-only
/// `position` fields to the application's domain types.
#[derive(Serialize)]
struct PositionedRow<'a, T: Serialize> {
  position: usize,
  #[serde(flatten)]
  row: &'a T,
}

/// Preserve input vector order as database `position` columns.
fn positioned<T: Serialize>(rows: &[T]) -> Vec<PositionedRow<'_, T>> {
  rows
    .iter()
    .enumerate()
    .map(|(position, row)| PositionedRow { position, row })
    .collect()
}

/// Write-side entry for the application's key-to-observation map.
///
/// Serialization produces `{ key, value, error }`: the map key becomes a column
/// and the observation supplies its value/error columns. This is the counterpart
/// of [`ProviderObservation`], not a second kind of provider observation.
#[derive(Serialize)]
struct ProviderObservationRow<'a> {
  key: &'a RecordKey,
  #[serde(flatten)]
  observation: &'a Observation<Vec<ProviderRecord>>,
}

/// Represent each keyed lookup result as one bindable database row.
fn provider_rows(state: &CurrentState) -> Vec<ProviderObservationRow<'_>> {
  state
    .provider()
    .iter()
    .map(|(key, observation)| ProviderObservationRow { key, observation })
    .collect()
}

/// Write-side unmanaged key plus its position in the application's vector.
///
/// Unlike [`PositionedRow`], this must keep `key` nested: flattening a bare
/// [`RecordKey`] would emit `name`/`ip_version` at the wrong level for [`SCHEMA`].
// RecordKey flattening would inline its fields, so unmanaged keeps an explicit key column.
#[derive(Serialize)]
struct UnmanagedRow<'a> {
  position: usize,
  key: &'a RecordKey,
}

/// Preserve unmanaged-key order while leaving observation data in its own table.
fn unmanaged_rows(state: &CurrentState) -> Vec<UnmanagedRow<'_>> {
  state
    .unmanaged()
    .iter()
    .enumerate()
    .map(|(position, key)| UnmanagedRow { position, key })
    .collect()
}

/// Read-side row of a table keyed by record key (`managed`, `pending_deletion`):
/// the explicit `key` column beside the value's own fields.
#[derive(Deserialize)]
struct KeyedRow<V> {
  key: RecordKey,
  #[serde(flatten)]
  value: V,
}

/// Write-side counterpart of [`KeyedRow`], borrowing the application map.
#[derive(Serialize)]
struct KeyedRowRef<'a, V> {
  key: &'a RecordKey,
  #[serde(flatten)]
  value: &'a V,
}

/// One bindable row per map entry, in key order.
fn keyed_rows<V>(map: &BTreeMap<RecordKey, V>) -> Vec<KeyedRowRef<'_, V>> {
  map
    .iter()
    .map(|(key, value)| KeyedRowRef { key, value })
    .collect()
}

impl Store for SurrealStore {
  /// Read the five snapshot tables together; metadata is checked separately.
  ///
  /// Vector order comes from `position`; provider rows become a keyed map.
  /// A missing singleton router row is expected before the first save and yields
  /// `Observation::default()` (unknown), not an empty successful observation.
  /// Query failures and invalid stored shapes propagate instead of looking empty.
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
    // SurrealDB 3 counts `BEGIN` as statement 0, so the five SELECT results are
    // 1 to 5. ProviderObservation is the read adapter above, preserving both a
    // last successful value and a later read error.
    let provider: Vec<ProviderObservation> = take(&mut response, 4)?;
    let unmanaged: Vec<UnmanagedRecord> = take(&mut response, 5)?;
    let managed: Vec<KeyedRow<ManagedRecord>> = take(&mut response, 6)?;
    let pending: Vec<KeyedRow<PendingDeletion>> = take(&mut response, 7)?;
    Ok(CurrentState {
      declarations: take(&mut response, 1)?,
      desired: take(&mut response, 2)?,
      router: take::<Option<_>>(&mut response, 3)?.unwrap_or_default(),
      provider: provider
        .into_iter()
        .map(|row| {
          (
            row.key,
            Observation {
              value: row.value,
              error: row.error,
            },
          )
        })
        .collect(),
      unmanaged: unmanaged.into_iter().map(|row| row.key).collect(),
      managed: managed
        .into_iter()
        .map(|row| (row.key, row.value))
        .collect(),
      pending_deletions: pending
        .into_iter()
        .map(|row| (row.key, row.value))
        .collect(),
    })
  }

  /// Replace an accepted current snapshot in a single transaction.
  ///
  /// Full replacement intentionally removes rows absent from the new state.
  /// The controller, not this method, decides which stale observations and
  /// unmanaged keys remain useful. `credentials` and `ddns_schema` are untouched.
  /// Bound values keep names/settings out of SQL text; deterministic record IDs
  /// and unique indexes use the same logical keys. Statement errors are checked
  /// as well as transport errors so a rejected replacement is not reported saved.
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
      .bind(("provider", bindable(&provider_rows(state))?))
      .bind(("unmanaged", bindable(&unmanaged_rows(state))?))
      .bind(("managed", bindable(&keyed_rows(state.managed()))?))
      .bind(("pending", bindable(&keyed_rows(state.pending_deletions()))?))
      .await?
      .check()?;
    Ok(())
  }

  /// Refuse a different stored provider without erasing application state.
  ///
  /// First use records the provider name. Later calls compare only that name;
  /// a mismatch fails before any write. Credential changes need no
  /// confirmation because the provider decides access on every call.
  ///
  /// Only `credentials:current` is upserted. The read/compare/upsert sequence
  /// assumes the module's single-writer model; it is not a multi-writer claim.
  async fn check_provider(&self, provider: &ProviderMetadata) -> Result<()> {
    let mut response = self
      .db
      .query("SELECT * OMIT id FROM ONLY credentials:current;")
      .await?
      .check()?;
    let previous: Option<ProviderMetadata> = take(&mut response, 0)?;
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
    // A user without write permission gets no error from SurrealDB 3.3: the
    // statement just changes nothing and returns no row.
    let rows: Vec<serde_json::Value> = take(&mut response, 0)?;
    if rows.len() == 1 {
      Ok(())
    } else {
      Err(Error::WriteRefused)
    }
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthScope {
  /// A server-level user.
  Root,
  /// A user defined on [`ExternalDatabase::namespace`].
  Namespace,
  /// A user defined on [`ExternalDatabase::database`] inside the namespace.
  Database,
}

/// Open the configured store.
///
/// [`DatabaseOptions::Memory`] creates an isolated embedded store; `policy` has
/// no effect on it. [`DatabaseOptions::External`] signs in at the selected
/// scope, selects the namespace and database, then applies the
/// [`SurrealStore::open_with`] schema gate with `policy`.
///
/// This does not check the stored DNS provider: startup must separately call
/// [`Store::check_provider`] before the first provider observation. Connection
/// and login failures are returned without retrying or exiting the process.
/// Before connecting, [`ExternalDatabase::transport`] is checked against the
/// endpoint and its CA file is loaded; a problem is [`Error::Transport`].
pub async fn open(options: &DatabaseOptions, policy: MigrationPolicy) -> Result<SurrealStore> {
  match options {
    DatabaseOptions::Memory => SurrealStore::memory().await,
    DatabaseOptions::External(external) => match connect(external, false).await? {
      Some(db) => SurrealStore::open_with(db, policy).await,
      None => unreachable!("a writable connection always selects its location"),
    },
  }
}

/// Create an isolated preview store from the configured source.
///
/// Compatible persisted state and provider metadata seed the returned
/// in-memory store, migrated there when the source uses an older schema
/// version; an empty or absent source stays unmodified. Root logins
/// inspect namespace and database catalogs before selecting them, and namespace
/// logins inspect the database catalog. Database-scoped login already requires
/// both locations to exist. Missing locations yield an empty preview only when
/// catalog introspection positively confirms absence; permission, connection,
/// authentication and malformed-introspection failures propagate.
///
/// No schema initialization, snapshot save or provider metadata update is issued
/// against the configured source. Call [`Store::check_provider`] on the
/// result before observing providers; its metadata update remains isolated.
pub async fn open_preview(options: &DatabaseOptions) -> Result<SurrealStore> {
  match options {
    DatabaseOptions::Memory => SurrealStore::memory().await,
    DatabaseOptions::External(external) => match connect(external, true).await? {
      Some(db) => SurrealStore::preview(db).await,
      None => SurrealStore::memory().await,
    },
  }
}

/// Connect, refuse a server older than [`MINIMUM_SERVER_VERSION`], and authenticate
/// once, optionally guarding selection against creation.
/// `None` means a read-only source whose namespace or database positively does not exist.
async fn connect(
  external: &ExternalDatabase,
  read_only: bool,
) -> Result<Option<Arc<Surreal<Any>>>> {
  let username = external.username.clone();
  let password = external.password.expose_secret().to_owned();
  let namespace = external.namespace.as_str();
  let database = external.database.as_str();
  let auth = match external.scope {
    AuthScope::Root => DBAuthType::Root(Root { username, password }),
    AuthScope::Namespace => DBAuthType::Namespace(Namespace {
      namespace: namespace.to_owned(),
      username,
      password,
    }),
    AuthScope::Database => DBAuthType::Database(Database {
      namespace: namespace.to_owned(),
      database: database.to_owned(),
      username,
      password,
    }),
  };
  let endpoint =
    url::Url::parse(&external.endpoint).map_err(|_| TransportError::InvalidWebSocketEndpoint)?;
  external.transport.validate_websocket_endpoint(&endpoint)?;
  let db = Arc::new(match external.transport.rustls_config()? {
    Some(tls) => {
      any::connect((
        external.endpoint.as_str(),
        surrealdb::opt::Config::new().rustls(tls),
      ))
      .await?
    }
    None => any::connect(external.endpoint.as_str()).await?,
  });
  let version = db.version().await?;
  if !supported_server(version.major, version.minor) {
    return Err(Error::UnsupportedServer(version.to_string()));
  }
  auth.authenticate(Arc::clone(&db)).await?;
  if read_only {
    if external.scope == AuthScope::Root {
      if !has_definition(&db, "INFO FOR ROOT;", "namespaces", namespace).await? {
        return Ok(None);
      }
      db.use_ns(namespace).await?;
    }
    if external.scope != AuthScope::Database
      && !has_definition(&db, "INFO FOR NS;", "databases", database).await?
    {
      return Ok(None);
    }
  }
  db.use_ns(namespace).use_db(database).await?;
  Ok(Some(db))
}

/// Inspect a catalog without treating missing metadata or query errors as empty.
async fn has_definition(
  db: &Surreal<Any>,
  query: &str,
  category: &str,
  name: &str,
) -> Result<bool> {
  let mut response = db.query(query).await?.check()?;
  let definitions: Option<BTreeMap<String, String>> = take(&mut response, (0, category))?;
  let definitions = definitions.ok_or_else(|| {
    Error::IncompatibleSchema(format!("{category} introspection returned no result"))
  })?;
  Ok(definitions.contains_key(name))
}

#[cfg(test)]
mod server_version_tests {
  use super::supported_server;

  #[test]
  fn servers_older_than_3_3_are_refused() {
    assert!(!supported_server(2, 7));
    assert!(!supported_server(3, 0));
    assert!(!supported_server(3, 2));
    assert!(supported_server(3, 3));
    assert!(supported_server(3, 10));
    assert!(supported_server(4, 0));
  }
}
