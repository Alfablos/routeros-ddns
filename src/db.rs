//! Persistence for the read-only reconciliation loop.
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
//! to **SurrealDB**. [`CredentialMetadata`] fingerprints the **DNS provider**
//! credentials so a retained database is not silently reused with another
//! account. A successful database login does not satisfy that second check.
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
//! 1. Configuration validation distinguishes an explicitly requested internal
//!    database from the implicit default; see [`DBLocation`].
//! 2. [`from_config`] connects, authenticates when external, selects a namespace
//!    and database, and calls [`SurrealStore::open`].
//! 3. `open` initializes an empty database or checks the entire existing schema
//!    without repairing it. Unknown or incompatible databases are rejected.
//! 4. Startup calls [`Store::check_credentials`] before accepting provider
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
//! The selected database is dedicated to this application. Seven ordinary tables
//! replace the old relation/event-driven model:
//!
//! | Table | Purpose and identity | Lifetime |
//! | --- | --- | --- |
//! | `ddns_schema` | `current` holds the supported schema version. | Created during initialization; never rewritten by a cycle. |
//! | `credentials` | `current` holds provider identity, auth method and credential hashes, not secrets. | Updated only by the credential gate. |
//! | `declarations` | One explicitly supplied declaration per `(record key, source)`. Keeps lower-priority inputs available for fallback. | Replaced by each accepted snapshot. |
//! | `desired` | One effective target per record key, with supplying sources and any blocked reason. | Replaced by each accepted snapshot. |
//! | `router_observation` | `current` holds the router address/unavailability snapshot and read error. | Replaced by each accepted snapshot, retaining a stale value when supplied by the controller. |
//! | `provider_observations` | One lookup result per record key; its value is a list of actual provider records. | Replaced by each accepted snapshot, including retained observations for unmanaged keys. |
//! | `unmanaged` | Keys previously managed but no longer requested. Enables reporting without treating them as desired. | Replaced by each accepted snapshot; not a deletion queue. |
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
//! [`Store::save`] replaces the five snapshot tables in one transaction rather
//! than maintaining a second incremental reconciliation algorithm in SQL.
//! This makes omissions remove old snapshot rows and makes a failed write roll
//! back the replacement, at the cost of rewriting the complete state each cycle.
//! The SQL `DELETE`s delete application state only, never provider records.
//! [`Store::load`] reads those tables in one transaction. Credentials and schema
//! metadata are deliberately outside the snapshot replacement.
//!
//! Use one application writer per selected database. Sharing the connection via
//! `Arc` is a lifetime convenience, not a multi-writer protocol: a second writer
//! can replace the first writer's snapshot, and credential comparison followed by
//! update is not an atomic cross-process claim.
//!
//! Schema reuse is fail-closed: the version marker alone is insufficient. `open`
//! checks table names and actual definitions, including fields, indexes, events
//! and permissions, so a legacy cleanup event or missing uniqueness constraint
//! cannot silently change behavior. There is no migration or automatic reset;
//! a schema change requires an explicit compatibility decision and, for an
//! incompatible database, a separate fresh database.
//!
//! Maintenance checks live in `tests/storage.rs` (round trips, rollback,
//! compatibility, retained-state reopening and credentials) and
//! `tests/reconciliation.rs` (cycles using a real isolated store). Startup tests
//! also check that rejected credentials leave retained state unchanged.
//! External server authentication needs a separate deployment check.
//! Keep field shapes and the private database serialization structs below aligned
//! with the application state types.
//! Generate the adapter documentation as well as the public API with
//! `cargo doc --no-deps --document-private-items`.
//!
use crate::ddns::state::{
  CredentialMetadata, CurrentState, Observation, ProviderRecord, RecordKey,
};
use clap::builder::PossibleValue;
use clap::{Args, ValueEnum};
use config::ConfigError;
use serde::{Deserialize, Serialize};
use base16ct::HexDisplay;
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::{Display, Formatter};
use std::sync::Arc;
use surrealdb::engine::any::{self, Any};
use surrealdb::opt::auth::{Database, Jwt, Namespace, Root};
use surrealdb::{Connection, Surreal};

/// Namespace used by embedded stores and by external connections when omitted.
pub const DEFAULT_NAMESPACE: &str = "ddns";
/// Database selected within the namespace when no database name is supplied.
pub const DEFAULT_DATABASE: &str = "ddns";
/// Storage operations return errors to the caller; they never exit the process.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Storage location plus whether internal storage was explicitly requested.
///
/// Configuration validation may infer `External` from connection options when
/// the location is `InternalDefault`. The same options conflict with an explicit
/// `Internal` choice. Both internal variants use the same embedded engine once
/// that validation has completed.
#[derive(Clone, ValueEnum)]
pub enum DBLocation {
  /// Connect to an independently running SurrealDB service.
  External,
  // The user passed "internal" as a parameter
  Internal,
  // The user did not pass a parameter, so we use the default value
  InternalDefault,
}

impl DBLocation {
  pub fn as_str(&self) -> &str {
    match self {
      Self::External => "external",
      Self::Internal => "internal",
      Self::InternalDefault => "internal-default",
    }
  }
}

impl Display for DBLocation {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    f.write_str(self.as_str())
  }
}

/// SurrealDB login scope and the borrowed credentials needed for that scope.
///
/// Equality and ordering compare **scope only**, not usernames or passwords.
/// The order is database < namespace < root < memory: narrower scopes need more
/// names. Configuration validation uses it to reject a requested scope when
/// those names are missing. This is not an ordering of credential trust.
#[derive(Clone)]
pub enum DBAuthType<'a> {
  /// Embedded storage needs no sign-in and returns no authentication token.
  Memory,
  /// Server-level credentials; namespace/database selection happens afterward.
  Root(Root<'a>),
  /// Credentials scoped to a database within a namespace.
  Database(Database<'a>),
  /// Credentials scoped to a namespace, not a particular database.
  Namespace(Namespace<'a>),
}

impl<'a> DBAuthType<'a> {
  /// Infer the most specific external login scope from explicitly supplied names.
  ///
  /// Requires username and password for every result. A database name without
  /// its namespace cannot identify a database-scoped user, so it falls back to
  /// root. This only chooses a scope; it neither connects nor signs in.
  pub fn from_raw(
    database: &Option<&'a String>,
    namespace: &Option<&'a String>,
    username: &Option<&'a String>,
    password: &Option<&'a String>,
  ) -> std::result::Result<Self, ConfigError> {
    // All external authentication scopes require both credentials; in-memory
    // connections use DBAuthType::Memory and do not go through this constructor.
    let username = username
      .ok_or_else(|| ConfigError::NotFound("An external database username is required".into()))?;
    let password = password
      .ok_or_else(|| ConfigError::NotFound("An external database password is required".into()))?;
    // Select the most specific scope supported by the supplied names: database
    // authentication needs both a database and its namespace; a namespace alone
    // selects namespace authentication. Without a namespace, use root credentials
    // even if a database name was supplied, since that name cannot identify a scope.
    Ok(match (database, namespace) {
      (Some(database), Some(namespace)) => Self::Database(Database {
        database,
        namespace,
        username,
        password,
      }),
      (_, Some(namespace)) => Self::Namespace(Namespace {
        namespace,
        username,
        password,
      }),
      _ => Self::Root(Root { username, password }),
    })
  }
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
  /// The selected namespace/database is set separately by [`from_config`].
  pub async fn authenticate<C: Connection>(
    self,
    db: Arc<Surreal<C>>,
  ) -> surrealdb::Result<Option<Jwt>> {
    match self {
      Self::Memory => Ok(None),
      Self::Root(auth) => db.signin(auth).await.map(Some),
      Self::Namespace(auth) => db.signin(auth).await.map(Some),
      Self::Database(auth) => db.signin(auth).await.map(Some),
    }
  }
  /// Construct a scope-only comparison value with empty credential fields.
  ///
  /// Used by configuration validation to compare a requested scope with the
  /// scope supported by supplied names. Do not use this value to authenticate;
  /// the empty strings are not fallback credentials.
  pub fn fake_from_str(value: &'a str) -> std::result::Result<Self, String> {
    match value {
      "memory" => Ok(Self::Memory),
      "root" => Ok(Self::Root(Root {
        username: "",
        password: "",
      })),
      "namespace" => Ok(Self::Namespace(Namespace {
        namespace: "",
        username: "",
        password: "",
      })),
      "database" => Ok(Self::Database(Database {
        namespace: "",
        database: "",
        username: "",
        password: "",
      })),
      _ => Err("Unknown database authentication method".into()),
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

impl Display for DBAuthType<'_> {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    f.write_str(self.as_str())
  }
}
impl PartialEq for DBAuthType<'_> {
  fn eq(&self, other: &Self) -> bool {
    self.rank() == other.rank()
  }
}
impl Eq for DBAuthType<'_> {}
impl PartialOrd for DBAuthType<'_> {
  fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
    Some(self.cmp(other))
  }
}
impl Ord for DBAuthType<'_> {
  fn cmp(&self, other: &Self) -> Ordering {
    self.rank().cmp(&other.rank())
  }
}

/// Optional CLI database settings, before environment merging and validation.
///
/// `None` preserves omission so configuration can distinguish inferred choices
/// from explicit requests. This type is input configuration, not persisted state.
///
/// This group deliberately disables Clap's automatic command descriptions:
/// these Rustdoc paragraphs describe a Rust input type, not the whole program.
/// The top-level CLI owns its operator-facing `--help` description.
#[derive(Args)]
#[command(about = None, long_about = None)]
pub struct DBConfig {
  #[arg(long, visible_aliases = ["database-type"])]
  pub db_type: Option<DBLocation>,
  #[arg(long, visible_aliases = ["database-user", "db-username", "database-username"])]
  pub db_user: Option<String>,
  /// Authentication scope for an external database.
  #[arg(long, visible_aliases = ["database-auth-type", "database-authentication-type"], value_parser = [PossibleValue::new("root"), PossibleValue::new("database"), PossibleValue::new("namespace")])]
  pub db_auth_type: Option<String>,
  #[arg(long, visible_aliases = ["database-endpoint"])]
  pub db_endpoint: Option<String>,
  #[arg(long, visible_aliases = ["database-passord", "db-pass", "database-password"])]
  pub db_password: Option<String>,
  #[arg(long, visible_aliases = ["db", "db-name", "database-name", "dbname"])]
  pub database: Option<String>,
  #[arg(long, visible_aliases = ["database-namespace", "ns"])]
  pub db_namespace: Option<String>,
}

/// Connection, serialization, compatibility, and credential-gate failures.
///
/// Schema mismatches are refusals, not requests to reset the database.
/// Credential diagnostics intentionally omit the supplied secrets.
#[derive(Debug, thiserror::Error)]
pub enum Error {
  #[error("Database error: {0}")]
  Database(#[source] Box<surrealdb::Error>),
  #[error("Database configuration error: {0}")]
  Configuration(#[source] Box<ConfigError>),
  #[error("State serialization error: {0}")]
  Serialization(#[from] serde_json::Error),
  #[error(
    "Incompatible database: {0}; use a fresh, separate database (no migration or reset is performed)"
  )]
  IncompatibleSchema(String),
  #[error("Invalid effective DNS authentication configuration")]
  CredentialConfig,
  #[error(
    "DNS credentials changed: this may be a credential rotation or a different account. Use --force-credentials only to confirm these credentials belong with the stored state"
  )]
  CredentialMismatch,
  #[error(
    "The stored DNS provider differs from the configured provider; use a separate database. --force-credentials cannot change providers"
  )]
  ProviderMismatch,
}

impl From<surrealdb::Error> for Error {
  fn from(error: surrealdb::Error) -> Self {
    Self::Database(Box::new(error))
  }
}
impl From<ConfigError> for Error {
  fn from(error: ConfigError) -> Self {
    Self::Configuration(Box::new(error))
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
  /// Replace the complete snapshot atomically, leaving credentials/schema intact.
  /// An error must not expose a partially replaced snapshot.
  fn save(&self, state: &CurrentState) -> impl Future<Output = Result<()>> + Send;
  /// Compare and, on acceptance, persist provider credential metadata.
  ///
  /// Call before accepting provider observations. `force` acknowledges a known
  /// credential/method change but never permits a different provider. Refusal
  /// leaves the existing metadata and snapshot untouched.
  fn check_credentials(
    &self,
    credentials: &CredentialMetadata,
    force: bool,
  ) -> impl Future<Output = Result<()>> + Send;
}

/// SurrealDB implementation of [`Store`] using one selected namespace/database.
///
/// Clones share the connection and its selected state; they do not create new
/// databases. Callers must not change that connection's selection while in use.
#[derive(Clone)]
pub struct SurrealStore {
  db: Arc<Surreal<Any>>,
}

/// Version of the storage contract, checked alongside the actual definitions.
/// Incrementing this is not a migration; unsupported versions are rejected.
const SCHEMA_VERSION: u32 = 1;
/// Exact allowed table set. Additional tables are rejected even if empty because
/// this store owns a dedicated database, not a subset of a shared application's
/// schema. See the module-level table guide for each table's purpose/lifetime.
const TABLES: [&str; 7] = [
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
///   `credentials.provider/method/fingerprints` protect reuse across runs.
///   Fingerprints are a map keyed by normalized zone (or `global` for global-key
///   auth), so adding a zone does not change the identity of existing zones.
/// - `key.name` and `key.ip_version` mirror [`RecordKey`]. SQL record IDs are
///   derived from this key (plus source for declarations); DNS-provider IDs are
///   data inside observation values, never the identity of a desired record.
/// - `position` preserves the order of Rust vectors across a database round trip.
///   It is not a timestamp, revision, or source-priority rank.
/// - `declarations.interface/source` retain where each request came from;
///   optional `ttl/proxied/comment/no_delete` retain exactly what it supplied.
///   Uniqueness on `(key, source)` allows cross-source declarations but not two
///   declarations of the same record within a source.
/// - `desired.interface/address` is the resolved target; an absent address and
///   `blocked` reason represent an unusable mapping rather than reusing an old IP.
///   `sources` maps each resolved field to its supplying source. Optional provider
///   settings still mean "not requested"; `no_delete` is required because its
///   default has already been resolved in Rust. This does not enable deletion.
/// - Observation `value/error` fields implement the four states in the module
///   guide. Router `value` contains interface-to-address and unavailability maps.
///   Provider `value` is a list: one lookup can return multiple provider records,
///   and storing all of them avoids silently choosing one. A successful empty
///   list differs from an absent value or failed read.
/// - `unmanaged` stores only a key and order. The separate provider-observation
///   table supplies any retained observed values for reporting that key.
///
/// `SCHEMAFULL` constrains the outer row shape. `FLEXIBLE` is limited to maps with
/// dynamic keys and nested observation payloads; Rust types handle their internal
/// meaning. Map value types are constrained where uniform (`fingerprints` and
/// `sources`). Unique key indexes reinforce the one-row-per-logical-key rule.
/// Domain normalization, IPv4 support, source precedence, and provider capability
/// validation stay in Rust instead of being duplicated as database events.
// Only structural constraints live here. Reconciliation and source policy stay in Rust.
const SCHEMA: &str = r#"
DEFINE TABLE ddns_schema TYPE NORMAL SCHEMAFULL;
DEFINE FIELD version ON ddns_schema TYPE int;
DEFINE TABLE credentials TYPE NORMAL SCHEMAFULL;
DEFINE FIELD provider ON credentials TYPE string;
DEFINE FIELD method ON credentials TYPE string;
DEFINE FIELD fingerprints ON credentials FLEXIBLE TYPE object;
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
DEFINE FIELD sources ON desired FLEXIBLE TYPE object;
DEFINE FIELD sources.* ON desired TYPE string;
DEFINE FIELD blocked ON desired TYPE option<string>;
DEFINE INDEX desired_key ON desired FIELDS key UNIQUE;
DEFINE TABLE router_observation TYPE NORMAL SCHEMAFULL;
DEFINE FIELD value ON router_observation FLEXIBLE TYPE option<object>;
DEFINE FIELD error ON router_observation TYPE option<string>;
DEFINE TABLE provider_observations TYPE NORMAL SCHEMAFULL;
DEFINE FIELD key ON provider_observations TYPE object;
DEFINE FIELD key.name ON provider_observations TYPE string;
DEFINE FIELD key.ip_version ON provider_observations TYPE int;
DEFINE FIELD value ON provider_observations FLEXIBLE TYPE option<array>;
DEFINE FIELD value.* ON provider_observations FLEXIBLE TYPE object;
DEFINE FIELD error ON provider_observations TYPE option<string>;
DEFINE INDEX provider_key ON provider_observations FIELDS key UNIQUE;
DEFINE TABLE unmanaged TYPE NORMAL SCHEMAFULL;
DEFINE FIELD position ON unmanaged TYPE int;
DEFINE FIELD key ON unmanaged TYPE object;
DEFINE FIELD key.name ON unmanaged TYPE string;
DEFINE FIELD key.ip_version ON unmanaged TYPE int;
DEFINE INDEX unmanaged_key ON unmanaged FIELDS key UNIQUE;
"#;

/// Decoded `INFO FOR DB` / `INFO FOR TABLE` metadata, not application rows.
///
/// The outer key is a definition category (e.g. `tables`, `fields`, `indexes`,
/// `events`); each inner map associates a definition name with its formatted
/// SurrealQL definition. `open` compares these definitions with [`SCHEMA`] to
/// detect structural drift that the stored version number cannot reveal.
type SchemaInfo = BTreeMap<String, BTreeMap<String, String>>;

impl SurrealStore {
  /// Create a fresh embedded database and initialize it through the same schema
  /// gate as external databases. Each call is isolated; keep the connection
  /// alive to simulate a restart rather than calling this again.
  pub async fn memory() -> Result<Self> {
    let db = Arc::new(any::connect("memory").await?);
    db.use_ns(DEFAULT_NAMESPACE)
      .use_db(DEFAULT_DATABASE)
      .await?;
    Self::open(db).await
  }

  /// Open a selected connection without modifying any existing unrecognized schema or data.
  /// Keeping this connection alive permits reopening an embedded database in tests.
  ///
  /// The caller must already have authenticated and selected a namespace/database.
  /// Initialization is allowed only when no tables or other unrecognized
  /// definitions exist; existing users/access definitions are allowed because
  /// external database authentication may require them.
  ///
  /// Reuse requires the exact table set, a supported `ddns_schema:current`
  /// version, and matching table/field/index/event definitions. All checks on an
  /// existing database are read-only. Missing introspection results are errors,
  /// not evidence that the database is empty.
  ///
  /// Definitions are compared after formatting the local schema through the
  /// SurrealDB parser. Sets remove ordering differences, not semantic differences.
  /// This conservative check can reject a server/SDK formatting difference or
  /// deliberate customization; it does not attempt to prove schema equivalence.
  /// Callers receive [`Error::IncompatibleSchema`] rather than an automatic repair.
  pub async fn open(db: Arc<Surreal<Any>>) -> Result<Self> {
    if !Self::has_compatible_schema(&db).await? {
      // The schema and marker must appear together or not at all.
      db.query("BEGIN TRANSACTION;")
        .query(SCHEMA)
        .query("CREATE ddns_schema:current CONTENT { version: $version };")
        .query("COMMIT TRANSACTION;")
        .bind(("version", SCHEMA_VERSION))
        .await?
        .check()?;
    }
    Ok(Self { db })
  }

  /// Copy a selected source into a fresh in-memory store without writing to it.
  ///
  /// Empty sources stay empty, including their schema and namespace/database
  /// definitions. Existing sources pass the same read-only compatibility gate
  /// as [`Self::open`]; incompatible schema and read failures are returned
  /// without repair. The snapshot and credential fingerprints are copied, so
  /// [`Store::check_credentials`] enforces the usual continuity rules on the
  /// result, but saves and forced replacements affect only its isolated database.
  ///
  /// The source must already be authenticated and selected. Its connection is
  /// not retained by the returned store. Copying assumes the same single-writer
  /// model as normal startup; it is not a backup of a concurrently changing DB.
  pub async fn preview(db: Arc<Surreal<Any>>) -> Result<Self> {
    if !Self::has_compatible_schema(&db).await? {
      return Self::memory().await;
    }
    let source = Self { db };
    let state = source.load().await?;
    let mut response = source
      .db
      .query("SELECT * FROM ONLY credentials:current;")
      .await?
      .check()?;
    let credentials: Option<CredentialMetadata> = response.take(0)?;
    let preview = Self::memory().await?;
    preview.save(&state).await?;
    if let Some(credentials) = credentials {
      preview.check_credentials(&credentials, false).await?;
    }
    Ok(preview)
  }

  /// Read-only schema gate: `false` means empty, `true` means compatible.
  async fn has_compatible_schema(db: &Surreal<Any>) -> Result<bool> {
    let mut response = db.query("INFO FOR DB;").await?.check()?;
    let info: Option<SchemaInfo> = response.take(0)?;
    let info = info.ok_or_else(|| {
      Error::IncompatibleSchema("database introspection returned no result".into())
    })?;
    // Existing authentication definitions are legitimate in an external database.
    if info.iter().any(|(kind, definitions)| {
      !matches!(kind.as_str(), "tables" | "users" | "accesses") && !definitions.is_empty()
    }) {
      return Err(Error::IncompatibleSchema(
        "unrecognized database definitions".into(),
      ));
    }
    let tables = info.get("tables").ok_or_else(|| {
      Error::IncompatibleSchema("database table information is unavailable".into())
    })?;
    if tables.is_empty() {
      return Ok(false);
    }
    if tables.keys().map(String::as_str).collect::<BTreeSet<_>>() != BTreeSet::from(TABLES) {
      return Err(Error::IncompatibleSchema(
        "unrecognized application tables".into(),
      ));
    }
    let mut response = db
      .query("SELECT VALUE version FROM ONLY ddns_schema:current;")
      .await?
      .check()?;
    let version: Option<u32> = response.take(0)?;
    if version != Some(SCHEMA_VERSION) {
      return Err(Error::IncompatibleSchema(
        "missing or unsupported schema version".into(),
      ));
    }
    // Collect both table definitions and their contents. Checking just names
    // and version would miss edited fields, dropped indexes, or added events.
    let mut actual: BTreeSet<String> = tables.values().cloned().collect();
    for table in TABLES {
      let mut response = db
        .query(format!("INFO FOR TABLE {table};"))
        .await?
        .check()?;
      let info: Option<SchemaInfo> = response.take(0)?;
      let info = info.ok_or_else(|| {
        Error::IncompatibleSchema("table introspection returned no result".into())
      })?;
      actual.extend(info.into_values().flat_map(BTreeMap::into_values));
    }
    // INFO and the parser format the same AST, including assertions and permissions.
    // Comparing actual definitions (not only the marker) catches missing constraints/events.
    let expected: BTreeSet<String> = surrealdb::sql::parse(SCHEMA)
      .map_err(|error| Error::IncompatibleSchema(format!("invalid application schema: {error}")))?
      .0
      .0
      .into_iter()
      .map(|statement| statement.to_string())
      .collect();
    if actual != expected {
      return Err(Error::IncompatibleSchema(
        "actual table definitions do not match this application schema".into(),
      ));
    }
    Ok(true)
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
/// automatic `id` column is intentionally ignored; the explicit key is the
/// portable application identity. Fields are explicit rather than flattened so
/// the SurrealDB result deserializer can skip `id` without buffering its enum.
// No #[serde(flatten)] here: flattening buffers the row into serde's Content,
// which rejects the record-id enum in the id column that SELECT returns.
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
// state before binding `CONTENT $row`. This avoids a SQL object-combination step
// (the attempted object::extend operation is unavailable in the targeted engine).
// Converting them to serde_json::Value below still allocates the bound payload;
// borrowing here avoids first cloning all the application records as well.
//
// Write-side flattening only serializes our own fields, with no SurrealDB `id`.
// It is therefore separate from the read-side representation above, where an
// extra `id` enum must be ignored safely.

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
      SELECT * FROM declarations ORDER BY position;
      SELECT * FROM desired ORDER BY position;
      SELECT * FROM ONLY router_observation:current;
      SELECT * FROM provider_observations;
      SELECT * FROM unmanaged ORDER BY position;
      COMMIT TRANSACTION;
    "#,
      )
      .await?
      .check()?;
    // Response indexes follow the five SELECT statements (transaction commands
    // contribute no data result). ProviderObservation is the read adapter above,
    // preserving both a last successful value and a later read error.
    let provider: Vec<ProviderObservation> = response.take(3)?;
    let unmanaged: Vec<UnmanagedRecord> = response.take(4)?;
    Ok(CurrentState {
      declarations: response.take(0)?,
      desired: response.take(1)?,
      router: response.take::<Option<_>>(2)?.unwrap_or_default(),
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
      FOR $row IN $declarations {
        CREATE type::thing('declarations', { key: $row.key, source: $row.source }) CONTENT $row;
      };
      FOR $row IN $desired {
        CREATE type::thing('desired', $row.key) CONTENT $row;
      };
      CREATE router_observation:current CONTENT $router;
      FOR $row IN $provider {
        CREATE type::thing('provider_observations', $row.key) CONTENT $row;
      };
      FOR $row IN $unmanaged {
        CREATE type::thing('unmanaged', $row.key) CONTENT $row;
      };
      COMMIT TRANSACTION;
    "#,
      )
      .bind((
        "declarations",
        serde_json::to_value(positioned(state.declarations()))?,
      ))
      .bind((
        "desired",
        serde_json::to_value(positioned(state.desired()))?,
      ))
      .bind(("router", serde_json::to_value(state.router())?))
      .bind(("provider", serde_json::to_value(provider_rows(state))?))
      .bind(("unmanaged", serde_json::to_value(unmanaged_rows(state))?))
      .await?
      .check()?;
    Ok(())
  }

  /// Enforce DNS credential continuity without erasing application state.
  ///
  /// First use establishes metadata. A new zone is accepted, but a changed
  /// fingerprint for a known key or an auth-method switch requires `force`.
  /// Provider mismatch always fails before any write. When the method is
  /// unchanged, removed zone hashes are retained so remove/re-add cannot bypass
  /// the known-token check; a forced method switch replaces that method's map.
  ///
  /// Only `credentials:current` is upserted. This is an operator acknowledgement,
  /// not proof that remote credentials are valid or identify the same account.
  /// The read/compare/upsert sequence assumes the module's single-writer model.
  async fn check_credentials(&self, credentials: &CredentialMetadata, force: bool) -> Result<()> {
    let mut response = self
      .db
      .query("SELECT * FROM ONLY credentials:current;")
      .await?
      .check()?;
    let previous: Option<CredentialMetadata> = response.take(0)?;
    let mut accepted = credentials.clone();
    if let Some(previous) = previous {
      if previous.provider != credentials.provider {
        return Err(Error::ProviderMismatch);
      }
      let method_changed = previous.method != credentials.method;
      let replaced = credentials.fingerprints.iter().any(|(zone, fingerprint)| {
        previous
          .fingerprints
          .get(zone)
          .is_some_and(|stored| stored != fingerprint)
      });
      if (method_changed || replaced) && !force {
        return Err(Error::CredentialMismatch);
      }
      if !method_changed {
        // Remember removed zones too: re-adding a different known token still requires confirmation.
        accepted.fingerprints = previous.fingerprints;
        accepted
          .fingerprints
          .extend(credentials.fingerprints.clone());
      }
    }
    self
      .db
      .query("UPSERT credentials:current CONTENT $credentials;")
      .bind(("credentials", accepted))
      .await?
      .check()?;
    Ok(())
  }
}

// Config parsing lives in the storage module: it reports failures through the
// storage error type and must not make the state module depend on storage.
impl CredentialMetadata {
  /// Canonical SHA256 fingerprints of the effective DNS authentication configuration.
  ///
  /// Input is the already merged `dns` configuration, not raw CLI/environment
  /// values. Global-key mode hashes the JSON tuple `(provider, method, email,
  /// key)` under `global`. Token mode hashes `(provider, method, token)` for
  /// each normalized zone separately. JSON tuple encoding keeps component
  /// boundaries unambiguous; source ordering never enters the bytes being hashed.
  ///
  /// Zone names are trimmed, lowercased, and stripped of trailing dots, with
  /// normalization collisions rejected. Hashing each zone independently permits
  /// additions without invalidating unchanged zones; there is no aggregate hash.
  /// Provider identity is lowercased, but secret/email bytes are not rewritten.
  ///
  /// Only digests are returned for storage. These unsalted fingerprints detect
  /// equality, not encrypt credentials or verify remote account ownership.
  /// Malformed authentication yields a generic error to avoid echoing secrets.
  pub fn from_config(config: &config::Config) -> Result<Self> {
    // Never attach deserializer input/errors here: malformed auth can contain secrets.
    let invalid = || Error::CredentialConfig;
    let provider = config
      .get_string("dns.provider")
      .map_err(|_| invalid())?
      .to_ascii_lowercase();
    let method = config.get_string("dns.auth.type").map_err(|_| invalid())?;
    let zones: BTreeMap<String, String> = config.get("dns.auth.zones").map_err(|_| invalid())?;
    let mut fingerprints = BTreeMap::new();
    match method.as_str() {
      "global_api_key" => {
        if zones.len() != 1 {
          return Err(invalid());
        }
        let (email, key) = zones
          .get("global")
          .and_then(|credentials| credentials.split_once(':'))
          .ok_or_else(invalid)?;
        if email.is_empty() || key.is_empty() {
          return Err(invalid());
        }
        let bytes = serde_json::to_vec(&(&provider, &method, email, key))?;
        let hex = HexDisplay(&Sha256::digest(bytes));
        fingerprints.insert("global".into(), format!("{:x}", hex));
      }
      "api_token" => {
        if zones.is_empty() {
          return Err(invalid());
        }
        for (zone, token) in zones {
          let zone = zone.trim().trim_end_matches('.').to_ascii_lowercase();
          if zone.is_empty() || token.is_empty() {
            return Err(invalid());
          }
          let bytes = serde_json::to_vec(&(&provider, &method, token))?;
          let hex = HexDisplay(&Sha256::digest(bytes));
          if fingerprints
            .insert(zone, format!("{:x}", hex))
            .is_some()
          {
            return Err(invalid());
          }
        }
      }
      _ => return Err(invalid()),
    }
    Ok(Self::new(provider, method, fingerprints))
  }
}

/// Connect using the merged, validated `database` configuration map.
///
/// Normally called after [`crate::configuration::parse_db_config`], which handles
/// CLI/environment consistency. Missing/internal type selects isolated memory;
/// external type requires endpoint, username and password. Explicit `auth_type`
/// overrides inference, but namespace/database scopes still require their names.
///
/// Authentication scope and selected data location are separate: root credentials
/// can select a named database, and default namespace/database names are applied
/// to selection without fabricating the names needed for scoped authentication.
/// Login happens before namespace/database selection and the `open` schema gate.
///
/// This does not check DNS credential fingerprints: startup must separately call
/// [`Store::check_credentials`] before the first provider observation. Connection
/// and login failures are returned without retrying or exiting the process.
pub async fn from_config(config: HashMap<String, String>) -> Result<SurrealStore> {
  match connect_from_config(&config, false).await? {
    Some(db) => SurrealStore::open(db).await,
    None => SurrealStore::memory().await,
  }
}

/// Create an isolated preview store using the normal connection/auth defaults.
///
/// Compatible persisted state and credential fingerprints seed the returned
/// in-memory store; an empty or absent source stays unmodified. Root logins
/// inspect namespace and database catalogs before selecting them, and namespace
/// logins inspect the database catalog. Database-scoped login already requires
/// both locations to exist. Missing locations yield an empty preview only when
/// catalog introspection positively confirms absence; permission, connection,
/// authentication and malformed-introspection failures propagate.
///
/// No schema initialization, snapshot save or credential replacement is issued
/// against the configured source. Call [`Store::check_credentials`] on the
/// result before observing providers; even forced changes remain isolated.
pub async fn preview_from_config(config: HashMap<String, String>) -> Result<SurrealStore> {
  match connect_from_config(&config, true).await? {
    Some(db) => SurrealStore::preview(db).await,
    None => SurrealStore::memory().await,
  }
}

/// Connect and authenticate once, optionally guarding selection against creation.
/// `None` means internal storage or a positively absent read-only source.
async fn connect_from_config(
  config: &HashMap<String, String>,
  read_only: bool,
) -> Result<Option<Arc<Surreal<Any>>>> {
  let required = |key: &str| -> Result<&str> {
    config
      .get(key)
      .map(String::as_str)
      .ok_or_else(|| ConfigError::NotFound(format!("database.{key}")).into())
  };
  match config.get("type").map(String::as_str).unwrap_or("internal") {
    "internal" | "internal-default" => Ok(None),
    "external" => {
      let username = required("user")?;
      let password = required("password")?;
      let namespace = config
        .get("namespace")
        .map(String::as_str)
        .unwrap_or(DEFAULT_NAMESPACE);
      let database = config
        .get("name")
        .map(String::as_str)
        .unwrap_or(DEFAULT_DATABASE);
      let inferred = DBAuthType::from_raw(
        &config.get("name"),
        &config.get("namespace"),
        &config.get("user"),
        &config.get("password"),
      )?;
      let auth = match config
        .get("auth_type")
        .map(String::as_str)
        .unwrap_or(inferred.as_str())
      {
        "root" => DBAuthType::Root(Root { username, password }),
        "namespace" => DBAuthType::Namespace(Namespace {
          namespace: required("namespace")?,
          username,
          password,
        }),
        "database" => DBAuthType::Database(Database {
          namespace: required("namespace")?,
          database: required("name")?,
          username,
          password,
        }),
        _ => {
          return Err(
            ConfigError::Message("Unsupported database authentication scope".into()).into(),
          );
        }
      };
      let db = Arc::new(any::connect(required("endpoint")?).await?);
      let root_scope = matches!(&auth, DBAuthType::Root(_));
      let namespace_scope = matches!(&auth, DBAuthType::Namespace(_));
      auth.authenticate(Arc::clone(&db)).await?;
      if read_only {
        if root_scope {
          if !has_definition(&db, "INFO FOR ROOT;", "namespaces", namespace).await? {
            return Ok(None);
          }
          db.use_ns(namespace).await?;
        }
        if (root_scope || namespace_scope)
          && !has_definition(&db, "INFO FOR NS;", "databases", database).await?
        {
          return Ok(None);
        }
      }
      db.use_ns(namespace).use_db(database).await?;
      Ok(Some(db))
    }
    _ => Err(ConfigError::Message("Unsupported database type".into()).into()),
  }
}

/// Inspect a catalog without treating missing metadata or query errors as empty.
async fn has_definition(
  db: &Surreal<Any>,
  query: &str,
  category: &str,
  name: &str,
) -> Result<bool> {
  let mut response = db.query(query).await?.check()?;
  let definitions: Option<BTreeMap<String, String>> = response.take((0, category))?;
  let definitions = definitions.ok_or_else(|| {
    Error::IncompatibleSchema(format!("{category} introspection returned no result"))
  })?;
  Ok(definitions.contains_key(name))
}
