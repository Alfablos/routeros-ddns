//! Schema versions, the exact schema check, and migrations between versions.
//!
//! [`SurrealStore`](super::SurrealStore) calls this module when it opens or
//! previews a database. The policy that decides *whether* a migration may run is
//! [`MigrationPolicy`](super::MigrationPolicy); this module decides *how* it runs.
//!
//! # How a migration runs
//!
//! A database at version N is migrated to the application's version M in one
//! interactive transaction (SurrealDB `begin` / `commit` / `cancel`):
//!
//! 1. [`inspect`] confirms, read-only, that the database matches version N
//!    exactly: the table set, the version marker and every table, field, index
//!    and event definition. A database that does not match is refused, never
//!    repaired.
//! 2. Inside the transaction, every step N+1 … M runs and the version marker is
//!    set to M.
//! 3. Still inside the transaction, the definitions are read back and compared
//!    with version M's schema. `INFO` inside a transaction sees that
//!    transaction's own definitions.
//! 4. Only when steps 2 and 3 succeed does the transaction commit. Any failure,
//!    a row that cannot be converted or definitions that do not match, cancels
//!    the transaction, definitions included, and the database stays at version N.
//!
//! # Adding a schema version
//!
//! Version 1 is the only version, so no migration step exists yet.
//!
//! Append a [`Version`] to [`VERSIONS`] with the complete new schema and the
//! step from the previous version, and raise
//! [`SCHEMA_VERSION`](super::SCHEMA_VERSION). Keep every earlier version
//! unchanged: they describe databases that already exist. The unit tests check
//! that the versions are contiguous and that every step produces its version.
use super::{Error, Result, SCHEMA, SchemaMigration, TABLES, take};
use std::collections::{BTreeMap, BTreeSet};
use surrealdb::engine::any::{self, Any};
use surrealdb::method::Transaction;
use surrealdb::types::Value;
use surrealdb::{IndexedResults, Surreal};

/// Decoded `INFO FOR DB` / `INFO FOR TABLE` metadata, not application rows.
///
/// The outer key is a definition category (e.g. `tables`, `fields`, `indexes`,
/// `events`); each inner map associates a definition name with its formatted
/// SurrealQL definition. [`inspect`] compares these definitions with a
/// version's schema to detect structural drift that the stored version number
/// cannot reveal.
type SchemaInfo = BTreeMap<String, BTreeMap<String, String>>;

/// The entries of `INFO` that hold no definitions, only in SurrealDB 4: the
/// compatibility level of the database, and the state of `MIGRATE EXISTING ROWS`,
/// a statement that no schema version uses. A SurrealDB 3 server does not send them.
const NOT_DEFINITIONS: [&str; 2] = ["compatibility", "migrations"];

/// Read one `INFO` result. An entry of unknown shape is an error, so that a
/// future kind of definition cannot pass the schema check unseen.
fn schema_info(response: &mut IndexedResults, index: usize) -> Result<SchemaInfo> {
  let info: Option<BTreeMap<String, serde_json::Value>> = take(response, index)?;
  info
    .ok_or_else(|| Error::IncompatibleSchema("schema introspection returned no result".into()))?
    .into_iter()
    .filter(|(kind, _)| !NOT_DEFINITIONS.contains(&kind.as_str()))
    .map(
      |(kind, definitions)| match serde_json::from_value(definitions) {
        Ok(definitions) => Ok((kind, definitions)),
        Err(_) => Err(Error::IncompatibleSchema(format!(
          "unrecognized {kind} in the schema introspection"
        ))),
      },
    )
    .collect()
}

/// One schema version: its complete definitions and how to reach it.
pub(super) struct Version {
  /// The value stored in `ddns_schema:current`.
  pub(super) number: u32,
  /// The exact table set of this version.
  pub(super) tables: &'static [&'static str],
  /// Every definition of this version, as created in an empty database.
  pub(super) schema: &'static str,
  /// SurrealQL that turns the previous version, definitions and rows, into
  /// this one. Empty for the first version. It runs inside the migration
  /// transaction, so it must not contain transaction statements.
  pub(super) step: &'static str,
}

/// Every schema version this application can open or migrate from, oldest first.
pub(super) const VERSIONS: &[Version] = &[Version {
  number: 1,
  tables: &TABLES,
  schema: SCHEMA,
  step: "",
}];

/// What [`inspect`] found in a selected database.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Stored {
  /// No tables: the database can be initialized.
  Empty,
  /// The database matches this known version exactly.
  At(u32),
}

/// The newest version in `versions`: the one the application reads and writes.
pub(super) fn latest(versions: &[Version]) -> &Version {
  versions.last().expect("at least one schema version")
}

pub(super) fn version(versions: &[Version], number: u32) -> Option<&Version> {
  versions.iter().find(|version| version.number == number)
}

/// Read-only schema gate: find the stored version and check it exactly.
///
/// Existing users and access definitions are allowed because external
/// database authentication may require them. Missing introspection results
/// are errors, not evidence that the database is empty. A marker newer than
/// the newest known version is [`Error::NewerSchema`]; an unknown older
/// marker, other tables or other definitions are [`Error::IncompatibleSchema`].
///
/// Definitions are compared with the ones the version's schema produces in a
/// fresh embedded database because SurrealDB has no public statement formatter.
/// Comparing them as sets ignores definition order, not differences in meaning
/// or text. This conservative check can reject a server formatting difference
/// or deliberate customization; it does not attempt to prove that two
/// differently written schemas behave identically.
pub(super) async fn inspect(db: &Surreal<Any>, versions: &[Version]) -> Result<Stored> {
  let mut response = db.query("INFO FOR DB;").await?.check()?;
  let info = schema_info(&mut response, 0)?;
  if info.iter().any(|(kind, definitions)| {
    !matches!(kind.as_str(), "tables" | "users" | "accesses") && !definitions.is_empty()
  }) {
    return Err(Error::IncompatibleSchema(
      "unrecognized database definitions".into(),
    ));
  }
  let tables = info
    .get("tables")
    .ok_or_else(|| Error::IncompatibleSchema("database table information is unavailable".into()))?;
  if tables.is_empty() {
    return Ok(Stored::Empty);
  }
  if !tables.contains_key("ddns_schema") {
    return Err(Error::IncompatibleSchema(
      "unrecognized application tables".into(),
    ));
  }
  let mut response = db
    .query("SELECT VALUE version FROM ONLY ddns_schema:current;")
    .await?
    .check()?;
  let number: Option<u32> = take(&mut response, 0)?;
  let number = number.ok_or_else(|| Error::IncompatibleSchema("missing schema version".into()))?;
  let application = latest(versions).number;
  if number > application {
    return Err(Error::NewerSchema {
      database: number,
      application,
    });
  }
  let expected = version(versions, number)
    .ok_or_else(|| Error::IncompatibleSchema(format!("unsupported schema version {number}")))?;
  if tables.keys().map(String::as_str).collect::<BTreeSet<_>>()
    != expected.tables.iter().copied().collect()
  {
    return Err(Error::IncompatibleSchema(
      "unrecognized application tables".into(),
    ));
  }
  // Checking just names and version would miss edited fields, dropped indexes, or added events.
  let actual = definitions(db.query(info_query(expected)).await?.check()?, expected)?;
  if actual != expected_definitions(expected).await? {
    return Err(Error::IncompatibleSchema(format!(
      "actual table definitions do not match schema version {number}"
    )));
  }
  Ok(Stored::At(number))
}

/// `INFO FOR DB` followed by `INFO FOR TABLE` for each of `version`'s tables.
///
/// The query contains no transaction statement, so it runs unchanged on a
/// connection or inside a [`Transaction`], and result `i + 1` is table `i`.
fn info_query(version: &Version) -> String {
  std::iter::once("INFO FOR DB;".to_owned())
    .chain(
      version
        .tables
        .iter()
        .map(|table| format!("INFO FOR TABLE {table};")),
    )
    .collect::<Vec<_>>()
    .join("\n")
}

/// Every table, field, index and event definition in the result of [`info_query`].
fn definitions(mut response: IndexedResults, version: &Version) -> Result<BTreeSet<String>> {
  let mut definitions = BTreeSet::new();
  for index in 0..=version.tables.len() {
    let info = schema_info(&mut response, index)?;
    if index == 0 {
      // Only the table definitions; users and accesses are not ours.
      definitions.extend(
        info
          .get("tables")
          .into_iter()
          .flat_map(|tables| tables.values().cloned()),
      );
    } else {
      definitions.extend(info.into_values().flat_map(BTreeMap::into_values));
    }
  }
  Ok(definitions)
}

/// The definitions `version`'s schema produces in a fresh embedded database.
async fn expected_definitions(version: &Version) -> Result<BTreeSet<String>> {
  let db = memory().await?;
  db.query(version.schema).await?.check()?;
  definitions(db.query(info_query(version)).await?.check()?, version)
}

/// Create `version`'s definitions and marker in an empty database, atomically.
pub(super) async fn initialize(db: &Surreal<Any>, version: &Version) -> Result<()> {
  // The schema and marker must appear together or not at all.
  db.query("BEGIN TRANSACTION;")
    .query(version.schema)
    .query("CREATE ddns_schema:current CONTENT { version: $version };")
    .query("COMMIT TRANSACTION;")
    .bind(("version", version.number))
    .await?
    .check()?;
  Ok(())
}

/// The steps after `from` up to the newest version, in order.
fn steps(versions: &[Version], from: u32) -> String {
  versions
    .iter()
    .filter(|version| version.number > from)
    .map(|version| version.step)
    .collect::<Vec<_>>()
    .join("\n")
}

/// Migrate a database that [`inspect`] found at version `from` to the newest
/// version, in one transaction. See the module documentation.
pub(super) async fn migrate(
  db: &Surreal<Any>,
  versions: &[Version],
  from: u32,
) -> Result<SchemaMigration> {
  let target = latest(versions);
  let migration = SchemaMigration {
    from,
    to: target.number,
  };
  let failed = |source: Error| Error::MigrationFailed {
    from,
    to: target.number,
    source: Box::new(source),
  };
  let transaction = db.clone().begin().await?;
  match run(&transaction, versions, migration).await {
    Ok(()) => {
      transaction
        .commit()
        .await
        .map_err(|error| failed(error.into()))?;
      Ok(migration)
    }
    Err(error) => {
      // Cancelling discards every step, definitions included.
      transaction.cancel().await?;
      Err(failed(error))
    }
  }
}

/// Run every step, set the new marker, and check the new definitions, all
/// inside `transaction`.
async fn run(
  transaction: &Transaction<Any>,
  versions: &[Version],
  migration: SchemaMigration,
) -> Result<()> {
  transaction
    .query(steps(versions, migration.from))
    .query("UPDATE ddns_schema:current SET version = $version;")
    .bind(("version", migration.to))
    .await?
    .check()?;
  let target = latest(versions);
  let actual = definitions(
    transaction.query(info_query(target)).await?.check()?,
    target,
  )?;
  if actual != expected_definitions(target).await? {
    return Err(Error::IncompatibleSchema(format!(
      "the migration steps from schema version {} do not produce schema version {}; \
       this is an application bug",
      migration.from, migration.to
    )));
  }
  Ok(())
}

/// A fresh, empty embedded database with the default namespace and database selected.
pub(super) async fn memory() -> Result<Surreal<Any>> {
  let db = any::connect("memory").await?;
  db.use_ns(super::DEFAULT_NAMESPACE)
    .use_db(super::DEFAULT_DATABASE)
    .await?;
  Ok(db)
}

/// Copy a database that [`inspect`] found at `version` into a fresh in-memory
/// database, definitions and rows, without writing to the source.
///
/// Rows are copied as native SurrealDB values, record ids included, so the copy
/// can be migrated like the original even when the application can no longer
/// read the old row shapes.
pub(super) async fn copy(db: &Surreal<Any>, version: &Version) -> Result<Surreal<Any>> {
  let copy = memory().await?;
  copy.query(version.schema).await?.check()?;
  for table in version.tables {
    let mut response = db.query(format!("SELECT * FROM {table};")).await?.check()?;
    let rows: Value = response.take(0)?;
    copy
      .query(format!("INSERT INTO {table} $rows;"))
      .bind(("rows", rows))
      .await?
      .check()?;
  }
  Ok(copy)
}

#[cfg(test)]
mod tests;
