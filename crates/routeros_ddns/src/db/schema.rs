//! SurrealQL schema definitions and read-only table, field, and index
//! introspection helpers.

use super::rows::take;
use super::{DEFAULT_DATABASE, DEFAULT_NAMESPACE, Error, Result};
use std::collections::{BTreeMap, BTreeSet};
use surrealdb::engine::any::{self, Any};
use surrealdb::{IndexedResults, Surreal};

/// Exact table set of schema version 1. Additional tables are rejected even if
/// empty because this store owns a dedicated database, not a subset of a shared
/// application's schema. See the [`super`] table guide for each table's purpose
/// and lifetime.
pub(super) const TABLES: [&str; 10] = [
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

/// Structural representation of the application state, not business rules.
///
/// Field choices:
/// - `ddns_schema.version` identifies the expected storage contract;
///   `credentials.provider` refuses reuse with a different provider, which also
///   protects the meaning of stored provider settings.
/// - `key.name` and `key.ip_version` mirror [`crate::ddns::state::RecordKey`].
///   SQL record IDs are derived from this key (plus source for declarations);
///   DNS-provider IDs are data inside observation values, never the identity of
///   a desired record.
/// - `position` preserves the order of Rust vectors across a database round trip.
///   It is not a timestamp, revision, or source-priority rank.
/// - `declarations.interface` and `declarations.source` record where each
///   request came from; optional `ttl`, optional `no_delete`, and the `settings`
///   map preserve exactly what that source supplied. Uniqueness on `(key, source)`
///   allows cross-source declarations but not two declarations of the same record
///   within one source.
/// - `desired.interface` and `desired.address` hold the resolved target; an
///   absent address and `blocked` reason represent an unusable mapping rather
///   than reusing an old IP. `sources` maps each resolved field, provider
///   setting keys included, to its supplying source. A provider setting absent
///   from `settings` means "not requested". `no_delete` is required because its
///   default (`true` when omitted) has already been resolved in Rust; the
///   controller consults it to decide whether removing a RouterOS annotation
///   during a run authorizes deleting the managed DNS record.
/// - Observation `value` and `error` fields implement the four states in the
///   module guide. Router `value` contains interface-to-address and
///   unavailability maps.
///   Provider `value` is a list: one lookup can return multiple provider records,
///   and storing all of them avoids silently choosing one. A successful empty
///   list differs from an absent value or failed read.
/// - `settings` maps (declarations, desired records and each observed provider
///   record) hold provider-declared keys with native `bool`, `int` or `string`
///   values, and the schema refuses any other type. An empty string means
///   "cleared"; it is a real value, so it cannot be lost as an omission.
/// - `unmanaged` stores only a key and order. The separate provider-observation
///   table supplies any retained observed values for reporting that key.
/// - `managed`: one row per owned record key with the provider identifier
///   (`provider_id`, unique: one record cannot be owned twice), `origin`
///   (`created` or `adopted`) and `since` (milliseconds since the Unix epoch).
/// - `pending_deletion`: one row per record key whose deletion is authorized in
///   the current run, with `provider_id`, `authorized_at`, `failed_attempts`
///   and the optional `last_error`.
/// - `history`: one row per applied or attempted write (`at`, `key`, `action`,
///   `change`, `outcome`, optional `detail`), indexed by `at` for pruning. It is
///   not part of the snapshot.
///
/// `SCHEMAFULL` constrains the outer row shape. `FLEXIBLE` is limited to maps with
/// dynamic keys and nested observation payloads; Rust types handle their internal
/// meaning. Map value types are constrained where uniform (`sources` and the
/// `settings` maps). Unique key indexes reinforce the
/// one-row-per-logical-key rule.
/// Domain normalization, IPv4 support, source precedence, and provider capability
/// validation stay in Rust instead of being duplicated as database events.
// Only structural constraints live here. Reconciliation and source policy stay in Rust.
// `OVERWRITE` on `value.*`: SurrealDB 4 already defines that field when it defines the
// array `value`. The stored definition does not contain the word.
pub(super) const SCHEMA: &str = r#"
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
DEFINE FIELD OVERWRITE value.* ON provider_observations TYPE object FLEXIBLE;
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
"#;

/// Decoded `INFO FOR DB` / `INFO FOR TABLE` metadata, not application rows.
///
/// The outer key is a definition category (e.g. `tables`, `fields`, `indexes`,
/// `events`); each inner map associates a definition name with its formatted
/// SurrealQL definition. Schema inspection compares these definitions with a
/// version's schema to detect structural drift that the stored version number
/// cannot reveal.
pub(super) type SchemaInfo = BTreeMap<String, BTreeMap<String, String>>;

/// The entries of `INFO` that hold no definitions, only in SurrealDB 4: the
/// compatibility level of the database, and the state of `MIGRATE EXISTING ROWS`,
/// a statement that no schema version uses. A SurrealDB 3 server does not send them.
const NOT_DEFINITIONS: [&str; 2] = ["compatibility", "migrations"];

/// Read one `INFO` result. An entry of unknown shape is an error, so that a
/// future kind of definition cannot pass the schema check unseen.
pub(super) fn schema_info(response: &mut IndexedResults, index: usize) -> Result<SchemaInfo> {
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

/// Build `INFO FOR DB` followed by `INFO FOR TABLE` for each table in `tables`.
///
/// The query contains no transaction statement, so it runs unchanged on a
/// connection or inside a SurrealDB transaction, and result `i + 1` corresponds
/// to `tables[i]`.
pub(super) fn info_query(tables: &[&str]) -> String {
  std::iter::once("INFO FOR DB;".to_owned())
    .chain(
      tables
        .iter()
        .map(|table| format!("INFO FOR TABLE {table};")),
    )
    .collect::<Vec<_>>()
    .join("\n")
}

/// Extract every table, field, index, and event definition from the result of
/// [`info_query`].
pub(super) fn definitions(
  mut response: IndexedResults,
  table_count: usize,
) -> Result<BTreeSet<String>> {
  let mut definitions = BTreeSet::new();
  for index in 0..=table_count {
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

/// Create a fresh, empty embedded SurrealDB instance with the default namespace
/// and database selected.
pub(super) async fn memory_db() -> Result<Surreal<Any>> {
  let db = any::connect("memory").await?;
  db.use_ns(DEFAULT_NAMESPACE)
    .use_db(DEFAULT_DATABASE)
    .await?;
  Ok(db)
}

/// Collect the definitions that `schema` produces in a fresh embedded database
/// for the given `tables`.
pub(super) async fn expected_definitions(
  tables: &[&str],
  schema: &str,
) -> Result<BTreeSet<String>> {
  let db = memory_db().await?;
  db.query(schema).await?.check()?;
  definitions(db.query(info_query(tables)).await?.check()?, tables.len())
}
