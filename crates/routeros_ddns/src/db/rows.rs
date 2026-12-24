//! Serde row adapters and SurrealDB value conversion helpers.
//!
//! Application state types in [`crate::ddns::state`] implement standard `serde`
//! traits instead of SurrealDB's value traits, keeping SurrealDB isolated inside
//! the `db` module. These adapters add storage-only columns (`position`, `key`)
//! around borrowed state values when writing and strip them back out when
//! reading.

use super::Result;
use crate::ddns::state::{CurrentState, RecordKey};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use surrealdb::IndexedResults;
use surrealdb::opt::QueryResult;

/// Decode one SurrealDB statement result through `serde_json`.
///
/// Record ids become strings here; the read-side row types ignore them via
/// `SELECT * OMIT id`.
pub(super) fn take<T: DeserializeOwned>(
  response: &mut IndexedResults,
  index: impl QueryResult<surrealdb::types::Value>,
) -> Result<T> {
  let value: surrealdb::types::Value = response.take(index)?;
  Ok(serde_json::from_value(value.into_json_value())?)
}

/// Serialize a bound query parameter while dropping `null` object entries.
///
/// `serde` writes an absent `Option` as `null`, whereas SurrealDB stores `null`
/// as an explicit value that `option<T>` fields reject and that differs from an
/// omitted field (`NONE`). Stripping `null` entries stores `NONE`, and reading
/// them back yields `None` again, preserving the distinction between omitted
/// and explicitly cleared values.
pub(super) fn bindable<T: Serialize + ?Sized>(value: &T) -> Result<serde_json::Value> {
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

/// Read-side projection of an `unmanaged` row. SQL already orders by `position`;
/// only the nested key is needed to reconstruct `CurrentState::unmanaged`.
#[derive(Deserialize)]
pub(super) struct UnmanagedRecord {
  pub(super) key: RecordKey,
}

// The write-side structs below describe objects sent as query parameters, not
// additional application models. They add database-only columns to borrowed
// state before binding `CONTENT $row`, so the SQL needs no object-combination
// step. Converting them to `serde_json::Value` still allocates the bound
// payload; borrowing here avoids cloning all the application records first.
//
// Write-side flattening only serializes our own fields, with no SurrealDB `id`.
// The read side is separate because it never receives the `id`.

/// Add a vector index beside a declaration or desired record's fields when saving.
///
/// `serde(flatten)` produces `{ position, key, interface, ... }`, not
/// `{ position, row: { ... } }`, matching [`super::schema::SCHEMA`] without
/// adding storage-only `position` fields to the application's domain types.
#[derive(Serialize)]
pub(super) struct PositionedRow<'a, T: Serialize> {
  position: usize,
  #[serde(flatten)]
  row: &'a T,
}

/// Preserve input vector order as database `position` columns.
pub(super) fn positioned<T: Serialize>(rows: &[T]) -> Vec<PositionedRow<'_, T>> {
  rows
    .iter()
    .enumerate()
    .map(|(position, row)| PositionedRow { position, row })
    .collect()
}

/// Write-side unmanaged key plus its position in the application's vector.
///
/// Unlike [`PositionedRow`], this keeps `key` nested: flattening a bare
/// [`RecordKey`] would inline `name` and `ip_version` at the wrong level for
/// [`super::schema::SCHEMA`].
#[derive(Serialize)]
pub(super) struct UnmanagedRow<'a> {
  position: usize,
  key: &'a RecordKey,
}

/// Preserve unmanaged-key order while leaving observation data in its own table.
pub(super) fn unmanaged_rows(state: &CurrentState) -> Vec<UnmanagedRow<'_>> {
  state
    .unmanaged()
    .iter()
    .enumerate()
    .map(|(position, key)| UnmanagedRow { position, key })
    .collect()
}

/// Read-side row of a table keyed by [`RecordKey`] (`provider_observations`,
/// `managed`, `pending_deletion`): the explicit `key` column beside the value's
/// flattened fields.
///
/// For `provider_observations`, `V` is
/// [`Observation<Vec<ProviderRecord>>`](crate::ddns::state::Observation), so
/// flattening preserves both `value` and `error` columns without a separate row
/// struct.
#[derive(Deserialize)]
pub(super) struct KeyedRow<V> {
  key: RecordKey,
  #[serde(flatten)]
  value: V,
}

/// Collect decoded [`KeyedRow`] entries back into a [`BTreeMap`] keyed by
/// [`RecordKey`].
pub(super) fn into_keyed_map<V>(rows: Vec<KeyedRow<V>>) -> BTreeMap<RecordKey, V> {
  rows.into_iter().map(|row| (row.key, row.value)).collect()
}

/// Write-side counterpart of [`KeyedRow`], borrowing the application map.
#[derive(Serialize)]
pub(super) struct KeyedRowRef<'a, V> {
  key: &'a RecordKey,
  #[serde(flatten)]
  value: &'a V,
}

/// Build one bindable row per map entry, in key order.
pub(super) fn keyed_rows<V>(map: &BTreeMap<RecordKey, V>) -> Vec<KeyedRowRef<'_, V>> {
  map
    .iter()
    .map(|(key, value)| KeyedRowRef { key, value })
    .collect()
}
