//! Migration checks against real, isolated in-memory SurrealDB databases.
//!
//! The application has one schema version and no migration step. The tests build
//! test-only versions on the real version 1 schema to check the mechanism. A real
//! step needs its own test, with rows that the older application wrote.
use super::*;
use crate::db::{Error, MigrationPolicy, SCHEMA_VERSION, SchemaMigration, SurrealStore};
use std::sync::Arc;
use surrealdb::types::ToSql;

/// Version 2 adds a `note` to every declaration, filled from its source.
const NOTE_FIELD: &str = "DEFINE FIELD note ON declarations TYPE option<string>;";
const NOTE_STEP: &str = "DEFINE FIELD note ON declarations TYPE option<string>; UPDATE declarations SET note = 'from ' + source;";

fn leak(text: String) -> &'static str {
  Box::leak(text.into_boxed_str())
}

fn version_2() -> Version {
  Version {
    number: 2,
    tables: &TABLES,
    schema: leak(format!("{SCHEMA}{NOTE_FIELD}")),
    step: NOTE_STEP,
  }
}

/// Version 3 adds a `label`, filled from the `note` of version 2: its step works
/// only after the step to version 2.
fn version_3() -> Version {
  const FIELD: &str = "DEFINE FIELD label ON declarations TYPE option<string>;";
  Version {
    number: 3,
    tables: &TABLES,
    schema: leak(format!("{SCHEMA}{NOTE_FIELD}{FIELD}")),
    step: leak(format!(
      "{FIELD} UPDATE declarations SET label = string::uppercase(note);"
    )),
  }
}

/// Versions 1 and 2 of the test chain.
fn chain() -> Vec<Version> {
  let first = &VERSIONS[0];
  vec![
    Version {
      number: first.number,
      tables: first.tables,
      schema: first.schema,
      step: first.step,
    },
    version_2(),
  ]
}

/// A version 1 database with one declaration and one credentials row.
async fn version_1_database() -> Arc<Surreal<Any>> {
  let db = Arc::new(memory().await.unwrap());
  initialize(&db, &VERSIONS[0]).await.unwrap();
  db.query(
    "CREATE declarations:home CONTENT { position: 0, key: { name: 'home.example.com.', \
     ip_version: 4 }, interface: 'ether1', source: 'cli', ttl: 120, settings: {} }; \
     CREATE credentials:current CONTENT { provider: 'cloudflare' };",
  )
  .await
  .unwrap()
  .check()
  .unwrap();
  db
}

/// Every definition and every row, as text, to prove that nothing changed. Empty
/// kinds of definition are left out: SurrealDB releases list different ones.
async fn snapshot(db: &Surreal<Any>) -> Vec<String> {
  let mut parts = Vec::new();
  let mut response = db.query("INFO FOR DB;").await.unwrap();
  let mut info = schema_info(&mut response, 0).unwrap();
  info.retain(|_, definitions| !definitions.is_empty());
  parts.push(format!("{info:?}"));
  for table in TABLES {
    let mut response = db
      .query(format!("INFO FOR TABLE {table}; SELECT * FROM {table};"))
      .await
      .unwrap();
    let info = schema_info(&mut response, 0).unwrap();
    parts.push(format!("{info:?}"));
    parts.push(response.take::<Value>(1).unwrap().to_sql());
  }
  parts
}

async fn marker(db: &Surreal<Any>) -> Option<u32> {
  db.query("SELECT VALUE version FROM ONLY ddns_schema:current;")
    .await
    .unwrap()
    .take(0)
    .unwrap()
}

async fn notes(db: &Surreal<Any>) -> Vec<String> {
  db.query("SELECT VALUE note FROM declarations;")
    .await
    .unwrap()
    .take(0)
    .unwrap()
}

#[tokio::test]
async fn versions_are_contiguous_end_at_schema_version_and_every_step_produces_its_version() {
  let numbers: Vec<u32> = VERSIONS.iter().map(|version| version.number).collect();
  assert_eq!(numbers, (1..=SCHEMA_VERSION).collect::<Vec<_>>());
  assert!(VERSIONS[0].step.is_empty());
  for version in &VERSIONS[1..] {
    assert!(!version.step.is_empty());
  }
  for older in &VERSIONS[..VERSIONS.len() - 1] {
    let db = memory().await.unwrap();
    initialize(&db, older).await.unwrap();
    migrate(&db, VERSIONS, older.number).await.unwrap();
  }
}

#[tokio::test]
async fn an_older_database_is_refused_without_consent_and_with_consent_for_another_version() {
  let db = version_1_database().await;
  let before = snapshot(&db).await;
  for (policy, consent) in [
    (MigrationPolicy::Refuse, None),
    (MigrationPolicy::MigrateTo(3), Some(3)),
    (MigrationPolicy::MigrateTo(1), Some(1)),
  ] {
    let error = SurrealStore::open_in(Arc::clone(&db), policy, &chain())
      .await
      .err()
      .unwrap();
    assert!(
      matches!(
        error,
        Error::MigrationRequired { database: 1, application: 2, consent: found } if found == consent
      ),
      "{policy:?}: {error}"
    );
    let message = error.to_string();
    assert!(message.contains("schema version 1 and this application uses version 2"));
    if let Some(consent) = consent {
      assert!(message.contains(&format!("names version {consent}, not 2")));
    }
    assert_eq!(snapshot(&db).await, before);
  }
}

#[tokio::test]
async fn consent_for_the_application_version_migrates_once_and_later_opens_change_nothing() {
  let db = version_1_database().await;
  let store = SurrealStore::open_in(Arc::clone(&db), MigrationPolicy::MigrateTo(2), &chain())
    .await
    .unwrap();
  assert_eq!(store.migration(), Some(SchemaMigration { from: 1, to: 2 }));
  assert_eq!(marker(&db).await, Some(2));
  assert_eq!(notes(&db).await, vec!["from cli".to_string()]);
  let ttl: Option<u32> = db
    .query("SELECT VALUE ttl FROM ONLY declarations:home;")
    .await
    .unwrap()
    .take(0)
    .unwrap();
  assert_eq!(ttl, Some(120));

  // The consent is still set when the container restarts: nothing is rewritten.
  let migrated = snapshot(&db).await;
  for policy in [
    MigrationPolicy::MigrateTo(2),
    MigrationPolicy::MigrateTo(7),
    MigrationPolicy::Refuse,
  ] {
    let reopened = SurrealStore::open_in(Arc::clone(&db), policy, &chain())
      .await
      .unwrap();
    assert_eq!(reopened.migration(), None);
    assert_eq!(snapshot(&db).await, migrated);
  }
}

#[tokio::test]
async fn every_step_after_the_stored_version_runs_in_order() {
  let mut versions = chain();
  versions.push(version_3());
  for from in [1, 2] {
    let db = version_1_database().await;
    if from == 2 {
      migrate(&db, &versions[..2], 1).await.unwrap();
      // The step to version 2 would overwrite this value if it ran again.
      db.query("UPDATE declarations SET note = 'kept';")
        .await
        .unwrap()
        .check()
        .unwrap();
    }
    let store = SurrealStore::open_in(Arc::clone(&db), MigrationPolicy::MigrateTo(3), &versions)
      .await
      .unwrap();
    assert_eq!(store.migration(), Some(SchemaMigration { from, to: 3 }));
    assert_eq!(marker(&db).await, Some(3));
    let labels: Vec<String> = db
      .query("SELECT VALUE label FROM declarations;")
      .await
      .unwrap()
      .take(0)
      .unwrap();
    let expected = if from == 1 { "FROM CLI" } else { "KEPT" };
    assert_eq!(labels, vec![expected.to_string()]);
  }
}

#[tokio::test]
async fn a_step_that_fails_part_way_leaves_the_database_at_its_old_version() {
  let db = version_1_database().await;
  let before = snapshot(&db).await;
  let mut versions = chain();
  // Rehearsal passes because it has no rows; the real rows fail the type check.
  versions.push(Version {
    number: 3,
    tables: &TABLES,
    schema: versions[1].schema,
    step: "UPDATE declarations SET ttl = 'not a number';",
  });
  let error = SurrealStore::open_in(Arc::clone(&db), MigrationPolicy::MigrateTo(3), &versions)
    .await
    .err()
    .unwrap();
  assert!(
    matches!(error, Error::MigrationFailed { from: 1, to: 3, .. }),
    "{error}"
  );
  assert!(error.to_string().contains("unchanged at version 1"));
  assert_eq!(snapshot(&db).await, before);
  assert_eq!(marker(&db).await, Some(1));
}

#[tokio::test]
async fn steps_that_do_not_produce_the_new_schema_are_cancelled_with_their_row_changes() {
  let db = version_1_database().await;
  let before = snapshot(&db).await;
  let mut versions = chain();
  versions[1].step = "UPDATE declarations SET interface = 'changed';";
  let error = SurrealStore::open_in(Arc::clone(&db), MigrationPolicy::MigrateTo(2), &versions)
    .await
    .err()
    .unwrap();
  assert!(
    matches!(&error, Error::MigrationFailed { from: 1, to: 2, source } if source.to_string().contains("do not produce")),
    "{error}"
  );
  assert_eq!(snapshot(&db).await, before);
}

#[tokio::test]
async fn a_newer_database_is_refused_with_and_without_consent() {
  let db = version_1_database().await;
  db.query("UPDATE ddns_schema:current SET version = 2;")
    .await
    .unwrap()
    .check()
    .unwrap();
  let before = snapshot(&db).await;
  for policy in [
    MigrationPolicy::Refuse,
    MigrationPolicy::MigrateTo(1),
    MigrationPolicy::MigrateTo(2),
  ] {
    let error = SurrealStore::open_in(Arc::clone(&db), policy, &VERSIONS[..1])
      .await
      .err()
      .unwrap();
    assert!(
      matches!(
        error,
        Error::NewerSchema {
          database: 2,
          application: 1
        }
      ),
      "{policy:?}: {error}"
    );
    assert!(matches!(
      SurrealStore::preview_in(Arc::clone(&db), &VERSIONS[..1]).await,
      Err(Error::NewerSchema { .. })
    ));
    assert_eq!(snapshot(&db).await, before);
  }
}

#[tokio::test]
async fn an_unknown_older_version_is_incompatible() {
  let db = version_1_database().await;
  db.query("UPDATE ddns_schema:current SET version = 0;")
    .await
    .unwrap()
    .check()
    .unwrap();
  let before = snapshot(&db).await;
  let error = SurrealStore::open_in(Arc::clone(&db), MigrationPolicy::MigrateTo(2), &chain())
    .await
    .err()
    .unwrap();
  assert!(
    matches!(&error, Error::IncompatibleSchema(reason) if reason.contains("unsupported schema version 0")),
    "{error}"
  );
  assert_eq!(snapshot(&db).await, before);
}

#[tokio::test]
async fn a_preview_migrates_its_copy_without_consent_and_leaves_the_source_unchanged() {
  let db = version_1_database().await;
  let before = snapshot(&db).await;
  let preview = SurrealStore::preview_in(Arc::clone(&db), &chain())
    .await
    .unwrap();
  assert_eq!(
    preview.migration(),
    Some(SchemaMigration { from: 1, to: 2 })
  );
  assert_eq!(marker(&preview.db).await, Some(2));
  assert_eq!(notes(&preview.db).await, vec!["from cli".to_string()]);
  assert_eq!(snapshot(&db).await, before);
  assert_eq!(marker(&db).await, Some(1));
}

#[tokio::test]
async fn a_preview_of_a_current_database_copies_rows_without_a_migration() {
  let db = version_1_database().await;
  let preview = SurrealStore::preview_in(Arc::clone(&db), &VERSIONS[..1])
    .await
    .unwrap();
  assert_eq!(preview.migration(), None);
  assert_eq!(snapshot(&preview.db).await, snapshot(&db).await);
}
