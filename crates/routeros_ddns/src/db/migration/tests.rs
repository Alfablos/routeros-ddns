//! Migration checks against real, isolated in-memory SurrealDB databases.
//!
//! Most tests use test-only version chains built on the real version 1 schema,
//! so that they check the mechanism independently of the real steps. The tests
//! at the end check the real version 1 to 2 step.
use super::*;
use crate::db::{Error, MigrationPolicy, SCHEMA_VERSION, SchemaMigration, SurrealStore};
use std::collections::BTreeMap;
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
    tables: &TABLES_V2,
    schema: leak(format!("{SCHEMA_V1}{NOTE_FIELD}")),
    step: NOTE_STEP,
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
     ip_version: 4 }, interface: 'ether1', source: 'cli', ttl: 120, comment: '' }; \
     CREATE credentials:current CONTENT { provider: 'cloudflare', method: 'api_token', \
     fingerprints: {} };",
  )
  .await
  .unwrap()
  .check()
  .unwrap();
  db
}

/// Every definition and every row, as text, to prove that nothing changed.
async fn snapshot(db: &Surreal<Any>) -> Vec<String> {
  let mut parts = Vec::new();
  let mut response = db.query("INFO FOR DB;").await.unwrap();
  parts.push(response.take::<Value>(0).unwrap().to_sql());
  for table in TABLES_V2 {
    let mut response = db
      .query(format!("INFO FOR TABLE {table}; SELECT * FROM {table};"))
      .await
      .unwrap();
    parts.push(response.take::<Value>(0).unwrap().to_sql());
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
async fn a_step_that_fails_part_way_leaves_the_database_at_its_old_version() {
  let db = version_1_database().await;
  let before = snapshot(&db).await;
  let mut versions = chain();
  // Rehearsal passes because it has no rows; the real rows fail the type check.
  versions.push(Version {
    number: 3,
    tables: &TABLES_V2,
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
  versions[1].step = "UPDATE declarations SET comment = 'changed';";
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

/// A version 1 database with the rows a version 1 application wrote: settings in
/// `proxied` and `comment` columns, including an explicit `false` and a cleared
/// comment, and a provider observation with two records.
async fn version_1_application_database() -> Arc<Surreal<Any>> {
  let db = Arc::new(memory().await.unwrap());
  initialize(&db, &VERSIONS[0]).await.unwrap();
  db.query(
    "CREATE credentials:current CONTENT { provider: 'cloudflare', method: 'api_token', \
       fingerprints: {} };
     CREATE declarations:cli CONTENT { position: 0, key: { name: 'home.example.com', ip_version: 4 }, \
       interface: 'ether1', source: 'CLI', ttl: 120, proxied: false, comment: '' };
     CREATE declarations:env CONTENT { position: 1, key: { name: 'home.example.com', ip_version: 4 }, \
       interface: 'ether1', source: 'Env', comment: 'from env' };
     CREATE desired:home CONTENT { position: 0, key: { name: 'home.example.com', ip_version: 4 }, \
       interface: 'ether1', address: '192.0.2.2', ttl: 120, proxied: false, comment: '', \
       no_delete: true, sources: { ttl: 'CLI', proxied: 'CLI', comment: 'CLI' } };
     CREATE provider_observations:home CONTENT { key: { name: 'home.example.com', ip_version: 4 }, \
       value: [ \
         { key: { name: 'home.example.com', ip_version: 4 }, provider_id: 'zone/one', \
           address: '192.0.2.1', ttl: 300, proxied: true, comment: 'old' }, \
         { key: { name: 'home.example.com', ip_version: 4 }, provider_id: 'zone/two', \
           address: '192.0.2.9' } ] };
     CREATE provider_observations:failed CONTENT { key: { name: 'failed.example.com', ip_version: 4 }, \
       error: 'timeout' };",
  )
  .await
  .unwrap()
  .check()
  .unwrap();
  db
}

#[tokio::test]
async fn a_version_1_database_is_refused_without_consent_for_the_application_version() {
  let db = version_1_application_database().await;
  let before = snapshot(&db).await;
  let error = SurrealStore::open(Arc::clone(&db)).await.err().unwrap();
  assert!(
    matches!(
      error,
      Error::MigrationRequired {
        database: 1,
        application: SCHEMA_VERSION,
        consent: None
      }
    ),
    "{error}"
  );
  assert_eq!(snapshot(&db).await, before);
}

#[tokio::test]
async fn the_version_1_to_2_step_moves_proxied_and_comment_into_settings() {
  use crate::db::Store;
  use crate::provider::SettingValue;
  let db = version_1_application_database().await;
  // Consent names the application's version; steps 1 to 2 and 2 to 3 both run.
  let store = SurrealStore::open_with(Arc::clone(&db), MigrationPolicy::MigrateTo(SCHEMA_VERSION))
    .await
    .unwrap();
  assert_eq!(
    store.migration(),
    Some(SchemaMigration {
      from: 1,
      to: SCHEMA_VERSION
    })
  );
  assert_eq!(marker(&db).await, Some(SCHEMA_VERSION));

  let state = store.load().await.unwrap();
  let text = |value: &str| SettingValue::Text(value.into());
  let declarations: Vec<_> = state
    .declarations()
    .iter()
    .map(|declaration| {
      (
        declaration.source(),
        declaration.ttl(),
        declaration.settings().clone(),
      )
    })
    .collect();
  assert_eq!(
    declarations,
    vec![
      (
        crate::ddns::state::Source::CLI,
        Some(120),
        BTreeMap::from([
          ("comment".into(), text("")),
          ("proxied".into(), SettingValue::Bool(false)),
        ])
      ),
      (
        crate::ddns::state::Source::Env,
        None,
        BTreeMap::from([("comment".into(), text("from env"))])
      ),
    ]
  );
  let desired = &state.desired()[0];
  assert_eq!(
    desired.settings(),
    &BTreeMap::from([
      ("comment".into(), text("")),
      ("proxied".into(), SettingValue::Bool(false)),
    ])
  );
  assert_eq!(
    desired.sources().get("proxied"),
    Some(&crate::ddns::state::Source::CLI)
  );
  let observed = state
    .provider()
    .values()
    .find_map(|observation| observation.value())
    .unwrap();
  assert_eq!(
    observed
      .iter()
      .map(|record| (
        record.provider_id().to_string(),
        record.ttl(),
        record.settings().clone()
      ))
      .collect::<Vec<_>>(),
    vec![
      (
        "zone/one".to_string(),
        Some(300),
        BTreeMap::from([
          ("comment".into(), text("old")),
          ("proxied".into(), SettingValue::Bool(true)),
        ])
      ),
      ("zone/two".to_string(), None, BTreeMap::new()),
    ]
  );
  let failed = state
    .provider()
    .values()
    .find(|observation| observation.error().is_some())
    .unwrap();
  assert_eq!(failed.error(), Some("timeout"));
  assert!(failed.value().is_none());

  // The old columns are gone from rows and definitions.
  let mut response = db
    .query(
      "SELECT * FROM credentials; SELECT * OMIT settings FROM declarations; \
       SELECT * OMIT settings, sources FROM desired;",
    )
    .await
    .unwrap();
  for index in 0..3 {
    let rows = response.take::<Value>(index).unwrap().to_sql();
    for old in ["method", "fingerprints", "proxied", "comment"] {
      assert!(!rows.contains(old), "{old} still in {rows}");
    }
  }
  // Saving and reopening work on the migrated database.
  store.save(&state).await.unwrap();
  let reopened = SurrealStore::open(Arc::clone(&db)).await.unwrap();
  assert_eq!(reopened.load().await.unwrap(), state);
}

/// A version 2 database with the rows a version 2 application wrote.
async fn version_2_application_database() -> Arc<Surreal<Any>> {
  let db = Arc::new(memory().await.unwrap());
  initialize(&db, &VERSIONS[1]).await.unwrap();
  db.query(
    "CREATE credentials:current CONTENT { provider: 'cloudflare' };
     CREATE declarations:cli CONTENT { position: 0, key: { name: 'home.example.com', ip_version: 4 }, \
       interface: 'ether1', source: 'CLI', ttl: 120, settings: { proxied: false, comment: '' } };
     CREATE desired:home CONTENT { position: 0, key: { name: 'home.example.com', ip_version: 4 }, \
       interface: 'ether1', address: '192.0.2.2', ttl: 120, no_delete: true, \
       settings: { proxied: false }, sources: { ttl: 'CLI', proxied: 'CLI' } };
     CREATE provider_observations:home CONTENT { key: { name: 'home.example.com', ip_version: 4 }, \
       value: [ { key: { name: 'home.example.com', ip_version: 4 }, provider_id: 'zone/one', \
         address: '192.0.2.1', ttl: 300, settings: { proxied: true } } ] };",
  )
  .await
  .unwrap()
  .check()
  .unwrap();
  db
}

/// Rows of the version 2 tables except the version marker, as text.
async fn version_2_rows(db: &Surreal<Any>) -> Vec<String> {
  let mut rows = Vec::new();
  for table in TABLES_V2.iter().filter(|table| **table != "ddns_schema") {
    let mut response = db.query(format!("SELECT * FROM {table};")).await.unwrap();
    rows.push(response.take::<Value>(0).unwrap().to_sql());
  }
  rows
}

#[tokio::test]
async fn a_version_2_database_is_refused_without_consent_for_version_3() {
  let db = version_2_application_database().await;
  let before = snapshot(&db).await;
  for (policy, consent) in [
    (MigrationPolicy::Refuse, None),
    (MigrationPolicy::MigrateTo(2), Some(2)),
  ] {
    let error = SurrealStore::open_with(Arc::clone(&db), policy)
      .await
      .err()
      .unwrap();
    assert!(
      matches!(
        error,
        Error::MigrationRequired { database: 2, application: 3, consent: found } if found == consent
      ),
      "{policy:?}: {error}"
    );
    assert_eq!(snapshot(&db).await, before);
    assert_eq!(marker(&db).await, Some(2));
  }
}

#[tokio::test]
async fn the_version_2_to_3_step_adds_empty_tables_and_keeps_every_row() {
  use crate::db::Store;
  let db = version_2_application_database().await;
  let rows = version_2_rows(&db).await;
  let store = SurrealStore::open_with(Arc::clone(&db), MigrationPolicy::MigrateTo(3))
    .await
    .unwrap();
  assert_eq!(store.migration(), Some(SchemaMigration { from: 2, to: 3 }));
  assert_eq!(marker(&db).await, Some(3));
  assert_eq!(version_2_rows(&db).await, rows);
  let state = store.load().await.unwrap();
  assert_eq!(state.declarations().len(), 1);
  assert_eq!(state.desired().len(), 1);
  assert_eq!(state.provider().len(), 1);
  assert!(state.managed().is_empty() && state.pending_deletions().is_empty());
  assert!(store.history().await.unwrap().is_empty());
  // The migrated database is a normal version 3 database.
  store.save(&state).await.unwrap();
  let reopened = SurrealStore::open(Arc::clone(&db)).await.unwrap();
  assert_eq!(reopened.migration(), None);
}

#[tokio::test]
async fn a_failed_version_3_step_leaves_the_database_at_version_2() {
  let db = version_2_application_database().await;
  let before = snapshot(&db).await;
  let broken = [
    Version {
      number: VERSIONS[0].number,
      tables: VERSIONS[0].tables,
      schema: VERSIONS[0].schema,
      step: VERSIONS[0].step,
    },
    Version {
      number: VERSIONS[1].number,
      tables: VERSIONS[1].tables,
      schema: VERSIONS[1].schema,
      step: VERSIONS[1].step,
    },
    Version {
      number: 3,
      tables: VERSIONS[2].tables,
      schema: VERSIONS[2].schema,
      // The new tables are defined, then a row update fails the type check.
      step: leak(format!(
        "{}UPDATE desired SET no_delete = 'not a bool';",
        VERSIONS[2].step
      )),
    },
  ];
  let error = SurrealStore::open_in(Arc::clone(&db), MigrationPolicy::MigrateTo(3), &broken)
    .await
    .err()
    .unwrap();
  assert!(
    matches!(error, Error::MigrationFailed { from: 2, to: 3, .. }),
    "{error}"
  );
  assert_eq!(snapshot(&db).await, before);
  assert_eq!(marker(&db).await, Some(2));
}

#[tokio::test]
async fn a_preview_of_a_version_2_database_migrates_only_its_copy() {
  let db = version_2_application_database().await;
  let before = snapshot(&db).await;
  let preview = SurrealStore::preview(Arc::clone(&db)).await.unwrap();
  assert_eq!(
    preview.migration(),
    Some(SchemaMigration { from: 2, to: 3 })
  );
  assert_eq!(marker(&preview.db).await, Some(3));
  assert_eq!(snapshot(&db).await, before);
  assert_eq!(marker(&db).await, Some(2));
}
