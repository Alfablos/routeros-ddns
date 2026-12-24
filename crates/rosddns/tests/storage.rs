//! Database lifecycle with the SurrealDB store: fresh and compatible
//! reopen, schema migrations with consent, refusal of unknown or newer schemas,
//! atomic snapshots, and the provider check.

use rosddns_config::configuration::{self, RawConfig, RawDnsConfig};
use routeros_ddns::db::{
  self, DatabaseOptions, Error, MigrationPolicy, SCHEMA_VERSION, Store, SurrealStore,
};
use routeros_ddns::ddns::state::Source;
use routeros_ddns::ddns::state::{
  CurrentState, Declaration, DesiredRecord, HistoryAction, HistoryEntry, HistoryOutcome,
  ManagedRecord, Observation, Origin, PendingDeletion, ProviderMetadata, ProviderRecord, RecordKey,
  RouterSnapshot,
};
use routeros_ddns::provider::{SettingChange, SettingValue};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use surrealdb::{
  Surreal,
  engine::any::{self, Any},
  types::{ToSql, Value as SurrealValue},
};

async fn connection() -> Arc<Surreal<Any>> {
  let db = Arc::new(any::connect("memory").await.unwrap());
  db.use_ns("storage_test")
    .use_db("storage_test")
    .await
    .unwrap();
  db
}

/// Cloudflare-style `proxied` and `comment` settings for declarations and desired records.
fn requested_settings(proxied: bool, comment: Option<&str>) -> BTreeMap<String, SettingChange> {
  BTreeMap::from([
    (
      "proxied".into(),
      SettingChange::Set(SettingValue::Bool(proxied)),
    ),
    (
      "comment".into(),
      match comment {
        Some(text) => SettingChange::Set(SettingValue::Text(text.into())),
        None => SettingChange::Remove,
      },
    ),
  ])
}

/// Cloudflare-style observed `proxied` and `comment` settings.
fn observed_settings(proxied: bool, comment: &str) -> BTreeMap<String, SettingValue> {
  BTreeMap::from([
    ("proxied".into(), SettingValue::Bool(proxied)),
    ("comment".into(), SettingValue::Text(comment.into())),
  ])
}

fn ip(text: &str) -> IpAddr {
  text.parse().unwrap()
}

fn state() -> CurrentState {
  let key = RecordKey::new("Home.Example.com.", 4);
  let declarations = vec![
    Declaration::new(
      RecordKey::new("home.example.com", 4),
      "ether1",
      Source::Annotation,
    ),
    Declaration::new(RecordKey::new("home.example.com", 4), "ether1", Source::CLI).with_settings(
      Some(120),
      Some(false),
      requested_settings(false, None),
    ),
  ];
  let desired = DesiredRecord::new(key.clone(), "ether1")
    .with_address(Some(ip("192.0.2.2")))
    .with_settings(Some(120), requested_settings(false, None), false)
    .with_sources(BTreeMap::from([("ttl".into(), Source::CLI)]));
  let observed = ProviderRecord::new(key.clone(), "provider-record-id", ip("192.0.2.1"))
    .with_settings(Some(300), observed_settings(true, "provider comment"));
  CurrentState::new(
    declarations,
    vec![desired],
    Observation::success(RouterSnapshot::new(
      BTreeMap::from([("ether1".into(), ip("192.0.2.2"))]),
      BTreeMap::new(),
    )),
    BTreeMap::from([
      (
        key,
        Observation::failed(Some(vec![observed]), "provider unavailable"),
      ),
      (
        RecordKey::new("empty.example.com", 4),
        Observation::success(Vec::new()),
      ),
      (
        RecordKey::new("unknown.example.com", 4),
        Observation::failed(None, "not read"),
      ),
    ]),
    vec![RecordKey::new("retired.example.com", 4)],
  )
  .with_managed(BTreeMap::from([
    (
      RecordKey::new("home.example.com", 4),
      ManagedRecord::new("provider-record-id", Origin::Created, 1_700_000_000_000),
    ),
    (
      RecordKey::new("adopted.example.com", 4),
      ManagedRecord::new("zone/adopted", Origin::Adopted, 1_700_000_000_500),
    ),
  ]))
  .with_pending_deletions(BTreeMap::from([(
    RecordKey::new("adopted.example.com", 4),
    PendingDeletion::new("zone/adopted", 1_700_000_001_000)
      .with_failure("temporary failure: timeout"),
  )]))
}

// `ProviderMetadata` holds only the provider name, so tests that vary methods,
// zones and secrets prove that credential changes are accepted, not that secrets
// are compared.
fn credentials(provider: &str, method: &str, zones: Value) -> ProviderMetadata {
  let zones = zones.as_object().unwrap();
  let value = match method {
    "global_api_key" => format!("global:{}", zones["global"].as_str().unwrap()),
    _ => zones
      .iter()
      .map(|(zone, token)| format!("token:{zone}:{}", token.as_str().unwrap()))
      .collect::<Vec<_>>()
      .join(","),
  };
  let config = RawConfig {
    dns: RawDnsConfig {
      provider: Some(provider.into()),
      credentials: Some(value),
      ..Default::default()
    },
    ..Default::default()
  };
  configuration::provider_metadata(&config).unwrap()
}

async fn credentials_row(db: &Surreal<Any>) -> Value {
  db.query("SELECT * OMIT id FROM ONLY credentials:current;")
    .await
    .unwrap()
    .take::<Option<Value>>(0)
    .unwrap()
    .unwrap()
}

async fn database_contents(db: &Surreal<Any>) -> Value {
  let mut response = db
    .query("INFO FOR DB; SELECT * FROM unrelated;")
    .await
    .unwrap()
    .check()
    .unwrap();
  // INFO output contains record ids; only the plain surrealdb::Value take
  // (without serde round-trips) round-trips those.
  let schema: SurrealValue = response.take(0).unwrap();
  let rows: SurrealValue = response.take(1).unwrap();
  json!({ "schema": schema.to_sql(), "rows": rows.to_sql() })
}

async fn database_catalogs(db: &Surreal<Any>) -> Value {
  let mut response = db
    .query("INFO FOR ROOT; INFO FOR NS; INFO FOR DB;")
    .await
    .unwrap()
    .check()
    .unwrap();
  let namespaces: SurrealValue = response.take((0, "namespaces")).unwrap();
  let namespace: SurrealValue = response.take(1).unwrap();
  let database: SurrealValue = response.take(2).unwrap();
  json!({
    "namespaces": namespaces.to_sql(),
    "namespace": namespace.to_sql(),
    "database": database.to_sql(),
  })
}

async fn application_contents(db: &Surreal<Any>) -> Vec<String> {
  let mut response = db
    .query(
      "SELECT * FROM ddns_schema; SELECT * FROM credentials; \
       SELECT * FROM declarations; SELECT * FROM desired; \
       SELECT * FROM router_observation; SELECT * FROM provider_observations; \
       SELECT * FROM unmanaged;",
    )
    .await
    .unwrap()
    .check()
    .unwrap();
  (0..7)
    .map(|index| response.take::<SurrealValue>(index).unwrap().to_sql())
    .collect()
}

async fn reject_provider_without_mutation(
  store: &SurrealStore,
  db: &Surreal<Any>,
  incoming: &ProviderMetadata,
) -> Error {
  let before = application_contents(db).await;
  let error = store.check_provider(incoming).await.unwrap_err();
  assert_eq!(application_contents(db).await, before);
  error
}

#[tokio::test]
async fn fresh_and_compatible_reopen_preserve_distinct_snapshot_values() {
  let db = connection().await;
  let store = SurrealStore::open(Arc::clone(&db)).await.unwrap();
  assert_eq!(store.load().await.unwrap(), CurrentState::default());
  let expected = state();
  store.save(&expected).await.unwrap();
  drop(store);
  let reopened = SurrealStore::open(db).await.unwrap();
  let loaded = reopened.load().await.unwrap();
  assert_eq!(loaded, expected);
  // An omitted setting, an explicit false and a cleared comment stay distinct.
  assert!(loaded.declarations()[0].settings().is_empty());
  assert_eq!(
    loaded.declarations()[1].settings(),
    &requested_settings(false, None)
  );
  assert_ne!(
    loaded.desired()[0].address(),
    loaded.provider().values().find_map(|observation| {
      observation
        .value()
        .and_then(|records| records.first())
        .map(ProviderRecord::address)
    })
  );
}

#[tokio::test]
async fn consent_left_set_after_a_migration_has_no_effect_on_a_current_database() {
  let db = connection().await;
  let store = SurrealStore::open(Arc::clone(&db)).await.unwrap();
  assert_eq!(store.migration(), None);
  let expected = state();
  store.save(&expected).await.unwrap();
  let before = (
    database_catalogs(&db).await,
    application_contents(&db).await,
  );
  for policy in [
    MigrationPolicy::MigrateTo(SCHEMA_VERSION),
    MigrationPolicy::MigrateTo(SCHEMA_VERSION + 1),
  ] {
    let reopened = SurrealStore::open_with(Arc::clone(&db), policy)
      .await
      .unwrap();
    assert_eq!(reopened.migration(), None);
    assert_eq!(reopened.load().await.unwrap(), expected);
    let after = (
      database_catalogs(&db).await,
      application_contents(&db).await,
    );
    assert_eq!(after, before);
  }
}

#[tokio::test]
async fn populated_unrecognized_database_is_rejected_without_mutation() {
  let db = connection().await;
  db.query("CREATE unrelated:keep CONTENT { value: 'preserve me' };")
    .await
    .unwrap()
    .check()
    .unwrap();
  let before = database_contents(&db).await;
  assert!(matches!(
    SurrealStore::open(Arc::clone(&db)).await,
    Err(Error::IncompatibleSchema(_))
  ));
  assert!(matches!(
    SurrealStore::preview(Arc::clone(&db)).await,
    Err(Error::IncompatibleSchema(_))
  ));
  assert_eq!(database_contents(&db).await, before);
}

#[tokio::test]
async fn compatible_marker_does_not_hide_structural_drift() {
  let db = connection().await;
  let store = SurrealStore::open(Arc::clone(&db)).await.unwrap();
  let expected = state();
  store.save(&expected).await.unwrap();
  db.query("REMOVE INDEX desired_key ON desired;")
    .await
    .unwrap()
    .check()
    .unwrap();
  // Not the whole result: SurrealDB 4 also reports checks that it runs in the background.
  let before: SurrealValue = db
    .query("INFO FOR TABLE desired;")
    .await
    .unwrap()
    .take((0, "indexes"))
    .unwrap();
  assert!(matches!(
    SurrealStore::open(Arc::clone(&db)).await,
    Err(Error::IncompatibleSchema(_))
  ));
  assert!(matches!(
    SurrealStore::preview(Arc::clone(&db)).await,
    Err(Error::IncompatibleSchema(_))
  ));
  let after: SurrealValue = db
    .query("INFO FOR TABLE desired;")
    .await
    .unwrap()
    .take((0, "indexes"))
    .unwrap();
  assert_eq!(after, before);
  assert_eq!(store.load().await.unwrap(), expected);
}

#[tokio::test]
async fn newer_version_is_refused_with_and_without_consent_and_keeps_retained_state() {
  let db = connection().await;
  let store = SurrealStore::open(Arc::clone(&db)).await.unwrap();
  let expected = state();
  store.save(&expected).await.unwrap();
  db.query("UPDATE ddns_schema:current SET version = 999;")
    .await
    .unwrap()
    .check()
    .unwrap();
  let before = application_contents(&db).await;
  for policy in [
    MigrationPolicy::Refuse,
    MigrationPolicy::MigrateTo(SCHEMA_VERSION),
    MigrationPolicy::MigrateTo(999),
  ] {
    assert!(matches!(
      SurrealStore::open_with(Arc::clone(&db), policy).await,
      Err(Error::NewerSchema {
        database: 999,
        application: SCHEMA_VERSION
      })
    ));
  }
  assert!(matches!(
    SurrealStore::preview(Arc::clone(&db)).await,
    Err(Error::NewerSchema { .. })
  ));
  assert_eq!(application_contents(&db).await, before);
  let version: Option<u32> = db
    .query("SELECT VALUE version FROM ONLY ddns_schema:current;")
    .await
    .unwrap()
    .take(0)
    .unwrap();
  assert_eq!(version, Some(999));
  assert_eq!(store.load().await.unwrap(), expected);
}

#[tokio::test]
async fn invalid_snapshot_rolls_back_all_tables() {
  let store = SurrealStore::memory().await.unwrap();
  let expected = state();
  store.save(&expected).await.unwrap();
  let invalid = CurrentState::new(
    expected.declarations().to_vec(),
    vec![expected.desired()[0].clone(), expected.desired()[0].clone()],
    Observation::failed(None, "replacement must not leak"),
    BTreeMap::new(),
    Vec::new(),
  );
  assert!(matches!(store.save(&invalid).await, Err(Error::Backend(_))));
  assert_eq!(store.load().await.unwrap(), expected);
  let duplicates = CurrentState::new(
    vec![
      expected.declarations()[0].clone(),
      expected.declarations()[0].clone(),
    ],
    Vec::new(),
    Observation::default(),
    BTreeMap::new(),
    Vec::new(),
  );
  assert!(matches!(
    store.save(&duplicates).await,
    Err(Error::Backend(_))
  ));
  assert_eq!(store.load().await.unwrap(), expected);
}

#[tokio::test]
async fn credential_additions_removals_and_rotations_are_accepted_without_resetting_state() {
  let db = connection().await;
  let store = SurrealStore::open(Arc::clone(&db)).await.unwrap();
  let expected = state();
  store.save(&expected).await.unwrap();
  let original = credentials(
    "cloudflare",
    "api_token",
    json!({"Example.COM.": "first-token"}),
  );
  store.check_provider(&original).await.unwrap();
  store.check_provider(&original).await.unwrap();
  let added = credentials(
    "cloudflare",
    "api_token",
    json!({"example.com": "first-token", "other.test": "second-token"}),
  );
  store.check_provider(&added).await.unwrap();
  store.check_provider(&original).await.unwrap();
  let changed = credentials(
    "cloudflare",
    "api_token",
    json!({"other.test": "rotated-token"}),
  );
  store.check_provider(&changed).await.unwrap();
  store.check_provider(&added).await.unwrap();
  drop(store);
  let reopened = SurrealStore::open(Arc::clone(&db)).await.unwrap();
  reopened.check_provider(&changed).await.unwrap();
  reopened.check_provider(&added).await.unwrap();
  assert_eq!(reopened.load().await.unwrap(), expected);
  let stored: SurrealValue = db
    .query("SELECT * FROM credentials;")
    .await
    .unwrap()
    .take(0)
    .unwrap();
  let stored = format!("{stored:?}");
  for secret in ["first-token", "second-token", "rotated-token"] {
    assert!(!stored.contains(secret));
  }
}

#[tokio::test]
async fn credential_method_changes_are_accepted_and_provider_changes_are_refused() {
  let db = connection().await;
  let store = SurrealStore::open(Arc::clone(&db)).await.unwrap();
  let expected = state();
  store.save(&expected).await.unwrap();
  let original = credentials(
    "cloudflare",
    "global_api_key",
    json!({"global": "one@example.com:first-key"}),
  );
  store.check_provider(&original).await.unwrap();
  let changed = credentials(
    "cloudflare",
    "global_api_key",
    json!({"global": "two@example.com:first-key"}),
  );
  store.check_provider(&changed).await.unwrap();
  let rotated = credentials(
    "cloudflare",
    "global_api_key",
    json!({"global": "two@example.com:rotated-key"}),
  );
  store.check_provider(&rotated).await.unwrap();
  let token = credentials("cloudflare", "api_token", json!({"example.com": "token"}));
  store.check_provider(&token).await.unwrap();
  store.check_provider(&rotated).await.unwrap();
  assert_eq!(
    credentials_row(&db).await,
    json!({"provider": "cloudflare"})
  );
  store.check_provider(&token).await.unwrap();
  let other = ProviderMetadata::new("another-provider");
  let error = reject_provider_without_mutation(&store, &db, &other).await;
  assert!(matches!(error, Error::ProviderMismatch));
  assert_eq!(
    credentials_row(&db).await,
    json!({"provider": "cloudflare"})
  );
  drop(store);
  let reopened = SurrealStore::open(Arc::clone(&db)).await.unwrap();
  reopened.check_provider(&token).await.unwrap();
  assert_eq!(reopened.load().await.unwrap(), expected);
}

#[tokio::test]
async fn provider_name_case_and_credentials_do_not_change_provider_metadata() {
  let first = credentials(
    "CloudFlare",
    "api_token",
    json!({"EXAMPLE.com.": "a", "other.test": "b"}),
  );
  let second = credentials(
    "cloudflare",
    "api_token",
    json!({"other.test": "b", "example.com": "a"}),
  );
  assert_eq!(first, second);
  assert_eq!(first.provider(), "cloudflare");
  let store = SurrealStore::memory().await.unwrap();
  store.check_provider(&first).await.unwrap();
  store.check_provider(&second).await.unwrap();
}

#[tokio::test]
async fn new_database_records_only_the_provider_name() {
  let db = connection().await;
  let store = SurrealStore::open(Arc::clone(&db)).await.unwrap();
  let token = credentials(
    "cloudflare",
    "api_token",
    json!({"example.com": "token-secret"}),
  );
  store.check_provider(&token).await.unwrap();
  let row = credentials_row(&db).await;
  assert_eq!(row, json!({"provider": "cloudflare"}));
  assert!(!row.to_string().contains("token-secret"));
}

#[tokio::test]
async fn preview_of_empty_source_does_not_initialize_schema_or_catalogs() {
  let db = connection().await;
  let before = database_catalogs(&db).await;
  let preview = SurrealStore::preview(Arc::clone(&db)).await.unwrap();
  assert_eq!(preview.load().await.unwrap(), CurrentState::default());
  preview.save(&state()).await.unwrap();
  let original = credentials(
    "cloudflare",
    "api_token",
    json!({"example.com": "first-token"}),
  );
  let rotated = credentials(
    "cloudflare",
    "api_token",
    json!({"example.com": "rotated-token"}),
  );
  preview.check_provider(&original).await.unwrap();
  preview.check_provider(&rotated).await.unwrap();
  assert_eq!(database_catalogs(&db).await, before);
}

#[tokio::test]
async fn preview_copies_snapshot_and_provider_without_retaining_source_connection() {
  let db = connection().await;
  let store = SurrealStore::open(Arc::clone(&db)).await.unwrap();
  let expected = state();
  let original = credentials(
    "cloudflare",
    "api_token",
    json!({"example.com": "first-token", "retained.test": "retained-token"}),
  );
  let subset = credentials(
    "cloudflare",
    "api_token",
    json!({"example.com": "first-token"}),
  );
  store.save(&expected).await.unwrap();
  store.check_provider(&original).await.unwrap();
  store.check_provider(&subset).await.unwrap();
  let before = application_contents(&db).await;
  let catalogs = database_catalogs(&db).await;
  let preview = SurrealStore::preview(Arc::clone(&db)).await.unwrap();
  assert_eq!(preview.load().await.unwrap(), expected);
  // The copied provider name still refuses a different provider in the preview.
  let other = ProviderMetadata::new("another-provider");
  assert!(matches!(
    preview.check_provider(&other).await,
    Err(Error::ProviderMismatch)
  ));
  preview.save(&CurrentState::default()).await.unwrap();
  assert_eq!(preview.load().await.unwrap(), CurrentState::default());
  assert_eq!(store.load().await.unwrap(), expected);
  assert_eq!(application_contents(&db).await, before);
  assert_eq!(database_catalogs(&db).await, catalogs);
  // Each preview is fresh, not a shared singleton or a clone of the first, and
  // continues working independently after the source store and connection are
  // mutated or dropped.
  let second = SurrealStore::preview(Arc::clone(&db)).await.unwrap();
  assert_eq!(second.load().await.unwrap(), expected);
  store.save(&CurrentState::default()).await.unwrap();
  assert_eq!(second.load().await.unwrap(), expected);
  drop(store);
  drop(db);
  assert_eq!(second.load().await.unwrap(), expected);
  assert_eq!(preview.load().await.unwrap(), CurrentState::default());
}

#[tokio::test]
async fn preview_credential_changes_do_not_change_original_credentials_row() {
  let db = connection().await;
  let store = SurrealStore::open(Arc::clone(&db)).await.unwrap();
  store.save(&state()).await.unwrap();
  let original = credentials(
    "cloudflare",
    "api_token",
    json!({"example.com": "first-token"}),
  );
  store.check_provider(&original).await.unwrap();
  let before = application_contents(&db).await;
  let preview = SurrealStore::preview(Arc::clone(&db)).await.unwrap();
  let added = credentials(
    "cloudflare",
    "api_token",
    json!({"example.com": "first-token", "other.test": "second-token"}),
  );
  preview.check_provider(&added).await.unwrap();
  let rotated = credentials(
    "cloudflare",
    "api_token",
    json!({"example.com": "rotated-token", "other.test": "rotated-second-token"}),
  );
  preview.check_provider(&rotated).await.unwrap();
  assert_eq!(application_contents(&db).await, before);
  let global = credentials(
    "cloudflare",
    "global_api_key",
    json!({"global": "one@example.com:global-key"}),
  );
  preview.check_provider(&global).await.unwrap();
  assert_eq!(application_contents(&db).await, before);
  assert_eq!(
    credentials_row(&db).await,
    json!({"provider": "cloudflare"})
  );
}

#[tokio::test]
async fn preview_of_memory_options_returns_independent_real_stores() {
  let first = db::open_preview(&DatabaseOptions::Memory).await.unwrap();
  first.save(&state()).await.unwrap();
  let second = db::open_preview(&DatabaseOptions::Memory).await.unwrap();
  assert_eq!(second.load().await.unwrap(), CurrentState::default());
  assert_eq!(first.load().await.unwrap(), state());
}

#[tokio::test]
async fn preview_propagates_unselected_source_errors_without_creating_a_namespace() {
  let db = Arc::new(any::connect("memory").await.unwrap());
  let before: SurrealValue = db
    .query("INFO FOR ROOT;")
    .await
    .unwrap()
    .take((0, "namespaces"))
    .unwrap();
  assert!(matches!(
    SurrealStore::preview(Arc::clone(&db)).await,
    Err(Error::Backend(_))
  ));
  let after: SurrealValue = db
    .query("INFO FOR ROOT;")
    .await
    .unwrap()
    .take((0, "namespaces"))
    .unwrap();
  assert_eq!(after, before);
}

#[tokio::test]
async fn preview_of_existing_empty_database_preserves_authentication_definitions() {
  let db = connection().await;
  db.query(
    "DEFINE NAMESPACE IF NOT EXISTS storage_test; DEFINE DATABASE IF NOT EXISTS storage_test; \
     DEFINE USER reader ON DATABASE PASSWORD 'storage-test-password' ROLES VIEWER;",
  )
  .await
  .unwrap()
  .check()
  .unwrap();
  let before = database_catalogs(&db).await;
  let preview = SurrealStore::preview(Arc::clone(&db)).await.unwrap();
  assert_eq!(preview.load().await.unwrap(), CurrentState::default());
  preview.save(&state()).await.unwrap();
  assert_eq!(database_catalogs(&db).await, before);
}

#[tokio::test]
async fn every_setting_kind_an_omission_a_cleared_value_and_per_key_provenance_round_trip() {
  let db = connection().await;
  let store = SurrealStore::open(Arc::clone(&db)).await.unwrap();
  let key = RecordKey::new("kinds.example.com", 4);
  let typed_changes = BTreeMap::from([
    (
      "proxied".to_string(),
      SettingChange::Set(SettingValue::Bool(false)),
    ),
    (
      "weight".to_string(),
      SettingChange::Set(SettingValue::Int(-7)),
    ),
    (
      "label".to_string(),
      SettingChange::Set(SettingValue::Text("blue".into())),
    ),
    ("comment".to_string(), SettingChange::Remove),
  ]);
  let typed_observed = BTreeMap::from([
    ("proxied".to_string(), SettingValue::Bool(false)),
    ("weight".to_string(), SettingValue::Int(-7)),
    ("label".to_string(), SettingValue::Text("blue".into())),
    ("comment".to_string(), SettingValue::Text(String::new())),
  ]);
  let declarations = vec![
    Declaration::new(key.clone(), "ether1", Source::Annotation).with_settings(
      None,
      None,
      BTreeMap::from([(
        "weight".to_string(),
        SettingChange::Set(SettingValue::Int(-7)),
      )]),
    ),
    Declaration::new(key.clone(), "ether1", Source::CLI).with_settings(
      Some(60),
      None,
      typed_changes.clone(),
    ),
    Declaration::new(key.clone(), "ether1", Source::Env),
  ];
  let desired = DesiredRecord::new(key.clone(), "ether1")
    .with_settings(Some(60), typed_changes, true)
    .with_sources(BTreeMap::from([
      ("ttl".into(), Source::CLI),
      ("weight".into(), Source::Annotation),
      ("proxied".into(), Source::CLI),
      ("label".into(), Source::CLI),
      ("comment".into(), Source::CLI),
    ]));
  let observed =
    ProviderRecord::new(key.clone(), "id", ip("192.0.2.1")).with_settings(Some(1), typed_observed);
  let expected = CurrentState::new(
    declarations,
    vec![desired],
    Observation::default(),
    BTreeMap::from([(key, Observation::success(vec![observed]))]),
    Vec::new(),
  );
  store.save(&expected).await.unwrap();
  drop(store);
  let loaded = SurrealStore::open(Arc::clone(&db))
    .await
    .unwrap()
    .load()
    .await
    .unwrap();
  assert_eq!(loaded, expected);
  // Native SurrealDB types, not strings: `false`, `-7`, `'blue'` and `''`.
  let stored: SurrealValue = db
    .query("SELECT VALUE settings FROM ONLY desired:{ name: 'kinds.example.com', ip_version: 4 };")
    .await
    .unwrap()
    .take(0)
    .unwrap();
  let stored = stored.to_sql();
  for native in [
    "proxied: false",
    "weight: -7",
    "label: 'blue'",
    "comment: ''",
  ] {
    assert!(stored.contains(native), "{native} missing in {stored}");
  }
  // The schema refuses any other value type.
  let schema_error = db
    .query("UPDATE desired SET settings.weight = [1];")
    .await
    .unwrap()
    .check()
    .unwrap_err()
    .to_string();
  assert!(
    schema_error.contains("settings.*") && schema_error.contains("bool | int | string"),
    "unexpected schema rejection: {schema_error}"
  );
}

#[tokio::test]
async fn schema_v1_rows_with_string_ips_and_empty_string_clears_load_into_typed_models() {
  let db = connection().await;
  let store = SurrealStore::open(Arc::clone(&db)).await.unwrap();
  // Insert raw schema v1 rows directly (matching databases written before typed
  // IpAddr/RecordId/SettingChange changes) and verify `load` decodes them cleanly.
  db.query(
    r#"
    CREATE declarations:{ key: { name: 'legacy.example.com', ip_version: 4 }, source: 'CLI' }
      CONTENT {
        position: 0,
        key: { name: 'legacy.example.com', ip_version: 4 },
        interface: 'wan',
        source: 'CLI',
        ttl: 300,
        no_delete: false,
        settings: { proxied: true, comment: '' }
      };
    CREATE desired:{ name: 'legacy.example.com', ip_version: 4 }
      CONTENT {
        position: 0,
        key: { name: 'legacy.example.com', ip_version: 4 },
        interface: 'wan',
        address: '198.51.100.10',
        ttl: 300,
        no_delete: false,
        settings: { proxied: true, comment: '' },
        sources: { interface: 'CLI', address: 'CLI', ttl: 'CLI', proxied: 'CLI', comment: 'CLI' }
      };
    CREATE router_observation:current
      CONTENT {
        value: { addresses: { wan: '198.51.100.10' }, unavailable: {} }
      };
    CREATE provider_observations:{ name: 'legacy.example.com', ip_version: 4 }
      CONTENT {
        key: { name: 'legacy.example.com', ip_version: 4 },
        value: [{
          key: { name: 'legacy.example.com', ip_version: 4 },
          provider_id: 'zone-1/rec-1',
          address: '198.51.100.10',
          ttl: 300,
          settings: { proxied: true }
        }]
      };
    "#,
  )
  .await
  .unwrap()
  .check()
  .unwrap();

  let loaded = store.load().await.unwrap();
  let key = RecordKey::new("legacy.example.com", 4);
  assert_eq!(
    loaded.declarations()[0].settings().get("comment"),
    Some(&SettingChange::Remove)
  );
  assert_eq!(loaded.desired()[0].address(), Some(ip("198.51.100.10")));
  assert_eq!(
    loaded.desired()[0].settings().get("comment"),
    Some(&SettingChange::Remove)
  );
  assert_eq!(
    loaded.router().value().unwrap().addresses().get("wan"),
    Some(&ip("198.51.100.10"))
  );
  let observed = &loaded.provider()[&key].value().unwrap()[0];
  assert_eq!(observed.provider_id(), "zone-1/rec-1");
  assert_eq!(observed.address(), ip("198.51.100.10"));
}

#[tokio::test]
async fn one_provider_record_cannot_be_owned_twice_and_a_refused_save_changes_nothing() {
  let store = SurrealStore::memory().await.unwrap();
  let expected = state();
  store.save(&expected).await.unwrap();
  let owned_twice = expected.clone().with_managed(BTreeMap::from([
    (
      RecordKey::new("one.example.com", 4),
      ManagedRecord::new("zone/same", Origin::Created, 1),
    ),
    (
      RecordKey::new("two.example.com", 4),
      ManagedRecord::new("zone/same", Origin::Adopted, 2),
    ),
  ]));
  assert!(matches!(
    store.save(&owned_twice).await,
    Err(Error::Backend(_))
  ));
  assert_eq!(store.load().await.unwrap(), expected);
}

#[tokio::test]
async fn history_is_appended_outside_the_snapshot_read_in_order_and_pruned_by_age() {
  let store = SurrealStore::memory().await.unwrap();
  let key = RecordKey::new("home.example.com", 4);
  let entry = |at: u64, action: HistoryAction, outcome: HistoryOutcome| {
    HistoryEntry::new(
      at,
      key.clone(),
      action,
      format!("change at {at}"),
      outcome,
      (outcome == HistoryOutcome::Failed).then(|| "invalid request: refused".to_string()),
    )
  };
  let old = entry(1_000, HistoryAction::Create, HistoryOutcome::Applied);
  let failed = entry(2_000, HistoryAction::Update, HistoryOutcome::Failed);
  let recent = entry(3_000, HistoryAction::Delete, HistoryOutcome::Applied);
  store
    .append_history(&[recent.clone(), old.clone()])
    .await
    .unwrap();
  store
    .append_history(std::slice::from_ref(&failed))
    .await
    .unwrap();
  store.append_history(&[]).await.unwrap();
  assert_eq!(
    store.history().await.unwrap(),
    vec![old, failed.clone(), recent.clone()]
  );

  // History is not part of the snapshot: saving a snapshot keeps it.
  store.save(&state()).await.unwrap();
  assert_eq!(store.history().await.unwrap().len(), 3);

  // Entries recorded before the cutoff go; an entry exactly at the cutoff stays.
  store.prune_history(2_000).await.unwrap();
  assert_eq!(store.history().await.unwrap(), vec![failed, recent]);
  store.prune_history(10_000).await.unwrap();
  assert!(store.history().await.unwrap().is_empty());
}

#[tokio::test]
async fn the_database_write_check_commits_a_write_that_changes_nothing() {
  let store = SurrealStore::memory().await.unwrap();
  store.save(&state()).await.unwrap();
  let before = store.load().await.unwrap();
  store.check_writes().await.unwrap();
  store.check_writes().await.unwrap();
  assert_eq!(store.load().await.unwrap(), before);
}
