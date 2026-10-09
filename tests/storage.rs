use config::{Config, File, FileFormat};
use routeros_ddns::configuration::Source;
use routeros_ddns::db::{self, Error, Store, SurrealStore};
use routeros_ddns::ddns::state::{
  CredentialMetadata, CurrentState, Declaration, DesiredRecord, Observation, ProviderRecord,
  RecordKey, RouterSnapshot,
};
use routeros_ddns::ddns::{Subdomain, SubdomainConfig};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use surrealdb::{
  Surreal, Value as SurrealValue,
  engine::any::{self, Any},
};

async fn connection() -> Arc<Surreal<Any>> {
  let db = Arc::new(any::connect("memory").await.unwrap());
  db.use_ns("storage_test")
    .use_db("storage_test")
    .await
    .unwrap();
  db
}

fn state() -> CurrentState {
  let key = RecordKey::new("Home.Example.com.", 4);
  let declarations = vec![
    Declaration::from_subdomain(&Subdomain::new(
      "home.example.com".into(),
      "ether1".into(),
      Source::Annotation,
    )),
    Declaration::from_subdomain(&Subdomain::with_config(
      "home.example.com".into(),
      "ether1".into(),
      SubdomainConfig::new(Some(120), Some(false), Some(String::new()), Some(false)),
      Source::CLI,
    )),
  ];
  let desired = DesiredRecord::new(key.clone(), "ether1")
    .with_address(Some("192.0.2.2".into()))
    .with_settings(Some(120), Some(false), Some(String::new()), false)
    .with_sources(BTreeMap::from([("ttl".into(), Source::CLI)]));
  let observed = ProviderRecord::new(key.clone(), "provider-record-id", "192.0.2.1").with_settings(
    Some(300),
    Some(true),
    Some("provider comment".into()),
  );
  CurrentState::new(
    declarations,
    vec![desired],
    Observation::success(RouterSnapshot::new(
      BTreeMap::from([("ether1".into(), "192.0.2.2".into())]),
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
}

fn credentials(provider: &str, method: &str, zones: Value) -> CredentialMetadata {
  let config = Config::builder()
    .add_source(File::from_str(
      &json!({"dns": {"provider": provider, "auth": {"type": method, "zones": zones}}}).to_string(),
      FileFormat::Json,
    ))
    .build()
    .unwrap();
  CredentialMetadata::from_config(&config).unwrap()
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
  json!({ "schema": schema.to_string(), "rows": rows.to_string() })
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
    "namespaces": namespaces.to_string(),
    "namespace": namespace.to_string(),
    "database": database.to_string(),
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
    .map(|index| response.take::<SurrealValue>(index).unwrap().to_string())
    .collect()
}

async fn reject_credentials_without_mutation(
  store: &SurrealStore,
  db: &Surreal<Any>,
  incoming: &CredentialMetadata,
  force: bool,
) -> Error {
  let before = application_contents(db).await;
  let error = store.check_credentials(incoming, force).await.unwrap_err();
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
  assert_eq!(loaded.declarations()[0].proxied(), None);
  assert_eq!(loaded.declarations()[1].proxied(), Some(false));
  assert_eq!(loaded.declarations()[0].comment(), None);
  assert_eq!(loaded.declarations()[1].comment(), Some(""));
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
async fn populated_unrecognized_database_is_rejected_without_mutation() {
  let db = connection().await;
  db.query("CREATE unrelated:keep CONTENT { value: 'preserve me' };")
    .await
    .unwrap()
    .check()
    .unwrap();
  let before = database_contents(&db).await;
  assert!(SurrealStore::open(Arc::clone(&db)).await.is_err());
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
  let before: SurrealValue = db
    .query("INFO FOR TABLE desired;")
    .await
    .unwrap()
    .take(0)
    .unwrap();
  assert!(SurrealStore::open(Arc::clone(&db)).await.is_err());
  assert!(matches!(
    SurrealStore::preview(Arc::clone(&db)).await,
    Err(Error::IncompatibleSchema(_))
  ));
  let after: SurrealValue = db
    .query("INFO FOR TABLE desired;")
    .await
    .unwrap()
    .take(0)
    .unwrap();
  assert_eq!(after, before);
  assert_eq!(store.load().await.unwrap(), expected);
}

#[tokio::test]
async fn incompatible_version_does_not_reset_retained_state() {
  let db = connection().await;
  let store = SurrealStore::open(Arc::clone(&db)).await.unwrap();
  let expected = state();
  store.save(&expected).await.unwrap();
  db.query("UPDATE ddns_schema:current SET version = 999;")
    .await
    .unwrap()
    .check()
    .unwrap();
  assert!(SurrealStore::open(Arc::clone(&db)).await.is_err());
  let before = application_contents(&db).await;
  assert!(matches!(
    SurrealStore::preview(Arc::clone(&db)).await,
    Err(Error::IncompatibleSchema(_))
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
  assert!(store.save(&invalid).await.is_err());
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
  assert!(store.save(&duplicates).await.is_err());
  assert_eq!(store.load().await.unwrap(), expected);
}

#[tokio::test]
async fn credentials_add_remove_rotate_and_reopen_without_resetting_state() {
  let db = connection().await;
  let store = SurrealStore::open(Arc::clone(&db)).await.unwrap();
  let expected = state();
  store.save(&expected).await.unwrap();
  let original = credentials(
    "cloudflare",
    "api_token",
    json!({"Example.COM.": "first-token"}),
  );
  store.check_credentials(&original, false).await.unwrap();
  store.check_credentials(&original, false).await.unwrap();
  let added = credentials(
    "cloudflare",
    "api_token",
    json!({"example.com": "first-token", "other.test": "second-token"}),
  );
  store.check_credentials(&added, false).await.unwrap();
  store.check_credentials(&original, false).await.unwrap();
  let changed = credentials(
    "cloudflare",
    "api_token",
    json!({"other.test": "rotated-token"}),
  );
  reject_credentials_without_mutation(&store, &db, &changed, false).await;
  store.check_credentials(&added, false).await.unwrap();
  store.check_credentials(&changed, true).await.unwrap();
  drop(store);
  let reopened = SurrealStore::open(Arc::clone(&db)).await.unwrap();
  reopened.check_credentials(&changed, false).await.unwrap();
  assert!(reopened.check_credentials(&added, false).await.is_err());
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
async fn global_method_changes_require_confirmation_and_provider_changes_never_allow_it() {
  let db = connection().await;
  let store = SurrealStore::open(Arc::clone(&db)).await.unwrap();
  let expected = state();
  store.save(&expected).await.unwrap();
  let original = credentials(
    "cloudflare",
    "global_api_key",
    json!({"global": "one@example.com:first-key"}),
  );
  store.check_credentials(&original, false).await.unwrap();
  let changed = credentials(
    "cloudflare",
    "global_api_key",
    json!({"global": "two@example.com:first-key"}),
  );
  let error = reject_credentials_without_mutation(&store, &db, &changed, false)
    .await
    .to_string();
  assert!(!error.contains("first-key"));
  store.check_credentials(&changed, true).await.unwrap();
  let rotated = credentials(
    "cloudflare",
    "global_api_key",
    json!({"global": "two@example.com:rotated-key"}),
  );
  reject_credentials_without_mutation(&store, &db, &rotated, false).await;
  store.check_credentials(&rotated, true).await.unwrap();
  let token = credentials("cloudflare", "api_token", json!({"example.com": "token"}));
  reject_credentials_without_mutation(&store, &db, &token, false).await;
  store.check_credentials(&token, true).await.unwrap();
  let other = CredentialMetadata::new(
    "another-provider",
    token.method(),
    token.fingerprints().clone(),
  );
  reject_credentials_without_mutation(&store, &db, &other, false).await;
  reject_credentials_without_mutation(&store, &db, &other, true).await;
  drop(store);
  let reopened = SurrealStore::open(Arc::clone(&db)).await.unwrap();
  reopened.check_credentials(&token, false).await.unwrap();
  assert_eq!(reopened.load().await.unwrap(), expected);
}

#[tokio::test]
async fn effective_auth_order_and_zone_spelling_do_not_change_fingerprints() {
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
  let store = SurrealStore::memory().await.unwrap();
  store.check_credentials(&first, false).await.unwrap();
  store.check_credentials(&second, false).await.unwrap();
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
  preview.check_credentials(&original, false).await.unwrap();
  preview.check_credentials(&rotated, true).await.unwrap();
  assert_eq!(database_catalogs(&db).await, before);
}

#[tokio::test]
async fn preview_copies_snapshot_and_fingerprints_without_retaining_source_connection() {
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
  store.check_credentials(&original, false).await.unwrap();
  store.check_credentials(&subset, false).await.unwrap();
  let before = application_contents(&db).await;
  let catalogs = database_catalogs(&db).await;
  let references = Arc::strong_count(&db);
  let preview = SurrealStore::preview(Arc::clone(&db)).await.unwrap();
  assert_eq!(Arc::strong_count(&db), references);
  assert_eq!(preview.load().await.unwrap(), expected);
  // A retained zone must still require force even when omitted from the last run.
  let changed = credentials(
    "cloudflare",
    "api_token",
    json!({"retained.test": "different-token"}),
  );
  assert!(matches!(
    preview.check_credentials(&changed, false).await,
    Err(Error::CredentialMismatch)
  ));
  let other = CredentialMetadata::new(
    "another-provider",
    original.method(),
    original.fingerprints().clone(),
  );
  assert!(matches!(
    preview.check_credentials(&other, true).await,
    Err(Error::ProviderMismatch)
  ));
  preview.save(&CurrentState::default()).await.unwrap();
  assert_eq!(preview.load().await.unwrap(), CurrentState::default());
  assert_eq!(store.load().await.unwrap(), expected);
  assert_eq!(application_contents(&db).await, before);
  assert_eq!(database_catalogs(&db).await, catalogs);
  // Each preview is fresh, not a shared singleton or a clone of the first.
  let second = SurrealStore::preview(Arc::clone(&db)).await.unwrap();
  assert_eq!(second.load().await.unwrap(), expected);
  drop(store);
  drop(db);
  assert_eq!(second.load().await.unwrap(), expected);
}

#[tokio::test]
async fn forced_preview_rotations_and_zone_additions_do_not_change_original_credentials() {
  let db = connection().await;
  let store = SurrealStore::open(Arc::clone(&db)).await.unwrap();
  store.save(&state()).await.unwrap();
  let original = credentials(
    "cloudflare",
    "api_token",
    json!({"example.com": "first-token"}),
  );
  store.check_credentials(&original, false).await.unwrap();
  let before = application_contents(&db).await;
  let preview = SurrealStore::preview(Arc::clone(&db)).await.unwrap();
  let added = credentials(
    "cloudflare",
    "api_token",
    json!({"example.com": "first-token", "other.test": "second-token"}),
  );
  preview.check_credentials(&added, false).await.unwrap();
  let rotated = credentials(
    "cloudflare",
    "api_token",
    json!({"example.com": "rotated-token", "other.test": "rotated-second-token"}),
  );
  assert!(matches!(
    preview.check_credentials(&rotated, false).await,
    Err(Error::CredentialMismatch)
  ));
  preview.check_credentials(&rotated, true).await.unwrap();
  preview.check_credentials(&rotated, false).await.unwrap();
  assert!(matches!(
    store.check_credentials(&rotated, false).await,
    Err(Error::CredentialMismatch)
  ));
  assert_eq!(application_contents(&db).await, before);
  let global = credentials(
    "cloudflare",
    "global_api_key",
    json!({"global": "one@example.com:global-key"}),
  );
  assert!(matches!(
    preview.check_credentials(&global, false).await,
    Err(Error::CredentialMismatch)
  ));
  preview.check_credentials(&global, true).await.unwrap();
  preview.check_credentials(&global, false).await.unwrap();
  assert!(matches!(
    store.check_credentials(&global, false).await,
    Err(Error::CredentialMismatch)
  ));
  assert_eq!(application_contents(&db).await, before);
  store.check_credentials(&original, false).await.unwrap();
}

#[tokio::test]
async fn preview_from_internal_config_returns_independent_real_stores() {
  let first = db::preview_from_config(HashMap::new()).await.unwrap();
  first.save(&state()).await.unwrap();
  let second = db::preview_from_config(HashMap::from([("type".into(), "internal-default".into())]))
    .await
    .unwrap();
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
  assert!(SurrealStore::preview(Arc::clone(&db)).await.is_err());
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
    "DEFINE NAMESPACE storage_test; DEFINE DATABASE storage_test; \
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
async fn preview_and_normal_config_reject_the_same_invalid_connection_options() {
  for options in [
    HashMap::from([("type".into(), "unsupported".into())]),
    HashMap::from([("type".into(), "external".into())]),
    HashMap::from([
      ("type".into(), "external".into()),
      ("user".into(), "user".into()),
      ("password".into(), "password".into()),
      ("auth_type".into(), "namespace".into()),
    ]),
    HashMap::from([
      ("type".into(), "external".into()),
      ("user".into(), "user".into()),
      ("password".into(), "password".into()),
      ("namespace".into(), "storage_test".into()),
      ("auth_type".into(), "database".into()),
    ]),
    HashMap::from([
      ("type".into(), "external".into()),
      ("user".into(), "user".into()),
      ("password".into(), "password".into()),
      ("auth_type".into(), "unsupported".into()),
    ]),
    HashMap::from([
      ("type".into(), "external".into()),
      ("user".into(), "user".into()),
      ("password".into(), "password".into()),
    ]),
  ] {
    let normal = match db::from_config(options.clone()).await {
      Err(error) => error.to_string(),
      Ok(_) => panic!("invalid normal connection options were accepted"),
    };
    let preview = match db::preview_from_config(options).await {
      Err(error) => error.to_string(),
      Ok(_) => panic!("invalid preview connection options were accepted"),
    };
    assert_eq!(preview, normal);
  }
}
