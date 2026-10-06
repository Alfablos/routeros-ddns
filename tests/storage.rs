use config::{Config, File, FileFormat};
use routeros_ddns::configuration::Source;
use routeros_ddns::db::{Store, SurrealStore};
use routeros_ddns::ddns::state::{
  CredentialMetadata, CurrentState, Declaration, DesiredRecord, Observation, ProviderRecord,
  RecordKey, RouterSnapshot,
};
use routeros_ddns::ddns::{Subdomain, SubdomainConfig};
use serde_json::{Value, json};
use std::collections::BTreeMap;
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
  assert!(store.check_credentials(&changed, false).await.is_err());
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
  let store = SurrealStore::memory().await.unwrap();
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
  let error = store
    .check_credentials(&changed, false)
    .await
    .unwrap_err()
    .to_string();
  assert!(!error.contains("first-key"));
  store.check_credentials(&changed, true).await.unwrap();
  let rotated = credentials(
    "cloudflare",
    "global_api_key",
    json!({"global": "two@example.com:rotated-key"}),
  );
  assert!(store.check_credentials(&rotated, false).await.is_err());
  store.check_credentials(&rotated, true).await.unwrap();
  let token = credentials("cloudflare", "api_token", json!({"example.com": "token"}));
  assert!(store.check_credentials(&token, false).await.is_err());
  store.check_credentials(&token, true).await.unwrap();
  let other = CredentialMetadata::new(
    "another-provider",
    token.method(),
    token.fingerprints().clone(),
  );
  assert!(store.check_credentials(&other, true).await.is_err());
  store.check_credentials(&token, false).await.unwrap();
  assert_eq!(store.load().await.unwrap(), expected);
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
