//! Shared [`Store`] contract suite executed identically against
//! [`MemoryStore`] and (when compiled with the `surrealdb` feature)
//! [`SurrealStore`].

#[cfg(feature = "surrealdb")]
use routeros_ddns::db::SurrealStore;
use routeros_ddns::db::{
  self, AnyStore, DatabaseOptions, Error, MemoryStore, MigrationPolicy, Store,
};
use routeros_ddns::ddns::state::{
  CurrentState, Declaration, DesiredRecord, HistoryAction, HistoryEntry, HistoryOutcome,
  ManagedRecord, Observation, Origin, PendingDeletion, ProviderMetadata, ProviderRecord, RecordKey,
  RouterSnapshot, Source,
};
use routeros_ddns::provider::{SettingChange, SettingValue};
use std::collections::BTreeMap;
use std::net::IpAddr;

fn ip(text: &str) -> IpAddr {
  text.parse().unwrap()
}

fn sample_state() -> CurrentState {
  let key = RecordKey::new("home.example.com", 4);
  let settings = BTreeMap::from([
    (
      "proxied".into(),
      SettingChange::Set(SettingValue::Bool(false)),
    ),
    ("comment".into(), SettingChange::Remove),
  ]);
  let observed_settings = BTreeMap::from([
    ("proxied".into(), SettingValue::Bool(true)),
    (
      "comment".into(),
      SettingValue::Text("provider comment".into()),
    ),
  ]);
  let declarations = vec![
    Declaration::new(key.clone(), "ether1", Source::Annotation),
    Declaration::new(key.clone(), "ether1", Source::CLI).with_settings(
      Some(120),
      Some(false),
      settings.clone(),
    ),
  ];
  let desired = DesiredRecord::new(key.clone(), "ether1")
    .with_address(Some(ip("192.0.2.2")))
    .with_settings(Some(120), settings, false)
    .with_sources(BTreeMap::from([("ttl".into(), Source::CLI)]));
  let observed = ProviderRecord::new(key.clone(), "zone/rec-1", ip("192.0.2.1"))
    .with_settings(Some(300), observed_settings);

  CurrentState::new(
    declarations,
    vec![desired],
    Observation::success(RouterSnapshot::new(
      BTreeMap::from([("ether1".into(), ip("192.0.2.2"))]),
      BTreeMap::from([("ether2".into(), "disabled".into())]),
    )),
    BTreeMap::from([
      (
        key.clone(),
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
      key,
      ManagedRecord::new("zone/rec-1", Origin::Created, 1_700_000_000_000),
    ),
    (
      RecordKey::new("adopted.example.com", 4),
      ManagedRecord::new("zone/rec-2", Origin::Adopted, 1_700_000_000_500),
    ),
  ]))
  .with_pending_deletions(BTreeMap::from([(
    RecordKey::new("adopted.example.com", 4),
    PendingDeletion::new("zone/rec-2", 1_700_000_001_000).with_failure("timeout"),
  )]))
}

/// Exercise the full [`Store`] contract against any backend implementation so
/// `MemoryStore` and `SurrealStore` are guaranteed to stay behaviorally aligned.
async fn verify_store_contract<S: Store + Clone>(store: S) {
  // 1. Fresh store loads an empty default snapshot with an unknown router read.
  let fresh = store.load().await.unwrap();
  assert_eq!(fresh, CurrentState::default());
  assert!(fresh.router().value().is_none());
  assert!(fresh.router().error().is_none());

  // 2. Full snapshot round trip preserves all collections, settings, and errors.
  let expected = sample_state();
  store.save(&expected).await.unwrap();
  assert_eq!(store.load().await.unwrap(), expected);

  // 3. Clones share the same underlying state.
  let handle = store.clone();
  assert_eq!(handle.load().await.unwrap(), expected);

  // 4. Rejecting duplicate managed provider_id leaves the prior snapshot intact.
  let duplicate_provider_id = expected.clone().with_managed(BTreeMap::from([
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
    store.save(&duplicate_provider_id).await,
    Err(Error::Backend(_))
  ));
  assert_eq!(store.load().await.unwrap(), expected);

  // 5. Rejecting duplicate declaration (key, source), desired key, and unmanaged
  //    key leaves the prior snapshot intact.
  let key = RecordKey::new("dup.example.com", 4);
  let duplicate_decl = CurrentState::new(
    vec![
      Declaration::new(key.clone(), "ether1", Source::CLI),
      Declaration::new(key.clone(), "ether1", Source::CLI),
    ],
    Vec::new(),
    Observation::default(),
    BTreeMap::new(),
    Vec::new(),
  );
  assert!(matches!(
    store.save(&duplicate_decl).await,
    Err(Error::Backend(_))
  ));
  assert_eq!(store.load().await.unwrap(), expected);

  let duplicate_desired = CurrentState::new(
    Vec::new(),
    vec![
      DesiredRecord::new(key.clone(), "ether1"),
      DesiredRecord::new(key.clone(), "ether1"),
    ],
    Observation::default(),
    BTreeMap::new(),
    Vec::new(),
  );
  assert!(matches!(
    store.save(&duplicate_desired).await,
    Err(Error::Backend(_))
  ));
  assert_eq!(store.load().await.unwrap(), expected);

  let duplicate_unmanaged = CurrentState::new(
    Vec::new(),
    Vec::new(),
    Observation::default(),
    BTreeMap::new(),
    vec![key.clone(), key],
  );
  assert!(matches!(
    store.save(&duplicate_unmanaged).await,
    Err(Error::Backend(_))
  ));
  assert_eq!(store.load().await.unwrap(), expected);

  // 6. Provider metadata accepts first use and repeats of the same provider,
  //    and refuses a different provider without disturbing stored state.
  let cloudflare = ProviderMetadata::new("cloudflare");
  store.check_provider(&cloudflare).await.unwrap();
  store.check_provider(&cloudflare).await.unwrap();
  assert!(matches!(
    store
      .check_provider(&ProviderMetadata::new("route53"))
      .await,
    Err(Error::ProviderMismatch)
  ));
  assert_eq!(store.load().await.unwrap(), expected);

  // 7. Write check succeeds without modifying stored state.
  store.check_writes().await.unwrap();
  assert_eq!(store.load().await.unwrap(), expected);

  // 8. History appends outside the snapshot, sorts by (at, key.name, action),
  //    survives snapshot replacement, and prunes strictly older entries.
  let entry = |at: u64, name: &str, action: HistoryAction, outcome: HistoryOutcome| {
    HistoryEntry::new(
      at,
      RecordKey::new(name, 4),
      action,
      format!("{name}@{at}"),
      outcome,
      (outcome == HistoryOutcome::Failed).then(|| "temporary error".into()),
    )
  };
  let e1 = entry(
    1_000,
    "b.example.com",
    HistoryAction::Create,
    HistoryOutcome::Applied,
  );
  let e2 = entry(
    2_000,
    "a.example.com",
    HistoryAction::Adopt,
    HistoryOutcome::Applied,
  );
  let e3 = entry(
    2_000,
    "a.example.com",
    HistoryAction::Update,
    HistoryOutcome::Failed,
  );
  let e4 = entry(
    2_000,
    "b.example.com",
    HistoryAction::Delete,
    HistoryOutcome::Applied,
  );

  store.append_history(&[]).await.unwrap();
  store
    .append_history(&[e4.clone(), e1.clone(), e3.clone()])
    .await
    .unwrap();
  store
    .append_history(std::slice::from_ref(&e2))
    .await
    .unwrap();
  assert_eq!(
    store.history().await.unwrap(),
    vec![e1, e2.clone(), e3.clone(), e4.clone()]
  );

  // Replacing the snapshot with empty state removes old snapshot rows while
  // preserving provider metadata and history.
  store.save(&CurrentState::default()).await.unwrap();
  assert_eq!(store.load().await.unwrap(), CurrentState::default());
  assert_eq!(store.history().await.unwrap().len(), 4);
  assert!(matches!(
    store
      .check_provider(&ProviderMetadata::new("route53"))
      .await,
    Err(Error::ProviderMismatch)
  ));

  // Cutoff is exclusive: entries at exactly 2_000 remain.
  store.prune_history(2_000).await.unwrap();
  assert_eq!(store.history().await.unwrap(), vec![e2, e3, e4]);
  store.prune_history(2_001).await.unwrap();
  assert!(store.history().await.unwrap().is_empty());
}

#[tokio::test]
async fn memory_store_satisfies_store_contract() {
  verify_store_contract(MemoryStore::new()).await;
}

#[tokio::test]
async fn any_store_memory_satisfies_store_contract() {
  let store = db::open(&DatabaseOptions::Memory, MigrationPolicy::Refuse)
    .await
    .unwrap();
  assert!(matches!(store, AnyStore::Memory(_)));
  assert_eq!(store.migration(), None);
  verify_store_contract(store).await;
}

#[cfg(feature = "surrealdb")]
#[tokio::test]
async fn surreal_store_satisfies_store_contract() {
  verify_store_contract(SurrealStore::memory().await.unwrap()).await;
}

#[tokio::test]
async fn open_preview_for_memory_returns_isolated_pure_rust_stores() {
  let first = db::open_preview(&DatabaseOptions::Memory).await.unwrap();
  let second = db::open_preview(&DatabaseOptions::Memory).await.unwrap();
  assert!(matches!(first, AnyStore::Memory(_)));
  assert!(matches!(second, AnyStore::Memory(_)));

  first.save(&sample_state()).await.unwrap();
  first
    .check_provider(&ProviderMetadata::new("cloudflare"))
    .await
    .unwrap();
  assert_eq!(second.load().await.unwrap(), CurrentState::default());
  second
    .check_provider(&ProviderMetadata::new("other"))
    .await
    .unwrap();
}

#[cfg(not(feature = "surrealdb"))]
#[tokio::test]
async fn external_database_returns_unsupported_backend_without_surrealdb_feature() {
  use routeros_ddns::db::{AuthScope, ExternalDatabase};
  use routeros_ddns::transport::TransportPolicy;
  use secrecy::SecretString;

  let options = DatabaseOptions::External(ExternalDatabase {
    endpoint: "ws://127.0.0.1:8000".into(),
    transport: TransportPolicy::Http,
    scope: AuthScope::Root,
    username: "root".into(),
    password: SecretString::from("password"),
    namespace: "ddns".into(),
    database: "ddns".into(),
  });
  assert!(matches!(
    db::open(&options, MigrationPolicy::Refuse).await,
    Err(Error::UnsupportedBackend(_))
  ));
  assert!(matches!(
    db::open_preview(&options).await,
    Err(Error::UnsupportedBackend(_))
  ));
}
