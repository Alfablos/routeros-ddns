//! Shared [`Store`] contract suite executed identically against
//! [`MemoryStore`] and (when compiled with the `surrealdb` feature)
//! [`SurrealStore`].

#[cfg(feature = "surrealdb")]
use routeros_ddns::db::SurrealStore;
use routeros_ddns::db::{
  self, AnyStore, DEFAULT_EXPORT_PATH, DatabaseOptions, Error, MemoryStore, MigrationPolicy,
  SCHEMA_VERSION, Store, StoreExport, export_store, import_store, import_store_from_file,
};
use routeros_ddns::ddns::state::{
  CurrentState, Declaration, DesiredRecord, HistoryAction, HistoryEntry, HistoryOutcome,
  ManagedRecord, Observation, Origin, PendingDeletion, ProviderMetadata, ProviderRecord, RecordKey,
  RouterSnapshot, Source,
};
use routeros_ddns::provider::{SettingChange, SettingValue};
use std::collections::BTreeMap;
use std::net::IpAddr;
use test_support::TempDir;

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

  // 6. Provider metadata starts unset, accepts first use and repeats of the
  //    same provider, and refuses a different provider without disturbing state.
  assert_eq!(store.provider().await.unwrap(), None);
  let cloudflare = ProviderMetadata::new("cloudflare");
  store.check_provider(&cloudflare).await.unwrap();
  assert_eq!(store.provider().await.unwrap(), Some(cloudflare.clone()));
  store.check_provider(&cloudflare).await.unwrap();
  assert!(matches!(
    store
      .check_provider(&ProviderMetadata::new("route53"))
      .await,
    Err(Error::ProviderMismatch)
  ));
  assert_eq!(store.provider().await.unwrap(), Some(cloudflare));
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

fn sample_history() -> Vec<HistoryEntry> {
  vec![
    HistoryEntry::new(
      1_000,
      RecordKey::new("home.example.com", 4),
      HistoryAction::Create,
      "create: address 192.0.2.2",
      HistoryOutcome::Applied,
      None,
    ),
    HistoryEntry::new(
      2_000,
      RecordKey::new("adopted.example.com", 4),
      HistoryAction::Adopt,
      "adopt: zone/rec-2",
      HistoryOutcome::Applied,
      None,
    ),
    HistoryEntry::new(
      2_000,
      RecordKey::new("adopted.example.com", 4),
      HistoryAction::Update,
      "update: address 192.0.2.1 -> 192.0.2.2",
      HistoryOutcome::Failed,
      Some("temporary error: timeout".into()),
    ),
  ]
}

async fn populate_store<S: Store>(store: &S) {
  store
    .check_provider(&ProviderMetadata::new("cloudflare"))
    .await
    .unwrap();
  store.save(&sample_state()).await.unwrap();
  store.append_history(&sample_history()).await.unwrap();
}

async fn assert_stores_match<A: Store, B: Store>(expected: &A, actual: &B) {
  assert_eq!(
    actual.provider().await.unwrap(),
    expected.provider().await.unwrap()
  );
  assert_eq!(actual.load().await.unwrap(), expected.load().await.unwrap());
  assert_eq!(
    actual.history().await.unwrap(),
    expected.history().await.unwrap()
  );
  // Provider enforcement carries over to the imported store.
  actual
    .check_provider(&ProviderMetadata::new("cloudflare"))
    .await
    .unwrap();
  assert!(matches!(
    actual
      .check_provider(&ProviderMetadata::new("other-provider"))
      .await,
    Err(Error::ProviderMismatch)
  ));
}

#[tokio::test]
async fn portable_json_round_trip_memory_to_memory_via_file_and_json() {
  let source = MemoryStore::new();
  populate_store(&source).await;

  // In-memory JSON round trip via MemoryStore::export_json and StoreExport::from_json.
  let json = source.export_json().unwrap();
  let parsed = StoreExport::from_json(&json).unwrap();
  assert_eq!(parsed.schema_version, SCHEMA_VERSION);
  assert_eq!(parsed.provider, Some(ProviderMetadata::new("cloudflare")));

  let via_json = MemoryStore::new();
  import_store(&via_json, &parsed).await.unwrap();
  assert_stores_match(&source, &via_json).await;

  // Atomic disk export via MemoryStore::export and import via import_store_from_file.
  let dir = TempDir::new("portable_export");
  let export_path = dir.path().join(DEFAULT_EXPORT_PATH);
  let written = source.export(Some(&export_path)).unwrap();
  assert_eq!(written, export_path);

  let via_file = MemoryStore::new();
  import_store_from_file(&via_file, &export_path)
    .await
    .unwrap();
  assert_stores_match(&source, &via_file).await;

  // AnyStore::export writes identical JSON and leaves no leftover temp files.
  let any_source = AnyStore::Memory(source.clone());
  let any_path = dir.path().join("any-export.json");
  any_source.export(Some(&any_path)).await.unwrap();
  assert_eq!(
    std::fs::read_to_string(&any_path).unwrap(),
    std::fs::read_to_string(&export_path).unwrap()
  );
  let entries: Vec<_> = std::fs::read_dir(dir.path())
    .unwrap()
    .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
    .collect();
  assert_eq!(
    entries.len(),
    2,
    "unexpected leftover temp files: {entries:?}"
  );
}

#[cfg(feature = "surrealdb")]
#[tokio::test]
async fn portable_json_round_trip_between_memory_store_and_surreal_store() {
  let dir = TempDir::new("portable_cross_backend");

  // 1. MemoryStore -> JSON file -> SurrealStore
  let memory_src = MemoryStore::new();
  populate_store(&memory_src).await;
  let mem_to_surreal_path = dir.path().join("mem-to-surreal.json");
  memory_src.export(Some(&mem_to_surreal_path)).unwrap();

  let surreal_dst = SurrealStore::memory().await.unwrap();
  import_store_from_file(&surreal_dst, &mem_to_surreal_path)
    .await
    .unwrap();
  assert_stores_match(&memory_src, &surreal_dst).await;

  // 2. SurrealStore -> JSON file -> MemoryStore
  let surreal_to_mem_path = dir.path().join("surreal-to-mem.json");
  let any_surreal = AnyStore::Surreal(surreal_dst.clone());
  any_surreal
    .export(Some(&surreal_to_mem_path))
    .await
    .unwrap();

  let memory_dst = MemoryStore::new();
  import_store_from_file(&memory_dst, &surreal_to_mem_path)
    .await
    .unwrap();
  assert_stores_match(&surreal_dst, &memory_dst).await;
}

#[tokio::test]
async fn invalid_or_incompatible_imports_leave_destination_store_untouched() {
  let dest = MemoryStore::new();
  populate_store(&dest).await;
  let original_state = dest.load().await.unwrap();
  let original_history = dest.history().await.unwrap();
  let original_provider = dest.provider().await.unwrap();

  let dir = TempDir::new("portable_errors");

  // 1. Malformed JSON fails with Error::Serialization.
  let malformed_path = dir.path().join("malformed.json");
  std::fs::write(&malformed_path, "{ not valid json").unwrap();
  assert!(matches!(
    import_store_from_file(&dest, &malformed_path).await,
    Err(Error::Serialization(_))
  ));

  // 2. Unknown top-level field is rejected (`#[serde(deny_unknown_fields)]`).
  let mut valid_json: serde_json::Value =
    serde_json::from_str(&dest.export_json().unwrap()).unwrap();
  valid_json
    .as_object_mut()
    .unwrap()
    .insert("unexpected_field".into(), serde_json::json!(true));
  let unknown_field_path = dir.path().join("unknown-field.json");
  std::fs::write(&unknown_field_path, valid_json.to_string()).unwrap();
  assert!(matches!(
    import_store_from_file(&dest, &unknown_field_path).await,
    Err(Error::Serialization(_))
  ));

  // 3. Newer schema version fails with Error::NewerSchema.
  let mut newer = export_store(&dest).await.unwrap();
  newer.schema_version = SCHEMA_VERSION + 1;
  assert!(matches!(
    import_store(&dest, &newer).await,
    Err(Error::NewerSchema {
      database,
      application: SCHEMA_VERSION,
    }) if database == SCHEMA_VERSION + 1
  ));
  assert!(matches!(
    StoreExport::from_json(&newer.to_json_pretty().unwrap()),
    Err(Error::NewerSchema { .. })
  ));

  // 4. Unsupported older/zero schema version fails with Error::IncompatibleSchema.
  let mut older = export_store(&dest).await.unwrap();
  older.schema_version = 0;
  assert!(matches!(
    import_store(&dest, &older).await,
    Err(Error::IncompatibleSchema(_))
  ));
  assert!(matches!(
    StoreExport::from_json(&older.to_json_pretty().unwrap()),
    Err(Error::IncompatibleSchema(_))
  ));

  // 5. Provider mismatch fails with Error::ProviderMismatch.
  let mut other_provider = export_store(&dest).await.unwrap();
  other_provider.provider = Some(ProviderMetadata::new("route53"));
  assert!(matches!(
    import_store(&dest, &other_provider).await,
    Err(Error::ProviderMismatch)
  ));

  // 6. Importing valid data into a non-empty store fails with Error::IncompatibleSchema.
  let valid_export = export_store(&dest).await.unwrap();
  assert!(matches!(
    import_store(&dest, &valid_export).await,
    Err(Error::IncompatibleSchema(_))
  ));

  // Destination store is completely unchanged after every refused import.
  assert_eq!(dest.load().await.unwrap(), original_state);
  assert_eq!(dest.history().await.unwrap(), original_history);
  assert_eq!(dest.provider().await.unwrap(), original_provider);

  // 7. Invalid snapshot inside an export fails atomically on an empty target
  //    store without recording provider metadata or history.
  let fresh = MemoryStore::new();
  let mut duplicate_managed = valid_export;
  duplicate_managed.state = sample_state().with_managed(BTreeMap::from([
    (
      RecordKey::new("one.example.com", 4),
      ManagedRecord::new("zone/dup", Origin::Created, 1),
    ),
    (
      RecordKey::new("two.example.com", 4),
      ManagedRecord::new("zone/dup", Origin::Adopted, 2),
    ),
  ]));
  assert!(matches!(
    import_store(&fresh, &duplicate_managed).await,
    Err(Error::Backend(_))
  ));
  assert_eq!(fresh.load().await.unwrap(), CurrentState::default());
  assert_eq!(fresh.provider().await.unwrap(), None);
  assert!(fresh.history().await.unwrap().is_empty());

  // 8. Exporting to a missing parent directory fails cleanly as Error::Backend.
  let missing_parent = dir.path().join("does-not-exist").join("export.json");
  assert!(matches!(
    dest.export(Some(&missing_parent)),
    Err(Error::Backend(_))
  ));
}
