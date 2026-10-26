//! Reconciliation rules with an in-memory router and provider: per-field source
//! merging, provider defaults, update differences, drift, overlap and duplicate
//! errors, and errors confined to the affected records.

use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::sync::Arc;

use routeros_ddns::db::{self, DatabaseOptions, Store, SurrealStore};
use routeros_ddns::ddns::state::Source;
use routeros_ddns::ddns::state::{
  CurrentState, Declaration, DesiredRecord, HistoryEntry, ProviderMetadata, RecordKey,
  RouterSnapshot,
};
use routeros_ddns::ddns::{
  CycleOptions, CycleReport, DDNSController, DDNSControllerError, FieldValue, OverlapPolicy,
  RecordAction, RecordReport, RouterReadError, RouterReader, Subdomain, SubdomainConfig,
};
use routeros_ddns::provider::{
  self, Change, NewRecord, Provider as ProviderTrait, ProviderError, ReadResult, RecordChange,
  RecordId, RequestLimit, SettingKind, SettingSpec, SettingValue,
};

const HOME: &str = "home.example.com";
const OTHER: &str = "other.example.com";
const ADDRESS: &str = "192.0.2.10";
const OLD_ADDRESS: &str = "192.0.2.20";

#[derive(Clone)]
enum Reply<T> {
  Value(T),
  Read(&'static str),
  Invalid(&'static str),
}

impl<T: Clone> Reply<T> {
  fn read(&self) -> Result<T, RouterReadError> {
    match self {
      Self::Value(value) => Ok(value.clone()),
      Self::Read(message) => Err(RouterReadError::Read((*message).into())),
      Self::Invalid(message) => Err(RouterReadError::Invalid((*message).into())),
    }
  }
}

struct Router {
  annotations: Mutex<Reply<Vec<Subdomain>>>,
  addresses: Mutex<Reply<RouterSnapshot>>,
}

impl RouterReader for Router {
  async fn annotations(&self) -> Result<Vec<Subdomain>, RouterReadError> {
    self.annotations.lock().read()
  }

  async fn addresses(&self) -> Result<RouterSnapshot, RouterReadError> {
    self.addresses.lock().read()
  }
}

/// The annotation text a declaration came from, as RouterOS would return it: the
/// controller types it again through the provider.
fn as_written(declaration: &Declaration) -> Subdomain {
  let config = declaration.settings().iter().fold(
    SubdomainConfig::new(declaration.ttl(), declaration.no_delete()),
    |config, (key, value)| {
      let text = match value {
        SettingValue::Bool(value) => value.to_string(),
        SettingValue::Int(value) => value.to_string(),
        SettingValue::Text(value) => value.clone(),
        other => panic!("unexpected setting kind {other:?}"),
      };
      config.with_setting(key.clone(), Some(text.as_str()))
    },
  );
  Subdomain::with_config(
    declaration.key().name().into(),
    declaration.interface().into(),
    config,
    declaration.source(),
  )
}

/// Read the Cloudflare-style settings these tests use.
trait Settings {
  fn all(&self) -> &BTreeMap<String, SettingValue>;

  fn proxied(&self) -> Option<bool> {
    match self.all().get("proxied") {
      Some(SettingValue::Bool(value)) => Some(*value),
      _ => None,
    }
  }

  fn comment(&self) -> Option<&str> {
    match self.all().get("comment") {
      Some(SettingValue::Text(value)) => Some(value),
      _ => None,
    }
  }
}

impl Settings for DesiredRecord {
  fn all(&self) -> &BTreeMap<String, SettingValue> {
    self.settings()
  }
}

impl Settings for routeros_ddns::ddns::state::ProviderRecord {
  fn all(&self) -> &BTreeMap<String, SettingValue> {
    self.settings()
  }
}

#[derive(Clone)]
struct DNSRecord {
  name: String,
  address: String,
  ttl: Option<u32>,
  proxied: Option<bool>,
  comment: Option<String>,
}

impl DNSRecord {
  fn new(
    name: &str,
    address: &str,
    ttl: Option<u32>,
    proxied: Option<bool>,
    comment: Option<&str>,
  ) -> Self {
    Self {
      name: name.into(),
      address: address.into(),
      ttl,
      proxied,
      comment: comment.map(str::to_owned),
    }
  }

  fn to_provider_record(&self) -> provider::ProviderRecord {
    let mut settings = BTreeMap::new();
    if let Some(proxied) = self.proxied {
      settings.insert("proxied".to_string(), SettingValue::Bool(proxied));
    }
    if let Some(comment) = &self.comment {
      settings.insert("comment".to_string(), SettingValue::Text(comment.clone()));
    }
    provider::ProviderRecord {
      id: RecordId::new(self.name.clone()),
      key: RecordKey::new(&self.name, 4),
      address: self.address.parse().unwrap(),
      ttl: self.ttl,
      settings,
    }
  }
}

/// Controlled provider: returns the configured records for every read, and the
/// controller keeps only the records of the requested keys.
struct Provider {
  response: Mutex<Result<Vec<DNSRecord>, &'static str>>,
  fields: &'static [&'static str],
  budget: Vec<RequestLimit>,
}

const ALL_SETTINGS: &[SettingSpec] = &[
  SettingSpec {
    key: "proxied",
    kind: SettingKind::Bool,
    create_default: Some(SettingValue::Bool(false)),
  },
  SettingSpec {
    key: "comment",
    kind: SettingKind::Text { clearable: true },
    create_default: None,
  },
];

impl ProviderTrait for Provider {
  fn name(&self) -> &str {
    "controlled-provider"
  }

  async fn read(&self, _names: &[RecordKey]) -> Result<ReadResult, ProviderError> {
    match self.response.lock().clone() {
      Ok(records) => Ok(ReadResult {
        records: records.iter().map(DNSRecord::to_provider_record).collect(),
        failures: BTreeMap::new(),
      }),
      Err(message) => Err(ProviderError::Other(message.into())),
    }
  }

  async fn create(&self, _record: &NewRecord) -> Result<provider::ProviderRecord, ProviderError> {
    unreachable!("the read-only controller never writes")
  }

  async fn update(
    &self,
    _id: &RecordId,
    _change: &RecordChange,
  ) -> Result<provider::ProviderRecord, ProviderError> {
    unreachable!("the read-only controller never writes")
  }

  async fn delete(&self, _id: &RecordId) -> Result<(), ProviderError> {
    unreachable!("the read-only controller never writes")
  }

  fn request_budget(&self) -> Vec<RequestLimit> {
    self.budget.clone()
  }

  fn settings(&self) -> &[SettingSpec] {
    // Same order as ALL_SETTINGS, so a prefix filter keeps the declared subset.
    let declared = ALL_SETTINGS
      .iter()
      .take_while(|spec| self.fields.contains(&spec.key))
      .count();
    &ALL_SETTINGS[..declared]
  }

  fn validate_ttl(&self, _ttl: u32) -> Result<(), ProviderError> {
    if self.fields.contains(&"ttl") {
      Ok(())
    } else {
      Err(ProviderError::InvalidSetting {
        key: "ttl".into(),
        detail: "this provider has no TTL".into(),
      })
    }
  }

  fn default_ttl(&self) -> Option<u32> {
    Some(1)
  }
}

struct SaveFailureStore {
  inner: Arc<SurrealStore>,
  reject: Mutex<bool>,
}

impl SaveFailureStore {
  fn new(inner: Arc<SurrealStore>) -> Self {
    Self {
      inner,
      reject: Mutex::new(false),
    }
  }

  fn reject_saves(&self, reject: bool) {
    *self.reject.lock() = reject;
  }
}

impl Store for SaveFailureStore {
  async fn load(&self) -> db::Result<CurrentState> {
    self.inner.load().await
  }

  async fn save(&self, state: &CurrentState) -> db::Result<()> {
    if *self.reject.lock() {
      return Err(db::Error::IncompatibleSchema(
        "test store rejects saves".into(),
      ));
    }
    self.inner.save(state).await
  }

  async fn check_provider(&self, provider: &ProviderMetadata) -> db::Result<()> {
    self.inner.check_provider(provider).await
  }

  async fn append_history(&self, entries: &[HistoryEntry]) -> db::Result<()> {
    self.inner.append_history(entries).await
  }

  async fn history(&self) -> db::Result<Vec<HistoryEntry>> {
    self.inner.history().await
  }

  async fn prune_history(&self, before: u64) -> db::Result<()> {
    self.inner.prune_history(before).await
  }
}

struct Fixture {
  store: Arc<SurrealStore>,
  router: Arc<Router>,
  provider: Arc<Provider>,
}

impl Fixture {
  async fn new() -> Self {
    Self {
      store: Arc::new(SurrealStore::memory().await.unwrap()),
      router: Arc::new(Router {
        annotations: Mutex::new(Reply::Value(Vec::new())),
        addresses: Mutex::new(Reply::Value(snapshot(&[("wan", ADDRESS)], &[]))),
      }),
      provider: Arc::new(Provider {
        response: Mutex::new(Ok(Vec::new())),
        fields: &["ttl", "proxied", "comment"],
        budget: Vec::new(),
      }),
    }
  }

  async fn controller(
    &self,
    options: CycleOptions,
    declarations: Vec<Declaration>,
  ) -> Result<DDNSController<SurrealStore, Router, Provider>, DDNSControllerError> {
    DDNSController::new(
      self.store.clone(),
      self.router.clone(),
      self.provider.clone(),
      options,
      declarations,
    )
    .await
  }

  fn annotations(&self, declarations: Vec<Declaration>) {
    *self.router.annotations.lock() = Reply::Value(declarations.iter().map(as_written).collect());
  }

  fn records(&self, records: Vec<DNSRecord>) {
    *self.provider.response.lock() = Ok(records);
  }

  async fn cycle<S: Store>(
    &self,
    controller: &mut DDNSController<S, Router, Provider>,
  ) -> (CycleReport, CurrentState) {
    let report = controller.sync().await.unwrap();
    let state = self.store.load().await.unwrap();
    for record in report.records() {
      assert_eq!(
        record.desired(),
        state
          .desired()
          .iter()
          .find(|desired| desired.key() == record.key())
      );
      if let Some(observed) = state.provider().get(record.key()) {
        assert_eq!(record.observed(), observed);
      }
    }
    (report, state)
  }
}

fn snapshot(addresses: &[(&str, &str)], unavailable: &[(&str, &str)]) -> RouterSnapshot {
  RouterSnapshot::new(
    addresses
      .iter()
      .map(|(name, address)| ((*name).into(), (*address).into()))
      .collect(),
    unavailable
      .iter()
      .map(|(name, reason)| ((*name).into(), (*reason).into()))
      .collect(),
  )
}

fn declaration(
  name: &str,
  interface: &str,
  source: Source,
  ttl: Option<u32>,
  proxied: Option<bool>,
  comment: Option<&str>,
  no_delete: Option<bool>,
) -> Declaration {
  let mut settings = BTreeMap::new();
  if let Some(proxied) = proxied {
    settings.insert("proxied".into(), SettingValue::Bool(proxied));
  }
  if let Some(comment) = comment {
    settings.insert("comment".into(), SettingValue::Text(comment.into()));
  }
  Declaration::new(RecordKey::new(name, 4), interface, source)
    .with_settings(ttl, no_delete, settings)
}

fn bare(name: &str, source: Source) -> Declaration {
  declaration(name, "wan", source, None, None, None, None)
}

fn fallback() -> CycleOptions {
  let mut options = CycleOptions::default();
  options.overlap = OverlapPolicy::MergeByPriority;
  options
}

fn result<'a>(report: &'a CycleReport, name: &str) -> &'a RecordReport {
  report
    .records()
    .iter()
    .find(|record| record.key() == &RecordKey::new(name, 4))
    .unwrap()
}

fn desired<'a>(state: &'a CurrentState, name: &str) -> &'a DesiredRecord {
  state
    .desired()
    .iter()
    .find(|record| record.key() == &RecordKey::new(name, 4))
    .unwrap()
}

/// Every user error of a report, one message per line.
fn user_errors(report: &CycleReport) -> String {
  report
    .errors()
    .iter()
    .map(|error| error.message().to_string())
    .collect::<Vec<_>>()
    .join("\n")
}

fn validation(error: DDNSControllerError) -> String {
  match error {
    DDNSControllerError::Validation(message) => message,
    error => panic!("expected validation error, got {error}"),
  }
}

#[tokio::test]
async fn merges_each_explicit_field_and_persists_its_source() {
  let fixture = Fixture::new().await;
  fixture.annotations(vec![declaration(
    HOME,
    "wan",
    Source::Annotation,
    None,
    Some(true),
    None,
    None,
  )]);
  let cli = declaration(HOME, "wan", Source::CLI, Some(60), None, Some("home"), None);
  let env = declaration(
    HOME,
    "wan",
    Source::Env,
    Some(300),
    Some(false),
    Some("environment"),
    None,
  );
  let mut controller = fixture
    .controller(fallback(), vec![cli.clone(), env.clone()])
    .await
    .unwrap();
  let (report, state) = fixture.cycle(&mut controller).await;
  let record = desired(&state, HOME);
  assert_eq!(result(&report, HOME).action(), RecordAction::Create);
  assert!(!report.warnings().is_empty());
  assert_eq!(
    (record.ttl(), record.proxied(), record.comment()),
    (Some(60), Some(true), Some("home"))
  );
  assert!(record.no_delete());
  assert_eq!(
    record.sources(),
    &BTreeMap::from([
      ("interface".into(), Source::Annotation),
      ("address".into(), Source::Annotation),
      ("ttl".into(), Source::CLI),
      ("proxied".into(), Source::Annotation),
      ("comment".into(), Source::CLI),
    ])
  );
  assert!(state.declarations().contains(&cli));
  assert!(state.declarations().contains(&env));
  assert_eq!(state.declarations().len(), 3);
  assert_eq!(result(&report, HOME).declarations().len(), 3);
}

#[tokio::test]
async fn explicit_false_and_empty_override_lower_values_until_fields_disappear() {
  let fixture = Fixture::new().await;
  fixture.annotations(vec![declaration(
    HOME,
    "wan",
    Source::Annotation,
    None,
    Some(false),
    Some(""),
    Some(false),
  )]);
  fixture.records(vec![DNSRecord::new(
    HOME,
    ADDRESS,
    Some(300),
    Some(true),
    Some("lower"),
  )]);
  let mut controller = fixture
    .controller(
      fallback(),
      vec![declaration(
        HOME,
        "wan",
        Source::Env,
        None,
        Some(true),
        Some("lower"),
        Some(true),
      )],
    )
    .await
    .unwrap();
  let (report, state) = fixture.cycle(&mut controller).await;
  let record = desired(&state, HOME);
  assert_eq!(
    (record.proxied(), record.comment(), record.no_delete()),
    (Some(false), Some(""), false)
  );
  assert_eq!(record.sources().get("no_delete"), Some(&Source::Annotation));
  assert_eq!(result(&report, HOME).action(), RecordAction::Update);
  let changes = &result(&report, HOME).differences();
  assert_eq!(changes.len(), 2);
  assert!(changes.iter().any(|change| change.field() == "proxied"
    && *change.observed() == FieldValue::Boolean(true)
    && *change.requested() == FieldValue::Boolean(false)));
  assert!(changes.iter().any(|change| change.field() == "comment"
    && *change.observed() == FieldValue::Text("lower".into())
    && *change.requested() == FieldValue::Removed));

  fixture.annotations(vec![bare(HOME, Source::Annotation)]);
  let (report, state) = fixture.cycle(&mut controller).await;
  let record = desired(&state, HOME);
  assert_eq!(
    (record.proxied(), record.comment(), record.no_delete()),
    (Some(true), Some("lower"), true)
  );
  assert_eq!(record.sources().get("proxied"), Some(&Source::Env));
  assert_eq!(record.sources().get("comment"), Some(&Source::Env));
  assert_eq!(record.sources().get("no_delete"), Some(&Source::Env));
  assert_eq!(result(&report, HOME).action(), RecordAction::Unchanged);
}

#[tokio::test]
async fn repeated_interface_domains_keep_independent_omitted_and_matching_settings() {
  let fixture = Fixture::new().await;
  fixture.records(vec![
    DNSRecord::new(HOME, ADDRESS, Some(900), Some(true), Some("manual")),
    DNSRecord::new(OTHER, ADDRESS, Some(60), Some(false), Some("")),
  ]);
  let mut controller = fixture
    .controller(
      CycleOptions::default(),
      vec![
        bare(HOME, Source::CLI),
        declaration(
          OTHER,
          "wan",
          Source::CLI,
          Some(60),
          Some(false),
          Some(""),
          Some(false),
        ),
      ],
    )
    .await
    .unwrap();
  let (report, state) = fixture.cycle(&mut controller).await;
  for name in [HOME, OTHER] {
    assert_eq!(result(&report, name).action(), RecordAction::Unchanged);
    assert!(result(&report, name).differences().is_empty());
    assert_eq!(desired(&state, name).address(), Some(ADDRESS));
  }
  let omitted = desired(&state, HOME);
  assert_eq!(
    (omitted.ttl(), omitted.proxied(), omitted.comment()),
    (None, None, None)
  );
  assert!(omitted.no_delete());
  let explicit = desired(&state, OTHER);
  assert_eq!(
    (explicit.ttl(), explicit.proxied(), explicit.comment()),
    (Some(60), Some(false), Some(""))
  );
  assert!(!explicit.no_delete());
  let observed = state
    .provider()
    .get(&RecordKey::new(HOME, 4))
    .unwrap()
    .value()
    .unwrap();
  assert_eq!(
    (
      observed[0].ttl(),
      observed[0].proxied(),
      observed[0].comment()
    ),
    (Some(900), Some(true), Some("manual"))
  );
}

#[tokio::test]
async fn creates_use_provider_defaults_without_turning_them_into_desired_fields() {
  let fixture = Fixture::new().await;
  let mut controller = fixture
    .controller(CycleOptions::default(), vec![bare(HOME, Source::CLI)])
    .await
    .unwrap();
  for _ in 0..2 {
    let (report, state) = fixture.cycle(&mut controller).await;
    let record = result(&report, HOME);
    assert_eq!(record.action(), RecordAction::Create);
    assert_eq!(record.create_defaults().unwrap().ttl(), Some(1));
    // Each value a create would take from the provider is labelled as such.
    assert_eq!(
      record.create_defaults().unwrap().settings(),
      &BTreeMap::from([("proxied".to_string(), SettingValue::Bool(false))])
    );
    let text = report.render(None, true);
    assert!(
      text.contains(
        "  Proposed change (unapplied): create: address 192.0.2.10, \
         ttl: 1 (provider default), proxied: false (provider default)\n"
      ),
      "{text}"
    );
    // The create carries the labelled defaults.
    assert_eq!(
      record.change(),
      Some(&Change::Create(NewRecord {
        key: RecordKey::new(HOME, 4),
        address: ADDRESS.parse().unwrap(),
        ttl: Some(1),
        settings: BTreeMap::from([("proxied".to_string(), SettingValue::Bool(false))]),
      }))
    );
    assert!(!text.contains("comment: "), "{text}");
    assert_eq!(
      (
        desired(&state, HOME).ttl(),
        desired(&state, HOME).proxied(),
        desired(&state, HOME).comment()
      ),
      (None, None, None)
    );
    assert!(record.observed().error().is_none());
    assert!(record.observed().value().unwrap().is_empty());
  }
}

#[tokio::test]
async fn updates_report_each_requested_difference_and_remain_unapplied() {
  let fixture = Fixture::new().await;
  fixture.records(vec![DNSRecord::new(
    HOME,
    OLD_ADDRESS,
    Some(300),
    Some(true),
    Some("office"),
  )]);
  let mut controller = fixture
    .controller(
      CycleOptions::default(),
      vec![declaration(
        HOME,
        "wan",
        Source::CLI,
        Some(60),
        Some(false),
        Some("home"),
        Some(false),
      )],
    )
    .await
    .unwrap();
  let (first, first_state) = fixture.cycle(&mut controller).await;
  let changes: BTreeMap<_, _> = result(&first, HOME)
    .differences()
    .iter()
    .map(|change| {
      (
        change.field(),
        (change.observed().clone(), change.requested().clone()),
      )
    })
    .collect();
  assert_eq!(
    changes,
    BTreeMap::from([
      (
        "address",
        (
          FieldValue::Text(OLD_ADDRESS.into()),
          FieldValue::Text(ADDRESS.into())
        )
      ),
      ("ttl", (FieldValue::Number(300), FieldValue::Number(60))),
      (
        "proxied",
        (FieldValue::Boolean(true), FieldValue::Boolean(false))
      ),
      (
        "comment",
        (
          FieldValue::Text("office".into()),
          FieldValue::Text("home".into())
        )
      ),
    ])
  );
  assert_eq!(result(&first, HOME).action(), RecordAction::Update);
  let (second, second_state) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&second, HOME).action(), RecordAction::Update);
  assert_eq!(first, second);
  assert_eq!(first_state, second_state);
  let observed = second_state
    .provider()
    .get(&RecordKey::new(HOME, 4))
    .unwrap()
    .value()
    .unwrap();
  assert_eq!(observed[0].address(), OLD_ADDRESS);
  assert_eq!(desired(&second_state, HOME).address(), Some(ADDRESS));
}

#[tokio::test]
async fn manual_provider_drift_is_detected_without_router_changes() {
  let fixture = Fixture::new().await;
  fixture.records(vec![DNSRecord::new(HOME, ADDRESS, Some(60), None, None)]);
  let mut controller = fixture
    .controller(
      CycleOptions::default(),
      vec![declaration(
        HOME,
        "wan",
        Source::CLI,
        Some(60),
        None,
        None,
        None,
      )],
    )
    .await
    .unwrap();
  let (before, state) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&before, HOME).action(), RecordAction::Unchanged);
  let before_desired = desired(&state, HOME).clone();
  fixture.records(vec![DNSRecord::new(
    HOME,
    OLD_ADDRESS,
    Some(300),
    None,
    None,
  )]);
  let (after, state) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&after, HOME).action(), RecordAction::Update);
  assert_eq!(desired(&state, HOME), &before_desired);
  assert_eq!(result(&after, HOME).differences().len(), 2);
  let observed = state
    .provider()
    .get(&RecordKey::new(HOME, 4))
    .unwrap()
    .value()
    .unwrap();
  assert_eq!(
    (observed[0].address(), observed[0].ttl()),
    (OLD_ADDRESS, Some(300))
  );
}

#[tokio::test]
async fn identical_overlap_is_rejected_unless_the_policy_merges_by_priority() {
  for options in [CycleOptions::default(), fallback()] {
    let fixture = Fixture::new().await;
    fixture.annotations(vec![bare(HOME, Source::Annotation)]);
    let mut controller = fixture
      .controller(
        options,
        vec![bare(HOME, Source::CLI), bare(OTHER, Source::CLI)],
      )
      .await
      .unwrap();
    let (report, state) = fixture.cycle(&mut controller).await;
    // The other record is reconciled either way.
    assert_eq!(result(&report, OTHER).action(), RecordAction::Create);
    if options.overlap == OverlapPolicy::Reject {
      // The overlap blocks only its own record, with a user error.
      let home = result(&report, HOME);
      assert_eq!(home.action(), RecordAction::Blocked);
      assert!(home.reason().unwrap().starts_with("Configuration error"));
      let message = user_errors(&report);
      assert!(message.contains(HOME));
      assert!(message.contains("CLI"));
      assert!(message.contains("Annotation"));
    } else {
      assert_eq!(result(&report, HOME).action(), RecordAction::Create);
      assert!(!report.warnings().is_empty());
      assert!(report.errors().is_empty());
    }
    assert_eq!(state.declarations().len(), 3);
  }
}

#[tokio::test]
async fn normalized_duplicate_source_keys_and_competing_interfaces_are_errors() {
  for (inputs, expected) in [
    (
      vec![
        bare("HOME.EXAMPLE.COM.", Source::CLI),
        bare(HOME, Source::CLI),
      ],
      ["Duplicate declaration", "CLI"],
    ),
    (
      vec![
        bare(HOME, Source::CLI),
        declaration(HOME, "backup", Source::Env, None, None, None, None),
      ],
      ["wan", "backup"],
    ),
  ] {
    let fixture = Fixture::new().await;
    let mut inputs = inputs;
    inputs.push(bare(OTHER, Source::CLI));
    let mut controller = fixture.controller(fallback(), inputs).await.unwrap();
    let (report, _) = fixture.cycle(&mut controller).await;
    assert_eq!(result(&report, HOME).action(), RecordAction::Blocked);
    assert_eq!(result(&report, OTHER).action(), RecordAction::Create);
    let message = user_errors(&report);
    assert!(message.contains(HOME), "{message}");
    for part in expected {
      assert!(message.contains(part), "{message}");
    }
  }
}

#[tokio::test]
async fn unsupported_explicit_false_and_empty_are_rejected_but_policy_is_not_a_capability() {
  let mut fixture = Fixture::new().await;
  fixture.provider = Arc::new(Provider {
    response: Mutex::new(Ok(Vec::new())),
    fields: &["ttl"],
    budget: Vec::new(),
  });
  for (field, declaration) in [
    (
      "proxied",
      declaration(HOME, "wan", Source::CLI, None, Some(false), None, None),
    ),
    (
      "comment",
      declaration(HOME, "wan", Source::CLI, None, None, Some(""), None),
    ),
  ] {
    let mut controller = fixture
      .controller(CycleOptions::default(), vec![declaration])
      .await
      .unwrap();
    let (report, _) = fixture.cycle(&mut controller).await;
    assert_eq!(result(&report, HOME).action(), RecordAction::Blocked);
    let message = user_errors(&report);
    assert!(message.contains(field), "{message}");
    assert!(message.contains("controlled-provider"), "{message}");
  }
  let mut controller = fixture
    .controller(
      CycleOptions::default(),
      vec![declaration(
        HOME,
        "wan",
        Source::CLI,
        None,
        None,
        None,
        Some(false),
      )],
    )
    .await
    .unwrap();
  let (report, state) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&report, HOME).action(), RecordAction::Create);
  assert!(report.errors().is_empty());
  assert!(!desired(&state, HOME).no_delete());
  assert!(result(&report, HOME).differences().is_empty());
}

#[tokio::test]
async fn unavailable_and_missing_addresses_recover_without_stopping_strict_mode_peers() {
  let fixture = Fixture::new().await;
  let inputs = vec![
    bare(HOME, Source::CLI),
    declaration(OTHER, "backup", Source::CLI, None, None, None, None),
  ];
  *fixture.router.addresses.lock() =
    Reply::Value(snapshot(&[("wan", ADDRESS), ("backup", ADDRESS)], &[]));
  fixture.records(vec![
    DNSRecord::new(HOME, ADDRESS, None, None, None),
    DNSRecord::new(OTHER, ADDRESS, None, None, None),
  ]);
  let mut controller = fixture
    .controller(CycleOptions::default(), inputs.clone())
    .await
    .unwrap();
  let (initial, _) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&initial, HOME).action(), RecordAction::Unchanged);

  *fixture.router.addresses.lock() = Reply::Value(snapshot(
    &[("backup", ADDRESS)],
    &[("wan", "interface disabled")],
  ));
  let (disabled, state) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&disabled, HOME).action(), RecordAction::Blocked);
  assert!(
    result(&disabled, HOME)
      .reason()
      .unwrap()
      .contains("disabled")
  );
  assert_eq!(desired(&state, HOME).address(), None);
  assert!(desired(&state, HOME).blocked().is_some());
  assert_eq!(result(&disabled, OTHER).action(), RecordAction::Unchanged);
  assert_eq!(state.declarations().len(), inputs.len());
  let output = disabled.render(Some(&initial), false);
  assert!(output.contains(HOME));
  assert!(output.contains("interface disabled"));
  assert!(!output.contains(OTHER));
  let (repeated, _) = fixture.cycle(&mut controller).await;
  assert_eq!(repeated, disabled);
  assert!(repeated.render(Some(&disabled), false).is_empty());

  // Only the reason changes: the action stays blocked and the target stays unusable.
  *fixture.router.addresses.lock() = Reply::Value(snapshot(&[("backup", ADDRESS)], &[]));
  let (missing, state) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&missing, HOME).action(), RecordAction::Blocked);
  assert_eq!(desired(&state, HOME).address(), None);
  assert_eq!(result(&missing, OTHER).action(), RecordAction::Unchanged);
  let reason = result(&missing, HOME).reason().unwrap();
  assert_ne!(Some(reason), result(&disabled, HOME).reason());
  let output = missing.render(Some(&repeated), false);
  assert!(output.contains(HOME));
  assert!(output.contains(reason));
  assert!(!output.contains("interface disabled"));
  assert!(!output.contains(OTHER));
  let (repeated, _) = fixture.cycle(&mut controller).await;
  assert_eq!(repeated, missing);
  assert!(repeated.render(Some(&missing), false).is_empty());

  *fixture.router.addresses.lock() =
    Reply::Value(snapshot(&[("wan", OLD_ADDRESS), ("backup", ADDRESS)], &[]));
  let (recovered, state) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&recovered, HOME).action(), RecordAction::Update);
  assert_eq!(desired(&state, HOME).address(), Some(OLD_ADDRESS));
  assert!(desired(&state, HOME).blocked().is_none());
  assert_eq!(result(&recovered, OTHER).action(), RecordAction::Unchanged);
  let output = recovered.render(Some(&repeated), false);
  assert!(output.contains(HOME));
  assert!(output.contains(&RecordAction::Update.to_string()));
  assert!(output.contains(OLD_ADDRESS));
  assert!(!output.contains(reason));
  assert!(!output.contains(OTHER));
  let (repeated, _) = fixture.cycle(&mut controller).await;
  assert_eq!(repeated, recovered);
  assert!(repeated.render(Some(&recovered), false).is_empty());
}

#[tokio::test]
async fn router_failures_preserve_stale_observations_but_never_reuse_old_targets() {
  let fixture = Fixture::new().await;
  *fixture.router.addresses.lock() = Reply::Read("router offline");
  let mut controller = fixture
    .controller(CycleOptions::default(), vec![bare(HOME, Source::CLI)])
    .await
    .unwrap();
  let (initial, state) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&initial, HOME).action(), RecordAction::Blocked);
  assert!(state.router().value().is_none());
  assert!(state.router().error().is_some());
  assert_eq!(desired(&state, HOME).address(), None);

  *fixture.router.addresses.lock() = Reply::Value(snapshot(&[("wan", ADDRESS)], &[]));
  let (recovered, state) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&recovered, HOME).action(), RecordAction::Create);
  assert!(state.router().error().is_none());
  let successful = state.router().value().unwrap().clone();

  *fixture.router.addresses.lock() = Reply::Read("router offline again");
  let (failed, state) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&failed, HOME).action(), RecordAction::Blocked);
  assert_eq!(state.router().value(), Some(&successful));
  assert!(state.router().error().is_some());
  assert_eq!(desired(&state, HOME).address(), None);

  *fixture.router.addresses.lock() = Reply::Value(snapshot(&[], &[]));
  let (absent, state) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&absent, HOME).action(), RecordAction::Blocked);
  assert!(state.router().error().is_none());
  assert!(state.router().value().unwrap().addresses().is_empty());
  assert_eq!(state.declarations(), &[bare(HOME, Source::CLI)]);
}

#[tokio::test]
async fn provider_failures_are_not_absence_and_keep_the_last_successful_observation() {
  let fixture = Fixture::new().await;
  *fixture.provider.response.lock() = Err("provider offline");
  let mut controller = fixture
    .controller(CycleOptions::default(), vec![bare(HOME, Source::CLI)])
    .await
    .unwrap();
  let (initial, _) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&initial, HOME).action(), RecordAction::Blocked);
  assert!(result(&initial, HOME).observed().value().is_none());
  assert!(result(&initial, HOME).observed().error().is_some());

  fixture.records(vec![DNSRecord::new(
    HOME,
    ADDRESS,
    Some(300),
    Some(true),
    Some("manual"),
  )]);
  let (recovered, _) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&recovered, HOME).action(), RecordAction::Unchanged);
  let successful = result(&recovered, HOME).observed().value().unwrap().clone();
  *fixture.provider.response.lock() = Err("provider offline again");
  let (failed, state) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&failed, HOME).action(), RecordAction::Blocked);
  assert_eq!(result(&failed, HOME).observed().value(), Some(&successful));
  assert!(result(&failed, HOME).observed().error().is_some());
  assert_eq!(desired(&state, HOME).address(), Some(ADDRESS));

  fixture.records(Vec::new());
  let (absent, state) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&absent, HOME).action(), RecordAction::Create);
  let observation = state.provider().get(&RecordKey::new(HOME, 4)).unwrap();
  assert!(observation.value().unwrap().is_empty());
  assert!(observation.error().is_none());
}

#[tokio::test]
async fn annotation_failures_do_not_establish_or_erase_a_successful_baseline() {
  let fixture = Fixture::new().await;
  *fixture.router.annotations.lock() = Reply::Read("annotations offline");
  let mut controller = fixture
    .controller(CycleOptions::default(), vec![bare(OTHER, Source::CLI)])
    .await
    .unwrap();
  let (initial, state) = fixture.cycle(&mut controller).await;
  assert!(!initial.warnings().is_empty());
  assert_eq!(state.declarations(), &[bare(OTHER, Source::CLI)]);
  assert_eq!(result(&initial, OTHER).action(), RecordAction::Create);

  fixture.annotations(vec![bare(HOME, Source::Annotation)]);
  let (baseline, _) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&baseline, HOME).action(), RecordAction::Create);
  *fixture.router.annotations.lock() = Reply::Read("annotations offline again");
  let (failed, state) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&failed, HOME).action(), RecordAction::Blocked);
  assert!(
    state
      .declarations()
      .contains(&bare(HOME, Source::Annotation))
  );
  assert!(!state.unmanaged().contains(&RecordKey::new(HOME, 4)));
  assert_eq!(result(&failed, OTHER).action(), RecordAction::Create);

  fixture.annotations(Vec::new());
  let (removed, state) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&removed, HOME).action(), RecordAction::LeftUnmanaged);
  assert_eq!(state.declarations(), &[bare(OTHER, Source::CLI)]);
  assert!(state.unmanaged().contains(&RecordKey::new(HOME, 4)));
  assert_eq!(result(&removed, OTHER).action(), RecordAction::Create);
}

#[tokio::test]
async fn invalid_declarations_block_only_their_records_and_invalid_reads_keep_the_accepted_state() {
  let fixture = Fixture::new().await;
  fixture.annotations(vec![bare(HOME, Source::Annotation)]);
  let mut controller = fixture
    .controller(CycleOptions::default(), Vec::new())
    .await
    .unwrap();
  let (_, accepted) = fixture.cycle(&mut controller).await;

  // A duplicate in the annotations blocks that record; the other one goes on.
  fixture.annotations(vec![
    bare(OTHER, Source::Annotation),
    bare(HOME, Source::Annotation),
    bare("HOME.EXAMPLE.COM.", Source::Annotation),
  ]);
  let (report, _) = fixture.cycle(&mut controller).await;
  assert!(user_errors(&report).contains(HOME));
  assert_eq!(result(&report, HOME).action(), RecordAction::Blocked);
  assert_eq!(result(&report, OTHER).action(), RecordAction::Create);

  // An unreadable comment keeps the last accepted annotations as stale and
  // blocks their records, with a user error; nothing else stops.
  *fixture.router.annotations.lock() = Reply::Invalid("unknown annotation option");
  let (report, _) = fixture.cycle(&mut controller).await;
  assert!(user_errors(&report).contains("unknown annotation option"));
  assert_eq!(result(&report, OTHER).action(), RecordAction::Blocked);
  assert!(
    result(&report, OTHER)
      .reason()
      .unwrap()
      .contains("stale after a failed read")
  );

  // An invalid address read still rejects the whole cycle: it is not about one record.
  fixture.annotations(vec![bare(OTHER, Source::Annotation)]);
  *fixture.router.addresses.lock() = Reply::Invalid("multiple IPv4 addresses for wan");
  let saved = fixture.store.load().await.unwrap();
  validation(controller.sync().await.unwrap_err());
  assert_eq!(fixture.store.load().await.unwrap(), saved);
  assert_ne!(saved, accepted);

  *fixture.router.addresses.lock() = Reply::Value(snapshot(&[("wan", ADDRESS)], &[]));
  let (recovered, state) = fixture.cycle(&mut controller).await;
  assert!(recovered.errors().is_empty());
  assert_eq!(state.declarations(), &[bare(OTHER, Source::Annotation)]);
  assert_eq!(result(&recovered, OTHER).action(), RecordAction::Create);
  assert_eq!(
    result(&recovered, HOME).action(),
    RecordAction::LeftUnmanaged
  );
}

#[tokio::test]
async fn save_failure_keeps_previous_cycle_data() {
  let fixture = Fixture::new().await;
  let accepted_annotation =
    declaration(HOME, "wan", Source::Annotation, Some(300), None, None, None);
  fixture.annotations(vec![accepted_annotation.clone()]);
  fixture.records(vec![DNSRecord::new(HOME, ADDRESS, Some(300), None, None)]);
  let store = Arc::new(SaveFailureStore::new(fixture.store.clone()));
  let mut controller = DDNSController::new(
    store.clone(),
    fixture.router.clone(),
    fixture.provider.clone(),
    CycleOptions::default(),
    Vec::new(),
  )
  .await
  .unwrap();

  let accepted_report = controller.poll(true).await.unwrap();
  let accepted = fixture.store.load().await.unwrap();
  let accepted_record = result(&accepted_report, HOME);
  let key = RecordKey::new(HOME, 4);
  assert_eq!(accepted_record.action(), RecordAction::Unchanged);
  assert_eq!(
    accepted.declarations(),
    std::slice::from_ref(&accepted_annotation)
  );
  assert_eq!(accepted_record.declarations(), accepted.declarations());
  assert_eq!(accepted_record.desired(), Some(desired(&accepted, HOME)));
  assert_eq!(desired(&accepted, HOME).ttl(), Some(300));
  assert_eq!(desired(&accepted, HOME).address(), Some(ADDRESS));
  assert_eq!(
    accepted.router().value(),
    Some(&snapshot(&[("wan", ADDRESS)], &[]))
  );
  assert!(accepted.router().error().is_none());
  assert_eq!(accepted_record.observed(), &accepted.provider()[&key]);
  let accepted_dns = accepted_record.observed().value().unwrap();
  assert_eq!(accepted_dns.len(), 1);
  assert_eq!(accepted_dns[0].address(), ADDRESS);
  assert_eq!(accepted_dns[0].ttl(), Some(300));
  assert!(accepted_record.observed().error().is_none());

  fixture.annotations(vec![declaration(
    HOME,
    "wan",
    Source::Annotation,
    Some(600),
    None,
    None,
    None,
  )]);
  fixture.records(vec![DNSRecord::new(
    HOME,
    OLD_ADDRESS,
    Some(600),
    None,
    None,
  )]);
  *fixture.router.addresses.lock() = Reply::Value(snapshot(&[("wan", OLD_ADDRESS)], &[]));
  store.reject_saves(true);
  assert!(matches!(
    controller.poll(true).await.unwrap_err(),
    DDNSControllerError::Storage(_)
  ));
  assert_eq!(fixture.store.load().await.unwrap(), accepted);

  store.reject_saves(false);
  *fixture.router.annotations.lock() = Reply::Read("annotations offline");
  *fixture.router.addresses.lock() = Reply::Read("router addresses offline");
  *fixture.provider.response.lock() = Err("provider offline");
  let stale_report = controller.poll(true).await.unwrap();
  let stale = fixture.store.load().await.unwrap();
  let stale_record = result(&stale_report, HOME);
  assert_eq!(stale_record.action(), RecordAction::Blocked);
  assert!(!stale_report.warnings().is_empty());
  assert_eq!(stale.declarations(), &[accepted_annotation]);
  assert_eq!(stale_record.declarations(), stale.declarations());
  assert_eq!(stale_record.desired(), Some(desired(&stale, HOME)));
  assert_eq!(desired(&stale, HOME).ttl(), Some(300));
  assert_eq!(
    desired(&stale, HOME).sources().get("ttl"),
    Some(&Source::Annotation)
  );
  assert_eq!(desired(&stale, HOME).address(), None);
  assert!(desired(&stale, HOME).blocked().is_some());
  assert_eq!(
    stale.router().value(),
    Some(&snapshot(&[("wan", ADDRESS)], &[]))
  );
  assert!(stale.router().error().is_some());
  assert_eq!(stale_record.observed(), &stale.provider()[&key]);
  assert_eq!(
    stale_record.observed().value(),
    accepted.provider()[&key].value()
  );
  let stale_dns = stale_record.observed().value().unwrap();
  assert_eq!(stale_dns.len(), 1);
  assert_eq!(stale_dns[0].address(), ADDRESS);
  assert_eq!(stale_dns[0].ttl(), Some(300));
  assert!(stale_record.observed().error().is_some());
  assert!(stale.unmanaged().is_empty());
}

#[tokio::test]
async fn live_removal_restores_lower_fields_then_leaves_the_last_record_unmanaged() {
  let fixture = Fixture::new().await;
  fixture.annotations(vec![
    declaration(
      HOME,
      "wan",
      Source::Annotation,
      Some(120),
      Some(true),
      Some("annotation"),
      None,
    ),
    declaration(
      OTHER,
      "wan",
      Source::Annotation,
      None,
      None,
      None,
      Some(false),
    ),
  ]);
  fixture.records(vec![
    DNSRecord::new(HOME, ADDRESS, Some(120), Some(true), Some("annotation")),
    DNSRecord::new(OTHER, ADDRESS, None, None, None),
    DNSRecord::new("unrelated.example.com", ADDRESS, None, None, None),
  ]);
  let cli = declaration(HOME, "wan", Source::CLI, Some(60), None, Some("home"), None);
  let env = declaration(HOME, "wan", Source::Env, None, Some(false), None, None);
  let mut controller = fixture
    .controller(fallback(), vec![cli.clone(), env.clone()])
    .await
    .unwrap();
  let (initial, _) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&initial, HOME).action(), RecordAction::Unchanged);
  assert_eq!(result(&initial, OTHER).action(), RecordAction::Unchanged);

  fixture.annotations(Vec::new());
  let (removed, state) = fixture.cycle(&mut controller).await;
  let record = desired(&state, HOME);
  assert_eq!(
    (record.ttl(), record.proxied(), record.comment()),
    (Some(60), Some(false), Some("home"))
  );
  assert_eq!(record.sources().get("ttl"), Some(&Source::CLI));
  assert_eq!(record.sources().get("proxied"), Some(&Source::Env));
  assert_eq!(record.sources().get("comment"), Some(&Source::CLI));
  assert_eq!(result(&removed, HOME).action(), RecordAction::Update);
  let retired = result(&removed, OTHER);
  assert_eq!(retired.action(), RecordAction::LeftUnmanaged);
  assert!(retired.desired().is_none());
  assert!(retired.differences().is_empty());
  assert!(retired.create_defaults().is_none());
  assert!(retired.reason().is_some());
  assert!(state.unmanaged().contains(&RecordKey::new(OTHER, 4)));
  assert!(
    state
      .provider()
      .get(&RecordKey::new(OTHER, 4))
      .unwrap()
      .value()
      .is_some()
  );
  assert!(state.declarations().contains(&cli));
  assert!(state.declarations().contains(&env));
  assert!(
    state
      .declarations()
      .iter()
      .all(|declaration| declaration.source() != Source::Annotation)
  );
  assert!(
    !state
      .provider()
      .contains_key(&RecordKey::new("unrelated.example.com", 4))
  );
  // The operator sees the retirement, why the provider record stays, and that
  // deletion was not considered.
  let output = removed.render(Some(&initial), false).to_lowercase();
  assert!(output.contains(OTHER));
  assert!(output.contains(&RecordAction::LeftUnmanaged.to_string()));
  assert!(output.contains("untouched"));
  assert!(output.contains("deletion"));
  assert!(output.contains("not implemented"));
  let (repeated, _) = fixture.cycle(&mut controller).await;
  assert_eq!(repeated, removed);
  assert!(repeated.render(Some(&removed), false).is_empty());

  fixture.records(vec![DNSRecord::new(
    OTHER,
    OLD_ADDRESS,
    None,
    None,
    Some("repurposed"),
  )]);
  let (later, state) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&later, OTHER).action(), RecordAction::LeftUnmanaged);
  assert!(
    state
      .desired()
      .iter()
      .all(|record| record.key() != &RecordKey::new(OTHER, 4))
  );
  assert!(
    later
      .records()
      .iter()
      .all(|record| record.key() != &RecordKey::new("unrelated.example.com", 4))
  );
}

#[tokio::test]
async fn restart_replaces_old_cli_environment_and_annotations_using_the_same_store() {
  let fixture = Fixture::new().await;
  let old_annotation = "old-annotation.example.com";
  let old_cli = "old-cli.example.com";
  let old_env = "old-env.example.com";
  fixture.annotations(vec![
    declaration(
      HOME,
      "wan",
      Source::Annotation,
      Some(120),
      Some(true),
      Some("old annotation"),
      None,
    ),
    bare(old_annotation, Source::Annotation),
  ]);
  fixture.records(vec![
    DNSRecord::new(HOME, ADDRESS, Some(120), Some(true), Some("old annotation")),
    DNSRecord::new(old_annotation, ADDRESS, None, None, None),
    DNSRecord::new(old_cli, ADDRESS, None, None, None),
    DNSRecord::new(old_env, ADDRESS, None, None, None),
  ]);
  let mut original = fixture
    .controller(
      fallback(),
      vec![
        bare(old_cli, Source::CLI),
        bare(old_env, Source::Env),
        declaration(
          HOME,
          "wan",
          Source::Env,
          Some(300),
          None,
          Some("old environment"),
          None,
        ),
      ],
    )
    .await
    .unwrap();
  let (_, old_state) = fixture.cycle(&mut original).await;
  assert_eq!(old_state.desired().len(), 4);
  drop(original);

  *fixture.router.annotations.lock() = Reply::Read("no trusted annotation baseline yet");
  let current = declaration(
    HOME,
    "wan",
    Source::CLI,
    Some(60),
    None,
    Some("current"),
    None,
  );
  let mut restarted = fixture
    .controller(fallback(), vec![current.clone()])
    .await
    .unwrap();
  let (pending, state) = fixture.cycle(&mut restarted).await;
  assert!(!pending.warnings().is_empty());
  assert_eq!(state.declarations(), std::slice::from_ref(&current));
  assert_eq!(state.desired().len(), 1);
  let record = desired(&state, HOME);
  assert_eq!(
    (record.ttl(), record.proxied(), record.comment()),
    (Some(60), None, Some("current"))
  );
  assert_eq!(result(&pending, HOME).action(), RecordAction::Update);
  for name in [old_cli, old_env] {
    assert_eq!(result(&pending, name).action(), RecordAction::LeftUnmanaged);
  }

  fixture.annotations(Vec::new());
  let (baseline, state) = fixture.cycle(&mut restarted).await;
  assert_eq!(state.declarations(), &[current]);
  for name in [old_annotation, old_cli, old_env] {
    let record = result(&baseline, name);
    assert_eq!(record.action(), RecordAction::LeftUnmanaged);
    assert!(record.differences().is_empty());
    assert!(record.desired().is_none());
    assert!(state.unmanaged().contains(&RecordKey::new(name, 4)));
    assert!(
      state
        .provider()
        .get(&RecordKey::new(name, 4))
        .unwrap()
        .value()
        .is_some()
    );
  }
  assert_eq!(desired(&state, HOME).proxied(), None);
  assert!(baseline.warnings().is_empty());
}

#[tokio::test]
async fn reports_show_startup_changes_and_debug_without_claiming_proposals_were_applied() {
  let fixture = Fixture::new().await;
  fixture.records(vec![DNSRecord::new(HOME, OLD_ADDRESS, None, None, None)]);
  let mut controller = fixture
    .controller(
      CycleOptions::default(),
      vec![bare(HOME, Source::CLI), bare(OTHER, Source::CLI)],
    )
    .await
    .unwrap();
  let (first, _) = fixture.cycle(&mut controller).await;
  let startup = first.render(None, false);
  for name in [HOME, OTHER] {
    assert!(startup.contains(name));
  }
  assert!(startup.contains(OLD_ADDRESS));
  assert!(startup.contains(ADDRESS));
  assert!(startup.contains("read-only") || startup.contains("Read-only"));
  assert!(startup.contains("unapplied"));
  assert_eq!(result(&first, HOME).action(), RecordAction::Update);
  assert_eq!(result(&first, OTHER).action(), RecordAction::Create);

  let (repeated, _) = fixture.cycle(&mut controller).await;
  assert!(repeated.render(Some(&first), false).is_empty());
  let debug = repeated.render(Some(&first), true);
  for name in [HOME, OTHER] {
    assert!(debug.contains(name));
  }
  assert!(debug.contains(OLD_ADDRESS));
  assert!(debug.contains(ADDRESS));
  assert!(debug.contains("unapplied"));
  for action in [RecordAction::Update, RecordAction::Create] {
    assert!(debug.contains(&action.to_string()));
  }
  assert_eq!(result(&repeated, HOME).action(), RecordAction::Update);
  assert_eq!(result(&repeated, OTHER).action(), RecordAction::Create);

  fixture.records(vec![DNSRecord::new(HOME, ADDRESS, None, None, None)]);
  let (changed, _) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&changed, HOME).action(), RecordAction::Unchanged);
  assert_eq!(result(&changed, OTHER).action(), RecordAction::Create);
  let output = changed.render(Some(&repeated), false);
  assert!(output.contains(HOME));
  assert!(!output.contains(OTHER));
}

#[tokio::test]
async fn reordered_declarations_and_provider_records_keep_reports_equal_and_quiet() {
  let fixture = Fixture::new().await;
  let annotations = vec![
    declaration(
      HOME,
      "wan",
      Source::Annotation,
      Some(120),
      None,
      Some("annotation"),
      None,
    ),
    declaration(
      OTHER,
      "wan",
      Source::Annotation,
      None,
      None,
      Some("other"),
      None,
    ),
  ];
  // Two provider records for HOME make its observation ambiguous.
  let records = vec![
    DNSRecord::new(HOME, ADDRESS, Some(120), None, Some("annotation")),
    DNSRecord::new(HOME, OLD_ADDRESS, Some(120), None, Some("annotation")),
    DNSRecord::new(OTHER, ADDRESS, None, None, Some("other")),
  ];
  let inputs = vec![
    declaration(HOME, "wan", Source::CLI, Some(60), None, None, None),
    declaration(HOME, "wan", Source::Env, None, Some(false), None, None),
    bare(OTHER, Source::CLI),
  ];
  fixture.annotations(annotations.clone());
  fixture.records(records.clone());
  let mut controller = fixture
    .controller(fallback(), inputs.clone())
    .await
    .unwrap();
  let (first, first_state) = fixture.cycle(&mut controller).await;
  let ambiguous = result(&first, HOME);
  assert_eq!(ambiguous.action(), RecordAction::Blocked);
  assert!(ambiguous.reason().unwrap().contains("ambiguous"));
  assert_eq!(ambiguous.observed().value().unwrap().len(), 2);
  assert_eq!(result(&first, OTHER).action(), RecordAction::Unchanged);
  assert!(!first.warnings().is_empty());

  fixture.annotations(annotations.iter().rev().cloned().collect());
  fixture.records(records.iter().rev().cloned().collect());
  let (reordered, state) = fixture.cycle(&mut controller).await;
  assert_eq!(reordered, first);
  assert_eq!(state.declarations(), first_state.declarations());
  assert!(reordered.render(Some(&first), false).is_empty());

  // Startup inputs are permuted by a new controller on the same retained store.
  let mut controller = fixture
    .controller(fallback(), inputs.iter().rev().cloned().collect())
    .await
    .unwrap();
  let (restarted, state) = fixture.cycle(&mut controller).await;
  assert_eq!(restarted, first);
  assert_eq!(state.declarations(), first_state.declarations());
  assert!(restarted.render(Some(&reordered), false).is_empty());
}

#[tokio::test]
async fn silent_reports_do_not_stop_polling_or_saving_router_observations() {
  let fixture = Fixture::new().await;
  let mut controller = fixture
    .controller(CycleOptions::default(), vec![bare(HOME, Source::CLI)])
    .await
    .unwrap();
  let (first, _) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&first, HOME).action(), RecordAction::Create);

  // An unrelated interface changes the stored observation, not the DNS report.
  *fixture.router.addresses.lock() =
    Reply::Value(snapshot(&[("wan", ADDRESS), ("lan", "192.0.2.99")], &[]));
  let quiet = controller.poll(false).await.unwrap();
  assert!(quiet.render(Some(&first), false).is_empty());
  let saved = fixture.store.load().await.unwrap();
  assert_eq!(
    saved
      .router()
      .value()
      .unwrap()
      .addresses()
      .get("lan")
      .map(String::as_str),
    Some("192.0.2.99")
  );
  assert_eq!(desired(&saved, HOME).address(), Some(ADDRESS));

  // A later scheduled provider read must still find a manually created record.
  fixture.records(vec![DNSRecord::new(HOME, OLD_ADDRESS, None, None, None)]);
  let (drift, saved) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&drift, HOME).action(), RecordAction::Update);
  assert!(drift.render(Some(&quiet), false).contains(OLD_ADDRESS));
  assert_eq!(
    saved.provider()[&RecordKey::new(HOME, 4)].value().unwrap()[0].address(),
    OLD_ADDRESS
  );

  // Router address changes are read even between scheduled provider refreshes.
  *fixture.router.addresses.lock() = Reply::Value(snapshot(&[("wan", OLD_ADDRESS)], &[]));
  let changed = controller.poll(false).await.unwrap();
  assert_eq!(result(&changed, HOME).action(), RecordAction::Unchanged);
  assert!(changed.render(Some(&drift), false).contains(HOME));
  let saved = fixture.store.load().await.unwrap();
  assert_eq!(desired(&saved, HOME).address(), Some(OLD_ADDRESS));
  assert!(
    !saved
      .router()
      .value()
      .unwrap()
      .addresses()
      .contains_key("lan")
  );
}

#[tokio::test]
async fn warnings_are_reported_once_and_recovery_is_visible_without_record_changes() {
  let fixture = Fixture::new().await;
  let mut controller = fixture
    .controller(CycleOptions::default(), vec![bare(HOME, Source::CLI)])
    .await
    .unwrap();
  let (healthy, _) = fixture.cycle(&mut controller).await;
  *fixture.router.annotations.lock() = Reply::Read("annotations offline");
  let (failed, _) = fixture.cycle(&mut controller).await;
  assert_eq!(failed.records(), healthy.records());
  assert!(!failed.warnings().is_empty());
  let warning = failed.render(Some(&healthy), false);
  for reason in failed.warnings() {
    assert!(warning.contains(reason));
  }
  assert!(!warning.contains(HOME));
  let (repeated, _) = fixture.cycle(&mut controller).await;
  assert!(repeated.render(Some(&failed), false).is_empty());

  fixture.annotations(Vec::new());
  let (recovered, _) = fixture.cycle(&mut controller).await;
  assert!(recovered.warnings().is_empty());
  assert_eq!(recovered.records(), healthy.records());
  let recovery = recovered.render(Some(&repeated), false);
  assert!(!recovery.is_empty());
  assert!(!recovery.contains(HOME));
  assert!(recovered.render(Some(&healthy), false).is_empty());
}

#[tokio::test]
async fn save_failure_on_first_cycle_does_not_activate_rejected_annotations() {
  let fixture = Fixture::new().await;
  let initial = fixture.store.load().await.unwrap();
  let annotation = declaration(HOME, "wan", Source::Annotation, Some(600), None, None, None);
  let cli = bare(OTHER, Source::CLI);
  let home = RecordKey::new(HOME, 4);
  fixture.annotations(vec![annotation.clone()]);
  fixture.records(vec![
    DNSRecord::new(HOME, ADDRESS, Some(600), None, None),
    DNSRecord::new(OTHER, OLD_ADDRESS, None, None, None),
  ]);
  let store = Arc::new(SaveFailureStore::new(fixture.store.clone()));
  let mut controller = DDNSController::new(
    store.clone(),
    fixture.router.clone(),
    fixture.provider.clone(),
    CycleOptions::default(),
    vec![cli.clone()],
  )
  .await
  .unwrap();

  store.reject_saves(true);
  assert!(matches!(
    controller.sync().await.unwrap_err(),
    DDNSControllerError::Storage(_)
  ));
  assert_eq!(fixture.store.load().await.unwrap(), initial);

  // A failed first save must not provide annotations for a later failed read.
  store.reject_saves(false);
  *fixture.router.annotations.lock() = Reply::Read("annotations offline");
  let (failed_read, state) = fixture.cycle(&mut controller).await;
  assert!(!failed_read.warnings().is_empty());
  assert_eq!(state.declarations(), std::slice::from_ref(&cli));
  assert_eq!(failed_read.records().len(), 1);
  assert!(
    failed_read
      .records()
      .iter()
      .all(|record| record.key() != &home)
  );
  assert_eq!(
    result(&failed_read, OTHER).declarations(),
    std::slice::from_ref(&cli)
  );
  assert_eq!(result(&failed_read, OTHER).action(), RecordAction::Update);
  assert_eq!(state.desired().len(), 1);
  assert_eq!(desired(&state, OTHER).address(), Some(ADDRESS));
  assert!(!state.provider().contains_key(&home));
  assert!(state.unmanaged().is_empty());
  assert!(result(&failed_read, OTHER).observed().value().is_some());

  // The same annotation becomes active after its first successful save.
  fixture.annotations(vec![annotation.clone()]);
  let (accepted, state) = fixture.cycle(&mut controller).await;
  assert!(accepted.warnings().is_empty());
  assert_eq!(state.declarations().len(), 2);
  assert!(state.declarations().contains(&cli));
  assert!(state.declarations().contains(&annotation));
  assert_eq!(result(&accepted, HOME).action(), RecordAction::Unchanged);
  assert_eq!(result(&accepted, HOME).declarations(), &[annotation]);
  assert_eq!(desired(&state, HOME).ttl(), Some(600));
  assert_eq!(
    desired(&state, HOME).sources().get("ttl"),
    Some(&Source::Annotation)
  );
  assert!(state.provider().get(&home).unwrap().value().is_some());
  assert!(state.unmanaged().is_empty());
}

/// A library user builds every input as a Rust value: no CLI, environment or
/// `config` crate is involved (RD-41). Annotations are turned off through the
/// public field, so a declaration in an interface comment is not read.
#[tokio::test]
async fn typed_options_built_in_rust_run_a_cycle_without_configuration_parsing() {
  let mut fixture = Fixture::new().await;
  fixture.store = Arc::new(
    db::open(&DatabaseOptions::Memory, db::MigrationPolicy::Refuse)
      .await
      .unwrap(),
  );
  fixture.annotations(vec![bare(OTHER, Source::Annotation)]);
  let mut options = CycleOptions::default();
  options.annotations = false;
  let mut controller = fixture
    .controller(options, vec![bare(HOME, Source::CLI)])
    .await
    .unwrap();
  let (report, state) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&report, HOME).action(), RecordAction::Create);
  assert_eq!(state.desired().len(), 1);
  assert!(
    state
      .desired()
      .iter()
      .all(|record| record.key() != &RecordKey::new(OTHER, 4))
  );
}

/// A provider with one setting of each kind, for the generic setting rules.
struct EveryKind;

const EVERY_KIND: &[SettingSpec] = &[
  SettingSpec {
    key: "proxied",
    kind: SettingKind::Bool,
    create_default: None,
  },
  SettingSpec {
    key: "weight",
    kind: SettingKind::Int,
    create_default: None,
  },
  SettingSpec {
    key: "comment",
    kind: SettingKind::Text { clearable: true },
    create_default: None,
  },
  SettingSpec {
    key: "label",
    kind: SettingKind::Text { clearable: false },
    create_default: None,
  },
];

impl ProviderTrait for EveryKind {
  fn name(&self) -> &str {
    "every-kind"
  }

  async fn read(&self, _names: &[RecordKey]) -> Result<ReadResult, ProviderError> {
    Ok(ReadResult::default())
  }

  async fn create(&self, _record: &NewRecord) -> Result<provider::ProviderRecord, ProviderError> {
    unreachable!("not called by these tests")
  }

  async fn update(
    &self,
    _id: &RecordId,
    _change: &RecordChange,
  ) -> Result<provider::ProviderRecord, ProviderError> {
    unreachable!("not called by these tests")
  }

  async fn delete(&self, _id: &RecordId) -> Result<(), ProviderError> {
    unreachable!("not called by these tests")
  }

  fn settings(&self) -> &[SettingSpec] {
    EVERY_KIND
  }
}

/// Parse one annotation and type it through the provider.
fn typed(annotation: &str) -> Result<BTreeMap<String, SettingValue>, String> {
  let subdomain = routeros_ddns::parser::DomainParser::parse_domain_spec(
    annotation,
    "wan".into(),
    Source::Annotation,
  )
  .unwrap();
  Declaration::from_subdomain(&subdomain, &EveryKind)
    .map(|declaration| declaration.settings().clone())
}

#[test]
fn generic_setting_rules_apply_to_every_kind() {
  let settings = |pairs: &[(&str, SettingValue)]| {
    pairs
      .iter()
      .map(|(key, value)| (key.to_string(), value.clone()))
      .collect::<BTreeMap<_, _>>()
  };
  // Omitted keys request nothing.
  assert_eq!(typed("home.example.com<ttl=60>"), Ok(BTreeMap::new()));
  // Values parse by kind.
  assert_eq!(
    typed("home.example.com<proxied=false;weight=-5;comment=hi;label=a>"),
    Ok(settings(&[
      ("proxied", SettingValue::Bool(false)),
      ("weight", SettingValue::Int(-5)),
      ("comment", SettingValue::Text("hi".into())),
      ("label", SettingValue::Text("a".into())),
    ]))
  );
  // A bare Bool means true; a bare or empty clearable Text means "clear".
  assert_eq!(
    typed("home.example.com<proxied;comment>"),
    Ok(settings(&[
      ("proxied", SettingValue::Bool(true)),
      ("comment", SettingValue::Text(String::new())),
    ]))
  );
  assert_eq!(
    typed("home.example.com<comment=>"),
    Ok(settings(&[("comment", SettingValue::Text(String::new()))]))
  );
  // Configuration errors: unknown key (names the provider), bare or empty
  // non-clearable keys, and values the kind refuses.
  for (annotation, expected) in [
    (
      "home.example.com<colour=red>",
      "Field colour is unsupported by provider every-kind",
    ),
    (
      "home.example.com<proxied=>",
      "Field proxied of provider every-kind needs a value",
    ),
    (
      "home.example.com<weight>",
      "Field weight of provider every-kind needs a value",
    ),
    (
      "home.example.com<label>",
      "Field label of provider every-kind needs a value",
    ),
    (
      "home.example.com<label=>",
      "Field label of provider every-kind needs a value",
    ),
    ("home.example.com<proxied=maybe>", "expected true or false"),
    ("home.example.com<weight=many>", "expected an integer"),
  ] {
    let error = typed(annotation).unwrap_err();
    assert!(error.contains(expected), "{annotation}: {error}");
    assert!(error.contains("home.example.com"), "{annotation}: {error}");
  }
}

#[tokio::test]
async fn periodic_reads_over_the_request_budget_fail_startup_and_name_the_minimum_interval() {
  use std::num::NonZeroU32;
  use std::time::Duration;
  // 10 requests per minute; one request per name per read (the default estimate).
  let mut fixture = Fixture::new().await;
  fixture.provider = Arc::new(Provider {
    response: Mutex::new(Ok(Vec::new())),
    fields: &["ttl", "proxied", "comment"],
    budget: vec![RequestLimit {
      requests: NonZeroU32::new(10).unwrap(),
      per: Duration::from_secs(60),
    }],
  });
  let names = vec![
    bare("a.example.com", Source::CLI),
    bare("b.example.com", Source::CLI),
    bare("c.example.com", Source::CLI),
  ];
  // Three names every 5 s are 36 requests per minute; they fit once every 18 s.
  for overlap in [OverlapPolicy::Reject, OverlapPolicy::MergeByPriority] {
    let mut options = CycleOptions::default();
    options.overlap = overlap;
    options.provider_reads_every = Some(Duration::from_secs(5));
    let Err(DDNSControllerError::Validation(error)) =
      fixture.controller(options, names.clone()).await
    else {
      panic!("startup accepted reads over the budget");
    };
    assert!(error.contains("costs 3 requests"), "{error}");
    assert!(
      error.contains("about 36 requests per 1m, above its limit of 10 per 1m"),
      "{error}"
    );
    assert!(error.contains("at most once every 18s"), "{error}");
  }
  // Exactly at the limit is accepted; without an interval nothing is checked.
  let mut options = CycleOptions::default();
  options.provider_reads_every = Some(Duration::from_secs(18));
  let mut controller = fixture.controller(options, names.clone()).await.unwrap();
  assert!(
    fixture
      .controller(CycleOptions::default(), names)
      .await
      .is_ok()
  );
  // The check runs again when declarations change: one more annotated name no longer fits.
  fixture.cycle(&mut controller).await;
  fixture.annotations(vec![bare("d.example.com", Source::Annotation)]);
  let Err(DDNSControllerError::Validation(error)) = controller.poll(true).await else {
    panic!("a cycle over the budget was accepted");
  };
  assert!(error.contains("at most once every 24s"), "{error}");
}
