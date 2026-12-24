//! Reconciliation rules with an in-memory router and provider: per-field source
//! merging, provider defaults, update differences, drift, overlap and duplicate
//! errors, and errors confined to the affected records.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::Mutex;

use routeros_ddns::db::{self, DatabaseOptions, Store, SurrealStore};
use routeros_ddns::ddns::state::Source;
use routeros_ddns::ddns::state::{
  CurrentState, Declaration, DesiredRecord, HistoryEntry, ManagedRecord, Origin, ProviderMetadata,
  RecordKey, RouterSnapshot,
};
use routeros_ddns::ddns::{
  CycleOptions, CycleReport, DDNSController, DDNSControllerError, FieldValue, OverlapPolicy,
  RecordAction, RecordReport, RouterReadError, RouterReader, Subdomain, SubdomainConfig,
  WriteStatus,
};
use routeros_ddns::provider::{
  self, Change, NewRecord, Provider as ProviderTrait, ProviderError, ReadResult, RecordChange,
  RecordId, RequestLimit, SettingChange, SettingKind, SettingSpec, SettingValue, WriteCheck,
};

const HOME: &str = "home.example.com";
const OTHER: &str = "other.example.com";
const ADDRESS: &str = "192.0.2.10";
const OLD_ADDRESS: &str = "192.0.2.20";

fn ip(text: &str) -> IpAddr {
  text.parse().unwrap()
}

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
    self.annotations.lock().unwrap().read()
  }

  async fn addresses(&self) -> Result<RouterSnapshot, RouterReadError> {
    self.addresses.lock().unwrap().read()
  }
}

/// The annotation text a declaration came from, as RouterOS would return it: the
/// controller types it again through the provider.
fn as_written(declaration: &Declaration) -> Subdomain {
  let config = declaration.settings().iter().fold(
    SubdomainConfig::new(declaration.ttl(), declaration.no_delete()),
    |config, (key, change)| {
      let text = match change {
        SettingChange::Set(SettingValue::Bool(value)) => value.to_string(),
        SettingChange::Set(SettingValue::Int(value)) => value.to_string(),
        SettingChange::Set(SettingValue::Text(value)) => value.clone(),
        SettingChange::Remove => String::new(),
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
  fn proxied(&self) -> Option<bool>;
  fn comment(&self) -> Option<&str>;
}

impl Settings for DesiredRecord {
  fn proxied(&self) -> Option<bool> {
    match self.settings().get("proxied") {
      Some(SettingChange::Set(SettingValue::Bool(value))) => Some(*value),
      _ => None,
    }
  }

  fn comment(&self) -> Option<&str> {
    match self.settings().get("comment") {
      Some(SettingChange::Set(SettingValue::Text(value))) => Some(value),
      Some(SettingChange::Remove) => Some(""),
      _ => None,
    }
  }
}

impl Settings for routeros_ddns::ddns::state::ProviderRecord {
  fn proxied(&self) -> Option<bool> {
    match self.settings().get("proxied") {
      Some(SettingValue::Bool(value)) => Some(*value),
      _ => None,
    }
  }

  fn comment(&self) -> Option<&str> {
    match self.settings().get("comment") {
      Some(SettingValue::Text(value)) => Some(value),
      _ => None,
    }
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

/// How the controlled provider refuses a write to one name.
#[derive(Clone, Copy)]
enum Refusal {
  /// A value the user declared is not acceptable.
  InvalidSetting,
  /// A failure expected to pass by itself.
  Temporary,
  /// The record was deleted after the read: it disappears and the update
  /// returns `NotFound`.
  Vanished,
  /// The credentials cannot write: `AccessDenied`. Only the write check uses it.
  Denied,
}

/// Controlled provider: returns the configured records for every read, and the
/// controller keeps only the records of the requested keys. Writes change those
/// records (the record id is its name) and are logged; `refusals` makes the
/// writes to a name fail.
struct Provider {
  response: Mutex<Result<Vec<DNSRecord>, &'static str>>,
  fields: &'static [&'static str],
  budget: Vec<RequestLimit>,
  writes: Mutex<Vec<Change>>,
  refusals: Mutex<BTreeMap<&'static str, Refusal>>,
  reads: Mutex<usize>,
  read_names: Mutex<Vec<Vec<RecordKey>>>,
  supports_write_check: Mutex<bool>,
}

impl Provider {
  /// The error for a refused write to `name`, after its side effect.
  fn refusal(&self, name: &str) -> Option<ProviderError> {
    let refusal = *self.refusals.lock().unwrap().get(name)?;
    Some(match refusal {
      Refusal::InvalidSetting => ProviderError::InvalidSetting {
        key: "comment".into(),
        detail: "the provider refuses this comment".into(),
      },
      Refusal::Temporary => ProviderError::Temporary {
        detail: "controlled outage".into(),
        retry_after: None,
      },
      Refusal::Denied => ProviderError::AccessDenied {
        zone: None,
        detail: "the token cannot write".into(),
      },
      Refusal::Vanished => {
        if let Ok(records) = self.response.lock().unwrap().as_mut() {
          records.retain(|record| record.name != name);
        }
        ProviderError::NotFound {
          id: RecordId::new(name),
        }
      }
    })
  }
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

  async fn read(&self, names: &[RecordKey]) -> Result<ReadResult, ProviderError> {
    *self.reads.lock().unwrap() += 1;
    self.read_names.lock().unwrap().push(names.to_vec());
    match self.response.lock().unwrap().clone() {
      Ok(records) => Ok(ReadResult {
        records: records.iter().map(DNSRecord::to_provider_record).collect(),
        failures: BTreeMap::new(),
      }),
      Err(message) => Err(ProviderError::Other(message.into())),
    }
  }

  async fn create(&self, record: &NewRecord) -> Result<provider::ProviderRecord, ProviderError> {
    self
      .writes
      .lock()
      .unwrap()
      .push(Change::Create(record.clone()));
    if let Some(error) = self.refusal(record.key.name()) {
      return Err(error);
    }
    let created = DNSRecord {
      name: record.key.name().into(),
      address: record.address.to_string(),
      ttl: record.ttl,
      proxied: match record.settings.get("proxied") {
        Some(SettingValue::Bool(value)) => Some(*value),
        _ => None,
      },
      comment: match record.settings.get("comment") {
        Some(SettingValue::Text(value)) => Some(value.clone()),
        _ => None,
      },
    };
    let mut response = self.response.lock().unwrap();
    response.as_mut().unwrap().push(created.clone());
    Ok(created.to_provider_record())
  }

  async fn update(
    &self,
    id: &RecordId,
    change: &RecordChange,
  ) -> Result<provider::ProviderRecord, ProviderError> {
    self
      .writes
      .lock()
      .unwrap()
      .push(Change::Update(id.clone(), change.clone()));
    if let Some(error) = self.refusal(id.as_str()) {
      return Err(error);
    }
    let mut response = self.response.lock().unwrap();
    let Some(record) = response
      .as_mut()
      .unwrap()
      .iter_mut()
      .find(|record| record.name == id.as_str())
    else {
      return Err(ProviderError::NotFound { id: id.clone() });
    };
    if let Some(address) = change.address {
      record.address = address.to_string();
    }
    if let Some(ttl) = change.ttl {
      record.ttl = Some(ttl);
    }
    for (key, setting) in &change.settings {
      match (key.as_str(), setting) {
        ("proxied", SettingChange::Set(SettingValue::Bool(value))) => record.proxied = Some(*value),
        ("comment", SettingChange::Set(SettingValue::Text(value))) => {
          record.comment = Some(value.clone())
        }
        ("comment", SettingChange::Remove) => record.comment = None,
        other => panic!("unexpected setting change {other:?}"),
      }
    }
    Ok(record.to_provider_record())
  }

  async fn delete(&self, id: &RecordId) -> Result<(), ProviderError> {
    self.writes.lock().unwrap().push(Change::Delete(id.clone()));
    if let Some(error) = self.refusal(id.as_str()) {
      return Err(error);
    }
    let mut response = self.response.lock().unwrap();
    let records = response.as_mut().unwrap();
    let before = records.len();
    records.retain(|record| record.name != id.as_str());
    if records.len() == before {
      return Err(ProviderError::NotFound { id: id.clone() });
    }
    Ok(())
  }

  async fn check_writes(&self, names: &[RecordKey]) -> Result<WriteCheck, ProviderError> {
    if !*self.supports_write_check.lock().unwrap() {
      return Ok(WriteCheck::Unsupported);
    }
    let refusals = self.refusals.lock().unwrap();
    Ok(WriteCheck::Checked(
      names
        .iter()
        .filter(|key| matches!(refusals.get(key.name()), Some(Refusal::Denied)))
        .map(|key| {
          (
            key.clone(),
            ProviderError::AccessDenied {
              zone: None,
              detail: "the token cannot write".into(),
            },
          )
        })
        .collect(),
    ))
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
  reject_history: Mutex<bool>,
  saves: Mutex<usize>,
}

impl SaveFailureStore {
  fn new(inner: Arc<SurrealStore>) -> Self {
    Self {
      inner,
      reject: Mutex::new(false),
      reject_history: Mutex::new(false),
      saves: Mutex::new(0),
    }
  }

  fn reject_saves(&self, reject: bool) {
    *self.reject.lock().unwrap() = reject;
  }

  fn reject_history(&self, reject: bool) {
    *self.reject_history.lock().unwrap() = reject;
  }

  fn save_count(&self) -> usize {
    *self.saves.lock().unwrap()
  }
}

impl Store for SaveFailureStore {
  async fn load(&self) -> db::Result<CurrentState> {
    self.inner.load().await
  }

  async fn save(&self, state: &CurrentState) -> db::Result<()> {
    *self.saves.lock().unwrap() += 1;
    if *self.reject.lock().unwrap() {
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
    if *self.reject_history.lock().unwrap() {
      return Err(db::Error::IncompatibleSchema(
        "test store rejects history".into(),
      ));
    }
    self.inner.append_history(entries).await
  }

  async fn history(&self) -> db::Result<Vec<HistoryEntry>> {
    self.inner.history().await
  }

  async fn prune_history(&self, before: u64) -> db::Result<()> {
    self.inner.prune_history(before).await
  }

  async fn check_writes(&self) -> db::Result<()> {
    if *self.reject.lock().unwrap() {
      return Err(db::Error::IncompatibleSchema(
        "test store rejects writes".into(),
      ));
    }
    self.inner.check_writes().await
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
        writes: Mutex::new(Vec::new()),
        refusals: Mutex::new(BTreeMap::new()),
        reads: Mutex::new(0),
        read_names: Mutex::new(Vec::new()),
        supports_write_check: Mutex::new(false),
      }),
    }
  }

  /// Every write the provider received, in order.
  fn writes(&self) -> Vec<Change> {
    self.provider.writes.lock().unwrap().clone()
  }

  /// Number of provider read calls that requested `name`.
  fn reads_for(&self, name: &str) -> usize {
    self
      .provider
      .read_names
      .lock()
      .unwrap()
      .iter()
      .filter(|batch| batch.iter().any(|key| key.name() == name))
      .count()
  }

  fn refuse(&self, name: &'static str, refusal: Refusal) {
    self.provider.refusals.lock().unwrap().insert(name, refusal);
  }

  fn accept(&self, name: &'static str) {
    self.provider.refusals.lock().unwrap().remove(name);
  }

  fn address(&self, address: &str) {
    *self.router.addresses.lock().unwrap() = Reply::Value(snapshot(&[("wan", address)], &[]));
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
    *self.router.annotations.lock().unwrap() =
      Reply::Value(declarations.iter().map(as_written).collect());
  }

  fn records(&self, records: Vec<DNSRecord>) {
    *self.provider.response.lock().unwrap() = Ok(records);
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
      // A write replaces the stored observation; the report keeps the evidence
      // read before it.
      let written = matches!(
        record.write_status(),
        Some(WriteStatus::Applied | WriteStatus::Failed(_))
      );
      if let Some(observed) = state.provider().get(record.key())
        && !written
      {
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
      .map(|(name, address)| ((*name).into(), ip(address)))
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
    settings.insert(
      "proxied".into(),
      SettingChange::Set(SettingValue::Bool(proxied)),
    );
  }
  if let Some(comment) = comment {
    let change = if comment.is_empty() {
      SettingChange::Remove
    } else {
      SettingChange::Set(SettingValue::Text(comment.into()))
    };
    settings.insert("comment".into(), change);
  }
  Declaration::new(RecordKey::new(name, 4), interface, source)
    .with_settings(ttl, no_delete, settings)
}

fn bare(name: &str, source: Source) -> Declaration {
  declaration(name, "wan", source, None, None, None, None)
}

fn fallback() -> CycleOptions {
  CycleOptions::default().with_overlap_policy(OverlapPolicy::MergeByPriority)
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
    assert_eq!(desired(&state, name).address(), Some(ip(ADDRESS)));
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
  assert_eq!(observed[0].address(), ip(OLD_ADDRESS));
  assert_eq!(desired(&second_state, HOME).address(), Some(ip(ADDRESS)));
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
    (ip(OLD_ADDRESS), Some(300))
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
    // Nothing is merged for a rejected record: no merge warning, and the merged
    // values are labelled as not applied.
    assert!(
      !report
        .warnings()
        .iter()
        .any(|warning| warning.contains("merging explicitly supplied fields")),
      "{:?}",
      report.warnings()
    );
    let text = report.render(None, true);
    assert!(
      text.contains("  Desired (not applied while blocked): interface="),
      "{text}"
    );
  }
}

#[tokio::test]
async fn unsupported_explicit_false_and_empty_are_rejected_but_policy_is_not_a_capability() {
  let mut fixture = Fixture::new().await;
  fixture.provider = Arc::new(Provider {
    response: Mutex::new(Ok(Vec::new())),
    fields: &["ttl"],
    budget: Vec::new(),
    writes: Mutex::new(Vec::new()),
    refusals: Mutex::new(BTreeMap::new()),
    reads: Mutex::new(0),
    read_names: Mutex::new(Vec::new()),
    supports_write_check: Mutex::new(false),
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
  *fixture.router.addresses.lock().unwrap() =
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

  *fixture.router.addresses.lock().unwrap() = Reply::Value(snapshot(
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
  *fixture.router.addresses.lock().unwrap() = Reply::Value(snapshot(&[("backup", ADDRESS)], &[]));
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

  *fixture.router.addresses.lock().unwrap() =
    Reply::Value(snapshot(&[("wan", OLD_ADDRESS), ("backup", ADDRESS)], &[]));
  let (recovered, state) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&recovered, HOME).action(), RecordAction::Update);
  assert_eq!(desired(&state, HOME).address(), Some(ip(OLD_ADDRESS)));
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
  *fixture.router.addresses.lock().unwrap() = Reply::Read("router offline");
  let mut controller = fixture
    .controller(CycleOptions::default(), vec![bare(HOME, Source::CLI)])
    .await
    .unwrap();
  let (initial, state) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&initial, HOME).action(), RecordAction::Blocked);
  assert!(state.router().value().is_none());
  assert!(state.router().error().is_some());
  assert_eq!(desired(&state, HOME).address(), None);

  *fixture.router.addresses.lock().unwrap() = Reply::Value(snapshot(&[("wan", ADDRESS)], &[]));
  let (recovered, state) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&recovered, HOME).action(), RecordAction::Create);
  assert!(state.router().error().is_none());
  let successful = state.router().value().unwrap().clone();

  *fixture.router.addresses.lock().unwrap() = Reply::Read("router offline again");
  let (failed, state) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&failed, HOME).action(), RecordAction::Blocked);
  assert_eq!(state.router().value(), Some(&successful));
  assert!(state.router().error().is_some());
  assert_eq!(desired(&state, HOME).address(), None);

  *fixture.router.addresses.lock().unwrap() = Reply::Value(snapshot(&[], &[]));
  let (absent, state) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&absent, HOME).action(), RecordAction::Blocked);
  assert!(state.router().error().is_none());
  assert!(state.router().value().unwrap().addresses().is_empty());
  assert_eq!(state.declarations(), &[bare(HOME, Source::CLI)]);
}

#[tokio::test]
async fn provider_failures_are_not_absence_and_keep_the_last_successful_observation() {
  let fixture = Fixture::new().await;
  *fixture.provider.response.lock().unwrap() = Err("provider offline");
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
  *fixture.provider.response.lock().unwrap() = Err("provider offline again");
  let (failed, state) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&failed, HOME).action(), RecordAction::Blocked);
  assert_eq!(result(&failed, HOME).observed().value(), Some(&successful));
  assert!(result(&failed, HOME).observed().error().is_some());
  assert_eq!(desired(&state, HOME).address(), Some(ip(ADDRESS)));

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
  *fixture.router.annotations.lock().unwrap() = Reply::Read("annotations offline");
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
  *fixture.router.annotations.lock().unwrap() = Reply::Read("annotations offline again");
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
  *fixture.router.annotations.lock().unwrap() = Reply::Invalid("unknown annotation option");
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
  *fixture.router.addresses.lock().unwrap() = Reply::Invalid("multiple IPv4 addresses for wan");
  let saved = fixture.store.load().await.unwrap();
  validation(controller.sync().await.unwrap_err());
  assert_eq!(fixture.store.load().await.unwrap(), saved);
  assert_ne!(saved, accepted);

  *fixture.router.addresses.lock().unwrap() = Reply::Value(snapshot(&[("wan", ADDRESS)], &[]));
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
  assert_eq!(desired(&accepted, HOME).address(), Some(ip(ADDRESS)));
  assert_eq!(
    accepted.router().value(),
    Some(&snapshot(&[("wan", ADDRESS)], &[]))
  );
  assert!(accepted.router().error().is_none());
  assert_eq!(accepted_record.observed(), &accepted.provider()[&key]);
  let accepted_dns = accepted_record.observed().value().unwrap();
  assert_eq!(accepted_dns.len(), 1);
  assert_eq!(accepted_dns[0].address(), ip(ADDRESS));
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
  *fixture.router.addresses.lock().unwrap() = Reply::Value(snapshot(&[("wan", OLD_ADDRESS)], &[]));
  store.reject_saves(true);
  assert!(matches!(
    controller.poll(true).await.unwrap_err(),
    DDNSControllerError::Storage(_)
  ));
  assert_eq!(fixture.store.load().await.unwrap(), accepted);

  store.reject_saves(false);
  *fixture.router.annotations.lock().unwrap() = Reply::Read("annotations offline");
  *fixture.router.addresses.lock().unwrap() = Reply::Read("router addresses offline");
  *fixture.provider.response.lock().unwrap() = Err("provider offline");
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
  assert_eq!(stale_dns[0].address(), ip(ADDRESS));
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
  // The operator sees the retirement and why the provider record stays: a
  // CLI declaration with the default NoDelete never deletes.
  let output = removed.render(Some(&initial), false).to_lowercase();
  assert!(output.contains(OTHER));
  assert!(output.contains(&RecordAction::LeftUnmanaged.to_string()));
  assert!(output.contains("left as it is"));
  assert!(output.contains("nodelete=false deletes"));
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

  *fixture.router.annotations.lock().unwrap() = Reply::Read("no trusted annotation baseline yet");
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
  *fixture.router.addresses.lock().unwrap() =
    Reply::Value(snapshot(&[("wan", ADDRESS), ("lan", "192.0.2.99")], &[]));
  let quiet = controller.poll(false).await.unwrap();
  assert!(quiet.render(Some(&first), false).is_empty());
  let saved = fixture.store.load().await.unwrap();
  assert_eq!(
    saved.router().value().unwrap().addresses().get("lan"),
    Some(&ip("192.0.2.99"))
  );
  assert_eq!(desired(&saved, HOME).address(), Some(ip(ADDRESS)));

  // A later scheduled provider read must still find a manually created record.
  fixture.records(vec![DNSRecord::new(HOME, OLD_ADDRESS, None, None, None)]);
  let (drift, saved) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&drift, HOME).action(), RecordAction::Update);
  assert!(drift.render(Some(&quiet), false).contains(OLD_ADDRESS));
  assert_eq!(
    saved.provider()[&RecordKey::new(HOME, 4)].value().unwrap()[0].address(),
    ip(OLD_ADDRESS)
  );

  // Router address changes are read even between scheduled provider refreshes.
  *fixture.router.addresses.lock().unwrap() = Reply::Value(snapshot(&[("wan", OLD_ADDRESS)], &[]));
  let changed = controller.poll(false).await.unwrap();
  assert_eq!(result(&changed, HOME).action(), RecordAction::Unchanged);
  assert!(changed.render(Some(&drift), false).contains(HOME));
  let saved = fixture.store.load().await.unwrap();
  assert_eq!(desired(&saved, HOME).address(), Some(ip(OLD_ADDRESS)));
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
  *fixture.router.annotations.lock().unwrap() = Reply::Read("annotations offline");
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
  *fixture.router.annotations.lock().unwrap() = Reply::Read("annotations offline");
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
  assert_eq!(desired(&state, OTHER).address(), Some(ip(ADDRESS)));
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
/// `config` crate is involved. Annotations are turned off through the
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
fn typed(annotation: &str) -> Result<BTreeMap<String, SettingChange>, String> {
  let subdomain =
    routeros_ddns::parser::parse_domain_spec(annotation, "wan", Source::Annotation).unwrap();
  Declaration::from_subdomain(&subdomain, &EveryKind)
    .map(|declaration| declaration.settings().clone())
}

#[test]
fn generic_setting_rules_apply_to_every_kind() {
  let settings = |pairs: &[(&str, SettingChange)]| {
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
      ("proxied", SettingChange::Set(SettingValue::Bool(false))),
      ("weight", SettingChange::Set(SettingValue::Int(-5))),
      (
        "comment",
        SettingChange::Set(SettingValue::Text("hi".into()))
      ),
      ("label", SettingChange::Set(SettingValue::Text("a".into()))),
    ]))
  );
  // A bare Bool means true; a bare or empty clearable Text means "clear".
  assert_eq!(
    typed("home.example.com<proxied;comment>"),
    Ok(settings(&[
      ("proxied", SettingChange::Set(SettingValue::Bool(true))),
      ("comment", SettingChange::Remove),
    ]))
  );
  assert_eq!(
    typed("home.example.com<comment=>"),
    Ok(settings(&[("comment", SettingChange::Remove)]))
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
    writes: Mutex::new(Vec::new()),
    refusals: Mutex::new(BTreeMap::new()),
    reads: Mutex::new(0),
    read_names: Mutex::new(Vec::new()),
    supports_write_check: Mutex::new(false),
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

/// Options of the normal `rosddns` run: changes are applied.
fn applying() -> CycleOptions {
  CycleOptions::default().applying(true)
}

#[tokio::test]
async fn a_new_declaration_is_created_once_stored_and_owned() {
  let fixture = Fixture::new().await;
  let mut controller = fixture
    .controller(applying(), vec![bare(HOME, Source::CLI)])
    .await
    .unwrap();
  let (first, state) = fixture.cycle(&mut controller).await;
  let home = result(&first, HOME);
  assert_eq!(home.action(), RecordAction::Create);
  assert_eq!(home.write_status(), Some(&WriteStatus::Applied));
  assert_eq!(fixture.writes().len(), 1);
  let key = RecordKey::new(HOME, 4);
  let managed = &state.managed()[&key];
  assert_eq!(managed.provider_id(), HOME);
  assert_eq!(managed.origin(), Origin::Created);
  // The stored observation is the record the provider returned.
  let observed = state.provider()[&key].value().unwrap();
  assert_eq!(observed.len(), 1);
  assert_eq!(observed[0].provider_id(), HOME);
  assert_eq!(observed[0].address(), ip(ADDRESS));
  let output = first.render(None, false);
  assert!(
    output.contains("creates and updates are applied"),
    "{output}"
  );
  assert!(
    output.contains(&format!("{HOME} IPv4: created\n")),
    "{output}"
  );
  assert!(
    output.contains(&format!("  Applied change: create: address {ADDRESS}")),
    "{output}"
  );

  let (second, _) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&second, HOME).action(), RecordAction::Unchanged);
  assert_eq!(result(&second, HOME).write_status(), None);
  assert_eq!(
    fixture.writes().len(),
    1,
    "an unchanged record is not written"
  );
}

#[tokio::test]
async fn an_address_change_updates_only_the_address() {
  let fixture = Fixture::new().await;
  let mut controller = fixture
    .controller(applying(), vec![bare(HOME, Source::CLI)])
    .await
    .unwrap();
  let (_, created) = fixture.cycle(&mut controller).await;
  fixture.address(OLD_ADDRESS);
  let (report, state) = fixture.cycle(&mut controller).await;
  let home = result(&report, HOME);
  assert_eq!(home.action(), RecordAction::Update);
  assert_eq!(home.write_status(), Some(&WriteStatus::Applied));
  assert_eq!(
    fixture.writes()[1],
    Change::Update(
      RecordId::new(HOME),
      RecordChange {
        address: Some(OLD_ADDRESS.parse().unwrap()),
        ..RecordChange::default()
      }
    )
  );
  let key = RecordKey::new(HOME, 4);
  assert_eq!(
    state.provider()[&key].value().unwrap()[0].address(),
    ip(OLD_ADDRESS)
  );
  // An update keeps the ownership the create stored.
  assert_eq!(state.managed(), created.managed());
  assert!(
    report
      .render(None, false)
      .contains(&format!("{HOME} IPv4: updated\n"))
  );
}

#[tokio::test]
async fn an_update_of_a_vanished_record_ends_ownership_and_the_next_cycle_creates_it() {
  let fixture = Fixture::new().await;
  let mut controller = fixture
    .controller(applying(), vec![bare(HOME, Source::CLI)])
    .await
    .unwrap();
  fixture.cycle(&mut controller).await;
  // The record is deleted between the read and the update.
  fixture.refuse(HOME, Refusal::Vanished);
  fixture.address(OLD_ADDRESS);
  let (failed, state) = fixture.cycle(&mut controller).await;
  let home = result(&failed, HOME);
  assert_eq!(home.action(), RecordAction::Update);
  assert!(
    matches!(home.write_status(), Some(WriteStatus::Failed(error)) if error.contains("not found")),
    "{:?}",
    home.write_status()
  );
  let key = RecordKey::new(HOME, 4);
  assert!(!state.managed().contains_key(&key));
  assert!(failed.errors().is_empty());
  assert!(
    failed
      .warnings()
      .iter()
      .any(|warning| warning.contains("no longer exists")),
    "{:?}",
    failed.warnings()
  );

  fixture.accept(HOME);
  let (recreated, state) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&recreated, HOME).action(), RecordAction::Create);
  assert_eq!(
    result(&recreated, HOME).write_status(),
    Some(&WriteStatus::Applied)
  );
  assert_eq!(state.managed()[&key].origin(), Origin::Created);
}

#[tokio::test]
async fn a_refused_write_is_a_user_error_every_cycle_and_the_other_records_go_on() {
  let fixture = Fixture::new().await;
  let mut options = applying();
  options.strict = true;
  let mut controller = fixture
    .controller(
      options,
      vec![bare(HOME, Source::CLI), bare(OTHER, Source::CLI)],
    )
    .await
    .unwrap();
  fixture.refuse(HOME, Refusal::InvalidSetting);
  let (first, _) = fixture.cycle(&mut controller).await;
  assert!(matches!(
    result(&first, HOME).write_status(),
    Some(WriteStatus::Failed(_))
  ));
  assert_eq!(
    result(&first, OTHER).write_status(),
    Some(&WriteStatus::Applied)
  );
  let expected = format!(
    "Cannot create {HOME} at provider controlled-provider: invalid setting comment: the provider refuses this comment"
  );
  assert_eq!(user_errors(&first), expected);
  assert_eq!(first.errors()[0].key(), Some(&RecordKey::new(HOME, 4)));
  let output = first.render(None, false);
  assert!(
    output.contains(&format!("{HOME} IPv4: create failed\n")),
    "{output}"
  );
  assert!(
    output.contains("In strict mode, this error will prevent the next start."),
    "{output}"
  );

  // The next cycle reads the name again, tries again and prints the failure again.
  let (second, _) = fixture.cycle(&mut controller).await;
  assert_eq!(fixture.writes().len(), 3, "HOME twice, OTHER once");
  assert_eq!(user_errors(&second), expected);
  let output = second.render(Some(&first), false);
  assert!(
    output.contains(&format!("{HOME} IPv4: create failed\n")),
    "{output}"
  );
  assert!(output.contains("  Failed change: create: "), "{output}");
}

#[tokio::test]
async fn a_temporary_write_failure_is_a_warning_and_waits_for_a_fresh_read() {
  let fixture = Fixture::new().await;
  let mut controller = fixture
    .controller(applying(), vec![bare(HOME, Source::CLI)])
    .await
    .unwrap();
  fixture.refuse(HOME, Refusal::Temporary);
  let (failed, _) = fixture.cycle(&mut controller).await;
  assert!(failed.errors().is_empty());
  assert!(
    failed.warnings().contains(&format!(
      "Cannot create {HOME} at provider controlled-provider: temporary failure: controlled outage"
    )),
    "{:?}",
    failed.warnings()
  );

  // Without a provider read the record is blocked, not written again.
  let cached = controller.poll(false).await.unwrap();
  let home = result(&cached, HOME);
  assert_eq!(home.action(), RecordAction::Blocked);
  assert!(
    home.reason().unwrap().contains("the last create failed"),
    "{:?}",
    home.reason()
  );
  assert_eq!(fixture.writes().len(), 1);

  fixture.accept(HOME);
  let (recovered, _) = fixture.cycle(&mut controller).await;
  assert_eq!(
    result(&recovered, HOME).write_status(),
    Some(&WriteStatus::Applied)
  );
  assert_eq!(fixture.writes().len(), 2);
}

#[tokio::test]
async fn without_apply_changes_nothing_is_written() {
  let fixture = Fixture::new().await;
  fixture.records(vec![DNSRecord::new(OTHER, OLD_ADDRESS, None, None, None)]);
  let mut controller = fixture
    .controller(
      CycleOptions::default(),
      vec![bare(HOME, Source::CLI), bare(OTHER, Source::CLI)],
    )
    .await
    .unwrap();
  let (report, state) = fixture.cycle(&mut controller).await;
  for (name, action) in [(HOME, RecordAction::Create), (OTHER, RecordAction::Update)] {
    assert_eq!(result(&report, name).action(), action);
    assert_eq!(
      result(&report, name).write_status(),
      Some(&WriteStatus::Proposed)
    );
  }
  assert!(fixture.writes().is_empty());
  assert!(state.managed().is_empty());
  assert!(report.render(None, false).starts_with("Read-only"));
}

#[tokio::test]
async fn a_single_existing_record_is_adopted_and_updated_in_the_same_cycle() {
  let fixture = Fixture::new().await;
  fixture.records(vec![DNSRecord::new(HOME, OLD_ADDRESS, None, None, None)]);
  let mut controller = fixture
    .controller(applying(), vec![bare(HOME, Source::CLI)])
    .await
    .unwrap();
  let (report, state) = fixture.cycle(&mut controller).await;
  let home = result(&report, HOME);
  assert_eq!(home.adopted(), Some(HOME));
  assert_eq!(home.action(), RecordAction::Update);
  assert_eq!(home.write_status(), Some(&WriteStatus::Applied));
  let managed = &state.managed()[&RecordKey::new(HOME, 4)];
  assert_eq!(managed.provider_id(), HOME);
  assert_eq!(managed.origin(), Origin::Adopted);
  assert_eq!(fixture.writes().len(), 1);
  let output = report.render(None, false);
  assert!(
    output.contains(&format!(
      "  Adopted existing record {HOME} for {HOME} (created outside this application)\n"
    )),
    "{output}"
  );

  // Adoption happens once; afterwards the record is simply managed.
  let (next, _) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&next, HOME).adopted(), None);
  assert_eq!(result(&next, HOME).action(), RecordAction::Unchanged);
}

#[tokio::test]
async fn a_matching_existing_record_is_adopted_without_a_write() {
  let fixture = Fixture::new().await;
  fixture.records(vec![DNSRecord::new(HOME, ADDRESS, None, None, None)]);
  let mut controller = fixture
    .controller(applying(), vec![bare(HOME, Source::CLI)])
    .await
    .unwrap();
  let (report, state) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&report, HOME).action(), RecordAction::Unchanged);
  assert_eq!(result(&report, HOME).adopted(), Some(HOME));
  assert_eq!(
    state.managed()[&RecordKey::new(HOME, 4)].origin(),
    Origin::Adopted
  );
  assert!(fixture.writes().is_empty());
}

#[tokio::test]
async fn several_matching_records_are_never_adopted() {
  let fixture = Fixture::new().await;
  fixture.records(vec![
    DNSRecord::new(HOME, OLD_ADDRESS, None, None, None),
    DNSRecord::new(HOME, ADDRESS, None, None, None),
  ]);
  let mut controller = fixture
    .controller(applying(), vec![bare(HOME, Source::CLI)])
    .await
    .unwrap();
  let (report, state) = fixture.cycle(&mut controller).await;
  let home = result(&report, HOME);
  assert_eq!(home.action(), RecordAction::Blocked);
  assert!(home.reason().unwrap().contains("ambiguous"));
  assert_eq!(home.adopted(), None);
  assert!(state.managed().is_empty());
  assert!(fixture.writes().is_empty());
}

#[tokio::test]
async fn a_record_owned_by_another_name_is_not_adopted() {
  let fixture = Fixture::new().await;
  // The stored state says OTHER owns the provider record whose id is HOME.
  fixture
    .store
    .save(
      &CurrentState::new(
        Vec::new(),
        Vec::new(),
        Default::default(),
        BTreeMap::new(),
        Vec::new(),
      )
      .with_managed(BTreeMap::from([(
        RecordKey::new(OTHER, 4),
        ManagedRecord::new(HOME, Origin::Created, 1),
      )])),
    )
    .await
    .unwrap();
  fixture.records(vec![DNSRecord::new(HOME, OLD_ADDRESS, None, None, None)]);
  let mut controller = fixture
    .controller(applying(), vec![bare(HOME, Source::CLI)])
    .await
    .unwrap();
  let (report, state) = fixture.cycle(&mut controller).await;
  let home = result(&report, HOME);
  assert_eq!(home.action(), RecordAction::Blocked);
  assert!(
    home
      .reason()
      .unwrap()
      .contains("already managed for other.example.com"),
    "{:?}",
    home.reason()
  );
  assert_eq!(home.change(), None);
  assert!(!state.managed().contains_key(&RecordKey::new(HOME, 4)));
  assert!(fixture.writes().is_empty());
}

#[tokio::test]
async fn without_apply_changes_an_adoption_is_only_reported() {
  let fixture = Fixture::new().await;
  fixture.records(vec![DNSRecord::new(HOME, OLD_ADDRESS, None, None, None)]);
  let mut controller = fixture
    .controller(CycleOptions::default(), vec![bare(HOME, Source::CLI)])
    .await
    .unwrap();
  let (report, state) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&report, HOME).adopted(), Some(HOME));
  assert!(state.managed().is_empty());
  assert!(fixture.writes().is_empty());
  assert!(
    report
      .render(None, false)
      .contains(&format!("  Would adopt existing record {HOME} for {HOME}"))
  );
}

#[tokio::test]
async fn a_strict_first_cycle_with_a_user_error_writes_nothing() {
  for strict in [true, false] {
    let fixture = Fixture::new().await;
    let invalid = Declaration::new(RecordKey::new(OTHER, 4), "wan", Source::Annotation)
      .with_settings(
        None,
        None,
        BTreeMap::from([(
          "colour".to_string(),
          SettingChange::Set(SettingValue::Text("red".into())),
        )]),
      );
    fixture.annotations(vec![invalid]);
    let mut options = applying();
    options.strict = strict;
    let mut controller = fixture
      .controller(options, vec![bare(HOME, Source::CLI)])
      .await
      .unwrap();
    let (report, state) = if strict {
      let report = controller.sync().await.unwrap();
      let state = fixture.store.load().await.unwrap();
      (report, state)
    } else {
      fixture.cycle(&mut controller).await
    };
    assert!(!report.errors().is_empty());
    let home = result(&report, HOME);
    assert_eq!(home.action(), RecordAction::Create);
    if strict {
      assert_eq!(home.write_status(), Some(&WriteStatus::Proposed));
      assert!(home.reason().unwrap().contains("strict mode"));
      assert!(fixture.writes().is_empty());
      assert!(state.managed().is_empty());
      assert!(state.desired().is_empty());
      assert!(report.render(None, false).starts_with("Read-only"));
    } else {
      // Without strict mode the error stays confined and the valid record is written.
      assert_eq!(home.write_status(), Some(&WriteStatus::Applied));
      assert_eq!(fixture.writes().len(), 1);
    }
  }
}

#[tokio::test]
async fn startup_checks_the_budget_with_every_declared_name_written() {
  use std::num::NonZeroU32;
  use std::time::Duration;
  // 10 requests per minute and one request per name or write: three reads every
  // 18 seconds fit exactly, but a cycle could also write all three names.
  let mut fixture = Fixture::new().await;
  fixture.provider = Arc::new(Provider {
    response: Mutex::new(Ok(Vec::new())),
    fields: &["ttl", "proxied", "comment"],
    budget: vec![RequestLimit {
      requests: NonZeroU32::new(10).unwrap(),
      per: Duration::from_secs(60),
    }],
    writes: Mutex::new(Vec::new()),
    refusals: Mutex::new(BTreeMap::new()),
    reads: Mutex::new(0),
    read_names: Mutex::new(Vec::new()),
    supports_write_check: Mutex::new(false),
  });
  let names: Vec<_> = ["a.example.com", "b.example.com", "c.example.com"]
    .into_iter()
    .map(|name| bare(name, Source::CLI))
    .collect();
  let mut options = applying();
  options.provider_reads_every = Some(Duration::from_secs(18));
  let Err(refused @ DDNSControllerError::Validation(_)) =
    fixture.controller(options, names.clone()).await
  else {
    panic!("startup accepted a worst case over the budget");
  };
  // The declarations are valid; only the request budget is too low.
  let error = refused.to_string();
  assert!(
    error.starts_with("Cycle refused: The periodic provider reads exceed the request budget"),
    "{error}"
  );
  assert!(
    error.contains("one cycle that reads 3 records and applies 3 changes"),
    "{error}"
  );
  assert!(error.contains("costs 6 requests"), "{error}");
  // Every 36 seconds the worst case fits, and no cycle is refused for its writes.
  options.provider_reads_every = Some(Duration::from_secs(36));
  let mut controller = fixture.controller(options, names).await.unwrap();
  controller.sync().await.unwrap();
  assert_eq!(fixture.writes().len(), 3);
}

#[tokio::test]
async fn an_address_change_reads_and_writes_the_provider_without_waiting_for_a_periodic_read() {
  let fixture = Fixture::new().await;
  let mut controller = fixture
    .controller(applying(), vec![bare(HOME, Source::CLI)])
    .await
    .unwrap();
  fixture.cycle(&mut controller).await;
  let reads = *fixture.provider.reads.lock().unwrap();
  // No periodic read is due, and nothing changed: the provider is not read.
  controller.poll(false).await.unwrap();
  assert_eq!(*fixture.provider.reads.lock().unwrap(), reads);
  // The router reports a new address: the provider is read and written in
  // the same cycle, even though no periodic read is due.
  fixture.address(OLD_ADDRESS);
  let report = controller.poll(false).await.unwrap();
  assert_eq!(*fixture.provider.reads.lock().unwrap(), reads + 1);
  assert_eq!(
    result(&report, HOME).write_status(),
    Some(&WriteStatus::Applied)
  );
  assert_eq!(fixture.writes().len(), 2);
}

#[tokio::test]
async fn a_provider_without_the_write_check_gets_a_warning_in_the_first_cycle_only() {
  let fixture = Fixture::new().await;
  let mut controller = fixture
    .controller(applying(), vec![bare(HOME, Source::CLI)])
    .await
    .unwrap();
  let warning = "Provider controlled-provider does not support the write check; the first writes show whether writing works";
  let (first, _) = fixture.cycle(&mut controller).await;
  assert!(
    first.warnings().iter().any(|text| text == warning),
    "{:?}",
    first.warnings()
  );
  assert_eq!(fixture.writes().len(), 1, "the cycle goes on and writes");
  let (second, _) = fixture.cycle(&mut controller).await;
  assert!(!second.warnings().iter().any(|text| text == warning));
  // Turned off, or in a run that applies nothing, there is no check and no warning.
  for options in [
    CycleOptions::default(),
    CycleOptions::default().applying(false),
  ] {
    let fixture = Fixture::new().await;
    let mut controller = fixture
      .controller(options, vec![bare(HOME, Source::CLI)])
      .await
      .unwrap();
    let (report, _) = fixture.cycle(&mut controller).await;
    assert!(!report.warnings().iter().any(|text| text == warning));
  }
}

#[tokio::test]
async fn a_failed_write_check_blocks_its_names_and_a_strict_start_writes_nothing() {
  for strict in [true, false] {
    let fixture = Fixture::new().await;
    *fixture.provider.supports_write_check.lock().unwrap() = true;
    fixture.refuse(HOME, Refusal::Denied);
    let mut options = applying();
    options.strict = strict;
    let mut controller = fixture
      .controller(
        options,
        vec![bare(HOME, Source::CLI), bare(OTHER, Source::CLI)],
      )
      .await
      .unwrap();
    let report = if strict {
      let report = controller.sync().await.unwrap();
      assert!(fixture.store.load().await.unwrap().desired().is_empty());
      report
    } else {
      fixture.cycle(&mut controller).await.0
    };
    assert_eq!(
      user_errors(&report),
      format!(
        "Cannot write {HOME} at provider controlled-provider: access denied: the token cannot write"
      )
    );
    let home = result(&report, HOME);
    assert_eq!(home.action(), RecordAction::Blocked);
    assert!(home.reason().unwrap().contains("Cannot write"));
    if strict {
      // The pre-flight failed: nothing is written, not even the other name.
      assert!(fixture.writes().is_empty());
      assert_eq!(
        result(&report, OTHER).write_status(),
        Some(&WriteStatus::Proposed)
      );
    } else {
      assert_eq!(fixture.writes().len(), 1);
      assert_eq!(
        result(&report, OTHER).write_status(),
        Some(&WriteStatus::Applied)
      );
    }
  }
}

#[test]
fn external_change_compares_id_address_ttl_and_declared_settings() {
  use routeros_ddns::ddns::external_change;
  use routeros_ddns::ddns::state::ProviderRecord;
  use std::collections::BTreeSet;
  let declared: BTreeSet<&str> = ["proxied", "comment"].into();
  let record = |id: &str, address: &str, ttl: Option<u32>, settings: &[(&str, SettingValue)]| {
    ProviderRecord::new(RecordKey::new(HOME, 4), id, ip(address)).with_settings(
      ttl,
      settings
        .iter()
        .map(|(key, value)| (key.to_string(), value.clone()))
        .collect(),
    )
  };
  let base = record(
    "r1",
    ADDRESS,
    Some(300),
    &[("proxied", SettingValue::Bool(false))],
  );
  let fields = |current: &ProviderRecord| -> Vec<String> {
    external_change(&base, current, &declared)
      .iter()
      .map(|difference| difference.field().to_string())
      .collect()
  };
  assert!(fields(&base).is_empty());
  assert_eq!(
    fields(&record(
      "r2",
      ADDRESS,
      Some(300),
      &[("proxied", SettingValue::Bool(false))]
    )),
    ["id"]
  );
  assert_eq!(
    fields(&record(
      "r1",
      OLD_ADDRESS,
      Some(300),
      &[("proxied", SettingValue::Bool(false))]
    )),
    ["address"]
  );
  assert_eq!(
    fields(&record(
      "r1",
      ADDRESS,
      None,
      &[("proxied", SettingValue::Bool(false))]
    )),
    ["ttl"]
  );
  assert_eq!(
    fields(&record(
      "r1",
      ADDRESS,
      Some(300),
      &[("proxied", SettingValue::Bool(true))]
    )),
    ["proxied"]
  );
  // A declared key that appears or disappears differs.
  assert_eq!(
    fields(&record(
      "r1",
      ADDRESS,
      Some(300),
      &[
        ("proxied", SettingValue::Bool(false)),
        ("comment", SettingValue::Text("x".into()))
      ]
    )),
    ["comment"]
  );
  assert_eq!(fields(&record("r1", ADDRESS, Some(300), &[])), ["proxied"]);
  // Another textual form of the same address is equal; undeclared keys are ignored.
  let ipv6 = record("r1", "2001:db8::1", None, &[]);
  let same = record(
    "r1",
    "2001:0db8:0:0:0:0:0:1",
    None,
    &[("tags", SettingValue::Text("a".into()))],
  );
  assert!(external_change(&ipv6, &same, &declared).is_empty());
}

#[tokio::test]
async fn a_managed_record_changed_by_someone_else_is_reported_and_set_back() {
  let fixture = Fixture::new().await;
  let mut controller = fixture
    .controller(applying(), vec![bare(HOME, Source::CLI)])
    .await
    .unwrap();
  let (created, _) = fixture.cycle(&mut controller).await;
  assert!(created.external_changes().is_empty());
  // Someone changes the address of the record the application created.
  fixture.records(vec![DNSRecord::new(
    HOME,
    OLD_ADDRESS,
    Some(1),
    Some(false),
    None,
  )]);
  let (changed, _) = fixture.cycle(&mut controller).await;
  let expected = format!(
    "WARNING: {HOME} was changed outside this application since the last provider read (address \"{ADDRESS}\" -> \"{OLD_ADDRESS}\"). Is another application or person also managing this record? This application will set it back to the declared values."
  );
  assert_eq!(changed.external_changes(), std::slice::from_ref(&expected));
  assert!(changed.warnings().contains(&expected));
  assert_eq!(
    result(&changed, HOME).write_status(),
    Some(&WriteStatus::Applied)
  );
  // The application's own write is the stored observation: no warning next.
  let (after, _) = fixture.cycle(&mut controller).await;
  assert!(after.external_changes().is_empty());
  // The other writer changes it again: warned again.
  fixture.records(vec![DNSRecord::new(
    HOME,
    OLD_ADDRESS,
    Some(1),
    Some(false),
    None,
  )]);
  let (again, _) = fixture.cycle(&mut controller).await;
  assert_eq!(again.external_changes(), [expected]);
}

#[tokio::test]
async fn an_external_change_that_already_matches_is_reported_without_a_write() {
  let fixture = Fixture::new().await;
  let mut controller = fixture
    .controller(
      applying(),
      vec![declaration(
        HOME,
        "wan",
        Source::CLI,
        None,
        None,
        None,
        None,
      )],
    )
    .await
    .unwrap();
  fixture.cycle(&mut controller).await;
  // Someone changes an undeclared value (the TTL): nothing to set back.
  fixture.records(vec![DNSRecord::new(
    HOME,
    ADDRESS,
    Some(120),
    Some(false),
    None,
  )]);
  let (report, _) = fixture.cycle(&mut controller).await;
  assert_eq!(
    report.external_changes(),
    [format!(
      "WARNING: {HOME} was changed outside this application since the last provider read (ttl 1 -> 120). Is another application or person also managing this record?"
    )]
  );
  assert_eq!(result(&report, HOME).action(), RecordAction::Unchanged);
  assert_eq!(fixture.writes().len(), 1);
}

#[tokio::test]
async fn no_external_change_is_reported_in_the_first_cycle_or_after_a_failed_read() {
  let fixture = Fixture::new().await;
  // An existing record adopted in the first cycle is not an external change.
  fixture.records(vec![DNSRecord::new(
    HOME,
    OLD_ADDRESS,
    Some(1),
    Some(false),
    None,
  )]);
  let mut controller = fixture
    .controller(applying(), vec![bare(HOME, Source::CLI)])
    .await
    .unwrap();
  let (first, _) = fixture.cycle(&mut controller).await;
  assert!(first.external_changes().is_empty());
  // A failed read leaves a stale observation: the next read is not compared.
  *fixture.provider.response.lock().unwrap() = Err("controlled outage");
  controller.sync().await.unwrap();
  fixture.records(vec![DNSRecord::new(
    HOME,
    "192.0.2.77",
    Some(1),
    Some(false),
    None,
  )]);
  let report = controller.sync().await.unwrap();
  assert!(report.external_changes().is_empty());
}

/// An annotation for `name` on `wan` with the given `NoDelete`.
fn annotation(name: &str, no_delete: Option<bool>) -> Declaration {
  declaration(name, "wan", Source::Annotation, None, None, None, no_delete)
}

/// A controller that applies changes, declares HOME by annotation with
/// `no_delete`, and has created the record in a first cycle.
async fn created_by_annotation(
  fixture: &Fixture,
  no_delete: Option<bool>,
) -> DDNSController<SurrealStore, Router, Provider> {
  fixture.annotations(vec![annotation(HOME, no_delete)]);
  let mut controller = fixture.controller(applying(), Vec::new()).await.unwrap();
  let (report, _) = fixture.cycle(&mut controller).await;
  assert_eq!(
    result(&report, HOME).write_status(),
    Some(&WriteStatus::Applied)
  );
  controller
}

fn deletes(fixture: &Fixture) -> usize {
  fixture
    .writes()
    .iter()
    .filter(|change| matches!(change, Change::Delete(_)))
    .count()
}

#[tokio::test]
async fn an_annotation_removed_with_no_delete_false_deletes_the_record() {
  let fixture = Fixture::new().await;
  let mut controller = created_by_annotation(&fixture, Some(false)).await;
  fixture.annotations(Vec::new());
  let (report, state) = fixture.cycle(&mut controller).await;
  let home = result(&report, HOME);
  assert_eq!(home.action(), RecordAction::Delete);
  assert_eq!(home.write_status(), Some(&WriteStatus::Applied));
  assert_eq!(home.change(), Some(&Change::Delete(RecordId::new(HOME))));
  assert!(
    fixture
      .provider
      .response
      .lock()
      .unwrap()
      .as_ref()
      .unwrap()
      .is_empty()
  );
  let key = RecordKey::new(HOME, 4);
  assert!(!state.managed().contains_key(&key));
  assert!(state.pending_deletions().is_empty());
  assert!(
    report
      .render(None, false)
      .contains(&format!("{HOME} IPv4: deleted\n"))
  );
}

#[tokio::test]
async fn an_annotation_removed_with_the_default_no_delete_only_ends_management() {
  for no_delete in [None, Some(true)] {
    let fixture = Fixture::new().await;
    let mut controller = created_by_annotation(&fixture, no_delete).await;
    fixture.annotations(Vec::new());
    let (report, state) = fixture.cycle(&mut controller).await;
    assert_eq!(result(&report, HOME).action(), RecordAction::LeftUnmanaged);
    assert_eq!(deletes(&fixture), 0);
    assert_eq!(
      fixture
        .provider
        .response
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .len(),
      1
    );
    assert!(state.managed().is_empty());
  }
}

#[tokio::test]
async fn a_record_still_required_by_another_declaration_is_not_deleted() {
  let fixture = Fixture::new().await;
  fixture.annotations(vec![annotation(HOME, Some(false))]);
  let options = fallback().applying(true);
  let mut controller = fixture
    .controller(options, vec![bare(HOME, Source::CLI)])
    .await
    .unwrap();
  fixture.cycle(&mut controller).await;
  fixture.annotations(Vec::new());
  let (report, state) = fixture.cycle(&mut controller).await;
  assert_ne!(result(&report, HOME).action(), RecordAction::Delete);
  assert_eq!(deletes(&fixture), 0);
  assert!(state.managed().contains_key(&RecordKey::new(HOME, 4)));
}

#[tokio::test]
async fn a_removal_seen_after_a_failed_router_read_deletes_nothing() {
  for failure in ["annotations", "addresses"] {
    let fixture = Fixture::new().await;
    let mut controller = created_by_annotation(&fixture, Some(false)).await;
    match failure {
      "annotations" => *fixture.router.annotations.lock().unwrap() = Reply::Read("router offline"),
      _ => *fixture.router.addresses.lock().unwrap() = Reply::Read("router offline"),
    }
    controller.sync().await.unwrap();
    assert_eq!(deletes(&fixture), 0, "{failure}");
    // The router recovers without the annotation: a fresh baseline.
    fixture.address(ADDRESS);
    fixture.annotations(Vec::new());
    let (report, state) = fixture.cycle(&mut controller).await;
    assert_eq!(deletes(&fixture), 0, "{failure}");
    assert!(
      report.warnings().contains(&format!(
        "The annotation for {HOME} disappeared while RouterOS could not be observed. Its DNS record will not be deleted to avoid service disruption."
      )),
      "{failure}: {:?}",
      report.warnings()
    );
    assert!(state.managed().is_empty());
    assert_eq!(
      fixture
        .provider
        .response
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .len(),
      1
    );
  }
}

#[tokio::test]
async fn a_failed_deletion_stays_pending_and_is_retried_unless_required_again() {
  for declared_again in [false, true] {
    let fixture = Fixture::new().await;
    let mut controller = created_by_annotation(&fixture, Some(false)).await;
    fixture.refuse(HOME, Refusal::Temporary);
    fixture.annotations(Vec::new());
    let (failed, state) = fixture.cycle(&mut controller).await;
    assert!(matches!(
      result(&failed, HOME).write_status(),
      Some(WriteStatus::Failed(_))
    ));
    let pending = &state.pending_deletions()[&RecordKey::new(HOME, 4)];
    assert_eq!(pending.failed_attempts(), 1);
    assert!(pending.last_error().unwrap().contains("controlled outage"));
    fixture.accept(HOME);
    if declared_again {
      fixture.annotations(vec![annotation(HOME, Some(false))]);
    }
    let (next, state) = fixture.cycle(&mut controller).await;
    assert!(state.pending_deletions().is_empty());
    if declared_again {
      assert_eq!(deletes(&fixture), 1, "only the failed attempt");
      assert_ne!(result(&next, HOME).action(), RecordAction::Delete);
    } else {
      assert_eq!(deletes(&fixture), 2);
      assert_eq!(
        result(&next, HOME).write_status(),
        Some(&WriteStatus::Applied)
      );
    }
  }
}

#[tokio::test]
async fn a_record_already_gone_counts_as_deleted() {
  let fixture = Fixture::new().await;
  let mut controller = created_by_annotation(&fixture, Some(false)).await;
  fixture.refuse(HOME, Refusal::Vanished);
  fixture.annotations(Vec::new());
  let (report, state) = fixture.cycle(&mut controller).await;
  assert_eq!(
    result(&report, HOME).write_status(),
    Some(&WriteStatus::Applied)
  );
  assert!(state.managed().is_empty());
  assert!(state.pending_deletions().is_empty());
}

/// Verify that once a `Change::Delete` completes (either confirmed by the
/// provider or returning `NotFound`), the deletion cycle still reports the
/// deletion cleanly while subsequent non-refresh cycles, refresh cycles,
/// restarts, and request-budget checks treat the deleted key as gone.
async fn verify_completed_deletion_clears_unmanaged(refusal: Option<Refusal>) {
  use std::num::NonZeroU32;
  use std::time::Duration;

  let mut fixture = Fixture::new().await;
  // Two requests per minute fits exactly one declared record (1 read + 1 worst-case
  // write). If a deleted key stayed in `state.unmanaged`, declaring a replacement
  // record would need 2 reads + 1 write = 3 requests and fail the budget check.
  fixture.provider = Arc::new(Provider {
    response: Mutex::new(Ok(Vec::new())),
    fields: &["ttl", "proxied", "comment"],
    budget: vec![RequestLimit {
      requests: NonZeroU32::new(2).unwrap(),
      per: Duration::from_secs(60),
    }],
    writes: Mutex::new(Vec::new()),
    refusals: Mutex::new(BTreeMap::new()),
    reads: Mutex::new(0),
    read_names: Mutex::new(Vec::new()),
    supports_write_check: Mutex::new(false),
  });
  let mut options = applying();
  options.provider_reads_every = Some(Duration::from_secs(60));

  fixture.annotations(vec![annotation(HOME, Some(false))]);
  let mut controller = fixture.controller(options, Vec::new()).await.unwrap();
  let created = controller.poll(false).await.unwrap();
  assert_eq!(
    result(&created, HOME).write_status(),
    Some(&WriteStatus::Applied)
  );

  if let Some(refusal) = refusal {
    fixture.refuse(HOME, refusal);
  }
  fixture.annotations(Vec::new());

  // The deletion cycle itself reports the completed deletion cleanly and removes
  // the deleted key from persisted state, including `unmanaged`.
  let deleted = controller.poll(false).await.unwrap();
  let home = result(&deleted, HOME);
  assert_eq!(home.action(), RecordAction::Delete);
  assert_eq!(home.write_status(), Some(&WriteStatus::Applied));
  assert_eq!(home.change(), Some(&Change::Delete(RecordId::new(HOME))));
  let rendered_delete = deleted.render(Some(&created), false);
  assert!(
    rendered_delete.contains(&format!("{HOME} IPv4: deleted\n")),
    "{rendered_delete}"
  );
  assert!(
    rendered_delete.contains(&format!("Applied change: delete {HOME}\n")),
    "{rendered_delete}"
  );
  let home_key = RecordKey::new(HOME, 4);
  let state = fixture.store.load().await.unwrap();
  assert!(!state.unmanaged().contains(&home_key));
  assert!(state.unmanaged().is_empty());
  assert!(!state.managed().contains_key(&home_key));
  assert!(state.pending_deletions().is_empty());
  assert!(!state.provider().contains_key(&home_key));

  let reads_after_delete = fixture.reads_for(HOME);

  // Next non-refresh cycle: silent diff, no `left unmanaged`, no provider read.
  let quiet = controller.poll(false).await.unwrap();
  assert!(quiet.records().is_empty(), "{:?}", quiet.records());
  assert!(quiet.render(Some(&deleted), false).is_empty());
  assert!(!quiet.render(None, false).contains("left unmanaged"));
  assert_eq!(fixture.reads_for(HOME), reads_after_delete);

  // Periodic refresh cycle: still no `left unmanaged`, and zero reads for HOME.
  let refreshed = controller.poll(true).await.unwrap();
  assert!(refreshed.records().is_empty(), "{:?}", refreshed.records());
  assert!(!refreshed.render(None, false).contains("left unmanaged"));
  assert_eq!(fixture.reads_for(HOME), reads_after_delete);

  // Restart a new controller on the same store: HOME stays gone and unread.
  drop(controller);
  let mut restarted = fixture.controller(options, Vec::new()).await.unwrap();
  let after_restart = restarted.poll(true).await.unwrap();
  assert!(
    after_restart.records().is_empty(),
    "{:?}",
    after_restart.records()
  );
  assert!(!after_restart.render(None, false).contains("left unmanaged"));
  assert_eq!(fixture.reads_for(HOME), reads_after_delete);
  let persisted = fixture.store.load().await.unwrap();
  assert!(!persisted.unmanaged().contains(&home_key));

  // Declaring a new record fits the tight 2-request budget both during a cycle
  // and at startup after another restart, proving `check_request_budget` no
  // longer counts the deleted key.
  fixture.annotations(vec![annotation(OTHER, Some(false))]);
  let replacement = restarted.poll(false).await.unwrap();
  assert_eq!(
    result(&replacement, OTHER).write_status(),
    Some(&WriteStatus::Applied)
  );
  assert!(
    replacement
      .records()
      .iter()
      .all(|record| record.key() != &home_key)
  );
  assert_eq!(fixture.reads_for(HOME), reads_after_delete);

  drop(restarted);
  fixture.annotations(Vec::new());
  let mut restarted_with_budget = fixture
    .controller(options, vec![bare(OTHER, Source::CLI)])
    .await
    .unwrap();
  let startup_refresh = restarted_with_budget.poll(true).await.unwrap();
  assert!(
    startup_refresh
      .records()
      .iter()
      .all(|record| record.key() != &home_key)
  );
  assert!(
    !startup_refresh
      .render(None, false)
      .contains("left unmanaged")
  );
  assert_eq!(fixture.reads_for(HOME), reads_after_delete);
}

#[tokio::test]
async fn a_completed_deletion_clears_unmanaged_on_later_cycles_and_restart() {
  verify_completed_deletion_clears_unmanaged(None).await;
}

#[tokio::test]
async fn a_not_found_deletion_clears_unmanaged_on_later_cycles_and_restart() {
  verify_completed_deletion_clears_unmanaged(Some(Refusal::Vanished)).await;
}

#[tokio::test]
async fn a_restart_cancels_pending_deletions() {
  // present: the record still exists; absent: someone deleted it; unread: the
  // first read after the restart fails.
  for case in ["present", "absent", "unread"] {
    let fixture = Fixture::new().await;
    let mut controller = created_by_annotation(&fixture, Some(false)).await;
    fixture.refuse(HOME, Refusal::Temporary);
    fixture.annotations(Vec::new());
    fixture.cycle(&mut controller).await;
    fixture.accept(HOME);
    drop(controller);
    match case {
      "absent" => fixture.records(Vec::new()),
      "unread" => *fixture.provider.response.lock().unwrap() = Err("controlled outage"),
      _ => {}
    }
    let deletes_before = deletes(&fixture);
    let mut restarted = fixture.controller(applying(), Vec::new()).await.unwrap();
    let report = restarted.sync().await.unwrap();
    let state = fixture.store.load().await.unwrap();
    assert_eq!(deletes(&fixture), deletes_before, "{case}: nothing deleted");
    assert!(state.pending_deletions().is_empty(), "{case}");
    let warning = format!(
      "Previous deletion of {HOME} did not complete before shutdown. The record still exists. Automatic deletion has been cancelled to avoid service disruption; no current declaration requests this record, so it will be left unmanaged."
    );
    assert_eq!(
      report.warnings().contains(&warning),
      case == "present",
      "{case}: {:?}",
      report.warnings()
    );
    if case == "unread" {
      // Once a read succeeds, the record is found and reported.
      fixture.records(vec![DNSRecord::new(
        HOME,
        ADDRESS,
        Some(1),
        Some(false),
        None,
      )]);
      let report = restarted.sync().await.unwrap();
      assert!(report.warnings().contains(&warning));
      assert_eq!(deletes(&fixture), deletes_before);
    }
  }
}

#[tokio::test]
async fn a_declaration_omitted_at_restart_never_deletes() {
  let fixture = Fixture::new().await;
  let cli = declaration(HOME, "wan", Source::CLI, None, None, None, Some(false));
  let mut controller = fixture.controller(applying(), vec![cli]).await.unwrap();
  fixture.cycle(&mut controller).await;
  drop(controller);
  let mut restarted = fixture.controller(applying(), Vec::new()).await.unwrap();
  let (report, _) = fixture.cycle(&mut restarted).await;
  assert_eq!(result(&report, HOME).action(), RecordAction::LeftUnmanaged);
  assert_eq!(deletes(&fixture), 0);
}

#[tokio::test]
async fn without_apply_changes_a_deletion_is_only_reported() {
  let fixture = Fixture::new().await;
  drop(created_by_annotation(&fixture, Some(false)).await);
  // Same state, but a controller that applies nothing (like preview).
  let mut preview = fixture
    .controller(CycleOptions::default(), Vec::new())
    .await
    .unwrap();
  fixture.cycle(&mut preview).await;
  fixture.annotations(Vec::new());
  let (report, state) = fixture.cycle(&mut preview).await;
  let home = result(&report, HOME);
  assert_eq!(home.action(), RecordAction::Delete);
  assert_eq!(home.write_status(), Some(&WriteStatus::Proposed));
  assert!(state.pending_deletions().is_empty());
  assert_eq!(deletes(&fixture), 0);
  assert!(
    report
      .render(None, false)
      .contains(&format!("{HOME} IPv4: delete (proposed, unapplied)\n"))
  );
}

#[tokio::test]
async fn a_removal_seen_while_the_addresses_cannot_be_read_deletes_nothing() {
  let fixture = Fixture::new().await;
  let mut controller = created_by_annotation(&fixture, Some(false)).await;
  // The annotation read works and shows the removal, but the address read fails.
  fixture.annotations(Vec::new());
  *fixture.router.addresses.lock().unwrap() = Reply::Read("router offline");
  let report = controller.sync().await.unwrap();
  assert_eq!(deletes(&fixture), 0);
  assert!(
    report
      .warnings()
      .iter()
      .any(|warning| warning.contains("disappeared while RouterOS could not be observed")),
    "{:?}",
    report.warnings()
  );
  fixture.address(ADDRESS);
  fixture.cycle(&mut controller).await;
  assert_eq!(deletes(&fixture), 0);
}

/// The stored history as `(name, action, outcome, has detail)`, oldest first.
async fn history(fixture: &Fixture) -> Vec<(String, String, String, bool)> {
  fixture
    .store
    .history()
    .await
    .unwrap()
    .iter()
    .map(|entry| {
      (
        entry.key().name().to_string(),
        format!("{:?}", entry.action()),
        format!("{:?}", entry.outcome()),
        entry.detail().is_some(),
      )
    })
    .collect()
}

#[tokio::test]
async fn every_attempted_write_adds_one_history_entry() {
  let fixture = Fixture::new().await;
  // OTHER exists already and is adopted; HOME is created by annotation.
  fixture.records(vec![DNSRecord::new(
    OTHER,
    OLD_ADDRESS,
    Some(1),
    Some(false),
    None,
  )]);
  fixture.annotations(vec![annotation(HOME, Some(false))]);
  let mut controller = fixture
    .controller(applying(), vec![bare(OTHER, Source::CLI)])
    .await
    .unwrap();
  fixture.cycle(&mut controller).await;
  let entry = |name: &str, action: &str, outcome: &str, detail: bool| {
    (
      name.to_string(),
      action.to_string(),
      outcome.to_string(),
      detail,
    )
  };
  assert_eq!(
    history(&fixture).await,
    [
      entry(HOME, "Create", "Applied", false),
      entry(OTHER, "Adopt", "Applied", false),
      entry(OTHER, "Update", "Applied", false),
    ]
  );
  let first = fixture.store.history().await.unwrap();
  assert!(first[0].change().starts_with("create: address 192.0.2.10"));
  // An unchanged cycle adds nothing.
  fixture.cycle(&mut controller).await;
  assert_eq!(history(&fixture).await.len(), 3);
  // A failed write adds a failed entry with the error; a deletion is recorded.
  fixture.refuse(OTHER, Refusal::Temporary);
  fixture.address(OLD_ADDRESS);
  fixture.annotations(Vec::new());
  fixture.cycle(&mut controller).await;
  let all = history(&fixture).await;
  assert_eq!(
    all[3..],
    [
      entry(HOME, "Delete", "Applied", false),
      entry(OTHER, "Update", "Failed", true),
    ]
  );
}

#[tokio::test]
async fn a_cycle_that_applies_nothing_records_no_history() {
  let fixture = Fixture::new().await;
  fixture.records(vec![DNSRecord::new(OTHER, OLD_ADDRESS, None, None, None)]);
  let mut controller = fixture
    .controller(
      CycleOptions::default(),
      vec![bare(HOME, Source::CLI), bare(OTHER, Source::CLI)],
    )
    .await
    .unwrap();
  fixture.cycle(&mut controller).await;
  assert!(history(&fixture).await.is_empty());
}

#[tokio::test]
async fn a_config_rejected_declaration_cannot_lower_no_delete_and_authorize_deletion() {
  let fixture = Fixture::new().await;
  *fixture.router.addresses.lock().unwrap() =
    Reply::Value(snapshot(&[("wan1", ADDRESS), ("wan2", OLD_ADDRESS)], &[]));
  let wan2_protected = declaration(
    HOME,
    "wan2",
    Source::Annotation,
    None,
    None,
    None,
    Some(true),
  );
  fixture.annotations(vec![wan2_protected.clone()]);
  let mut controller = fixture.controller(applying(), Vec::new()).await.unwrap();

  // Cycle 1: accept HOME on wan2 with NoDelete=true.
  let (first, state) = fixture.cycle(&mut controller).await;
  assert_eq!(
    result(&first, HOME).write_status(),
    Some(&WriteStatus::Applied)
  );
  assert!(desired(&state, HOME).no_delete());

  // Cycle 2: add a competing annotation on wan1 with NoDelete=false. Even
  // though wan1 sorts ahead of wan2, the configuration error must not lower
  // `no_delete` to `false`.
  let wan1_unprotected = declaration(
    HOME,
    "wan1",
    Source::Annotation,
    None,
    None,
    None,
    Some(false),
  );
  fixture.annotations(vec![wan2_protected, wan1_unprotected]);
  let (conflict, state) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&conflict, HOME).action(), RecordAction::Blocked);
  assert!(!conflict.errors().is_empty());
  assert!(desired(&state, HOME).no_delete());

  // Cycle 3: remove both annotations; the record must stay unmanaged and never
  // be deleted because NoDelete=false was never accepted.
  fixture.annotations(Vec::new());
  let (removed, state) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&removed, HOME).action(), RecordAction::LeftUnmanaged);
  assert_eq!(deletes(&fixture), 0);
  assert!(state.managed().is_empty());
  assert_eq!(
    fixture
      .provider
      .response
      .lock()
      .unwrap()
      .as_ref()
      .unwrap()
      .len(),
    1
  );
}

#[tokio::test]
async fn an_address_blocked_no_delete_false_record_still_deletes_when_removed() {
  let fixture = Fixture::new().await;
  let mut controller = created_by_annotation(&fixture, Some(false)).await;

  // Temporarily lose the interface's IPv4 address: the record is blocked by
  // runtime availability, not a configuration error, so its NoDelete=false
  // policy remains intact.
  *fixture.router.addresses.lock().unwrap() =
    Reply::Value(snapshot(&[], &[("wan", "Interface wan is disabled")]));
  let (blocked, state) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&blocked, HOME).action(), RecordAction::Blocked);
  assert!(blocked.errors().is_empty());
  assert!(!desired(&state, HOME).no_delete());

  // Removing the annotation still authorizes deletion.
  fixture.annotations(Vec::new());
  let (deleted, state) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&deleted, HOME).action(), RecordAction::Delete);
  assert_eq!(
    result(&deleted, HOME).write_status(),
    Some(&WriteStatus::Applied)
  );
  assert_eq!(deletes(&fixture), 1);
  assert!(state.managed().is_empty());
  assert!(state.pending_deletions().is_empty());
}

#[tokio::test]
async fn save_failure_keeps_restart_cancelled_and_write_errors_uncommitted() {
  // Part 1: a save failure during an applying cycle after provider writes and
  // restart-cancelled evaluation leaves `restart_cancelled` intact for the next
  // cycle once storage recovers.
  let fixture = Fixture::new().await;
  let mut initial_controller = created_by_annotation(&fixture, Some(false)).await;
  fixture.refuse(HOME, Refusal::Temporary);
  fixture.annotations(Vec::new());
  fixture.cycle(&mut initial_controller).await;
  fixture.accept(HOME);
  drop(initial_controller);

  let saved_before_restart = fixture.store.load().await.unwrap();
  assert!(
    saved_before_restart
      .pending_deletions()
      .contains_key(&RecordKey::new(HOME, 4))
  );

  let store = Arc::new(SaveFailureStore::new(fixture.store.clone()));
  let mut controller = DDNSController::new(
    store.clone(),
    fixture.router.clone(),
    fixture.provider.clone(),
    applying(),
    vec![bare(OTHER, Source::CLI)],
  )
  .await
  .unwrap();

  store.reject_saves(true);
  assert!(matches!(
    controller.sync().await.unwrap_err(),
    DDNSControllerError::Storage(_)
  ));
  // The provider write for OTHER ran before save failed, but storage is untouched.
  assert_eq!(fixture.store.load().await.unwrap(), saved_before_restart);
  assert!(
    fixture
      .writes()
      .iter()
      .any(|change| matches!(change, Change::Create(new) if new.key.name() == OTHER))
  );

  // Storage recovers: the restart-cancelled warning for HOME must still fire.
  store.reject_saves(false);
  let (recovered, state) = fixture.cycle(&mut controller).await;
  assert!(
    recovered
      .warnings()
      .iter()
      .any(|warning| warning.contains(&format!("Previous deletion of {HOME}"))),
    "{:?}",
    recovered.warnings()
  );
  assert!(state.pending_deletions().is_empty());
  assert_eq!(result(&recovered, OTHER).adopted(), Some(OTHER));

  // Part 2: an uncommitted write_error from a cycle whose save fails must not
  // leak into a later non-refresh cycle.
  let fixture = Fixture::new().await;
  let store = Arc::new(SaveFailureStore::new(fixture.store.clone()));
  let mut controller = DDNSController::new(
    store.clone(),
    fixture.router.clone(),
    fixture.provider.clone(),
    applying(),
    vec![bare(HOME, Source::CLI)],
  )
  .await
  .unwrap();
  fixture.cycle(&mut controller).await;

  fixture.address(OLD_ADDRESS);
  fixture.refuse(HOME, Refusal::InvalidSetting);
  store.reject_saves(true);
  assert!(matches!(
    controller.poll(false).await.unwrap_err(),
    DDNSControllerError::Storage(_)
  ));

  // Restore the original address and storage without refreshing the provider:
  // the uncommitted write error from the failed save must not appear.
  fixture.address(ADDRESS);
  fixture.accept(HOME);
  store.reject_saves(false);
  let quiet = controller.poll(false).await.unwrap();
  assert!(quiet.errors().is_empty(), "{:?}", quiet.errors());
}

#[tokio::test]
async fn append_history_failure_warns_and_retains_saved_state() {
  let fixture = Fixture::new().await;
  let store = Arc::new(SaveFailureStore::new(fixture.store.clone()));
  store.reject_history(true);
  let mut controller = DDNSController::new(
    store.clone(),
    fixture.router.clone(),
    fixture.provider.clone(),
    applying(),
    vec![bare(HOME, Source::CLI)],
  )
  .await
  .unwrap();

  let report = controller.sync().await.unwrap();
  assert_eq!(
    result(&report, HOME).write_status(),
    Some(&WriteStatus::Applied)
  );
  assert!(
    report
      .warnings()
      .iter()
      .any(|warning| warning.contains("not recorded in the history")),
    "{:?}",
    report.warnings()
  );
  let state = fixture.store.load().await.unwrap();
  assert!(state.managed().contains_key(&RecordKey::new(HOME, 4)));
  assert!(fixture.store.history().await.unwrap().is_empty());
}

#[tokio::test]
async fn strict_preflight_failure_leaves_persisted_state_and_pending_deletions_untouched() {
  let fixture = Fixture::new().await;
  // Seed a real SurrealStore with a managed record (OTHER) and a pending
  // deletion (HOME) from a previous run.
  fixture.annotations(vec![annotation(HOME, Some(false))]);
  let mut previous = fixture
    .controller(applying(), vec![bare(OTHER, Source::CLI)])
    .await
    .unwrap();
  fixture.cycle(&mut previous).await;
  fixture.refuse(HOME, Refusal::Temporary);
  fixture.annotations(Vec::new());
  fixture.cycle(&mut previous).await;
  fixture.accept(HOME);
  drop(previous);

  let before = fixture.store.load().await.unwrap();
  assert!(
    before
      .pending_deletions()
      .contains_key(&RecordKey::new(HOME, 4))
  );
  assert!(before.managed().contains_key(&RecordKey::new(OTHER, 4)));

  // Start a strict controller with a configuration UserError so Cycle 1 fails
  // pre-flight. The database must remain byte-for-byte identical.
  let invalid = Declaration::new(
    RecordKey::new("bad.example.com", 4),
    "wan",
    Source::Annotation,
  )
  .with_settings(
    None,
    None,
    BTreeMap::from([(
      "colour".to_string(),
      SettingChange::Set(SettingValue::Text("red".into())),
    )]),
  );
  fixture.annotations(vec![invalid]);
  let mut strict_options = applying();
  strict_options.strict = true;
  let mut refused = fixture
    .controller(strict_options, vec![bare(OTHER, Source::CLI)])
    .await
    .unwrap();
  let report = refused.sync().await.unwrap();
  assert!(!report.errors().is_empty());
  assert!(!report.is_applying());
  assert_eq!(fixture.store.load().await.unwrap(), before);
  drop(refused);

  // A subsequent valid start still sees the preserved pending deletion and
  // reports that restart cancelled it.
  fixture.annotations(Vec::new());
  let mut valid = fixture
    .controller(strict_options, vec![bare(OTHER, Source::CLI)])
    .await
    .unwrap();
  let (report, after) = fixture.cycle(&mut valid).await;
  assert!(report.errors().is_empty());
  assert!(
    report
      .warnings()
      .iter()
      .any(|warning| warning.contains(&format!("Previous deletion of {HOME}"))),
    "{:?}",
    report.warnings()
  );
  assert!(after.pending_deletions().is_empty());
}

#[tokio::test]
async fn repeated_identical_external_changes_are_rendered_on_consecutive_cycles() {
  let fixture = Fixture::new().await;
  let mut controller = fixture
    .controller(applying(), vec![bare(HOME, Source::CLI)])
    .await
    .unwrap();
  let (first, _) = fixture.cycle(&mut controller).await;

  // Another writer alters HOME before Cycle 2 and again before Cycle 3,
  // producing two identical reports with the same external-change warning.
  fixture.records(vec![DNSRecord::new(
    HOME,
    OLD_ADDRESS,
    Some(1),
    Some(false),
    None,
  )]);
  let (second, _) = fixture.cycle(&mut controller).await;
  fixture.records(vec![DNSRecord::new(
    HOME,
    OLD_ADDRESS,
    Some(1),
    Some(false),
    None,
  )]);
  let (third, _) = fixture.cycle(&mut controller).await;
  assert_eq!(third, second);

  let notice = format!("{HOME} was changed outside this application");
  for (rendered, label) in [
    (second.render(Some(&first), false), "cycle 2"),
    (third.render(Some(&second), false), "cycle 3"),
  ] {
    assert!(!rendered.is_empty(), "{label} must not be suppressed");
    assert_eq!(
      rendered.matches(&notice).count(),
      1,
      "{label} must show the external change once:\n{rendered}"
    );
    assert!(
      !rendered.contains("Warning: WARNING:"),
      "{label} must not duplicate the warning prefix:\n{rendered}"
    );
  }
}

#[tokio::test]
async fn a_user_fixable_delete_failure_is_reported_as_a_user_error() {
  let fixture = Fixture::new().await;
  let mut controller = created_by_annotation(&fixture, Some(false)).await;
  fixture.refuse(HOME, Refusal::Denied);
  fixture.annotations(Vec::new());

  let failed = controller.poll(false).await.unwrap();
  assert_eq!(result(&failed, HOME).action(), RecordAction::Delete);
  assert!(matches!(
    result(&failed, HOME).write_status(),
    Some(WriteStatus::Failed(_))
  ));
  assert_eq!(
    user_errors(&failed),
    format!(
      "Cannot delete {HOME} at provider controlled-provider: access denied: the token cannot write"
    )
  );
  assert_eq!(failed.errors()[0].key(), Some(&RecordKey::new(HOME, 4)));

  // While waiting for the next provider refresh, the user error stays visible
  // without sending another delete attempt.
  let waiting = controller.poll(false).await.unwrap();
  assert_eq!(deletes(&fixture), 1);
  assert_eq!(
    user_errors(&waiting),
    format!(
      "Cannot delete {HOME} at provider controlled-provider: access denied: the token cannot write"
    )
  );
}

#[tokio::test]
async fn a_failed_deletion_waits_for_provider_refresh_before_retrying() {
  let fixture = Fixture::new().await;
  let store = Arc::new(SaveFailureStore::new(fixture.store.clone()));
  fixture.annotations(vec![annotation(HOME, Some(false))]);
  let mut controller = DDNSController::new(
    store.clone(),
    fixture.router.clone(),
    fixture.provider.clone(),
    applying(),
    Vec::new(),
  )
  .await
  .unwrap();
  fixture.cycle(&mut controller).await;

  // Initial deletion attempt runs immediately when the annotation disappears.
  fixture.refuse(HOME, Refusal::Temporary);
  fixture.annotations(Vec::new());
  let failed = controller.poll(false).await.unwrap();
  assert!(matches!(
    result(&failed, HOME).write_status(),
    Some(WriteStatus::Failed(_))
  ));
  assert_eq!(deletes(&fixture), 1);
  let saved_after_failure = fixture.store.load().await.unwrap();
  let saves_after_failure = store.save_count();
  assert_eq!(
    saved_after_failure.pending_deletions()[&RecordKey::new(HOME, 4)].failed_attempts(),
    1
  );

  // Subsequent non-refresh cycle must not retry the delete or rewrite the DB.
  let waiting = controller.poll(false).await.unwrap();
  assert_eq!(deletes(&fixture), 1);
  assert_eq!(store.save_count(), saves_after_failure);
  assert_eq!(fixture.store.load().await.unwrap(), saved_after_failure);
  assert_eq!(result(&waiting, HOME).action(), RecordAction::Delete);
  assert_eq!(result(&waiting, HOME).change(), None);
  assert_eq!(result(&waiting, HOME).write_status(), None);

  // Next periodic provider refresh retries and completes the deletion.
  fixture.accept(HOME);
  let retried = controller.poll(true).await.unwrap();
  assert_eq!(deletes(&fixture), 2);
  assert_eq!(
    result(&retried, HOME).write_status(),
    Some(&WriteStatus::Applied)
  );
  let final_state = fixture.store.load().await.unwrap();
  assert!(final_state.pending_deletions().is_empty());
  assert!(final_state.managed().is_empty());
}

#[tokio::test]
async fn a_waiting_failed_deletion_is_cancelled_immediately_by_redeclaration_or_router_failure() {
  // Case 1: re-declaring the record cancels immediately on a non-refresh poll.
  let fixture = Fixture::new().await;
  let mut controller = created_by_annotation(&fixture, Some(false)).await;
  fixture.refuse(HOME, Refusal::Temporary);
  fixture.annotations(Vec::new());
  controller.poll(false).await.unwrap();
  assert_eq!(deletes(&fixture), 1);

  fixture.accept(HOME);
  fixture.annotations(vec![annotation(HOME, Some(false))]);
  let redeclared = controller.poll(false).await.unwrap();
  assert_eq!(deletes(&fixture), 1);
  assert_ne!(result(&redeclared, HOME).action(), RecordAction::Delete);
  assert!(
    fixture
      .store
      .load()
      .await
      .unwrap()
      .pending_deletions()
      .is_empty()
  );

  // Case 2: a RouterOS read failure cancels immediately on a non-refresh poll
  // and clears any retained delete user-error.
  let fixture = Fixture::new().await;
  let mut controller = created_by_annotation(&fixture, Some(false)).await;
  fixture.refuse(HOME, Refusal::Denied);
  fixture.annotations(Vec::new());
  let failed = controller.poll(false).await.unwrap();
  assert!(!failed.errors().is_empty());
  assert_eq!(deletes(&fixture), 1);

  *fixture.router.addresses.lock().unwrap() = Reply::Read("router offline");
  let cancelled = controller.poll(false).await.unwrap();
  assert_eq!(deletes(&fixture), 1);
  assert!(cancelled.errors().is_empty(), "{:?}", cancelled.errors());
  assert!(
    cancelled
      .warnings()
      .iter()
      .any(|warning| warning.contains("pending deletion") && warning.contains("cancelled")),
    "{:?}",
    cancelled.warnings()
  );
  assert!(
    fixture
      .store
      .load()
      .await
      .unwrap()
      .pending_deletions()
      .is_empty()
  );
}
