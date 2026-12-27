//! Shared in-memory test fixture, builders, and assertion helpers for
//! reconciliation tests.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use routeros_ddns::db::{self, AnyStore, MemoryStore, Store};
use routeros_ddns::ddns::state::{
  CurrentState, Declaration, DesiredRecord, HistoryEntry, ProviderMetadata, ProviderRecord,
  RecordKey, RouterSnapshot, Source,
};
use routeros_ddns::ddns::{
  CycleOptions, CycleReport, DDNSController, DDNSControllerError, OverlapPolicy, RecordAction,
  RecordReport, RouterReadError, RouterReader, Subdomain, SubdomainConfig, WriteStatus,
};
use routeros_ddns::provider::{
  self, Change, NewRecord, Provider as ProviderTrait, ProviderError, ReadResult, RecordChange,
  RecordId, RequestLimit, SettingChange, SettingKind, SettingSpec, SettingValue, WriteCheck,
};

pub const HOME: &str = "home.example.com";
pub const OTHER: &str = "other.example.com";
pub const ADDRESS: &str = "192.0.2.10";
pub const OLD_ADDRESS: &str = "192.0.2.20";
pub const NO_DECLS: [Declaration; 0] = [];

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
  mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn ip(text: &str) -> IpAddr {
  text.parse().unwrap()
}

pub fn key(name: &str) -> RecordKey {
  RecordKey::new(name, 4)
}

pub fn snapshot(addresses: &[(&str, &str)], unavailable: &[(&str, &str)]) -> RouterSnapshot {
  RouterSnapshot::new(
    addresses
      .iter()
      .map(|(n, a)| ((*n).into(), ip(a)))
      .collect(),
    unavailable
      .iter()
      .map(|(n, r)| ((*n).into(), (*r).into()))
      .collect(),
  )
}

pub fn fallback() -> CycleOptions {
  CycleOptions::default().with_overlap_policy(OverlapPolicy::MergeByPriority)
}

/// Options of a normal `rosddns` run that applies changes.
pub fn applying() -> CycleOptions {
  CycleOptions::default().applying(true)
}

/// Compact builder for a test [`Declaration`], defaulting to interface `"wan"`.
#[derive(Clone)]
pub struct Decl {
  name: String,
  interface: String,
  source: Source,
  ttl: Option<u32>,
  no_delete: Option<bool>,
  settings: BTreeMap<String, SettingChange>,
}

impl Decl {
  pub fn new(name: &str, source: Source) -> Self {
    Self {
      name: name.into(),
      interface: "wan".into(),
      source,
      ttl: None,
      no_delete: None,
      settings: BTreeMap::new(),
    }
  }

  pub fn cli(name: &str) -> Self {
    Self::new(name, Source::CLI)
  }

  pub fn env(name: &str) -> Self {
    Self::new(name, Source::Env)
  }

  pub fn annotation(name: &str) -> Self {
    Self::new(name, Source::Annotation)
  }

  pub fn iface(mut self, interface: &str) -> Self {
    self.interface = interface.into();
    self
  }

  pub fn ttl(mut self, ttl: u32) -> Self {
    self.ttl = Some(ttl);
    self
  }

  pub fn proxied(mut self, value: bool) -> Self {
    self.settings.insert(
      "proxied".into(),
      SettingChange::Set(SettingValue::Bool(value)),
    );
    self
  }

  /// Sets a comment, or clears it when `value` is empty.
  pub fn comment(mut self, value: &str) -> Self {
    let change = if value.is_empty() {
      SettingChange::Remove
    } else {
      SettingChange::Set(SettingValue::Text(value.into()))
    };
    self.settings.insert("comment".into(), change);
    self
  }

  pub fn setting(mut self, key: &str, value: &str) -> Self {
    self.settings.insert(
      key.into(),
      SettingChange::Set(SettingValue::Text(value.into())),
    );
    self
  }

  pub fn no_delete(mut self, value: bool) -> Self {
    self.no_delete = Some(value);
    self
  }

  pub fn build(self) -> Declaration {
    Declaration::new(key(&self.name), self.interface, self.source).with_settings(
      self.ttl,
      self.no_delete,
      self.settings,
    )
  }
}

impl From<Decl> for Declaration {
  fn from(decl: Decl) -> Self {
    decl.build()
  }
}

/// Read the Cloudflare-style settings used by reconciliation tests.
pub trait Settings {
  fn proxied(&self) -> Option<bool>;
  fn comment(&self) -> Option<&str>;
}

impl Settings for DesiredRecord {
  fn proxied(&self) -> Option<bool> {
    match self.settings().get("proxied") {
      Some(SettingChange::Set(SettingValue::Bool(v))) => Some(*v),
      _ => None,
    }
  }

  fn comment(&self) -> Option<&str> {
    match self.settings().get("comment") {
      Some(SettingChange::Set(SettingValue::Text(v))) => Some(v),
      Some(SettingChange::Remove) => Some(""),
      _ => None,
    }
  }
}

impl Settings for ProviderRecord {
  fn proxied(&self) -> Option<bool> {
    match self.settings().get("proxied") {
      Some(SettingValue::Bool(v)) => Some(*v),
      _ => None,
    }
  }

  fn comment(&self) -> Option<&str> {
    match self.settings().get("comment") {
      Some(SettingValue::Text(v)) => Some(v),
      _ => None,
    }
  }
}

/// Compact builder for a DNS record stored in the controlled provider.
#[derive(Clone)]
pub struct DnsRecord {
  name: String,
  address: String,
  ttl: Option<u32>,
  proxied: Option<bool>,
  comment: Option<String>,
}

impl DnsRecord {
  pub fn new(name: &str, address: &str) -> Self {
    Self {
      name: name.into(),
      address: address.into(),
      ttl: None,
      proxied: None,
      comment: None,
    }
  }

  pub fn ttl(mut self, ttl: u32) -> Self {
    self.ttl = Some(ttl);
    self
  }

  pub fn proxied(mut self, value: bool) -> Self {
    self.proxied = Some(value);
    self
  }

  pub fn comment(mut self, value: &str) -> Self {
    self.comment = Some(value.into());
    self
  }

  fn to_provider_record(&self) -> provider::ProviderRecord {
    let mut settings = BTreeMap::new();
    if let Some(p) = self.proxied {
      settings.insert("proxied".into(), SettingValue::Bool(p));
    }
    if let Some(c) = &self.comment {
      settings.insert("comment".into(), SettingValue::Text(c.clone()));
    }
    provider::ProviderRecord {
      id: RecordId::new(self.name.clone()),
      key: key(&self.name),
      address: ip(&self.address),
      ttl: self.ttl,
      settings,
    }
  }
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
      Self::Value(v) => Ok(v.clone()),
      Self::Read(m) => Err(RouterReadError::Read((*m).into())),
      Self::Invalid(m) => Err(RouterReadError::Invalid((*m).into())),
    }
  }
}

pub struct Router {
  annotations: Mutex<Reply<Vec<Subdomain>>>,
  addresses: Mutex<Reply<RouterSnapshot>>,
}

impl RouterReader for Router {
  async fn annotations(&self) -> Result<Vec<Subdomain>, RouterReadError> {
    lock(&self.annotations).read()
  }

  async fn addresses(&self) -> Result<RouterSnapshot, RouterReadError> {
    lock(&self.addresses).read()
  }
}

/// Convert a declaration back into RouterOS annotation text so the controller
/// re-types it through the provider.
fn as_written(decl: &Declaration) -> Subdomain {
  let config = decl.settings().iter().fold(
    SubdomainConfig::new(decl.ttl(), decl.no_delete()),
    |config, (k, change)| {
      let text = match change {
        SettingChange::Set(SettingValue::Bool(v)) => v.to_string(),
        SettingChange::Set(SettingValue::Int(v)) => v.to_string(),
        SettingChange::Set(SettingValue::Text(v)) => v.clone(),
        SettingChange::Remove => String::new(),
        other => panic!("unexpected setting kind {other:?}"),
      };
      config.with_setting(k.clone(), Some(text.as_str()))
    },
  );
  Subdomain::with_config(
    decl.key().name().into(),
    decl.interface().into(),
    config,
    decl.source(),
  )
}

/// How the controlled provider refuses a write to one name.
#[derive(Clone, Copy)]
pub enum Refusal {
  InvalidSetting,
  Temporary,
  /// Record disappears after read and the write returns `NotFound`.
  Vanished,
  Denied,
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

/// Controlled in-memory DNS provider. Record IDs equal record names.
pub struct Provider {
  response: Mutex<Result<Vec<DnsRecord>, &'static str>>,
  fields: &'static [&'static str],
  budget: Vec<RequestLimit>,
  writes: Mutex<Vec<Change>>,
  refusals: Mutex<BTreeMap<&'static str, Refusal>>,
  reads: Mutex<usize>,
  read_names: Mutex<Vec<Vec<RecordKey>>>,
  supports_write_check: bool,
}

impl Provider {
  pub fn new() -> Self {
    Self {
      response: Mutex::new(Ok(Vec::new())),
      fields: &["ttl", "proxied", "comment"],
      budget: Vec::new(),
      writes: Mutex::new(Vec::new()),
      refusals: Mutex::new(BTreeMap::new()),
      reads: Mutex::new(0),
      read_names: Mutex::new(Vec::new()),
      supports_write_check: false,
    }
  }

  pub fn with_fields(mut self, fields: &'static [&'static str]) -> Self {
    self.fields = fields;
    self
  }

  pub fn with_budget(mut self, requests: u32, per_secs: u64) -> Self {
    self.budget = vec![RequestLimit {
      requests: NonZeroU32::new(requests).expect("non-zero budget"),
      per: Duration::from_secs(per_secs),
    }];
    self
  }

  pub fn with_write_check(mut self, supported: bool) -> Self {
    self.supports_write_check = supported;
    self
  }

  fn refusal(&self, name: &str) -> Option<ProviderError> {
    let refusal = *lock(&self.refusals).get(name)?;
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
        if let Ok(records) = lock(&self.response).as_mut() {
          records.retain(|r| r.name != name);
        }
        ProviderError::NotFound {
          id: RecordId::new(name),
        }
      }
    })
  }
}

impl ProviderTrait for Provider {
  fn name(&self) -> &str {
    "controlled-provider"
  }

  async fn read(&self, names: &[RecordKey]) -> Result<ReadResult, ProviderError> {
    *lock(&self.reads) += 1;
    lock(&self.read_names).push(names.to_vec());
    match lock(&self.response).clone() {
      Ok(records) => Ok(ReadResult {
        records: records.iter().map(DnsRecord::to_provider_record).collect(),
        failures: BTreeMap::new(),
      }),
      Err(msg) => Err(ProviderError::Other(msg.into())),
    }
  }

  async fn create(&self, record: &NewRecord) -> Result<provider::ProviderRecord, ProviderError> {
    lock(&self.writes).push(Change::Create(record.clone()));
    if let Some(err) = self.refusal(record.key.name()) {
      return Err(err);
    }
    let created = DnsRecord {
      name: record.key.name().into(),
      address: record.address.to_string(),
      ttl: record.ttl,
      proxied: match record.settings.get("proxied") {
        Some(SettingValue::Bool(v)) => Some(*v),
        _ => None,
      },
      comment: match record.settings.get("comment") {
        Some(SettingValue::Text(v)) => Some(v.clone()),
        _ => None,
      },
    };
    lock(&self.response).as_mut().unwrap().push(created.clone());
    Ok(created.to_provider_record())
  }

  async fn update(
    &self,
    id: &RecordId,
    change: &RecordChange,
  ) -> Result<provider::ProviderRecord, ProviderError> {
    lock(&self.writes).push(Change::Update(id.clone(), change.clone()));
    if let Some(err) = self.refusal(id.as_str()) {
      return Err(err);
    }
    let mut response = lock(&self.response);
    let Some(record) = response
      .as_mut()
      .unwrap()
      .iter_mut()
      .find(|r| r.name == id.as_str())
    else {
      return Err(ProviderError::NotFound { id: id.clone() });
    };
    if let Some(addr) = change.address {
      record.address = addr.to_string();
    }
    if let Some(ttl) = change.ttl {
      record.ttl = Some(ttl);
    }
    for (k, setting) in &change.settings {
      match (k.as_str(), setting) {
        ("proxied", SettingChange::Set(SettingValue::Bool(v))) => record.proxied = Some(*v),
        ("comment", SettingChange::Set(SettingValue::Text(v))) => record.comment = Some(v.clone()),
        ("comment", SettingChange::Remove) => record.comment = None,
        other => panic!("unexpected setting change {other:?}"),
      }
    }
    Ok(record.to_provider_record())
  }

  async fn delete(&self, id: &RecordId) -> Result<(), ProviderError> {
    lock(&self.writes).push(Change::Delete(id.clone()));
    if let Some(err) = self.refusal(id.as_str()) {
      return Err(err);
    }
    let mut response = lock(&self.response);
    let records = response.as_mut().unwrap();
    let before = records.len();
    records.retain(|r| r.name != id.as_str());
    if records.len() == before {
      return Err(ProviderError::NotFound { id: id.clone() });
    }
    Ok(())
  }

  async fn check_writes(&self, names: &[RecordKey]) -> Result<WriteCheck, ProviderError> {
    if !self.supports_write_check {
      return Ok(WriteCheck::Unsupported);
    }
    let refusals = lock(&self.refusals);
    Ok(WriteCheck::Checked(
      names
        .iter()
        .filter(|k| matches!(refusals.get(k.name()), Some(Refusal::Denied)))
        .map(|k| {
          (
            k.clone(),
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

/// Wrapper around [`AnyStore`] that injects save/history failures and
/// counts save attempts.
pub struct SaveFailureStore {
  inner: Arc<AnyStore>,
  reject: Mutex<bool>,
  reject_history: Mutex<bool>,
  saves: Mutex<usize>,
}

impl SaveFailureStore {
  pub fn new(inner: Arc<AnyStore>) -> Self {
    Self {
      inner,
      reject: Mutex::new(false),
      reject_history: Mutex::new(false),
      saves: Mutex::new(0),
    }
  }

  pub fn reject_saves(&self, reject: bool) {
    *lock(&self.reject) = reject;
  }

  pub fn reject_history(&self, reject: bool) {
    *lock(&self.reject_history) = reject;
  }

  pub fn save_count(&self) -> usize {
    *lock(&self.saves)
  }
}

impl Store for SaveFailureStore {
  async fn load(&self) -> db::Result<CurrentState> {
    self.inner.load().await
  }

  async fn save(&self, state: &CurrentState) -> db::Result<()> {
    *lock(&self.saves) += 1;
    if *lock(&self.reject) {
      return Err(db::Error::IncompatibleSchema(
        "test store rejects saves".into(),
      ));
    }
    self.inner.save(state).await
  }

  async fn provider(&self) -> db::Result<Option<ProviderMetadata>> {
    self.inner.provider().await
  }

  async fn check_provider(&self, provider: &ProviderMetadata) -> db::Result<()> {
    self.inner.check_provider(provider).await
  }

  async fn append_history(&self, entries: &[HistoryEntry]) -> db::Result<()> {
    if *lock(&self.reject_history) {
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
    if *lock(&self.reject) {
      return Err(db::Error::IncompatibleSchema(
        "test store rejects writes".into(),
      ));
    }
    self.inner.check_writes().await
  }
}

pub struct Fixture {
  store: Arc<AnyStore>,
  router: Arc<Router>,
  provider: Arc<Provider>,
}

impl Fixture {
  pub async fn new() -> Self {
    Self::with_provider(Provider::new()).await
  }

  pub async fn with_provider(provider: Provider) -> Self {
    Self::build(AnyStore::Memory(MemoryStore::new()), provider)
  }

  pub fn with_store(store: AnyStore) -> Self {
    Self::build(store, Provider::new())
  }

  fn build(store: AnyStore, provider: Provider) -> Self {
    Self {
      store: Arc::new(store),
      router: Arc::new(Router {
        annotations: Mutex::new(Reply::Value(Vec::new())),
        addresses: Mutex::new(Reply::Value(snapshot(&[("wan", ADDRESS)], &[]))),
      }),
      provider: Arc::new(provider),
    }
  }

  pub fn save_failure_store(&self) -> Arc<SaveFailureStore> {
    Arc::new(SaveFailureStore::new(self.store.clone()))
  }

  pub async fn load_state(&self) -> CurrentState {
    self.store.load().await.unwrap()
  }

  pub async fn save_state(&self, state: &CurrentState) {
    self.store.save(state).await.unwrap();
  }

  pub fn set_address(&self, address: &str) {
    self.set_router(&[("wan", address)], &[]);
  }

  pub fn set_router(&self, addresses: &[(&str, &str)], unavailable: &[(&str, &str)]) {
    *lock(&self.router.addresses) = Reply::Value(snapshot(addresses, unavailable));
  }

  pub fn fail_addresses(&self, msg: &'static str) {
    *lock(&self.router.addresses) = Reply::Read(msg);
  }

  pub fn invalid_addresses(&self, msg: &'static str) {
    *lock(&self.router.addresses) = Reply::Invalid(msg);
  }

  pub fn set_annotations(&self, decls: impl IntoIterator<Item = impl Into<Declaration>>) {
    let written = decls.into_iter().map(|d| as_written(&d.into())).collect();
    *lock(&self.router.annotations) = Reply::Value(written);
  }

  pub fn clear_annotations(&self) {
    *lock(&self.router.annotations) = Reply::Value(Vec::new());
  }

  pub fn fail_annotations(&self, msg: &'static str) {
    *lock(&self.router.annotations) = Reply::Read(msg);
  }

  pub fn invalid_annotations(&self, msg: &'static str) {
    *lock(&self.router.annotations) = Reply::Invalid(msg);
  }

  pub fn set_records(&self, records: impl IntoIterator<Item = DnsRecord>) {
    *lock(&self.provider.response) = Ok(records.into_iter().collect());
  }

  pub fn clear_records(&self) {
    *lock(&self.provider.response) = Ok(Vec::new());
  }

  pub fn fail_provider(&self, msg: &'static str) {
    *lock(&self.provider.response) = Err(msg);
  }

  pub fn records(&self) -> Vec<DnsRecord> {
    lock(&self.provider.response).as_ref().unwrap().clone()
  }

  pub fn provider_reads(&self) -> usize {
    *lock(&self.provider.reads)
  }

  /// Number of provider read calls that requested `name`.
  pub fn reads_for(&self, name: &str) -> usize {
    lock(&self.provider.read_names)
      .iter()
      .filter(|batch| batch.iter().any(|k| k.name() == name))
      .count()
  }

  pub fn writes(&self) -> Vec<Change> {
    lock(&self.provider.writes).clone()
  }

  pub fn deletes(&self) -> usize {
    self
      .writes()
      .iter()
      .filter(|c| matches!(c, Change::Delete(_)))
      .count()
  }

  pub fn refuse(&self, name: &'static str, refusal: Refusal) {
    lock(&self.provider.refusals).insert(name, refusal);
  }

  pub fn accept(&self, name: &'static str) {
    lock(&self.provider.refusals).remove(name);
  }

  pub async fn controller(
    &self,
    options: CycleOptions,
    decls: impl IntoIterator<Item = impl Into<Declaration>>,
  ) -> Result<DDNSController<AnyStore, Router, Provider>, DDNSControllerError> {
    DDNSController::new(
      self.store.clone(),
      self.router.clone(),
      self.provider.clone(),
      options,
      decls.into_iter().map(Into::into).collect(),
    )
    .await
  }

  pub async fn start(
    &self,
    options: CycleOptions,
    decls: impl IntoIterator<Item = impl Into<Declaration>>,
  ) -> DDNSController<AnyStore, Router, Provider> {
    self.controller(options, decls).await.unwrap()
  }

  pub async fn start_applying(
    &self,
    decls: impl IntoIterator<Item = impl Into<Declaration>>,
  ) -> DDNSController<AnyStore, Router, Provider> {
    self.start(applying(), decls).await
  }

  pub async fn start_preview(
    &self,
    decls: impl IntoIterator<Item = impl Into<Declaration>>,
  ) -> DDNSController<AnyStore, Router, Provider> {
    self.start(CycleOptions::default(), decls).await
  }

  pub async fn start_with_store<S: Store>(
    &self,
    store: Arc<S>,
    options: CycleOptions,
    decls: impl IntoIterator<Item = impl Into<Declaration>>,
  ) -> DDNSController<S, Router, Provider> {
    DDNSController::new(
      store,
      self.router.clone(),
      self.provider.clone(),
      options,
      decls.into_iter().map(Into::into).collect(),
    )
    .await
    .unwrap()
  }

  /// Start an applying controller with `HOME` declared by annotation and run
  /// one cycle so the record is created and owned.
  pub async fn created_by_annotation(
    &self,
    no_delete: Option<bool>,
  ) -> DDNSController<AnyStore, Router, Provider> {
    let mut decl = Decl::annotation(HOME);
    if let Some(value) = no_delete {
      decl = decl.no_delete(value);
    }
    self.set_annotations([decl]);
    let mut controller = self.start_applying(NO_DECLS).await;
    let (report, _) = self.cycle(&mut controller).await;
    assert_applied(&report, HOME, RecordAction::Create);
    controller
  }

  /// Run one sync cycle and verify report/state consistency invariants.
  pub async fn cycle<S: Store>(
    &self,
    controller: &mut DDNSController<S, Router, Provider>,
  ) -> (CycleReport, CurrentState) {
    let report = controller.sync().await.unwrap();
    let state = self.load_state().await;
    for record in report.records() {
      assert_eq!(
        record.desired(),
        state.desired().iter().find(|d| d.key() == record.key())
      );
      let written = matches!(
        record.write_status(),
        Some(WriteStatus::Applied | WriteStatus::Failed(_))
      );
      if let Some(obs) = state.provider().get(record.key())
        && !written
      {
        assert_eq!(record.observed(), obs);
      }
    }
    (report, state)
  }

  pub async fn raw_history(&self) -> Vec<HistoryEntry> {
    self.store.history().await.unwrap()
  }

  /// Stored history as `(name, action, outcome, has_detail)`, oldest first.
  pub async fn history(&self) -> Vec<(String, String, String, bool)> {
    self
      .raw_history()
      .await
      .iter()
      .map(|e| {
        (
          e.key().name().to_string(),
          format!("{:?}", e.action()),
          format!("{:?}", e.outcome()),
          e.detail().is_some(),
        )
      })
      .collect()
  }
}

pub fn result<'a>(report: &'a CycleReport, name: &str) -> &'a RecordReport {
  report
    .records()
    .iter()
    .find(|r| r.key() == &key(name))
    .unwrap()
}

pub fn desired<'a>(state: &'a CurrentState, name: &str) -> &'a DesiredRecord {
  state
    .desired()
    .iter()
    .find(|r| r.key() == &key(name))
    .unwrap()
}

pub fn observed<'a>(state: &'a CurrentState, name: &str) -> &'a [ProviderRecord] {
  state.provider().get(&key(name)).unwrap().value().unwrap()
}

pub fn user_errors(report: &CycleReport) -> String {
  report
    .errors()
    .iter()
    .map(|e| e.message().to_string())
    .collect::<Vec<_>>()
    .join("\n")
}

pub fn has_warning(report: &CycleReport, needle: &str) -> bool {
  report.warnings().iter().any(|w| w.contains(needle))
}

pub fn assert_contains_all(haystack: &str, needles: &[&str]) {
  for needle in needles {
    assert!(
      haystack.contains(needle),
      "missing `{needle}` in:\n{haystack}"
    );
  }
}

pub fn assert_action(report: &CycleReport, name: &str, expected: RecordAction) {
  assert_eq!(result(report, name).action(), expected, "{name}");
}

pub fn assert_applied(report: &CycleReport, name: &str, expected: RecordAction) {
  let rec = result(report, name);
  assert_eq!(rec.action(), expected, "{name}");
  assert_eq!(rec.write_status(), Some(&WriteStatus::Applied), "{name}");
}

pub fn assert_failed_write(report: &CycleReport, name: &str, expected: RecordAction) {
  let rec = result(report, name);
  assert_eq!(rec.action(), expected, "{name}");
  assert!(
    matches!(rec.write_status(), Some(WriteStatus::Failed(_))),
    "{name}: {:?}",
    rec.write_status()
  );
}

pub fn assert_blocked(report: &CycleReport, name: &str, reason_needle: &str) {
  let rec = result(report, name);
  assert_eq!(rec.action(), RecordAction::Blocked, "{name}");
  let reason = rec.reason().expect("blocked record has a reason");
  assert!(
    reason.contains(reason_needle),
    "{name}: missing `{reason_needle}` in `{reason}`"
  );
}

pub fn assert_warning(report: &CycleReport, needles: &[&str]) {
  for needle in needles {
    assert!(
      has_warning(report, needle),
      "missing `{needle}` in warnings: {:?}",
      report.warnings()
    );
  }
}

pub fn assert_user_error(report: &CycleReport, needles: &[&str]) {
  assert_contains_all(&user_errors(report), needles);
}

pub fn expect_validation<T>(res: Result<T, DDNSControllerError>) -> String {
  match res {
    Err(DDNSControllerError::Validation(msg)) => msg,
    Err(other) => panic!("expected validation error, got {other}"),
    Ok(_) => panic!("expected validation error, got Ok"),
  }
}

pub fn expect_storage<T>(res: Result<T, DDNSControllerError>) {
  match res {
    Err(DDNSControllerError::Storage(_)) => {}
    Err(other) => panic!("expected storage error, got {other}"),
    Ok(_) => panic!("expected storage error, got Ok"),
  }
}
