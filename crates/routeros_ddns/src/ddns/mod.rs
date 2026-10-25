//! Finite, read-only reconciliation of declarations, desired state and observations.
//!
//! Current CLI/environment declarations and fresh RouterOS annotations are inputs;
//! stored observations are evidence, never replacement configuration. Each accepted
//! cycle builds a complete snapshot, saves it, then publishes it in memory and returns
//! a report. No DNS create, update or delete operation exists in this controller.
//!
//! See the [cycle walkthrough](../../../architecture.html#cycle),
//! [source-merging examples](../../../operator-guide.html#source-merging) and
//! [polling recovery rules](../../../operator-guide.html#polling-recovery).

use crate::db::{self, Store};
use crate::ddns::state::Source;
use crate::provider::{
  Change, NewRecord, Provider, RecordChange, RecordId, RequestPlan, SettingChange, SettingValue,
};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{Display, Formatter, Write};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;

pub(crate) mod model;
pub mod state;

pub use model::{Interface, Subdomain, SubdomainConfig};
use state::{
  CurrentState, Declaration, DesiredRecord, Observation, ProviderRecord, RecordKey, RouterSnapshot,
};

/// The only RouterOS operations used by a reconciliation cycle.
///
/// An implementation must distinguish a failed read from successfully discovering
/// an unavailable interface. The latter belongs in the returned snapshot and blocks
/// only dependent mappings; it does not reject the entire cycle.
///
/// Methods return `Send` futures so that a controller generic over the reader can
/// run on a multi-threaded runtime. Implementations can use `async fn`.
pub trait RouterReader: Send + Sync {
  /// Reads the complete current annotation declarations, all with annotation provenance.
  /// An empty successful result removes the previous current-run annotation baseline.
  /// The controller checks their provider settings against the provider.
  fn annotations(&self) -> impl Future<Output = Result<Vec<Subdomain>, RouterReadError>> + Send;
  /// Reads current IPv4 availability, including per-interface unavailability reasons.
  fn addresses(&self) -> impl Future<Output = Result<RouterSnapshot, RouterReadError>> + Send;
}

/// Separates recoverable observation failure from invalid live declarations.
///
/// `Read` retains stale evidence and produces blocked mappings/warnings. `Invalid`
/// rejects the whole cycle before publication; the caller decides whether to retry.
#[derive(Debug, Error)]
pub enum RouterReadError {
  #[error("{0}")]
  /// Transport, response or other read failure, not proof of absence.
  Read(String),
  #[error("{0}")]
  /// Invalid declarations or reader contract violation.
  Invalid(String),
}

/// How the controller treats one record declared by more than one source.
///
/// Example: the CLI declares `home.example.com` on `wan` and an interface comment
/// declares the same name. [`Self::Reject`] reports both declarations and accepts
/// no desired state for that record. [`Self::MergeByPriority`] accepts the record
/// and chooses each explicitly supplied field from the highest-priority source
/// that supplied it (Annotation > CLI > Env).
///
/// Same-source duplicates, competing interfaces and unsupported explicit provider
/// fields always fail, whatever the policy.
/// See [strict-mode behavior](../../../operator-guide.html#strict-mode) for how
/// `rosddns` maps its `strict` and `priority_fallback` options to this value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OverlapPolicy {
  /// Reject every cross-source overlap. This is the default.
  #[default]
  Reject,
  /// Accept a cross-source overlap and merge explicit fields by source priority.
  MergeByPriority,
}

/// Options for each reconciliation cycle, built by the caller.
///
/// The library never reads CLI flags, environment variables or files: the
/// caller fills this value. It is `#[non_exhaustive]` so that a new option is not
/// a breaking change; outside this crate, start from [`Default`] and set fields:
///
/// ```
/// use routeros_ddns::ddns::{CycleOptions, OverlapPolicy};
///
/// let mut options = CycleOptions::default();
/// options.overlap = OverlapPolicy::MergeByPriority;
/// assert!(options.annotations);
/// ```
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct CycleOptions {
  /// Treatment of a record declared by more than one source.
  pub overlap: OverlapPolicy,
  /// Whether RouterOS interface comments (`@ddns(...)` annotations) are read as
  /// declarations. Strict mode does not turn unavailable addresses into errors.
  pub annotations: bool,
  /// How often the caller reads the provider. When set, construction and every
  /// cycle check that these periodic reads fit the provider's request limits
  /// (see [`check_request_budget`]); `None` skips the check.
  pub provider_reads_every: Option<Duration>,
}

impl Default for CycleOptions {
  /// Rejects cross-source overlaps, reads annotations and skips the budget check.
  fn default() -> Self {
    Self {
      overlap: OverlapPolicy::Reject,
      annotations: true,
      provider_reads_every: None,
    }
  }
}

/// Read-only classification, not an instruction already executed against DNS.
///
/// Create/update are unapplied proposals; blocked means evidence is insufficient or
/// ambiguous. Left-unmanaged records have no current declaration and remain untouched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordAction {
  Create,
  Update,
  Unchanged,
  Blocked,
  LeftUnmanaged,
}

impl Display for RecordAction {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    f.write_str(match self {
      Self::Create => "create (proposed, unapplied)",
      Self::Update => "update (proposed, unapplied)",
      Self::Unchanged => "unchanged (matches requested state)",
      Self::Blocked => "blocked",
      Self::LeftUnmanaged => "left unmanaged",
    })
  }
}

/// Typed comparison value; absence is distinct from false, zero and empty text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FieldValue {
  /// The record has no value for this field.
  Absent,
  /// Text, including the address; an empty text setting means "cleared".
  Text(String),
  /// The TTL.
  Number(u32),
  /// A true/false provider setting.
  Boolean(bool),
  /// An integer provider setting.
  Integer(i64),
  /// A requested removal ([`SettingChange::Remove`]): the value will be absent.
  Removed,
}

impl From<&SettingValue> for FieldValue {
  fn from(value: &SettingValue) -> Self {
    match value {
      SettingValue::Bool(value) => Self::Boolean(*value),
      SettingValue::Int(value) => Self::Integer(*value),
      SettingValue::Text(value) => Self::Text(value.clone()),
      // `SettingValue` is non-exhaustive; show a later kind as text.
      #[allow(unreachable_patterns)]
      other => Self::Text(other.to_string()),
    }
  }
}

impl Display for FieldValue {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Absent => f.write_str("absent"),
      Self::Text(value) => write!(f, "{value:?}"),
      Self::Number(value) => write!(f, "{value}"),
      Self::Boolean(value) => write!(f, "{value}"),
      Self::Integer(value) => write!(f, "{value}"),
      Self::Removed => f.write_str("removed"),
    }
  }
}

/// One requested field that differs from a successful, unambiguous observation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldDifference {
  field: String,
  observed: FieldValue,
  requested: FieldValue,
}

impl FieldDifference {
  pub fn field(&self) -> &str {
    &self.field
  }

  pub fn observed(&self) -> &FieldValue {
    &self.observed
  }

  pub fn requested(&self) -> &FieldValue {
    &self.requested
  }
}

/// Provider defaults a proposed create would receive, never promoted into
/// requested fields. Reports label each one `(provider default)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateDefaults {
  ttl: Option<u32>,
  settings: BTreeMap<String, SettingValue>,
}

impl CreateDefaults {
  /// TTL from [`Provider::default_ttl`], when no declaration requests one.
  pub fn ttl(&self) -> Option<u32> {
    self.ttl
  }

  /// `create_default` of each setting no declaration requests.
  pub fn settings(&self) -> &BTreeMap<String, SettingValue> {
    &self.settings
  }
}

/// Evidence and classification for one normalized name/IP-version key.
///
/// Includes all contributing declarations, effective desired fields and provenance,
/// stale/unknown provider evidence, requested differences and create-only defaults.
/// A formerly managed key has no desired record and is reported left unmanaged:
/// neither `NoDelete=false` nor removing a declaration authorizes deletion here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordReport {
  key: RecordKey,
  action: RecordAction,
  desired: Option<DesiredRecord>,
  observed: Observation<Vec<ProviderRecord>>,
  differences: Vec<FieldDifference>,
  create_defaults: Option<CreateDefaults>,
  change: Option<Change>,
  reason: Option<String>,
  declarations: Vec<Declaration>,
}

impl RecordReport {
  /// The exact write a later epic will pass to [`Provider::apply`] for this
  /// record: [`Change::Create`] for a create proposal, [`Change::Update`] with
  /// only the changed fields for an update proposal, `None` otherwise. The
  /// report's differences and text are derived from it. Nothing executes it in
  /// this version, and deletions are not evaluated, so there is no
  /// [`Change::Delete`].
  pub fn change(&self) -> Option<&Change> {
    self.change.as_ref()
  }

  pub fn key(&self) -> &RecordKey {
    &self.key
  }

  pub fn action(&self) -> RecordAction {
    self.action
  }

  pub fn desired(&self) -> Option<&DesiredRecord> {
    self.desired.as_ref()
  }

  pub fn observed(&self) -> &Observation<Vec<ProviderRecord>> {
    &self.observed
  }

  pub fn differences(&self) -> &[FieldDifference] {
    &self.differences
  }

  pub fn create_defaults(&self) -> Option<&CreateDefaults> {
    self.create_defaults.as_ref()
  }

  pub fn reason(&self) -> Option<&str> {
    self.reason.as_deref()
  }

  pub fn declarations(&self) -> &[Declaration] {
    &self.declarations
  }
}

/// Deterministically ordered record classifications and deduplicated cycle warnings.
///
/// Equality includes declarations, desired fields/provenance/block reasons, provider
/// observations/errors, differences, create defaults and warnings, not just actions.
/// See [report semantics](../../../operator-guide.html#reports).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CycleReport {
  records: Vec<RecordReport>,
  warnings: Vec<String>,
}

impl CycleReport {
  pub fn records(&self) -> &[RecordReport] {
    &self.records
  }

  pub fn warnings(&self) -> &[String] {
    &self.warnings
  }

  /// Select output by semantic state, without changing reconciliation classifications.
  ///
  /// No previous report, or `full=true`, prints all records. Otherwise only records
  /// whose complete semantic value changed are printed; changed warnings also produce
  /// output, and warning removal is explicitly announced. Identical state is silent.
  /// Recovery after a rejected cycle is owned by the caller: pass `None` to force a
  /// full recovery report even if it matches the last accepted state.
  pub fn render(&self, previous: Option<&Self>, full: bool) -> String {
    let full = full || previous.is_none();
    let changed: Vec<_> = self
      .records
      .iter()
      .filter(|record| {
        full
          || previous.is_none_or(|previous| {
            previous.records.iter().find(|old| old.key == record.key) != Some(*record)
          })
      })
      .collect();
    let warnings_changed = previous.is_none_or(|old| old.warnings != self.warnings);
    if !full && changed.is_empty() && !warnings_changed {
      return String::new();
    }
    let mut output = String::from("Read-only DNS reconciliation; all proposals are unapplied.\n");
    if full || warnings_changed {
      for warning in &self.warnings {
        writeln!(output, "Warning: {warning}").expect("writing to String cannot fail");
      }
      if !full && self.warnings.is_empty() && warnings_changed {
        output.push_str("Previous input/read warnings have cleared.\n");
      }
    }
    if full && changed.is_empty() {
      output.push_str("No managed or formerly managed records.\n");
    }
    for record in changed {
      writeln!(
        output,
        "{} IPv{}: {}",
        record.key.name, record.key.ip_version, record.action
      )
      .expect("writing to String cannot fail");
      if let Some(reason) = &record.reason {
        writeln!(output, "  Reason: {reason}").expect("writing to String cannot fail");
      }
      for declaration in &record.declarations {
        writeln!(
          output,
          "  Declaration: {} interface={:?}, ttl={:?}, NoDelete={:?}{}",
          declaration.source,
          declaration.interface,
          declaration.ttl,
          declaration.no_delete,
          settings_text(&declaration.settings)
        )
        .expect("writing to String cannot fail");
      }
      if let Some(desired) = &record.desired {
        writeln!(
          output,
          "  Desired: interface={:?}, address={:?}, ttl={:?}, NoDelete={}{}",
          desired.interface,
          desired.address,
          desired.ttl,
          desired.no_delete,
          settings_text(&desired.settings)
        )
        .expect("writing to String cannot fail");
        for (field, source) in &desired.sources {
          writeln!(
            output,
            "  Source: {field} <- {source} declaration for {}",
            record.key.name
          )
          .expect("writing to String cannot fail");
        }
      }
      if let Some(error) = &record.observed.error {
        writeln!(output, "  Provider observation stale/unknown: {error}")
          .expect("writing to String cannot fail");
      }
      match &record.observed.value {
        Some(observed) if observed.is_empty() => {
          output.push_str("  Observed: no matching provider records.\n")
        }
        Some(observed) => {
          for observed in observed {
            writeln!(
              output,
              "  Observed: id={:?}, address={:?}, ttl={:?}{}",
              observed.provider_id,
              observed.address,
              observed.ttl,
              settings_text(&observed.settings)
            )
            .expect("writing to String cannot fail");
          }
        }
        None => output.push_str("  Observed: no successful provider observation.\n"),
      }
      if let Some(change) = &record.change {
        writeln!(
          output,
          "  Proposed change (unapplied): {}",
          change_text(record, change)
        )
        .expect("writing to String cannot fail");
      }
    }
    output
  }
}

/// One line for a proposed write, for example
/// `update zone/1: address 192.0.2.1 -> 192.0.2.10, comment removed` or
/// `create: address 192.0.2.10, ttl: 1 (provider default)`.
fn change_text(record: &RecordReport, change: &Change) -> String {
  match change {
    Change::Create(new) => {
      let defaults = record.create_defaults.as_ref();
      let label = |default: bool| if default { " (provider default)" } else { "" };
      let mut fields = vec![format!("address {}", new.address)];
      if let Some(ttl) = new.ttl {
        let default = defaults.is_some_and(|defaults| defaults.ttl == Some(ttl));
        fields.push(format!("ttl: {ttl}{}", label(default)));
      }
      for (key, value) in &new.settings {
        let default = defaults.is_some_and(|defaults| defaults.settings.contains_key(key));
        fields.push(format!("{key}: {value}{}", label(default)));
      }
      format!("create: {}", fields.join(", "))
    }
    Change::Update(id, _) => {
      let fields: Vec<_> = record
        .differences
        .iter()
        .map(|difference| match difference.requested {
          FieldValue::Removed => format!("{} removed", difference.field),
          _ => format!(
            "{} {} -> {}",
            difference.field, difference.observed, difference.requested
          ),
        })
        .collect();
      format!("update {id}: {}", fields.join(", "))
    }
    Change::Delete(id) => format!("delete {id}"),
  }
}

/// `, key=value` for each setting, in key order; empty for no settings.
fn settings_text(settings: &BTreeMap<String, SettingValue>) -> String {
  settings
    .iter()
    .map(|(key, value)| format!(", {key}={value}"))
    .collect()
}

/// Stateful owner of accepted reconciliation snapshots, with read-only network readers.
///
/// Storage is updated by complete snapshots; DNS and RouterOS are never mutated.
/// Failed validation/save leaves the controller's last accepted state and annotation
/// baseline intact, though reads performed during that attempt cannot be undone.
///
/// Generic over the store `S`, the RouterOS reader `R` and the DNS provider `P`
/// (static dispatch). All three are held in an `Arc` so that the caller can keep a
/// handle to the same instance.
pub struct DDNSController<S, R, P> {
  store: Arc<S>,
  router: Arc<R>,
  provider: Arc<P>,
  options: CycleOptions,
  inputs: Vec<Declaration>,
  annotations: Option<Vec<Declaration>>,
  state: CurrentState,
  initialized: bool,
}

impl<S: Store, R: RouterReader, P: Provider> DDNSController<S, R, P> {
  /// Validates current startup declarations, then loads the stored observation baseline.
  ///
  /// Accepts CLI/environment inputs, not historical or supplied annotation declarations.
  /// Sorting and complete merge validation happen before storage load. Construction
  /// performs no router/provider reads and activates no stored annotation baseline.
  /// Current inputs replace historical inputs on the first accepted cycle; persisted
  /// observations still support stale evidence and formerly managed reporting.
  /// The caller owns the stored-provider check before constructing this controller.
  pub async fn new(
    store: Arc<S>,
    router: Arc<R>,
    provider: Arc<P>,
    options: CycleOptions,
    mut declarations: Vec<Declaration>,
  ) -> Result<Self, DDNSControllerError> {
    if declarations
      .iter()
      .any(|declaration| declaration.source == Source::Annotation)
    {
      return Err(DDNSControllerError::Validation(
        "Startup declarations must be current CLI/environment inputs; annotations require a fresh successful read".into(),
      ));
    }
    sort_declarations(&mut declarations);
    let (desired, _) = merge_declarations(&declarations, options, provider.as_ref())?;
    let state = store.load().await?;
    if let Some(interval) = options.provider_reads_every {
      // The first cycle reads the declared names and the formerly managed ones.
      let names: BTreeSet<RecordKey> = desired
        .iter()
        .map(|record| record.key.clone())
        .chain(state.unmanaged.iter().cloned())
        .collect();
      let names: Vec<_> = names.into_iter().collect();
      check_request_budget(provider.as_ref(), &names, interval)
        .map_err(DDNSControllerError::Validation)?;
    }
    Ok(Self {
      store,
      router,
      provider,
      options,
      inputs: declarations,
      annotations: None,
      state,
      initialized: false,
    })
  }

  /// One complete finite read-only reconciliation, including a fresh provider read.
  pub async fn sync(&mut self) -> Result<CycleReport, DDNSControllerError> {
    self.poll(true).await
  }

  /// Router polling and periodic provider reconciliation have independent scheduling.
  /// Input changes and the first cycle always force a provider refresh.
  ///
  /// Processing order is annotations, complete declaration validation/field merging,
  /// router addresses, provider observations, classification, then snapshot save.
  /// Any validation error rejects the whole attempt: no partial desired state,
  /// annotation baseline or report is published. Save failure likewise prevents
  /// in-memory publication; read failures instead become stale observations.
  ///
  /// A failed annotation read retains only a baseline successfully accepted in this
  /// run, never historical annotations after restart. Dependent mappings are blocked.
  /// Router read failure retains evidence but clears usable desired addresses.
  /// Missing/disabled/ambiguous addresses block mappings in every strict-mode setting.
  ///
  /// Provider reads are forced by the first accepted cycle, changed declarations or
  /// changed desired state, even when `refresh_provider` is false. Otherwise cached
  /// observations remain usable between scheduled reads. Failed refreshes preserve
  /// stale records and block proposals; successful empty reads can propose creation.
  /// Formerly managed keys remain visible and are read, but never evaluated for deletion.
  /// See [observation lifecycle](../../../architecture.html#observation-lifecycle).
  pub async fn poll(&mut self, refresh_provider: bool) -> Result<CycleReport, DDNSControllerError> {
    let mut annotations = self.annotations.clone();
    let mut annotation_failure = None;
    if self.options.annotations {
      match self.router.annotations().await {
        Ok(current) => {
          if current
            .iter()
            .any(|subdomain| *subdomain.source() != Source::Annotation)
          {
            return Err(DDNSControllerError::Validation(
              "Router annotations must identify their source as Annotation".into(),
            ));
          }
          let mut current = declarations_for(&current, self.provider.as_ref())?;
          sort_declarations(&mut current);
          annotations = Some(current);
        }
        Err(RouterReadError::Read(error)) => annotation_failure = Some(error),
        Err(RouterReadError::Invalid(error)) => return Err(DDNSControllerError::Validation(error)),
      }
    }
    let mut declarations = self.inputs.clone();
    if let Some(annotations) = &annotations {
      declarations.extend(annotations.iter().cloned());
    }
    sort_declarations(&mut declarations);
    let (mut desired, mut warnings) =
      merge_declarations(&declarations, self.options, self.provider.as_ref())?;
    if let Some(error) = &annotation_failure {
      warnings.push(format!(
        "Annotation read failed; {}: {error}",
        if annotations.is_some() {
          "retaining the last successful declarations as stale"
        } else {
          "no current-run annotation baseline; historical annotations are not active"
        }
      ));
    }
    let router = match self.router.addresses().await {
      Ok(snapshot) => Observation::success(snapshot),
      Err(RouterReadError::Read(error)) => {
        Observation::failed(self.state.router.value.clone(), error)
      }
      Err(RouterReadError::Invalid(error)) => return Err(DDNSControllerError::Validation(error)),
    };
    if let Some(error) = &router.error {
      warnings.push(format!(
        "Router address read failed; cached observations are stale: {error}"
      ));
    }
    for record in &mut desired {
      let mut blocked = Vec::new();
      if let Some(error) = &router.error {
        blocked.push(format!("Router address read failed: {error}"));
      } else if let Some(snapshot) = &router.value {
        if let Some(reason) = snapshot.unavailable.get(&record.interface) {
          blocked.push(reason.clone());
        } else if let Some(address) = snapshot.addresses.get(&record.interface) {
          match address.parse::<std::net::Ipv4Addr>() {
            Ok(address) => record.address = Some(address.to_string()),
            Err(_) => blocked.push(format!(
              "Interface {} has an invalid IPv4 address",
              record.interface
            )),
          }
        } else {
          blocked.push(format!(
            "Interface {} is missing or has no available IPv4 address",
            record.interface
          ));
        }
      }
      if let Some(error) = &annotation_failure
        && declarations.iter().any(|declaration| {
          declaration.key == record.key && declaration.source == Source::Annotation
        })
      {
        blocked.push(format!(
          "Annotation declarations are stale after a failed read: {error}"
        ));
      }
      if !blocked.is_empty() {
        record.address = None;
        record.blocked = Some(blocked.join("; "));
      }
    }

    let current_keys: BTreeSet<_> = desired.iter().map(|record| record.key.clone()).collect();
    let formerly_managed: BTreeSet<_> = self
      .state
      .declarations
      .iter()
      .map(|declaration| declaration.key.clone())
      .chain(self.state.desired.iter().map(|record| record.key.clone()))
      .chain(self.state.unmanaged.iter().cloned())
      .collect();
    let unmanaged: Vec<_> = formerly_managed
      .difference(&current_keys)
      .cloned()
      .collect();
    let keys: BTreeSet<_> = current_keys
      .into_iter()
      .chain(unmanaged.iter().cloned())
      .collect();
    if let Some(interval) = self.options.provider_reads_every {
      let names: Vec<RecordKey> = keys.iter().cloned().collect();
      check_request_budget(self.provider.as_ref(), &names, interval)
        .map_err(DDNSControllerError::Validation)?;
    }
    let refresh_provider = refresh_provider
      || !self.initialized
      || declarations != self.state.declarations
      || desired != self.state.desired;
    let mut observations = self.state.provider.clone();
    observations.retain(|key, _| keys.contains(key));
    if refresh_provider {
      // One read for every key: the provider decides how failures are scoped,
      // and a failed name keeps its previous value as stale evidence.
      let names: Vec<RecordKey> = keys.iter().cloned().collect();
      let (mut found, failures) = match self.provider.read(&names).await {
        Ok(result) => (
          result.records,
          result
            .failures
            .into_iter()
            .map(|(key, error)| (key, error.to_string()))
            .collect(),
        ),
        Err(error) => {
          let error = error.to_string();
          (
            Vec::new(),
            names
              .iter()
              .map(|key| (key.clone(), error.clone()))
              .collect::<BTreeMap<_, _>>(),
          )
        }
      };
      found.retain(|record| record.address.is_ipv4());
      for key in &keys {
        let observation = match failures.get(key) {
          Some(error) => Observation::failed(
            observations
              .get(key)
              .and_then(|observation| observation.value.clone()),
            error.clone(),
          ),
          None => {
            let mut records: Vec<_> = found
              .iter()
              .filter(|record| record.key == *key)
              .map(ProviderRecord::from)
              .collect();
            records.sort_by(|a, b| {
              (&a.provider_id, &a.address, a.ttl, &a.settings).cmp(&(
                &b.provider_id,
                &b.address,
                b.ttl,
                &b.settings,
              ))
            });
            Observation::success(records)
          }
        };
        observations.insert(key.clone(), observation);
      }
    }
    let state = CurrentState {
      declarations,
      desired,
      router,
      provider: observations,
      unmanaged,
    };
    let mut records = Vec::with_capacity(keys.len());
    for key in keys {
      let desired = state
        .desired
        .iter()
        .find(|record| record.key == key)
        .cloned();
      let observed = state
        .provider
        .get(&key)
        .cloned()
        .unwrap_or_else(|| Observation::failed(None, "Provider has not been read"));
      let declarations = state
        .declarations
        .iter()
        .filter(|declaration| declaration.key == key)
        .cloned()
        .collect();
      records.push(make_report(
        key,
        desired,
        observed,
        declarations,
        self.provider.as_ref(),
      ));
    }
    warnings.sort();
    warnings.dedup();
    self.store.save(&state).await?;
    self.state = state;
    self.annotations = annotations;
    self.initialized = true;
    Ok(CycleReport { records, warnings })
  }
}

/// Check parsed declarations against the provider and collect every error.
///
/// Callers outside the library (for example `rosddns` for CLI and environment
/// mappings) use the same rules through [`Declaration::from_subdomain`].
pub fn declarations_for(
  subdomains: &[Subdomain],
  provider: &impl Provider,
) -> Result<Vec<Declaration>, DDNSControllerError> {
  let mut declarations = Vec::with_capacity(subdomains.len());
  let mut errors = Vec::new();
  for subdomain in subdomains {
    match Declaration::from_subdomain(subdomain, provider) {
      Ok(declaration) => declarations.push(declaration),
      Err(error) => errors.push(error),
    }
  }
  if errors.is_empty() {
    Ok(declarations)
  } else {
    Err(DDNSControllerError::Validation(errors.join("; ")))
  }
}

/// Check that reading `names` from `provider` every `interval` fits every request
/// limit the provider declares ([`Provider::request_budget`]).
///
/// One read costs [`Provider::estimate_requests`] for those names. Over a limit's
/// window that is `cost * per / interval` requests on average; when that exceeds
/// the limit, every window is throttled and the reads never keep up, so the
/// configuration is refused. The error states the shortest interval that fits:
/// `cost * per / requests`, rounded up to the millisecond. Only periodic reads are
/// checked; a burst of writes (for example after a WAN address change) is only
/// delayed by the provider's limiter. Integer arithmetic only.
pub fn check_request_budget(
  provider: &impl Provider,
  names: &[RecordKey],
  interval: Duration,
) -> Result<(), String> {
  let cost = provider.estimate_requests(&RequestPlan {
    reads: names,
    writes: &[],
  });
  if cost == 0 {
    return Ok(());
  }
  let mut errors = Vec::new();
  for limit in provider.request_budget() {
    let requests = u128::from(limit.requests.get());
    let per = limit.per.as_nanos();
    let cost = u128::from(cost);
    if cost * per <= requests * interval.as_nanos().max(1) {
      continue;
    }
    let needed = (cost * per).div_ceil(interval.as_nanos().max(1));
    let minimum_ms = (cost * per).div_ceil(requests * 1_000_000);
    let minimum = Duration::from_millis(u64::try_from(minimum_ms).unwrap_or(u64::MAX));
    errors.push(format!(
      "one read of {} records from provider {} costs {cost} requests; reading every {} needs about {needed} requests per {}, above its limit of {requests} per {}. The reads fit only when they run at most once every {}. Declare fewer records, or raise the provider's request limit if the provider really allows more",
      names.len(),
      provider.name(),
      short_duration(interval),
      short_duration(limit.per),
      short_duration(limit.per),
      short_duration(minimum),
    ));
  }
  if errors.is_empty() {
    Ok(())
  } else {
    Err(format!(
      "The periodic provider reads exceed the request budget: {}",
      errors.join("; ")
    ))
  }
}

/// `5m`, `1s`, `1500ms`: the duration syntax of request limits.
fn short_duration(duration: Duration) -> String {
  let millis = duration.as_millis();
  if millis > 0 && millis.is_multiple_of(3_600_000) {
    format!("{}h", millis / 3_600_000)
  } else if millis > 0 && millis.is_multiple_of(60_000) {
    format!("{}m", millis / 60_000)
  } else if millis > 0 && millis.is_multiple_of(1_000) {
    format!("{}s", millis / 1_000)
  } else {
    format!("{millis}ms")
  }
}

/// Stable key/source/interface ordering keeps persisted inputs and report equality
/// independent of HashMap iteration order; higher-priority sources appear first.
fn sort_declarations(declarations: &mut [Declaration]) {
  declarations.sort_by(|a, b| {
    a.key
      .cmp(&b.key)
      .then_with(|| b.source.cmp(&a.source))
      .then_with(|| a.interface.cmp(&b.interface))
  });
}

/// Validate every declaration before accepting any merged output.
///
/// Group by normalized key, accumulate all capability/IPv4/duplicate/interface/overlap
/// errors, and reject the entire result if any exist. Allowed overlap chooses each
/// explicit field independently by Annotation > CLI > Env; false and cleared text
/// settings are supplied values, not omission. Provider defaults never enter desired fields.
/// NoDelete defaults to true only after merging and is application policy, not a
/// provider capability. Address provenance names the declaration selecting the
/// interface; the numerical address is supplied later by the router observation.
fn merge_declarations(
  declarations: &[Declaration],
  options: CycleOptions,
  provider: &impl Provider,
) -> Result<(Vec<DesiredRecord>, Vec<String>), DDNSControllerError> {
  let mut groups: BTreeMap<&RecordKey, Vec<&Declaration>> = BTreeMap::new();
  let mut errors = Vec::new();
  for declaration in declarations {
    if declaration.key.ip_version != 4 {
      errors.push(format!(
        "{} uses unsupported IPv{}; this increment supports IPv4 only",
        declaration.key.name, declaration.key.ip_version
      ));
    }
    if let Some(ttl) = declaration.ttl
      && let Err(error) = provider.validate_ttl(ttl)
    {
      errors.push(format!(
        "Field ttl explicitly supplied by {} for {} is unsupported by provider {}: {error}",
        declaration.source,
        declaration.key.name,
        provider.name()
      ));
    }
    for field in declaration.settings.keys() {
      if !provider.settings().iter().any(|spec| spec.key == field) {
        errors.push(format!(
          "Field {field} explicitly supplied by {} for {} is unsupported by provider {}",
          declaration.source,
          declaration.key.name,
          provider.name()
        ));
      }
    }
    groups
      .entry(&declaration.key)
      .or_default()
      .push(declaration);
  }
  let mut desired = Vec::with_capacity(groups.len());
  let mut warnings = Vec::new();
  for (key, mut declarations) in groups {
    declarations.sort_by_key(|declaration| Reverse(declaration.source));
    let inputs = declarations
      .iter()
      .map(|declaration| format!("{} on {}", declaration.source, declaration.interface))
      .collect::<Vec<_>>()
      .join(", ");
    let mut sources = BTreeSet::new();
    for declaration in &declarations {
      if !sources.insert(declaration.source) {
        errors.push(format!(
          "Duplicate declaration for {} IPv{} within source {}: {inputs}",
          key.name, key.ip_version, declaration.source
        ));
      }
    }
    let first = declarations[0];
    if declarations
      .iter()
      .any(|declaration| declaration.interface != first.interface)
    {
      errors.push(format!(
        "Competing interfaces for {} IPv{}: {inputs}",
        key.name, key.ip_version
      ));
    }
    if sources.len() > 1 {
      if options.overlap == OverlapPolicy::Reject {
        errors.push(format!(
          "Overlapping declarations for {} IPv{}: {inputs}; the overlap policy rejects cross-source overlaps",
          key.name, key.ip_version
        ));
      } else {
        warnings.push(format!("Overlapping declarations for {} IPv{}: {inputs}; merging explicitly supplied fields by Annotation > CLI > Env", key.name, key.ip_version));
      }
    }
    let mut record = DesiredRecord {
      key: key.clone(),
      interface: first.interface.clone(),
      address: None,
      ttl: None,
      no_delete: true,
      settings: BTreeMap::new(),
      sources: BTreeMap::from([
        ("interface".into(), first.source),
        ("address".into(), first.source),
      ]),
      blocked: None,
    };
    for declaration in declarations {
      if record.ttl.is_none() && declaration.ttl.is_some() {
        record.ttl = declaration.ttl;
        record.sources.insert("ttl".into(), declaration.source);
      }
      for (field, value) in &declaration.settings {
        if !record.settings.contains_key(field) {
          record.settings.insert(field.clone(), value.clone());
          record.sources.insert(field.clone(), declaration.source);
        }
      }
      if !record.sources.contains_key("no_delete")
        && let Some(no_delete) = declaration.no_delete
      {
        record.no_delete = no_delete;
        record
          .sources
          .insert("no_delete".into(), declaration.source);
      }
    }
    desired.push(record);
  }
  if !errors.is_empty() {
    return Err(DDNSControllerError::Validation(errors.join("; ")));
  }
  Ok((desired, warnings))
}

/// Classify without mutation: unmanaged first, then blocked/failed/unknown evidence,
/// then successful empty (create) or exactly one matching record (compare).
/// Multiple matches are ambiguous, never an arbitrary choice. Compare the address
/// and only explicitly requested provider fields; unspecified fields remain unmanaged.
/// Create defaults explain a proposal without becoming requests or provenance.
fn make_report(
  key: RecordKey,
  desired: Option<DesiredRecord>,
  observed: Observation<Vec<ProviderRecord>>,
  declarations: Vec<Declaration>,
  provider: &impl Provider,
) -> RecordReport {
  let mut report = RecordReport {
    key,
    action: RecordAction::Blocked,
    desired,
    observed,
    differences: Vec::new(),
    create_defaults: None,
    change: None,
    reason: None,
    declarations,
  };
  let Some(desired) = &report.desired else {
    report.action = RecordAction::LeftUnmanaged;
    report.reason = Some("No current declaration requires this record. Provider records are left untouched; deletion evaluation is not implemented in this version.".into());
    return report;
  };
  if let Some(reason) = &desired.blocked {
    report.reason = Some(reason.clone());
    return report;
  }
  if let Some(error) = &report.observed.error {
    report.reason = Some(format!(
      "Provider read failed; a missing record cannot be inferred: {error}"
    ));
    return report;
  }
  let Some(observed) = &report.observed.value else {
    report.reason = Some("No successful current provider observation".into());
    return report;
  };
  let Some(address) = desired
    .address
    .as_deref()
    .and_then(|address| address.parse::<std::net::IpAddr>().ok())
  else {
    report.reason = Some("No usable current IPv4 address".into());
    return report;
  };
  if observed.is_empty() {
    let defaults = CreateDefaults {
      ttl: desired
        .ttl
        .is_none()
        .then(|| provider.default_ttl())
        .flatten(),
      settings: provider
        .settings()
        .iter()
        .filter(|spec| !desired.settings.contains_key(spec.key))
        .filter_map(|spec| {
          spec
            .create_default
            .clone()
            .map(|value| (spec.key.to_string(), value))
        })
        .collect(),
    };
    // A cleared setting is left out of a new record: an empty value is never sent.
    let mut settings: BTreeMap<_, _> = desired
      .settings
      .iter()
      .filter(|(_, value)| **value != SettingValue::Text(String::new()))
      .map(|(key, value)| (key.clone(), value.clone()))
      .collect();
    settings.extend(defaults.settings.clone());
    report.change = Some(Change::Create(NewRecord {
      key: desired.key.clone(),
      address,
      ttl: desired.ttl.or(defaults.ttl),
      settings,
    }));
    report.create_defaults = Some(defaults);
    report.action = RecordAction::Create;
    return report;
  }
  if observed.len() != 1 {
    report.reason = Some(format!(
      "{} matching provider records are ambiguous; exactly one IPv4 record is supported",
      observed.len()
    ));
    return report;
  }
  let observed = &observed[0];
  // Only the fields that differ; everything else stays as the provider has it.
  let mut change = RecordChange::default();
  if observed.address.parse::<std::net::IpAddr>().ok() != Some(address) {
    change.address = Some(address);
  }
  if let Some(ttl) = desired.ttl
    && observed.ttl != Some(ttl)
  {
    change.ttl = Some(ttl);
  }
  for (key, requested) in &desired.settings {
    let current = observed.settings.get(key);
    if *requested == SettingValue::Text(String::new()) {
      // Clearing: a record without the value, or with an empty one, already matches.
      if current.is_some_and(|value| *value != SettingValue::Text(String::new())) {
        change.settings.insert(key.clone(), SettingChange::Remove);
      }
    } else if current != Some(requested) {
      change
        .settings
        .insert(key.clone(), SettingChange::Set(requested.clone()));
    }
  }
  report.differences = differences(observed, &change);
  if report.differences.is_empty() {
    report.action = RecordAction::Unchanged;
  } else {
    report.action = RecordAction::Update;
    report.change = Some(Change::Update(
      RecordId::new(observed.provider_id.clone()),
      change,
    ));
  }
  report
}

/// The report's field differences, read from a proposed update and the record
/// it changes: address, TTL, then settings in key order.
fn differences(observed: &ProviderRecord, change: &RecordChange) -> Vec<FieldDifference> {
  let mut differences = Vec::new();
  if let Some(address) = change.address {
    differences.push(FieldDifference {
      field: "address".into(),
      observed: FieldValue::Text(observed.address.clone()),
      requested: FieldValue::Text(address.to_string()),
    });
  }
  if let Some(ttl) = change.ttl {
    differences.push(FieldDifference {
      field: "ttl".into(),
      observed: observed.ttl.map_or(FieldValue::Absent, FieldValue::Number),
      requested: FieldValue::Number(ttl),
    });
  }
  for (key, setting) in &change.settings {
    differences.push(FieldDifference {
      field: key.clone(),
      observed: observed
        .settings
        .get(key)
        .map_or(FieldValue::Absent, FieldValue::from),
      requested: match setting {
        SettingChange::Set(value) => FieldValue::from(value),
        SettingChange::Remove => FieldValue::Removed,
      },
    });
  }
  differences
}

/// Failure of a complete cycle or construction, never a partially accepted report.
///
/// Validation can be retried by a loop-mode caller; storage failure is propagated
/// separately so it cannot be mistaken for stale network evidence.
#[derive(Debug, Error)]
pub enum DDNSControllerError {
  #[error("Storage error: {0}")]
  Storage(#[from] db::Error),
  #[error("Invalid declarations: {0}")]
  Validation(String),
}
