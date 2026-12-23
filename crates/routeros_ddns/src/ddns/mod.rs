//! Reconciliation of DNS declarations, desired records, and observed state.
//!
//! Current CLI and environment declarations together with fresh RouterOS
//! annotations are the inputs; stored observations are evidence, never
//! replacement configuration. Each accepted cycle builds a complete snapshot,
//! applies creates, updates, and authorized deletes when
//! [`CycleOptions::apply_changes`] is set, saves the snapshot, publishes it in
//! memory, and returns a [`CycleReport`]. A record is deleted only when its
//! RouterOS annotation is removed during the current run with effective
//! `NoDelete=false`, no RouterOS read gap occurred, and no other declaration
//! still requires it.
//!
//! See the [cycle walkthrough](../../../architecture.html#cycle),
//! [source-merging examples](../../../operator-guide.html#source-merging) and
//! [polling recovery rules](../../../operator-guide.html#polling-recovery).

use crate::db::{self, Store};
use crate::ddns::state::Source;
use crate::provider::{
  Change, NewRecord, Provider, ProviderError, RecordChange, RecordId, RequestPlan, SettingChange,
  SettingValue, WriteCheck,
};
use crate::telemetry;
use crate::telemetry::metrics::{
  self, CycleOutcome, OperationOutcome, ProviderOperation, StoreOperation,
};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{Display, Formatter, Write};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tracing::Instrument;
use tracing::field::Empty;

pub(crate) mod model;
pub mod state;

pub use model::{Interface, Subdomain, SubdomainConfig};
use state::{
  CurrentState, Declaration, DesiredRecord, HistoryAction, HistoryEntry, HistoryOutcome,
  ManagedRecord, Observation, Origin, PendingDeletion, ProviderRecord, RecordKey, RouterSnapshot,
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
  /// Reads all current `@ddns(...)` annotations from RouterOS interface
  /// comments, tagged with [`Source::Annotation`]. An empty successful result
  /// clears the previous current-run annotation baseline. The controller
  /// validates each declaration's provider settings against the provider.
  fn annotations(&self) -> impl Future<Output = Result<Vec<Subdomain>, RouterReadError>> + Send;
  /// Reads current IPv4 availability, including per-interface unavailability reasons.
  fn addresses(&self) -> impl Future<Output = Result<RouterSnapshot, RouterReadError>> + Send;
}

/// Distinguishes a failed RouterOS read from invalid router data.
///
/// [`Self::Read`] represents a transport, HTTP status, or JSON decoding failure;
/// the controller retains any previous observation as stale, emits a warning,
/// and blocks only dependent records.
///
/// [`Self::Invalid`] represents malformed live declarations or a reader contract
/// violation. When returned by [`RouterReader::annotations`], the controller
/// records a [`UserError`], keeps the last accepted annotations as stale, and
/// blocks only annotated records; when returned by [`RouterReader::addresses`],
/// the entire cycle fails with [`DDNSControllerError::Validation`] before saving
/// or publishing.
#[derive(Debug, Error)]
pub enum RouterReadError {
  #[error("{0}")]
  /// Transport, HTTP status, or decoding failure; never treated as proof that
  /// annotations or addresses were removed.
  Read(String),
  #[error("{0}")]
  /// Malformed live declarations or a reader contract violation.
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
  /// Strict mode (`--strict`). The first cycle is a pre-flight check: when it
  /// finds a [`UserError`] before writing, it applies nothing. Each [`UserError`]
  /// is printed with the notice that it will prevent the next start. Refusing to
  /// start is the caller's decision, after the first cycle ([`CycleReport::errors`]).
  pub strict: bool,
  /// How often the caller reads the provider. When set, construction and every
  /// cycle check that these periodic reads fit the provider's request limits
  /// (see [`check_request_budget`]); `None` skips the check.
  pub provider_reads_every: Option<Duration>,
  /// Whether each cycle applies its creates, updates, and authorized deletes at
  /// the DNS provider ([`Provider::apply`]). `false` (the default) only reports
  /// them as proposals, so a library user opts in to writes. `rosddns` sets it
  /// for a normal run and leaves it off for `preview`.
  pub apply_changes: bool,
  /// Whether the first cycle that applies changes asks the provider to prove
  /// write access first ([`Provider::check_writes`]). Default `true`; `rosddns`
  /// turns it off with `--skip-write-check`.
  pub write_check: bool,
}

impl Default for CycleOptions {
  /// Rejects cross-source overlaps, reads annotations, skips the budget check
  /// and applies nothing.
  fn default() -> Self {
    Self {
      overlap: OverlapPolicy::Reject,
      annotations: true,
      strict: false,
      provider_reads_every: None,
      apply_changes: false,
      write_check: true,
    }
  }
}

/// Planned action for one DNS record after comparing desired state with
/// provider observations.
///
/// [`Self::Create`], [`Self::Update`], and [`Self::Delete`] say what change the
/// record needs; [`RecordReport::write_status`] says whether the cycle applied
/// it. [`Self::Blocked`] means the evidence is missing, stale, ambiguous, or
/// invalid. [`Self::LeftUnmanaged`] means no current declaration requests the
/// record and deletion is not authorized, so the provider record is left alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordAction {
  /// No record exists at the provider; the record needs a creation.
  Create,
  /// The record differs from the requested fields; it needs an update.
  Update,
  /// The record matches every requested field.
  Unchanged,
  /// The evidence is missing, stale, ambiguous or invalid; nothing is proposed.
  /// [`RecordReport::reason`] says why.
  Blocked,
  /// No current declaration names the record; the application leaves it as it is.
  LeftUnmanaged,
  /// The record is deleted under the deletion rules: its annotation was removed
  /// in this run with `NoDelete=false`, and nothing else requires it. See the
  /// [deletion rules](../../../operator-guide.html#deletion).
  Delete,
}

impl Display for RecordAction {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    f.write_str(match self {
      Self::Create => "create (proposed, unapplied)",
      Self::Update => "update (proposed, unapplied)",
      Self::Unchanged => "unchanged (matches requested state)",
      Self::Blocked => "blocked",
      Self::LeftUnmanaged => "left unmanaged",
      Self::Delete => "delete (proposed, unapplied)",
    })
  }
}

/// What a cycle did with a record's [`RecordReport::change`].
///
/// Reports print it in the record line: `create (proposed, unapplied)`,
/// `created`, or `create failed`, and the same forms for an update or delete.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WriteStatus {
  /// Not applied: the cycle does not apply changes ([`CycleOptions::apply_changes`]
  /// is off, for example in `preview`), or a strict first cycle found a problem
  /// the user must fix ([`RecordReport::reason`] says so).
  Proposed,
  /// The provider applied the change; the stored observation is the record it
  /// returned.
  Applied,
  /// The provider refused the change or the request failed, with the reason. The
  /// record keeps its previous observation, marked stale, so no further write is
  /// proposed before the record is read again.
  Failed(String),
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
  /// The field name: `address`, `ttl` or a provider setting key.
  pub fn field(&self) -> &str {
    &self.field
  }

  /// The value the provider reports now.
  pub fn observed(&self) -> &FieldValue {
    &self.observed
  }

  /// The value the declarations request.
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

/// Per-record details and planned action for one normalized DNS name and IP version.
///
/// Holds all contributing declarations, the merged desired state with per-field
/// sources, the provider observation (including any stale or missing-read
/// error), field differences for updates, provider defaults for creates, and
/// any planned or applied [`Change`].
///
/// A formerly managed key has no desired record: if its RouterOS annotation was
/// removed during the current run with effective `NoDelete=false` (with no
/// RouterOS read gap and no remaining declaration), the report records
/// [`RecordAction::Delete`] with [`Change::Delete`]; otherwise it is reported
/// as [`RecordAction::LeftUnmanaged`] and left untouched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordReport {
  key: RecordKey,
  action: RecordAction,
  desired: Option<DesiredRecord>,
  observed: Observation<Vec<ProviderRecord>>,
  differences: Vec<FieldDifference>,
  create_defaults: Option<CreateDefaults>,
  change: Option<Change>,
  write: Option<WriteStatus>,
  adopted: Option<String>,
  reason: Option<String>,
  declarations: Vec<Declaration>,
}

impl RecordReport {
  /// The exact write for [`Provider::apply`]: [`Change::Create`] for a create,
  /// [`Change::Update`] with only the changed fields for an update,
  /// [`Change::Delete`] for a deletion the rules allow, `None` otherwise. The
  /// report's differences and text are derived from it.
  pub fn change(&self) -> Option<&Change> {
    self.change.as_ref()
  }

  /// What the cycle did with [`Self::change`]; `None` when there is no change.
  pub fn write_status(&self) -> Option<&WriteStatus> {
    self.write.as_ref()
  }

  /// The provider identifier of the existing record this cycle adopted, or
  /// would adopt in a cycle that applies nothing: the declared name had exactly
  /// one record and no ownership yet. An adopted record is updated like one the
  /// application created.
  pub fn adopted(&self) -> Option<&str> {
    self.adopted.as_deref()
  }

  /// The normalized name and IP version this report is about.
  pub fn key(&self) -> &RecordKey {
    &self.key
  }

  /// The planned action for this record.
  pub fn action(&self) -> RecordAction {
    self.action
  }

  /// The merged requested state; `None` for a record left unmanaged.
  pub fn desired(&self) -> Option<&DesiredRecord> {
    self.desired.as_ref()
  }

  /// The provider records found for the key, with the read error when the
  /// observation is stale or unknown. This is the evidence the cycle compared,
  /// read before any write; after an applied change the stored observation is
  /// the record the provider returned.
  pub fn observed(&self) -> &Observation<Vec<ProviderRecord>> {
    &self.observed
  }

  /// The requested fields that differ from the observation; empty unless the
  /// action is [`RecordAction::Update`].
  pub fn differences(&self) -> &[FieldDifference] {
    &self.differences
  }

  /// The provider defaults a proposed creation would receive; only for
  /// [`RecordAction::Create`].
  pub fn create_defaults(&self) -> Option<&CreateDefaults> {
    self.create_defaults.as_ref()
  }

  /// Why the record is blocked, why it is left unmanaged, or why its change is
  /// not applied.
  pub fn reason(&self) -> Option<&str> {
    self.reason.as_deref()
  }

  /// Every declaration that contributed to the desired state, from all sources.
  pub fn declarations(&self) -> &[Declaration] {
    &self.declarations
  }

  /// Short outcome text for this record, combining its planned action and write
  /// status (for example `created`, `update failed`, or `create (proposed, unapplied)`).
  pub fn action_summary(&self) -> String {
    action_text(self)
  }

  /// One-line description of [`Self::change`], when the record has a change.
  pub fn change_summary(&self) -> Option<String> {
    self.change.as_ref().map(|change| change_text(self, change))
  }
}

/// Complete outcome of one reconciliation cycle: sorted per-record reports,
/// deduplicated warnings, user-fixable errors, and external-change notices.
///
/// Derived equality compares every detail of the report—declarations, merged
/// desired fields, field sources, block reasons, provider observations, field
/// differences, create defaults, warnings, and errors—so callers can detect
/// any change between consecutive cycles.
/// See [report details](../../../operator-guide.html#reports).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CycleReport {
  records: Vec<RecordReport>,
  warnings: Vec<String>,
  errors: Vec<UserError>,
  strict: bool,
  applying: bool,
  external_changes: Vec<String>,
}

/// A problem the user can fix: an invalid declaration, a name the credentials do
/// not cover, credentials the provider rejected, or access it denied.
///
/// It blocks only the records it names (or, without a key, the annotations it
/// concerns); the rest of the cycle goes on. In strict mode a caller refuses to
/// start while the first cycle has any. Temporary, developer and unknown
/// provider failures are never user errors: they only block their records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserError {
  key: Option<RecordKey>,
  message: String,
}

impl UserError {
  /// The record concerned, when the problem is about one record.
  pub fn key(&self) -> Option<&RecordKey> {
    self.key.as_ref()
  }

  /// What is wrong and what the user can do, naming the provider when relevant.
  pub fn message(&self) -> &str {
    &self.message
  }
}

impl Display for UserError {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    f.write_str(&self.message)
  }
}

/// The subset of a [`CycleReport`] that should be shown when comparing against
/// a previous cycle.
///
/// External changes, user errors, and records whose write failed are always
/// included so repeating problems stay visible. Other warnings and records are
/// included only on the first cycle, when `full` is `true`, or when they
/// changed compared to `previous`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CycleReportDiff<'a> {
  full: bool,
  external_changes: &'a [String],
  errors: &'a [UserError],
  warnings: Vec<&'a str>,
  warnings_cleared: bool,
  records: Vec<&'a RecordReport>,
}

impl<'a> CycleReportDiff<'a> {
  /// Whether this cycle has nothing new or urgent to display.
  pub fn is_empty(&self) -> bool {
    !self.full
      && self.external_changes.is_empty()
      && self.errors.is_empty()
      && self.warnings.is_empty()
      && !self.warnings_cleared
      && self.records.is_empty()
  }

  /// Whether all records and warnings were selected (either `full` was
  /// requested or there was no previous cycle to compare against).
  pub fn is_full(&self) -> bool {
    self.full
  }

  /// Managed records changed outside this application in this cycle.
  ///
  /// Always populated when present so callers report ongoing external edits on
  /// every cycle.
  pub fn external_changes(&self) -> &'a [String] {
    self.external_changes
  }

  /// Problems the user can fix, always included on every cycle.
  pub fn errors(&self) -> &'a [UserError] {
    self.errors
  }

  /// Non-external warnings to show in this cycle (excluding
  /// [`Self::external_changes`], which are returned separately).
  pub fn warnings(&self) -> &[&'a str] {
    &self.warnings
  }

  /// Whether earlier non-external input or read warnings are now completely gone.
  pub fn warnings_cleared(&self) -> bool {
    self.warnings_cleared
  }

  /// Records to display in this cycle: all records when [`Self::is_full`] is
  /// `true`, otherwise records whose state changed or whose write failed.
  pub fn records(&self) -> &[&'a RecordReport] {
    &self.records
  }
}

impl CycleReport {
  /// Problems the user can fix, found in this cycle, in a stable order.
  pub fn errors(&self) -> &[UserError] {
    &self.errors
  }

  /// One report per record key, sorted by key.
  pub fn records(&self) -> &[RecordReport] {
    &self.records
  }

  /// Conditions worth printing that are not user errors, for example a stale
  /// router read or a merged overlap.
  pub fn warnings(&self) -> &[String] {
    &self.warnings
  }

  /// Managed records changed at the provider since the last provider read, one
  /// `WARNING: ...` line per record (see [`external_change`]). They are also in
  /// [`Self::warnings`]; unlike those, a caller should print them in every cycle
  /// that finds them, because the change repeats while two writers disagree.
  pub fn external_changes(&self) -> &[String] {
    &self.external_changes
  }

  /// Whether strict mode was active for this cycle.
  pub fn is_strict(&self) -> bool {
    self.strict
  }

  /// Whether this cycle applied changes at the provider (`false` in `preview`).
  pub fn is_applying(&self) -> bool {
    self.applying
  }

  /// Warnings in this report that are not external-change notices.
  fn non_external_warnings(&self) -> Vec<&str> {
    self
      .warnings
      .iter()
      .filter(|warning| !self.external_changes.contains(warning))
      .map(String::as_str)
      .collect()
  }

  /// Choose which records, warnings, errors, and external-change notices to
  /// display when comparing this cycle against `previous`.
  ///
  /// Passing `previous = None` or `full = true` includes every record and
  /// warning. Otherwise unchanged records and unchanged non-external warnings
  /// are omitted, while external changes, user errors, failed writes, and
  /// cleared input or read warnings remain visible.
  pub fn diff<'a>(&'a self, previous: Option<&Self>, full: bool) -> CycleReportDiff<'a> {
    let full = full || previous.is_none();
    let records: Vec<&RecordReport> = self
      .records
      .iter()
      .filter(|record| {
        full
          || matches!(record.write, Some(WriteStatus::Failed(_)))
          || previous.is_none_or(|previous| {
            previous.records.iter().find(|old| old.key == record.key) != Some(*record)
          })
      })
      .collect();
    // Compare only non-external warnings for change suppression; external
    // changes are reported on every cycle regardless of whether they repeat.
    let current_warnings = self.non_external_warnings();
    let warnings_changed =
      previous.is_none_or(|old| old.non_external_warnings() != current_warnings);
    let warnings = if full || warnings_changed {
      current_warnings
    } else {
      Vec::new()
    };
    let warnings_cleared = !full && warnings_changed && warnings.is_empty();
    CycleReportDiff {
      full,
      external_changes: &self.external_changes,
      errors: &self.errors,
      warnings,
      warnings_cleared,
      records,
    }
  }

  /// Format the parts of this cycle selected by [`Self::diff`] as plain text.
  ///
  /// Returns an empty string when nothing changed and no external change, user
  /// error, failed write, or cleared warning needs attention. Recovery after a
  /// rejected cycle is owned by the caller: pass `None` to force a full report
  /// even if the state matches the last accepted cycle.
  pub fn render(&self, previous: Option<&Self>, full: bool) -> String {
    // 1. Select only the items that changed or need ongoing attention.
    let diff = self.diff(previous, full);
    if diff.is_empty() {
      return String::new();
    }

    // 2. Write the cycle banner, user errors, external changes, and warnings.
    let mut output = String::from(if self.applying {
      "DNS reconciliation; creates and updates are applied at the provider.\n"
    } else {
      "Read-only DNS reconciliation; all proposals are unapplied.\n"
    });
    for error in diff.errors() {
      let notice = if self.strict {
        " In strict mode, this error will prevent the next start."
      } else {
        ""
      };
      writeln!(
        output,
        "Error: {}.{notice}",
        error.message.trim_end_matches('.')
      )
      .expect("writing to String cannot fail");
    }
    for change in diff.external_changes() {
      let message = change.strip_prefix("WARNING: ").unwrap_or(change);
      writeln!(output, "Warning: {message}").expect("writing to String cannot fail");
    }
    for warning in diff.warnings() {
      let message = warning.strip_prefix("WARNING: ").unwrap_or(warning);
      writeln!(output, "Warning: {message}").expect("writing to String cannot fail");
    }
    if diff.warnings_cleared() {
      output.push_str("Previous input/read warnings have cleared.\n");
    }
    if diff.is_full() && diff.records().is_empty() {
      output.push_str("No managed or formerly managed records.\n");
    }

    // 3. Render each selected record: outcome, inputs, desired target,
    //    observed provider records, and any proposed/applied/failed write.
    for record in diff.records() {
      writeln!(
        output,
        "{} IPv{}: {}",
        record.key.name,
        record.key.ip_version,
        action_text(record)
      )
      .expect("writing to String cannot fail");
      if let Some(reason) = &record.reason {
        writeln!(output, "  Reason: {reason}").expect("writing to String cannot fail");
      }
      if let Some(id) = &record.adopted {
        writeln!(
          output,
          "  {} existing record {id} for {} (created outside this application)",
          if self.applying {
            "Adopted"
          } else {
            "Would adopt"
          },
          record.key.name
        )
        .expect("writing to String cannot fail");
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
        // A blocked record keeps its merged values for the explanation, but nothing
        // of them is written, for example after a rejected overlap.
        let label = if record.action == RecordAction::Blocked {
          "Desired (not applied while blocked)"
        } else {
          "Desired"
        };
        writeln!(
          output,
          "  {label}: interface={:?}, address={:?}, ttl={:?}, NoDelete={}{}",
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
        let text = change_text(record, change);
        match &record.write {
          Some(WriteStatus::Applied) => writeln!(output, "  Applied change: {text}"),
          Some(WriteStatus::Failed(error)) => {
            writeln!(output, "  Failed change: {text}; error: {error}")
          }
          _ => writeln!(output, "  Proposed change (unapplied): {text}"),
        }
        .expect("writing to String cannot fail");
      }
    }
    output
  }
}

/// The record line's action: the planned action combined with what the cycle
/// did with the change, for example `created`, `update failed`, or
/// `create (proposed, unapplied)`.
fn action_text(record: &RecordReport) -> String {
  let verb = match record.action {
    RecordAction::Create => "create",
    RecordAction::Update => "update",
    RecordAction::Delete => "delete",
    action => return action.to_string(),
  };
  match &record.write {
    Some(WriteStatus::Applied) => format!("{verb}d"),
    Some(WriteStatus::Failed(_)) => format!("{verb} failed"),
    _ => record.action.to_string(),
  }
}

/// One line for a proposed write, for example
/// `update zone/1: address "192.0.2.1" -> "192.0.2.10", comment removed` or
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

/// Stateful reconciliation controller linking RouterOS reads, a DNS provider,
/// and persisted snapshot storage.
///
/// RouterOS is read-only and never mutated. When [`CycleOptions::apply_changes`]
/// is `true`, each accepted cycle sends creates, updates, and authorized deletes
/// to the DNS provider before saving the updated snapshot; when `false`, the
/// controller runs in read-only preview mode and only proposes changes.
///
/// Failed validation or storage leaves the controller's in-memory state and
/// annotation baseline intact, though provider writes sent before a storage
/// failure cannot be undone (the next cycle reads them back as existing
/// records).
///
/// Generic over the store `S`, the RouterOS reader `R`, and the DNS provider `P`
/// (static dispatch). All three are held in an `Arc` so the caller can keep a
/// handle to the same instance.
pub struct DDNSController<S, R, P> {
  store: Arc<S>,
  router: Arc<R>,
  provider: Arc<P>,
  options: CycleOptions,
  inputs: Vec<Declaration>,
  invalid_inputs: Vec<InvalidDeclaration>,
  annotations: Option<Vec<Declaration>>,
  invalid_annotations: Vec<InvalidDeclaration>,
  /// The declared names of the last credential check and its user errors.
  coverage: Option<(BTreeSet<RecordKey>, Vec<UserError>)>,
  /// User errors of the last provider read, kept until the next read.
  read_errors: Vec<UserError>,
  /// User errors of the last writes, kept until the next provider read, which
  /// comes before another attempt.
  write_errors: Vec<UserError>,
  state: CurrentState,
  initialized: bool,
  /// A RouterOS read failed since the last successful annotation read, so the
  /// next successful read is a fresh baseline that authorizes no deletion.
  router_gap: bool,
  /// Pending deletions of the previous run, cancelled at construction; each is
  /// cleared once a successful read shows whether its record still exists.
  restart_cancelled: BTreeSet<RecordKey>,
}

impl<S: Store, R: RouterReader, P: Provider> DDNSController<S, R, P> {
  /// Takes the current startup declarations, then loads the stored observation baseline.
  ///
  /// Accepts CLI and environment inputs, not historical or pre-supplied
  /// annotation declarations. Invalid declarations do not fail construction:
  /// the first cycle blocks their records and reports them
  /// ([`CycleReport::errors`]), so a strict caller can list every problem at
  /// once. Construction fails only when an annotation is passed as a startup
  /// input, when periodic reads exceed the provider's request budget, or on a
  /// storage error. Construction performs no router or provider reads and
  /// activates no stored annotation baseline. Current inputs replace historical
  /// inputs on the first accepted cycle; persisted observations still support
  /// stale evidence and formerly managed reporting. The caller must run
  /// [`Store::check_provider`] before constructing this controller.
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
    let (desired, _, _) = merge_declarations(&declarations, &[], options, provider.as_ref());
    let started = std::time::Instant::now();
    let loaded = store.load().await;
    metrics::record_store_operation(StoreOperation::Load, loaded.is_ok(), started.elapsed());
    let mut state = loaded?;
    // A pending deletion never stays authorized across a restart: cancel them
    // all; the first successful reads decide what to report.
    let restart_cancelled: BTreeSet<RecordKey> = state.pending_deletions.keys().cloned().collect();
    state.pending_deletions.clear();
    if let Some(interval) = options.provider_reads_every {
      // The first cycle reads the declared names and the formerly managed ones.
      let names: BTreeSet<RecordKey> = desired
        .iter()
        .map(|record| record.key.clone())
        .chain(state.unmanaged.iter().cloned())
        .collect();
      let names: Vec<_> = names.into_iter().collect();
      let writes = worst_case_writes(options, desired.iter().map(|record| &record.key));
      check_request_budget(provider.as_ref(), &names, &writes, interval)
        .map_err(DDNSControllerError::Validation)?;
    }
    Ok(Self {
      store,
      router,
      provider,
      options,
      inputs: declarations,
      invalid_inputs: Vec::new(),
      annotations: None,
      invalid_annotations: Vec::new(),
      coverage: None,
      read_errors: Vec::new(),
      write_errors: Vec::new(),
      state,
      initialized: false,
      router_gap: false,
      restart_cancelled,
    })
  }

  /// The options this controller was built with.
  pub fn options(&self) -> &CycleOptions {
    &self.options
  }

  /// CLI or environment declarations that the provider refused
  /// ([`declarations_for`]). Their records are blocked and reported as
  /// [`UserError`]s in every cycle, while the valid declarations are reconciled.
  pub fn with_invalid_inputs(mut self, invalid: Vec<InvalidDeclaration>) -> Self {
    self.invalid_inputs = invalid;
    self
  }

  /// Ask the provider whether the credentials cover the declared names
  /// ([`Provider::check_credentials`]) at the first cycle and whenever the set of
  /// declared names changes, then block the names it reports.
  ///
  /// A failed annotation read keeps the last accepted annotations, so it never
  /// looks like a change to an empty set. When the check itself fails, nothing is
  /// blocked, a warning says so, and the next cycle asks again; the reads still
  /// show which names work.
  async fn check_credentials(
    &self,
    coverage: &mut Option<(BTreeSet<RecordKey>, Vec<UserError>)>,
    desired: &mut [DesiredRecord],
    warnings: &mut Vec<String>,
  ) {
    // 1. Re-run the provider credential check only on the first cycle or when
    //    the set of declared record keys changed.
    let names: BTreeSet<RecordKey> = desired.iter().map(|record| record.key.clone()).collect();
    if coverage
      .as_ref()
      .is_none_or(|(checked, _)| *checked != names)
    {
      let list: Vec<RecordKey> = names.iter().cloned().collect();
      let span = tracing::info_span!(
        "rosddns.provider.credentials.check",
        rosddns.provider.name = self.provider.name(),
        rosddns.record.count = telemetry::count(list.len()),
        error.type = Empty,
        otel.status_code = Empty,
      );
      let started = std::time::Instant::now();
      let checked = self
        .provider
        .check_credentials(&list)
        .instrument(span.clone())
        .await;
      metrics::record_provider_operation(
        self.provider.name(),
        ProviderOperation::CredentialsCheck,
        match &checked {
          Ok(uncovered) => OperationOutcome::completed(!uncovered.is_empty()),
          Err(error) => OperationOutcome::Failed(telemetry::provider_error_type(error)),
        },
        started.elapsed(),
      );
      if let Err(error) = &checked {
        telemetry::record_error(&span, telemetry::provider_error_type(error));
      }

      // 2. Partition per-name failures into cached user-fixable errors vs
      //    warnings; if the check itself failed, clear the cache so the next
      //    cycle retries.
      match checked {
        Ok(uncovered) => {
          let mut errors = Vec::new();
          for (key, error) in uncovered {
            let message = format!(
              "Cannot manage {} with provider {}: {error}",
              key.name,
              self.provider.name()
            );
            if user_fixable(&error) {
              errors.push(UserError {
                key: Some(key),
                message,
              });
            } else {
              warnings.push(message);
            }
          }
          *coverage = Some((names, errors));
        }
        Err(error) => {
          warnings.push(format!(
            "The credential check with provider {} failed; the reads show which names work: {error}",
            self.provider.name()
          ));
          *coverage = None;
        }
      }
    }

    // 3. Block every desired record whose key failed the credential check.
    let Some((_, errors)) = coverage.as_ref() else {
      return;
    };
    for record in desired {
      let reasons: Vec<&str> = errors
        .iter()
        .filter(|error| error.key.as_ref() == Some(&record.key))
        .map(|error| error.message.as_str())
        .collect();
      if !reasons.is_empty() {
        let reasons = reasons.join("; ");
        record.blocked = Some(match record.blocked.take() {
          Some(previous) => format!("{previous}; {reasons}"),
          None => reasons,
        });
      }
    }
  }

  /// Ask the provider to prove write access for the declared names that are not
  /// blocked yet ([`Provider::check_writes`]), in the first cycle of a run that
  /// applies changes.
  ///
  /// A failure the user can fix blocks its names in this cycle and becomes a
  /// [`UserError`], so a strict start is refused before anything is written.
  /// Other failures, a check that cannot run, and a provider without the check
  /// are warnings: the first writes then show whether writing works.
  async fn check_writes(
    &self,
    desired: &mut [DesiredRecord],
    warnings: &mut Vec<String>,
    errors: &mut Vec<UserError>,
  ) {
    let names: Vec<RecordKey> = desired
      .iter()
      .filter(|record| record.blocked.is_none())
      .map(|record| record.key.clone())
      .collect();
    if names.is_empty() {
      return;
    }
    let provider = self.provider.name();
    let span = tracing::info_span!(
      "rosddns.provider.write_check",
      rosddns.provider.name = provider,
      rosddns.record.count = telemetry::count(names.len()),
      error.type = Empty,
      otel.status_code = Empty,
    );
    let started = std::time::Instant::now();
    let checked = self
      .provider
      .check_writes(&names)
      .instrument(span.clone())
      .await;
    metrics::record_provider_operation(
      provider,
      ProviderOperation::WriteCheck,
      match &checked {
        Ok(WriteCheck::Unsupported) => OperationOutcome::Unsupported,
        Ok(WriteCheck::Checked(failures)) => OperationOutcome::completed(!failures.is_empty()),
        Err(error) => OperationOutcome::Failed(telemetry::provider_error_type(error)),
      },
      started.elapsed(),
    );
    if let Err(error) = &checked {
      telemetry::record_error(&span, telemetry::provider_error_type(error));
    }
    match checked {
      Ok(WriteCheck::Unsupported) => {
        warnings.push(format!(
          "Provider {provider} does not support the write check; the first writes show whether writing works"
        ));
      }
      Ok(WriteCheck::Checked(failures)) => {
        if failures.is_empty() {
          // The only sign of a passed check: the probe leaves nothing behind.
          tracing::info!(
            "Write check passed: provider {provider} can write the zones of {} names",
            names.len()
          );
        }
        for (key, error) in failures {
          let message = format!("Cannot write {} at provider {provider}: {error}", key.name);
          if !user_fixable(&error) {
            warnings.push(message);
            continue;
          }
          if let Some(record) = desired.iter_mut().find(|record| record.key == key) {
            record.blocked = Some(match record.blocked.take() {
              Some(previous) => format!("{previous}; {message}"),
              None => message.clone(),
            });
          }
          errors.push(UserError {
            key: Some(key),
            message,
          });
        }
      }
      Err(error) => warnings.push(format!(
        "The write check with provider {provider} failed; the first writes show whether writing works: {error}"
      )),
    }
  }

  /// One complete finite reconciliation, including a fresh provider read.
  pub async fn sync(&mut self) -> Result<CycleReport, DDNSControllerError> {
    self.poll(true).await
  }

  /// Runs one reconciliation cycle, optionally refreshing DNS provider state.
  ///
  /// Router polling and periodic provider reads can run on different intervals:
  /// input changes and the first cycle always force a provider refresh even
  /// when `refresh_provider` is `false`.
  ///
  /// Processing order is: read RouterOS annotations, validate and merge
  /// declarations, check provider credentials (and run the one-time write
  /// probe on the first applying cycle), read RouterOS addresses, refresh
  /// provider observations if needed, plan record actions and deletions, apply
  /// writes (only when [`CycleOptions::apply_changes`] is `true`), then save
  /// the snapshot and write history.
  ///
  /// Adoption: a declared name with exactly one provider record and no ownership
  /// yet adopts that record (stored in `managed` with origin `adopted`), unless
  /// another name already owns it.
  ///
  /// Writes: every create, update, and authorized delete goes to one
  /// [`Provider::apply`] call. In strict mode the first cycle writes nothing
  /// when it finds a [`UserError`] before writing. An applied create or update
  /// stores the record the provider returned as the new observation; a create
  /// also records ownership. A failed write is not retried inside the same
  /// cycle: its observation is marked stale, so the record is read again before
  /// another attempt. An update that receives [`ProviderError::NotFound`] ends
  /// ownership. The snapshot is saved after the writes.
  ///
  /// Errors are confined: an invalid declaration, an unreadable annotation
  /// comment, a name the credentials do not cover, rejected credentials or denied
  /// access, and a write refused for one of those reasons block only the records
  /// they concern and are returned as [`CycleReport::errors`] in every cycle; the
  /// other records are reconciled. Other write failures are warnings. Only a
  /// reader contract violation, an invalid address read, a request budget
  /// exceeded by the reads and worst-case writes, or a storage failure rejects
  /// the whole cycle; then nothing is published or saved. Writes already sent
  /// before a storage failure cannot be undone; the next cycle reads them back
  /// as existing records.
  ///
  /// A failed annotation read retains only a baseline successfully accepted in
  /// this run, never historical annotations from before a restart, and blocks
  /// annotated records. A failed router address read retains the previous
  /// snapshot as stale evidence but clears usable desired addresses. Missing,
  /// disabled, or ambiguous interface addresses block dependent records in
  /// every strict-mode setting.
  ///
  /// Provider reads are forced by the first accepted cycle, changed declarations,
  /// or changed desired state, even when `refresh_provider` is `false`. Otherwise
  /// cached observations remain usable between scheduled reads. Failed refreshes
  /// preserve stale records and block proposals; successful empty reads can
  /// propose creation. Formerly managed keys remain visible and are read; when a
  /// RouterOS annotation disappears during the current run with effective
  /// `NoDelete=false` (with no RouterOS read gap and no remaining declaration),
  /// the controller authorizes deleting the managed record
  /// ([`RecordAction::Delete`]), while all other formerly managed keys are
  /// reported as [`RecordAction::LeftUnmanaged`] and left untouched.
  /// See [observation lifecycle](../../../architecture.html#observation-lifecycle).
  ///
  /// Each call runs in a `rosddns.cycle` span and is recorded in the cycle metrics;
  /// see [`crate::telemetry`], the [span tree](../../../observability.html#spans)
  /// and the [metrics](../../../observability.html#metrics).
  pub async fn poll(&mut self, refresh_provider: bool) -> Result<CycleReport, DDNSControllerError> {
    self.poll_with(refresh_provider, |_| {}).await
  }

  /// Runs one cycle like [`Self::poll`], then invokes `observe` inside the
  /// `rosddns.cycle` span before the span closes.
  ///
  /// Callers that emit `tracing` events from the report use this method so that
  /// those log events carry the cycle's trace and span identifiers.
  pub async fn poll_with<F>(
    &mut self,
    refresh_provider: bool,
    observe: F,
  ) -> Result<CycleReport, DDNSControllerError>
  where
    F: FnOnce(&Result<CycleReport, DDNSControllerError>),
  {
    let span = tracing::info_span!(
      "rosddns.cycle",
      rosddns.cycle.provider_refresh = Empty,
      rosddns.cycle.applying = Empty,
      rosddns.cycle.records = Empty,
      rosddns.cycle.errors = Empty,
      rosddns.cycle.warnings = Empty,
      error.type = Empty,
      otel.status_code = Empty,
    );
    let started = std::time::Instant::now();
    let result = self.cycle(refresh_provider).instrument(span.clone()).await;
    let outcome = match &result {
      Ok(report) => {
        metrics::record_records(&report.records);
        span.record(
          "rosddns.cycle.records",
          telemetry::count(report.records.len()),
        );
        span.record(
          "rosddns.cycle.errors",
          telemetry::count(report.errors.len()),
        );
        span.record(
          "rosddns.cycle.warnings",
          telemetry::count(report.warnings.len()),
        );
        if report.errors.is_empty() {
          CycleOutcome::Completed
        } else {
          CycleOutcome::CompletedWithErrors
        }
      }
      Err(error) => {
        let error_type = match error {
          DDNSControllerError::Storage(_) => "storage",
          DDNSControllerError::Validation(_) => "validation",
        };
        telemetry::record_error(&span, error_type);
        CycleOutcome::Failed(error_type)
      }
    };
    metrics::record_cycle(outcome, started.elapsed());
    span.in_scope(|| observe(&result));
    result
  }

  /// The cycle of [`Self::poll`], inside its span.
  async fn cycle(&mut self, refresh_provider: bool) -> Result<CycleReport, DDNSControllerError> {
    // 1. Stage mutable controller fields locally so a storage failure,
    //    validation error, or failed strict pre-flight leaves `self` unchanged.
    let mut annotations = self.annotations.clone();
    let mut invalid_annotations = self.invalid_annotations.clone();
    let mut coverage = self.coverage.clone();
    let mut read_errors = self.read_errors.clone();
    let mut write_errors = self.write_errors.clone();
    let mut restart_cancelled = self.restart_cancelled.clone();
    let mut annotation_failure = None;
    let mut errors = Vec::new();

    // 2. Read RouterOS `@ddns(...)` annotations (when enabled) and validate
    //    their provider settings before merging with CLI/environment inputs.
    if self.options.annotations {
      let span = tracing::info_span!(
        "rosddns.router.annotations.read",
        error.type = Empty,
        otel.status_code = Empty,
      );
      let result = self.router.annotations().instrument(span.clone()).await;
      record_router_error(&span, &result);
      match result {
        Ok(current) => {
          if current
            .iter()
            .any(|subdomain| *subdomain.source() != Source::Annotation)
          {
            return Err(DDNSControllerError::Validation(
              "Router annotations must identify their source as Annotation".into(),
            ));
          }
          let (mut current, invalid) = declarations_for(&current, self.provider.as_ref());
          sort_declarations(&mut current);
          annotations = Some(current);
          invalid_annotations = invalid;
        }
        Err(RouterReadError::Read(error)) => annotation_failure = Some(error),
        // An unreadable comment is confined like a failed read: the last accepted
        // annotations stay, as stale, and only the records they declare are blocked.
        Err(RouterReadError::Invalid(error)) => {
          errors.push(UserError {
            key: None,
            message: format!("RouterOS annotations cannot be used: {error}"),
          });
          annotation_failure = Some(error);
        }
      }
    }

    // 3. Combine CLI/environment inputs with active annotations, merge
    //    per-field settings by source priority, and collect configuration errors.
    // The keys of this cycle's annotations, refused ones included, when the
    // read succeeded: the evidence for an observed annotation removal.
    let current_annotations: Option<BTreeSet<RecordKey>> = (self.options.annotations
      && annotation_failure.is_none())
    .then(|| annotation_keys(annotations.as_deref(), &invalid_annotations));
    let mut declarations = self.inputs.clone();
    if let Some(annotations) = &annotations {
      declarations.extend(annotations.iter().cloned());
    }
    sort_declarations(&mut declarations);
    let invalid: Vec<InvalidDeclaration> = self
      .invalid_inputs
      .iter()
      .chain(&invalid_annotations)
      .cloned()
      .collect();
    let (mut desired, mut warnings, declaration_errors) = merge_declarations(
      &declarations,
      &invalid,
      self.options,
      self.provider.as_ref(),
    );
    // A duplicate within one source is reported above; only the first one of
    // each (record, source) is kept, as storage has one row per pair.
    declarations.dedup_by(|later, first| later.key == first.key && later.source == first.source);
    errors.extend(declaration_errors);

    // 4. Verify provider credential coverage and, on the first applying cycle,
    //    prove write access before sending any real changes.
    self
      .check_credentials(&mut coverage, &mut desired, &mut warnings)
      .await;
    if let Some((_, coverage_errors)) = &coverage {
      errors.extend(coverage_errors.iter().cloned());
    }
    if self.options.apply_changes && self.options.write_check && !self.initialized {
      self
        .check_writes(&mut desired, &mut warnings, &mut errors)
        .await;
    }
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

    // 5. Read RouterOS interface addresses and populate each desired record's
    //    IPv4 target (or block it when the interface is unavailable or stale).
    let span = tracing::info_span!(
      "rosddns.router.addresses.read",
      error.type = Empty,
      otel.status_code = Empty,
    );
    let result = self.router.addresses().instrument(span.clone()).await;
    record_router_error(&span, &result);
    let router = match result {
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
      // A configuration or credential problem found above stays the first reason.
      let mut blocked: Vec<String> = record.blocked.take().into_iter().collect();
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

    // 6. Compute unmanaged keys, check the periodic request budget, and refresh
    //    provider observations when scheduled or when declarations/desired state changed.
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
      let writes = worst_case_writes(self.options, desired.iter().map(|record| &record.key));
      check_request_budget(self.provider.as_ref(), &names, &writes, interval)
        .map_err(DDNSControllerError::Validation)?;
    }
    let refresh_provider = refresh_provider
      || !self.initialized
      || declarations != self.state.declarations
      || desired != self.state.desired;
    tracing::Span::current().record("rosddns.cycle.provider_refresh", refresh_provider);
    let mut observations = self.state.provider.clone();
    observations.retain(|key, _| keys.contains(key));
    // Keys read successfully in this cycle, for the external-change check.
    let mut fresh: BTreeSet<RecordKey> = BTreeSet::new();
    if refresh_provider {
      // One read for every key: the provider decides how failures are scoped,
      // and a failed name keeps its previous value as stale evidence.
      // A name with a configuration or credential error is not read: the read
      // could not succeed, and its request would count against the limits.
      let skipped: BTreeSet<&RecordKey> = errors
        .iter()
        .filter_map(|error| error.key.as_ref())
        .collect();
      let names: Vec<RecordKey> = keys
        .iter()
        .filter(|key| !skipped.contains(key))
        .cloned()
        .collect();
      let declared: BTreeSet<&RecordKey> = desired.iter().map(|record| &record.key).collect();
      read_errors.clear();
      // The fresh read comes before any new attempt, which reports its own errors.
      write_errors.clear();
      let mut read_error = |key: &RecordKey, error: &ProviderError| {
        if user_fixable(error) && declared.contains(key) {
          read_errors.push(UserError {
            key: Some(key.clone()),
            message: format!(
              "Cannot read {} from provider {}: {error}",
              key.name,
              self.provider.name()
            ),
          });
        }
        error.to_string()
      };
      let span = tracing::info_span!(
        "rosddns.provider.read",
        rosddns.provider.name = self.provider.name(),
        rosddns.record.count = telemetry::count(names.len()),
        error.type = Empty,
        otel.status_code = Empty,
      );
      let started = std::time::Instant::now();
      let result = self.provider.read(&names).instrument(span.clone()).await;
      metrics::record_provider_operation(
        self.provider.name(),
        ProviderOperation::Read,
        match &result {
          Ok(result) => OperationOutcome::completed(!result.failures.is_empty()),
          Err(error) => OperationOutcome::Failed(telemetry::provider_error_type(error)),
        },
        started.elapsed(),
      );
      if let Err(error) = &result {
        telemetry::record_error(&span, telemetry::provider_error_type(error));
      }
      let (mut found, failures) = match result {
        Ok(result) => (
          result.records,
          result
            .failures
            .iter()
            .map(|(key, error)| (key.clone(), read_error(key, error)))
            .collect::<BTreeMap<_, _>>(),
        ),
        Err(error) => (
          Vec::new(),
          names
            .iter()
            .map(|key| (key.clone(), read_error(key, &error)))
            .collect::<BTreeMap<_, _>>(),
        ),
      };
      found.retain(|record| record.address.is_ipv4());
      for key in &names {
        let observation = match failures.get(key) {
          Some(error) => Observation::failed(
            observations
              .get(key)
              .and_then(|observation| observation.value.clone()),
            error.clone(),
          ),
          None => {
            fresh.insert(key.clone());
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

    // 7. Plan record actions, detect external edits, adopt unambiguous existing
    //    records, and evaluate deletion rules synchronously inside `rosddns.plan`.
    let plan = tracing::info_span!(
      "rosddns.plan",
      rosddns.record.count = telemetry::count(keys.len()),
      rosddns.change.count = Empty,
    );
    let planning = plan.enter();
    // Ownership and pending deletions change below: adoption, the deletion
    // rules and the writes.
    let mut state = CurrentState {
      declarations,
      desired,
      router,
      provider: observations,
      unmanaged,
      managed: self.state.managed.clone(),
      pending_deletions: self.state.pending_deletions.clone(),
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
    let external_changes = self.external_changes(&records, &fresh);
    // Keep the exact external-change lines in `warnings` so callers can match
    // `CycleReport::external_changes` against `CycleReport::warnings` directly.
    warnings.extend(external_changes.iter().cloned());
    // Strict mode: the first cycle is the pre-flight check. When it finds a
    // problem the user must fix, it writes nothing, leaves the database and
    // controller state untouched, and the caller refuses to start.
    let preflight_failed =
      self.options.strict && !self.initialized && !(errors.is_empty() && read_errors.is_empty());
    let applying = self.options.apply_changes && !preflight_failed;
    Self::adopt(&mut state, &mut records, applying);
    let router_failed = annotation_failure.is_some() || state.router.error.is_some();
    self.plan_deletions(
      &mut state,
      &mut records,
      Deletions {
        current_annotations: current_annotations.as_ref(),
        router_failed,
        applying,
        refresh_provider,
        fresh: &fresh,
      },
      &mut restart_cancelled,
      &mut write_errors,
      &mut warnings,
    );
    let mut writable = Vec::new();
    for (index, record) in records.iter_mut().enumerate() {
      if record.change.is_none() {
        continue;
      }
      record.write = Some(WriteStatus::Proposed);
      if self.options.apply_changes && preflight_failed {
        record.reason = Some(STRICT_PREFLIGHT.into());
      }
      writable.push(index);
    }
    plan.record("rosddns.change.count", telemetry::count(writable.len()));
    drop(planning);
    tracing::Span::current().record("rosddns.cycle.applying", applying);

    // 8. Send all planned creates, updates, and deletes in one provider call
    //    when writes are enabled and strict pre-flight succeeded.
    if applying && !writable.is_empty() {
      self
        .apply(
          &mut state,
          &mut records,
          &writable,
          &mut warnings,
          &mut write_errors,
        )
        .await?;
    }
    errors.extend(read_errors.iter().cloned());
    errors.extend(write_errors.iter().cloned());
    errors.sort_by(|a, b| (&a.key, &a.message).cmp(&(&b.key, &b.message)));
    errors.dedup();

    // 9. Persist the snapshot (skipping no-op rewrites after initialization),
    //    append write history, and commit staged controller state.
    if !preflight_failed {
      // Skip rewriting the snapshot when nothing changed after the first cycle:
      // otherwise polling every 5 seconds turns into ~121,000 full delete+insert
      // transactions per week on SurrealDB.
      if !self.initialized || state != self.state {
        let span = tracing::info_span!(
          "rosddns.store.save",
          error.type = Empty,
          otel.status_code = Empty,
        );
        let started = std::time::Instant::now();
        let saved = self.store.save(&state).instrument(span.clone()).await;
        metrics::record_store_operation(StoreOperation::Save, saved.is_ok(), started.elapsed());
        if saved.is_err() {
          telemetry::record_error(&span, "storage");
        }
        saved?;
      }
      // History records what the cycle changed, after the snapshot is saved; it
      // is not part of the snapshot, so a failure here only warns.
      if applying {
        let entries = history_entries(&records);
        if !entries.is_empty() {
          let span = tracing::info_span!(
            "rosddns.store.history.append",
            rosddns.history.entries = telemetry::count(entries.len()),
            error.type = Empty,
            otel.status_code = Empty,
          );
          let started = std::time::Instant::now();
          let appended = self
            .store
            .append_history(&entries)
            .instrument(span.clone())
            .await;
          metrics::record_store_operation(
            StoreOperation::AppendHistory,
            appended.is_ok(),
            started.elapsed(),
          );
          if let Err(error) = appended {
            telemetry::record_error(&span, "storage");
            warnings.push(format!(
              "The changes of this cycle are applied but not recorded in the history: {error}"
            ));
          }
        }
      }
      // Commit all staged controller state only after persistence succeeds.
      self.state = state;
      if router_failed {
        self.router_gap = true;
      } else if current_annotations.is_some() {
        self.router_gap = false;
      }
      self.annotations = annotations;
      self.invalid_annotations = invalid_annotations;
      self.coverage = coverage;
      self.read_errors = read_errors;
      self.write_errors = write_errors;
      self.restart_cancelled = restart_cancelled;
      self.initialized = true;
    }
    warnings.sort();
    warnings.dedup();
    Ok(CycleReport {
      records,
      warnings,
      errors,
      strict: self.options.strict,
      applying,
      external_changes,
    })
  }

  /// The warnings for managed records that changed at the provider since the
  /// last stored observation, one per record, in key order.
  ///
  /// A record is compared only when it was managed before this cycle, was read
  /// successfully in this cycle (`fresh`), and has a stored successful
  /// observation of exactly one record. The first cycle compares nothing. The
  /// application's own write is stored as the observation, so it never warns.
  fn external_changes(&self, records: &[RecordReport], fresh: &BTreeSet<RecordKey>) -> Vec<String> {
    if !self.initialized {
      return Vec::new();
    }
    let declared: BTreeSet<&str> = self
      .provider
      .settings()
      .iter()
      .map(|spec| spec.key)
      .collect();
    let mut changes = Vec::new();
    for record in records {
      if !fresh.contains(&record.key) || !self.state.managed.contains_key(&record.key) {
        continue;
      }
      let previous = self
        .state
        .provider
        .get(&record.key)
        .filter(|observation| observation.error.is_none())
        .and_then(|observation| observation.value.as_deref());
      let (Some([previous]), Some([current])) = (previous, record.observed.value.as_deref()) else {
        continue;
      };
      let differences = external_change(previous, current, &declared);
      if differences.is_empty() {
        continue;
      }
      let fields: Vec<String> = differences
        .iter()
        .map(|difference| {
          format!(
            "{} {} -> {}",
            difference.field, difference.observed, difference.requested
          )
        })
        .collect();
      let mut message = format!(
        "WARNING: {} was changed outside this application since the last provider read ({}). Is another application or person also managing this record?",
        record.key.name,
        fields.join(", ")
      );
      if record.change.is_some() {
        message.push_str(" This application will set it back to the declared values.");
      }
      changes.push(message);
    }
    changes
  }

  /// Apply the deletion rules to this cycle's records.
  ///
  /// - A pending deletion of the previous run was cancelled at construction.
  ///   Once a successful read shows its record, the record is kept with a
  ///   warning (left unmanaged unless a declaration requires it); a successful
  ///   read without it just clears it; a failed read waits for the next one.
  /// - An annotation removal observed in this run authorizes a deletion when no
  ///   RouterOS read failed since the previous successful annotation read, the
  ///   last effective merged `NoDelete` was `false`, no declaration requires the
  ///   key now, and the application manages the record. The deletion is stored
  ///   as pending (only when `applying`) and sent in this cycle.
  /// - The first successful annotation read after a RouterOS failure is a fresh
  ///   baseline: a removal it reveals authorizes nothing, and every pending
  ///   deletion is cancelled, each with a warning.
  /// - A pending deletion whose key is required again is dropped immediately.
  ///   The first attempt (`failed_attempts == 0`) runs right away when RouterOS
  ///   reads succeed; retries after a failure wait for `refresh_provider` (at
  ///   `provider_reads_every`) so failed deletes respect the request budget and
  ///   do not rewrite the database on every router poll.
  /// - A managed key no declaration requires, and that is not being deleted,
  ///   leaves management (its `managed` row is removed; the record stays), but
  ///   only when this cycle's declarations are complete (the annotation read
  ///   succeeded, or annotations are off).
  fn plan_deletions(
    &self,
    state: &mut CurrentState,
    records: &mut [RecordReport],
    cycle: Deletions<'_>,
    restart_cancelled: &mut BTreeSet<RecordKey>,
    write_errors: &mut Vec<UserError>,
    warnings: &mut Vec<String>,
  ) {
    // 1. Report any unfinished deletions cancelled at startup once a fresh
    //    provider read confirms whether those records still exist.
    let desired: BTreeSet<RecordKey> = state
      .desired
      .iter()
      .map(|record| record.key.clone())
      .collect();
    for key in restart_cancelled.clone() {
      if !cycle.fresh.contains(&key) {
        continue;
      }
      restart_cancelled.remove(&key);
      let exists = state
        .provider
        .get(&key)
        .and_then(|observation| observation.value.as_ref())
        .is_some_and(|found| !found.is_empty());
      if !exists {
        if !desired.contains(&key) {
          state.managed.remove(&key);
        }
        continue;
      }
      if desired.contains(&key) {
        warnings.push(format!(
          "Previous deletion of {} did not complete before shutdown. The record still exists. Automatic deletion has been cancelled to avoid service disruption; a current declaration requests this record, so it stays managed.",
          key.name
        ));
      } else {
        state.managed.remove(&key);
        warnings.push(format!(
          "Previous deletion of {} did not complete before shutdown. The record still exists. Automatic deletion has been cancelled to avoid service disruption; no current declaration requests this record, so it will be left unmanaged.",
          key.name
        ));
      }
    }

    // 2. Authorize deletions for managed annotations that disappeared during
    //    this run with `NoDelete=false`, unless a RouterOS read gap occurred.
    let deletion_allowed = |key: &RecordKey| {
      self
        .state
        .desired
        .iter()
        .find(|record| &record.key == key)
        .is_some_and(|record| !record.no_delete)
    };
    let previous = self
      .annotations
      .as_deref()
      .map(|annotations| annotation_keys(Some(annotations), &self.invalid_annotations));
    // A RouterOS read failed since the last successful annotation read, or in
    // this cycle (for example the addresses): nothing is authorized or sent.
    let gap = self.router_gap || cycle.router_failed;
    let mut would_delete = BTreeSet::new();
    if let (Some(current), Some(previous)) = (cycle.current_annotations, &previous) {
      for key in previous.difference(current) {
        if desired.contains(key) || !state.managed.contains_key(key) || !deletion_allowed(key) {
          continue;
        }
        if gap {
          warnings.push(format!(
            "The annotation for {} disappeared while RouterOS could not be observed. Its DNS record will not be deleted to avoid service disruption.",
            key.name
          ));
        } else if cycle.applying {
          let provider_id = state.managed[key].provider_id().to_string();
          let now = state::unix_millis(std::time::SystemTime::now());
          state
            .pending_deletions
            .insert(key.clone(), PendingDeletion::new(provider_id, now));
        } else {
          would_delete.insert(key.clone());
        }
      }
    }

    // 3. Cancel pending deletions after a RouterOS read gap or if a declaration
    //    reappeared, then populate `Change::Delete` for deletions ready to send.
    if gap && cycle.current_annotations.is_some() {
      let cancelled: BTreeSet<RecordKey> = std::mem::take(&mut state.pending_deletions)
        .into_keys()
        .collect();
      for key in &cancelled {
        warnings.push(format!(
          "The pending deletion of {} is cancelled: RouterOS could not be observed since it was authorized. Its DNS record will not be deleted to avoid service disruption.",
          key.name
        ));
      }
      // Drop any retained delete user-errors for deletions just cancelled.
      write_errors.retain(|error| {
        error
          .key
          .as_ref()
          .is_none_or(|key| !cancelled.contains(key))
      });
    }
    state
      .pending_deletions
      .retain(|key, _| !desired.contains(key));
    let deleting: BTreeSet<RecordKey> = state
      .pending_deletions
      .keys()
      .chain(&would_delete)
      .cloned()
      .collect();
    for record in records.iter_mut() {
      if !deleting.contains(&record.key) {
        continue;
      }
      let provider_id = state
        .pending_deletions
        .get(&record.key)
        .map(|pending| pending.provider_id().to_string())
        .or_else(|| {
          state
            .managed
            .get(&record.key)
            .map(|managed| managed.provider_id().to_string())
        });
      let Some(provider_id) = provider_id else {
        continue;
      };
      // Run the initial deletion immediately; gate retries after a failure on
      // `refresh_provider` so retries follow `provider_reads_every`.
      let failed_attempts = state
        .pending_deletions
        .get(&record.key)
        .map_or(0, PendingDeletion::failed_attempts);
      let retry_waiting = failed_attempts > 0 && !cycle.refresh_provider;
      let sendable = !gap && !retry_waiting;
      record.action = RecordAction::Delete;
      record.reason = Some(if gap {
        "Deletion waits: RouterOS could not be read in this cycle".into()
      } else if retry_waiting {
        "Deletion waits for the next provider refresh after a failed attempt".into()
      } else {
        "The annotation was removed in this run, its last NoDelete was false, and nothing else requires the record".into()
      });
      if sendable {
        record.change = Some(Change::Delete(RecordId::new(provider_id)));
      }
    }

    // 4. Release ownership of records that are no longer desired or pending
    //    deletion once this cycle has a complete declaration set.
    let complete = cycle.current_annotations.is_some() || !self.options.annotations;
    if complete && cycle.applying {
      state
        .managed
        .retain(|key, _| desired.contains(key) || deleting.contains(key));
    }
  }

  /// Adopt the record of each declared name that has exactly one provider
  /// record and no ownership yet, so that it is updated like a record
  /// the application created.
  ///
  /// A record another name already owns is not adopted twice: that name is
  /// blocked instead. Ownership is stored only when `applying`; otherwise the
  /// report says the record would be adopted.
  fn adopt(state: &mut CurrentState, records: &mut [RecordReport], applying: bool) {
    let now = state::unix_millis(std::time::SystemTime::now());
    for record in records {
      if !matches!(
        record.action,
        RecordAction::Update | RecordAction::Unchanged
      ) {
        continue;
      }
      let Some([observed]) = record.observed.value.as_deref() else {
        continue;
      };
      let id = observed.provider_id.clone();
      if state
        .managed
        .get(&record.key)
        .is_some_and(|managed| managed.provider_id() == id)
      {
        continue;
      }
      if let Some(owner) = state
        .managed
        .iter()
        .find(|(key, managed)| **key != record.key && managed.provider_id() == id)
        .map(|(key, _)| key.name.clone())
      {
        record.action = RecordAction::Blocked;
        record.change = None;
        record.differences.clear();
        record.reason = Some(format!(
          "Provider record {id} is already managed for {owner}; one record cannot be owned twice"
        ));
        continue;
      }
      if applying {
        state.managed.insert(
          record.key.clone(),
          ManagedRecord::new(id.clone(), Origin::Adopted, now),
        );
      }
      record.adopted = Some(id);
    }
  }

  /// Send the changes of `records[writable]` in one [`Provider::apply`] call and
  /// record each outcome in `state` and in its report.
  async fn apply(
    &self,
    state: &mut CurrentState,
    records: &mut [RecordReport],
    writable: &[usize],
    warnings: &mut Vec<String>,
    write_errors: &mut Vec<UserError>,
  ) -> Result<(), DDNSControllerError> {
    // 1. Send all planned changes in one `Provider::apply` call and normalize
    //    mismatched outcome counts or outer errors into per-change failures.
    let changes: Vec<Change> = writable
      .iter()
      .filter_map(|&index| records[index].change.clone())
      .collect();
    let handle = Arc::clone(&self.provider);
    let provider = handle.name();
    let of_kind = |wanted: fn(&Change) -> bool| {
      telemetry::count(changes.iter().filter(|change| wanted(change)).count())
    };
    let span = tracing::info_span!(
      "rosddns.provider.apply",
      rosddns.provider.name = provider,
      rosddns.change.count = telemetry::count(changes.len()),
      rosddns.change.creates = of_kind(|change| matches!(change, Change::Create(_))),
      rosddns.change.updates = of_kind(|change| matches!(change, Change::Update(..))),
      rosddns.change.deletes = of_kind(|change| matches!(change, Change::Delete(_))),
      error.type = Empty,
      otel.status_code = Empty,
    );
    let started = std::time::Instant::now();
    let applied = self.provider.apply(&changes).instrument(span.clone()).await;
    let outcome = OperationOutcome::of_apply(&changes, &applied);
    metrics::record_provider_operation(
      provider,
      ProviderOperation::Apply,
      outcome,
      started.elapsed(),
    );
    if let OperationOutcome::Failed(error_type) = outcome {
      telemetry::record_error(&span, error_type);
    }
    let outcomes: Vec<Result<Option<crate::provider::ProviderRecord>, WriteFailure>> = match applied
    {
      Ok(outcomes) if outcomes.len() == changes.len() => outcomes
        .into_iter()
        .map(|outcome| outcome.map_err(WriteFailure::from))
        .collect(),
      Ok(outcomes) => vec![
        Err(WriteFailure::other(format!(
          "provider {provider} returned {} outcomes for {} changes",
          outcomes.len(),
          changes.len()
        )));
        changes.len()
      ],
      Err(error) => vec![Err(WriteFailure::from(error)); changes.len()],
    };

    // 2. Reconcile each provider outcome against staged state and its report.
    let now = state::unix_millis(std::time::SystemTime::now());
    for ((&index, change), outcome) in writable.iter().zip(&changes).zip(outcomes) {
      let record = &mut records[index];
      let key = record.key.clone();
      if matches!(record.change, Some(Change::Delete(_))) {
        // A deleted record, or one already gone (`NotFound`), ends the deletion.
        match outcome {
          Ok(_) => {}
          Err(failure) if failure.not_found => {}
          Err(failure) => {
            metrics::record_write(provider, change, Some(failure.error_type));
            if let Some(pending) = state.pending_deletions.remove(&key) {
              state
                .pending_deletions
                .insert(key.clone(), pending.with_failure(failure.text.clone()));
            }
            if failure.user_fixable {
              write_errors.push(UserError {
                key: Some(key.clone()),
                message: format!(
                  "Cannot delete {} at provider {provider}: {}",
                  key.name, failure.text
                ),
              });
            } else {
              warnings.push(format!(
                "Cannot delete {} at provider {provider}; the deletion will be tried again on the next provider refresh: {}",
                key.name, failure.text
              ));
            }
            record.write = Some(WriteStatus::Failed(failure.text));
            continue;
          }
        }
        metrics::record_write(provider, change, None);
        state.pending_deletions.remove(&key);
        state.managed.remove(&key);
        state.provider.remove(&key);
        // Drop the key from `unmanaged` too: this cycle's `RecordReport` already
        // reports the completed deletion, and keeping the key in `unmanaged`
        // would make later cycles treat the deleted record as left unmanaged,
        // keep reading it from the provider, and keep counting it in the request
        // budget.
        state.unmanaged.retain(|unmanaged| unmanaged != &key);
        record.write = Some(WriteStatus::Applied);
        continue;
      }
      let creating = matches!(record.change, Some(Change::Create(_)));
      let verb = if creating { "create" } else { "update" };
      let outcome = outcome.and_then(|written| {
        written.ok_or_else(|| {
          WriteFailure::other(format!(
            "provider {provider} returned no record for a {verb}"
          ))
        })
      });
      match outcome {
        Ok(written) => {
          metrics::record_write(provider, change, None);
          if creating {
            state.managed.insert(
              key.clone(),
              ManagedRecord::new(written.id.as_str(), Origin::Created, now),
            );
          }
          state.provider.insert(
            key,
            Observation::success(vec![ProviderRecord::from(&written)]),
          );
          record.write = Some(WriteStatus::Applied);
        }
        Err(failure) => {
          metrics::record_write(provider, change, Some(failure.error_type));
          if failure.not_found && !creating {
            // The record is gone, so ownership ends; the next read
            // decides whether a create is needed.
            state.managed.remove(&key);
            warnings.push(format!(
              "{} no longer exists at provider {provider}; the application stops managing it and reads the name again: {}",
              key.name, failure.text
            ));
          } else {
            let message = format!(
              "Cannot {verb} {} at provider {provider}: {}",
              key.name, failure.text
            );
            if failure.user_fixable {
              write_errors.push(UserError {
                key: Some(key.clone()),
                message,
              });
            } else {
              warnings.push(message);
            }
          }
          let previous = state
            .provider
            .get(&key)
            .and_then(|observation| observation.value.clone());
          state.provider.insert(
            key,
            Observation::failed(
              previous,
              format!(
                "the last {verb} failed, so the record is read again before another attempt: {}",
                failure.text
              ),
            ),
          );
          record.write = Some(WriteStatus::Failed(failure.text));
        }
      }
    }
    Ok(())
  }
}

/// The fields of a managed record that differ between its last stored
/// observation (`previous`) and the current read (`current`).
///
/// Compared fields and normalization:
/// - `provider_id`: exact text, so a record deleted and created again differs;
/// - `address`: parsed as an IP address, so `192.0.2.1` and another textual
///   form of the same address are equal;
/// - `ttl`: the number; absent and present differ;
/// - `settings`: only the keys in `declared` (the provider's settings), with
///   [`SettingValue`] equality; a key present in one observation and missing in
///   the other differs. Other keys are ignored.
///
/// In each [`FieldDifference`], `observed` is the previous value and
/// `requested` the current one.
pub fn external_change(
  previous: &ProviderRecord,
  current: &ProviderRecord,
  declared: &BTreeSet<&str>,
) -> Vec<FieldDifference> {
  let text = |value: &str| FieldValue::Text(value.to_string());
  let mut differences = Vec::new();
  if previous.provider_id != current.provider_id {
    differences.push(FieldDifference {
      field: "id".into(),
      observed: text(&previous.provider_id),
      requested: text(&current.provider_id),
    });
  }
  let address = |value: &str| value.parse::<std::net::IpAddr>().ok();
  if address(&previous.address) != address(&current.address)
    || (address(&previous.address).is_none() && previous.address != current.address)
  {
    differences.push(FieldDifference {
      field: "address".into(),
      observed: text(&previous.address),
      requested: text(&current.address),
    });
  }
  if previous.ttl != current.ttl {
    let ttl = |value: Option<u32>| value.map_or(FieldValue::Absent, FieldValue::Number);
    differences.push(FieldDifference {
      field: "ttl".into(),
      observed: ttl(previous.ttl),
      requested: ttl(current.ttl),
    });
  }
  for key in declared {
    let (before, after) = (previous.settings.get(*key), current.settings.get(*key));
    if before != after {
      let value = |value: Option<&SettingValue>| value.map_or(FieldValue::Absent, FieldValue::from);
      differences.push(FieldDifference {
        field: (*key).to_string(),
        observed: value(before),
        requested: value(after),
      });
    }
  }
  differences
}

/// Mark a router read span as failed: `read` when the request failed, `invalid`
/// when the router answered with data that cannot be used.
fn record_router_error<T>(span: &tracing::Span, result: &Result<T, RouterReadError>) {
  match result {
    Ok(_) => {}
    Err(RouterReadError::Read(_)) => telemetry::record_error(span, "read"),
    Err(RouterReadError::Invalid(_)) => telemetry::record_error(span, "invalid"),
  }
}

/// The writes of the costliest cycle, for [`check_request_budget`]: a create
/// for every declared name, or none when the cycle does not apply changes.
/// The address is a placeholder; providers count requests, not values.
fn worst_case_writes<'a>(
  options: CycleOptions,
  declared: impl Iterator<Item = &'a RecordKey>,
) -> Vec<Change> {
  if !options.apply_changes {
    return Vec::new();
  }
  declared
    .map(|key| {
      Change::Create(NewRecord {
        key: key.clone(),
        address: std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        ttl: None,
        settings: BTreeMap::new(),
      })
    })
    .collect()
}

/// One history entry per attempted write of a cycle, in key order: an adoption,
/// then the create, update or delete with its outcome. Unchanged and blocked
/// records add nothing: history records changes, not polls.
fn history_entries(records: &[RecordReport]) -> Vec<HistoryEntry> {
  let at = state::unix_millis(std::time::SystemTime::now());
  let mut entries = Vec::new();
  for record in records {
    if let Some(id) = &record.adopted {
      entries.push(HistoryEntry::new(
        at,
        record.key.clone(),
        HistoryAction::Adopt,
        format!("adopt {id}"),
        HistoryOutcome::Applied,
        None,
      ));
    }
    let (Some(change), Some(write)) = (&record.change, &record.write) else {
      continue;
    };
    let (outcome, detail) = match write {
      WriteStatus::Applied => (HistoryOutcome::Applied, None),
      WriteStatus::Failed(error) => (HistoryOutcome::Failed, Some(error.clone())),
      WriteStatus::Proposed => continue,
    };
    let action = match change {
      Change::Create(_) => HistoryAction::Create,
      Change::Update(..) => HistoryAction::Update,
      Change::Delete(_) => HistoryAction::Delete,
    };
    entries.push(HistoryEntry::new(
      at,
      record.key.clone(),
      action,
      change_text(record, change),
      outcome,
      detail,
    ));
  }
  entries
}

/// What [`DDNSController::plan_deletions`] needs to know about the cycle.
struct Deletions<'a> {
  /// This cycle's annotation keys, when the annotation read succeeded.
  current_annotations: Option<&'a BTreeSet<RecordKey>>,
  /// Whether a RouterOS read (annotations or addresses) failed in this cycle.
  router_failed: bool,
  /// Whether the cycle writes.
  applying: bool,
  /// Whether this cycle refreshed the provider (gating retries of failed deletions).
  refresh_provider: bool,
  /// Keys read successfully from the provider in this cycle.
  fresh: &'a BTreeSet<RecordKey>,
}

/// The keys of annotation declarations, accepted and refused.
fn annotation_keys(
  annotations: Option<&[Declaration]>,
  invalid: &[InvalidDeclaration],
) -> BTreeSet<RecordKey> {
  annotations
    .into_iter()
    .flatten()
    .map(|declaration| declaration.key.clone())
    .chain(invalid.iter().map(|declaration| declaration.key.clone()))
    .collect()
}

/// The reason given to each change that a failed strict pre-flight holds back.
const STRICT_PREFLIGHT: &str = "Not applied: in strict mode the first cycle writes nothing while it finds a problem the configuration must fix";

/// One failed change, reduced to what the cycle needs. [`ProviderError`] is not
/// `Clone`, and an outer error from [`Provider::apply`] fails every change.
#[derive(Clone)]
struct WriteFailure {
  user_fixable: bool,
  not_found: bool,
  /// The `error.type` of the failure, for the metrics.
  error_type: &'static str,
  text: String,
}

impl WriteFailure {
  /// A failure nobody classified, for example a provider breaking its contract.
  fn other(text: String) -> Self {
    Self {
      user_fixable: false,
      not_found: false,
      error_type: "other",
      text,
    }
  }
}

impl From<ProviderError> for WriteFailure {
  fn from(error: ProviderError) -> Self {
    Self {
      user_fixable: user_fixable(&error),
      not_found: matches!(error, ProviderError::NotFound { .. }),
      error_type: telemetry::provider_error_type(&error),
      text: error.to_string(),
    }
  }
}

/// Whether the user can fix this provider failure: rejected credentials, denied
/// access or missing coverage, or a value they declared. Temporary, developer and
/// unknown failures only block their records.
fn user_fixable(error: &ProviderError) -> bool {
  matches!(
    error,
    ProviderError::CredentialsRejected { .. }
      | ProviderError::AccessDenied { .. }
      | ProviderError::InvalidSetting { .. }
  )
}

/// Check parsed declarations against the provider, keeping the refused ones apart.
///
/// Callers outside the library (for example `rosddns` for CLI and environment
/// mappings) use the same rules through [`Declaration::from_subdomain`].
pub fn declarations_for(
  subdomains: &[Subdomain],
  provider: &impl Provider,
) -> (Vec<Declaration>, Vec<InvalidDeclaration>) {
  let mut declarations = Vec::with_capacity(subdomains.len());
  let mut invalid = Vec::new();
  for subdomain in subdomains {
    match Declaration::from_subdomain(subdomain, provider) {
      Ok(declaration) => declarations.push(declaration),
      Err(message) => invalid.push(InvalidDeclaration {
        key: RecordKey::new(subdomain.name(), 4),
        interface: subdomain.interface().into(),
        source: *subdomain.source(),
        message,
      }),
    }
  }
  (declarations, invalid)
}

/// A declaration the provider refused, for example an unknown setting key.
///
/// Its record is reported as blocked with this message, and the other records
/// go on; see [`DDNSController::with_invalid_inputs`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidDeclaration {
  /// Record the declaration named.
  pub key: RecordKey,
  /// Interface the declaration named.
  pub interface: String,
  /// Where the declaration came from.
  pub source: Source,
  /// Why it was refused, naming the provider.
  pub message: String,
}

/// Check that reading `names` from `provider` and applying `writes` every
/// `interval` fits every request limit the provider declares
/// ([`Provider::request_budget`]).
///
/// One cycle costs [`Provider::estimate_requests`] for those names and writes.
/// Over a limit's window that is `cost * per / interval` requests on average;
/// when that exceeds the limit, every window is throttled and the cycles never
/// keep up, so the cycle is refused. The error states the shortest interval that
/// fits: `cost * per / requests`, rounded up to the millisecond. Integer
/// arithmetic only.
///
/// The controller passes the worst case as `writes` when it applies changes:
/// every declared name written in the same cycle. Whether a cycle writes
/// depends on the addresses and records it finds, so only the worst case can
/// be checked at startup; then no later cycle is refused because of its
/// writes. A write the provider keeps refusing is attempted again after every
/// read, so writes can repeat at the read interval.
pub fn check_request_budget(
  provider: &impl Provider,
  names: &[RecordKey],
  writes: &[Change],
  interval: Duration,
) -> Result<(), String> {
  let cost = provider.estimate_requests(&RequestPlan {
    reads: names,
    writes,
  });
  let cycle = if writes.is_empty() {
    format!("one read of {} records", names.len())
  } else {
    format!(
      "one cycle that reads {} records and applies {} changes",
      names.len(),
      writes.len()
    )
  };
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
      "{cycle} from provider {} costs {cost} requests; reading every {} needs about {needed} requests per {}, above its limit of {requests} per {}. The reads fit only when they run at most once every {}. Declare fewer records, or raise the provider's request limit if the provider really allows more",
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

/// Sorts declarations by key, source priority (Annotation > CLI > Env), and
/// interface so persisted state and report comparisons do not depend on map
/// iteration order.
fn sort_declarations(declarations: &mut [Declaration]) {
  declarations.sort_by(|a, b| {
    a.key
      .cmp(&b.key)
      .then_with(|| b.source.cmp(&a.source))
      .then_with(|| a.interface.cmp(&b.interface))
  });
}

/// Validates all declarations and merges them into one [`DesiredRecord`] per
/// normalized record key.
///
/// Each declaration is checked for IPv4 support, provider-accepted TTL values,
/// declared provider settings, duplicates within the same source, competing
/// router interfaces, and cross-source overlaps (according to
/// [`CycleOptions::overlap`]). Any declaration already refused by the provider
/// (`invalid`) is folded into the same per-key problem list.
///
/// When cross-source merging is allowed, each explicitly supplied field is
/// chosen independently by source priority (`Annotation > CLI > Env`). Explicit
/// `false` and cleared text values (`""`) count as supplied values rather than
/// omissions; provider creation defaults are never copied into desired fields.
/// `NoDelete` defaults to `true` only after merging. The `address` entry in
/// [`DesiredRecord::sources`] records which declaration selected the interface;
/// the numeric IPv4 address is filled in later from the router snapshot.
///
/// A key with configuration problems still gets a [`DesiredRecord`], marked
/// blocked with `no_delete = true` and reported as [`UserError`]s so one bad
/// declaration never prevents reconciling unrelated records.
fn merge_declarations(
  declarations: &[Declaration],
  invalid: &[InvalidDeclaration],
  options: CycleOptions,
  provider: &impl Provider,
) -> (Vec<DesiredRecord>, Vec<String>, Vec<UserError>) {
  // 1. Check each declaration against IPv4 and provider rules and group by key.
  let mut groups: BTreeMap<&RecordKey, Vec<&Declaration>> = BTreeMap::new();
  let mut problems: BTreeMap<RecordKey, Vec<String>> = BTreeMap::new();
  let mut problem = |key: &RecordKey, message: String| {
    problems.entry(key.clone()).or_default().push(message);
  };
  for declaration in declarations {
    if declaration.key.ip_version != 4 {
      problem(
        &declaration.key,
        format!(
          "{} uses unsupported IPv{}; this increment supports IPv4 only",
          declaration.key.name, declaration.key.ip_version
        ),
      );
    }
    if let Some(ttl) = declaration.ttl
      && let Err(error) = provider.validate_ttl(ttl)
    {
      problem(
        &declaration.key,
        format!(
          "Field ttl explicitly supplied by {} for {} is unsupported by provider {}: {error}",
          declaration.source,
          declaration.key.name,
          provider.name()
        ),
      );
    }
    for field in declaration.settings.keys() {
      if !provider.settings().iter().any(|spec| spec.key == field) {
        problem(
          &declaration.key,
          format!(
            "Field {field} explicitly supplied by {} for {} is unsupported by provider {}",
            declaration.source,
            declaration.key.name,
            provider.name()
          ),
        );
      }
    }
    groups
      .entry(&declaration.key)
      .or_default()
      .push(declaration);
  }
  for refused in invalid {
    problem(&refused.key, refused.message.clone());
  }

  // 2. Check within-source duplicates, interface conflicts, and overlap policy,
  //    then merge explicitly supplied fields by source priority.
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
        problem(
          key,
          format!(
            "Duplicate declaration for {} IPv{} within source {}: {inputs}",
            key.name, key.ip_version, declaration.source
          ),
        );
      }
    }
    let first = declarations[0];
    let competing = declarations
      .iter()
      .any(|declaration| declaration.interface != first.interface);
    if competing {
      problem(
        key,
        format!(
          "Competing interfaces for {} IPv{}: {inputs}",
          key.name, key.ip_version
        ),
      );
    }
    if sources.len() > 1 {
      if options.overlap == OverlapPolicy::Reject {
        problem(
          key,
          format!(
            "Overlapping declarations for {} IPv{}: {inputs}; the overlap policy rejects cross-source overlaps",
            key.name, key.ip_version
          ),
        );
      } else if !competing {
        // Competing interfaces are always an error, so nothing is merged then.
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

  // 3. Keep keys whose only declarations were refused by the provider so they
  //    appear as blocked records instead of disappearing silently.
  for refused in invalid {
    if !desired.iter().any(|record| record.key == refused.key) {
      desired.push(
        DesiredRecord::new(refused.key.clone(), refused.interface.clone()).with_sources(
          BTreeMap::from([
            ("interface".into(), refused.source),
            ("address".into(), refused.source),
          ]),
        ),
      );
    }
  }
  desired.sort_by(|a, b| a.key.cmp(&b.key));

  // 4. Mark any key with configuration problems as blocked and emit UserErrors.
  let mut errors = Vec::new();
  for record in &mut desired {
    if let Some(messages) = problems.remove(&record.key) {
      // Configuration-rejected declarations are never accepted, so they must not
      // lower `no_delete` to `false` and authorize a later deletion in
      // `plan_deletions`. Valid records blocked later only by runtime issues
      // (such as an unavailable interface address) keep their merged policy.
      record.no_delete = true;
      record.sources.remove("no_delete");
      record.blocked = Some(format!("Configuration error: {}", messages.join("; ")));
      errors.extend(messages.into_iter().map(|message| UserError {
        key: Some(record.key.clone()),
        message,
      }));
    }
  }
  (desired, warnings, errors)
}

/// Builds the initial [`RecordReport`] for one key without mutating external
/// state.
///
/// Checks cases in order: unmanaged keys (no desired record), blocked desired
/// records, failed or missing provider observations, unusable desired
/// addresses, successful empty provider lookups (proposing [`Change::Create`]
/// with provider create defaults shown separately), ambiguous multiple provider
/// records (blocked), and finally a single matching record (comparing only the
/// address and explicitly requested fields so unspecified settings stay
/// untouched).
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
    write: None,
    adopted: None,
    reason: None,
    declarations,
  };
  let Some(desired) = &report.desired else {
    report.action = RecordAction::LeftUnmanaged;
    report.reason = Some("No current declaration requires this record. The provider record is left as it is; only an annotation removed in this run with NoDelete=false deletes a record.".into());
    return report;
  };
  if let Some(reason) = &desired.blocked {
    report.reason = Some(reason.clone());
    return report;
  }
  if let Some(error) = &report.observed.error {
    report.reason = Some(format!(
      "No current provider observation; a missing record cannot be inferred: {error}"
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
  /// Loading or saving state failed; the cycle's snapshot was not accepted.
  #[error("Storage error: {0}")]
  Storage(#[from] db::Error),
  /// The whole cycle or construction is refused: a router reader that breaks
  /// its contract, an invalid address read, or periodic reads over the request
  /// budget. Errors confined to records are in [`CycleReport::errors`] instead.
  #[error("Cycle refused: {0}")]
  Validation(String),
}
