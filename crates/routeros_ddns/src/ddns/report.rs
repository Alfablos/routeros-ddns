//! Cycle reports, diff selection, record classification, and plain-text rendering.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{Display, Formatter, Write};

use super::diff;
use super::state::{Declaration, DesiredRecord, Observation, ProviderRecord, RecordKey};
use crate::provider::{Change, Provider, SettingValue};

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
  /// Not applied: the cycle is in [`super::ApplyMode::DryRun`] (for example in
  /// `preview`), or a strict first cycle found a problem the user must fix
  /// ([`RecordReport::reason`] says so).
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
  /// A requested removal ([`crate::provider::SettingChange::Remove`]): the value will be absent.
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
  pub(crate) field: String,
  pub(crate) observed: FieldValue,
  pub(crate) requested: FieldValue,
}

impl FieldDifference {
  /// The field name: `address`, `ttl` or a provider setting key.
  #[must_use]
  pub fn field(&self) -> &str {
    &self.field
  }

  /// The value the provider reports now.
  #[must_use]
  pub fn observed(&self) -> &FieldValue {
    &self.observed
  }

  /// The value the declarations request.
  #[must_use]
  pub fn requested(&self) -> &FieldValue {
    &self.requested
  }
}

/// Provider defaults a proposed create would receive, never promoted into
/// requested fields. Reports label each one `(provider default)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateDefaults {
  pub(crate) ttl: Option<u32>,
  pub(crate) settings: BTreeMap<String, SettingValue>,
}

impl CreateDefaults {
  /// TTL from [`Provider::default_ttl`], when no declaration requests one.
  #[must_use]
  pub fn ttl(&self) -> Option<u32> {
    self.ttl
  }

  /// `create_default` of each setting no declaration requests.
  #[must_use]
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
  pub(crate) key: RecordKey,
  pub(crate) action: RecordAction,
  pub(crate) desired: Option<DesiredRecord>,
  pub(crate) observed: Observation<Vec<ProviderRecord>>,
  pub(crate) differences: Vec<FieldDifference>,
  pub(crate) create_defaults: Option<CreateDefaults>,
  pub(crate) change: Option<Change>,
  pub(crate) write: Option<WriteStatus>,
  pub(crate) adopted: Option<String>,
  pub(crate) reason: Option<String>,
  pub(crate) declarations: Vec<Declaration>,
}

impl RecordReport {
  /// The exact write for [`Provider::apply`]: [`Change::Create`] for a create,
  /// [`Change::Update`] with only the changed fields for an update,
  /// [`Change::Delete`] for a deletion the rules allow, `None` otherwise. The
  /// report's differences and text are derived from it.
  #[must_use]
  pub fn change(&self) -> Option<&Change> {
    self.change.as_ref()
  }

  /// What the cycle did with [`Self::change`]; `None` when there is no change.
  #[must_use]
  pub fn write_status(&self) -> Option<&WriteStatus> {
    self.write.as_ref()
  }

  /// The provider identifier of the existing record this cycle adopted, or
  /// would adopt in a cycle that applies nothing: the declared name had exactly
  /// one record and no ownership yet. An adopted record is updated like one the
  /// application created.
  #[must_use]
  pub fn adopted(&self) -> Option<&str> {
    self.adopted.as_deref()
  }

  /// The normalized name and IP version this report is about.
  #[must_use]
  pub fn key(&self) -> &RecordKey {
    &self.key
  }

  /// The planned action for this record.
  #[must_use]
  pub fn action(&self) -> RecordAction {
    self.action
  }

  /// The merged requested state; `None` for a record left unmanaged.
  #[must_use]
  pub fn desired(&self) -> Option<&DesiredRecord> {
    self.desired.as_ref()
  }

  /// The provider records found for the key, with the read error when the
  /// observation is stale or unknown. This is the evidence the cycle compared,
  /// read before any write; after an applied change the stored observation is
  /// the record the provider returned.
  #[must_use]
  pub fn observed(&self) -> &Observation<Vec<ProviderRecord>> {
    &self.observed
  }

  /// The requested fields that differ from the observation; empty unless the
  /// action is [`RecordAction::Update`].
  #[must_use]
  pub fn differences(&self) -> &[FieldDifference] {
    &self.differences
  }

  /// The provider defaults a proposed creation would receive; only for
  /// [`RecordAction::Create`].
  #[must_use]
  pub fn create_defaults(&self) -> Option<&CreateDefaults> {
    self.create_defaults.as_ref()
  }

  /// Why the record is blocked, why it is left unmanaged, or why its change is
  /// not applied.
  #[must_use]
  pub fn reason(&self) -> Option<&str> {
    self.reason.as_deref()
  }

  /// Every declaration that contributed to the desired state, from all sources.
  #[must_use]
  pub fn declarations(&self) -> &[Declaration] {
    &self.declarations
  }

  /// Short outcome text for this record, combining its planned action and write
  /// status (for example `created`, `update failed`, or `create (proposed, unapplied)`).
  #[must_use]
  pub fn action_summary(&self) -> String {
    action_text(self).to_string()
  }

  /// One-line description of [`Self::change`], when the record has a change.
  #[must_use]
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
  pub(crate) records: Vec<RecordReport>,
  pub(crate) warnings: Vec<String>,
  pub(crate) errors: Vec<UserError>,
  pub(crate) strict: bool,
  pub(crate) applying: bool,
  pub(crate) external_changes: Vec<String>,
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
  pub(crate) key: Option<RecordKey>,
  pub(crate) message: String,
}

impl UserError {
  /// The record concerned, when the problem is about one record.
  #[must_use]
  pub fn key(&self) -> Option<&RecordKey> {
    self.key.as_ref()
  }

  /// What is wrong and what the user can do, naming the provider when relevant.
  #[must_use]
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
  #[must_use]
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
  #[must_use]
  pub fn is_full(&self) -> bool {
    self.full
  }

  /// Managed records changed outside this application in this cycle.
  ///
  /// Always populated when present so callers report ongoing external edits on
  /// every cycle.
  #[must_use]
  pub fn external_changes(&self) -> &'a [String] {
    self.external_changes
  }

  /// Problems the user can fix, always included on every cycle.
  #[must_use]
  pub fn errors(&self) -> &'a [UserError] {
    self.errors
  }

  /// Non-external warnings to show in this cycle (excluding
  /// [`Self::external_changes`], which are returned separately).
  #[must_use]
  pub fn warnings(&self) -> &[&'a str] {
    &self.warnings
  }

  /// Whether earlier non-external input or read warnings are now completely gone.
  #[must_use]
  pub fn warnings_cleared(&self) -> bool {
    self.warnings_cleared
  }

  /// Records to display in this cycle: all records when [`Self::is_full`] is
  /// `true`, otherwise records whose state changed or whose write failed.
  #[must_use]
  pub fn records(&self) -> &[&'a RecordReport] {
    &self.records
  }
}

impl CycleReport {
  /// Problems the user can fix, found in this cycle, in a stable order.
  #[must_use]
  pub fn errors(&self) -> &[UserError] {
    &self.errors
  }

  /// One report per record key, sorted by key.
  #[must_use]
  pub fn records(&self) -> &[RecordReport] {
    &self.records
  }

  /// Conditions worth printing that are not user errors, for example a stale
  /// router read or a merged overlap.
  #[must_use]
  pub fn warnings(&self) -> &[String] {
    &self.warnings
  }

  /// Managed records changed at the provider since the last provider read, one
  /// `WARNING: ...` line per record (see [`super::external_change`]). They are also in
  /// [`Self::warnings`]; unlike those, a caller should print them in every cycle
  /// that finds them, because the change repeats while two writers disagree.
  #[must_use]
  pub fn external_changes(&self) -> &[String] {
    &self.external_changes
  }

  /// Whether strict mode was active for this cycle.
  #[must_use]
  pub fn is_strict(&self) -> bool {
    self.strict
  }

  /// Whether this cycle applied changes at the provider (`false` in `preview`).
  #[must_use]
  pub fn is_applying(&self) -> bool {
    self.applying
  }

  /// Warnings in this report that are not external-change notices.
  fn non_external_warnings(&self) -> Vec<&str> {
    if self.external_changes.is_empty() {
      return self.warnings.iter().map(String::as_str).collect();
    }
    let external: BTreeSet<&str> = self.external_changes.iter().map(String::as_str).collect();
    self
      .warnings
      .iter()
      .map(String::as_str)
      .filter(|warning| !external.contains(warning))
      .collect()
  }

  /// Choose which records, warnings, errors, and external-change notices to
  /// display when comparing this cycle against `previous`.
  ///
  /// Passing `previous = None` or `full = true` includes every record and
  /// warning. Otherwise unchanged records and unchanged non-external warnings
  /// are omitted, while external changes, user errors, failed writes, and
  /// cleared input or read warnings remain visible.
  #[must_use]
  pub fn diff<'a>(&'a self, previous: Option<&Self>, full: bool) -> CycleReportDiff<'a> {
    let full = full || previous.is_none();
    let records: Vec<&RecordReport> = self
      .records
      .iter()
      .filter(|record| {
        full
          || matches!(record.write, Some(WriteStatus::Failed(_)))
          || previous.is_none_or(|previous| {
            // Reports are always constructed in sorted key order.
            previous
              .records
              .binary_search_by(|old| old.key.cmp(&record.key))
              .ok()
              .and_then(|index| previous.records.get(index))
              != Some(*record)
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
  #[must_use]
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
    self.render_header(&mut output, &diff);

    // 3. Render each selected record: outcome, inputs, desired target,
    //    observed provider records, and any proposed/applied/failed write.
    for record in diff.records() {
      self.render_record(&mut output, record);
    }
    output
  }

  /// Writes user errors, external changes, warnings, and empty-set notices.
  fn render_header(&self, output: &mut String, diff: &CycleReportDiff<'_>) {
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
  }

  /// Writes one record's outcome, declarations, desired target, observation,
  /// and planned or applied change into `output`.
  fn render_record(&self, output: &mut String, record: &RecordReport) {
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
      let verb = if self.applying {
        "Adopted"
      } else {
        "Would adopt"
      };
      writeln!(
        output,
        "  {verb} existing record {id} for {} (created outside this application)",
        record.key.name
      )
      .expect("writing to String cannot fail");
    }
    for declaration in &record.declarations {
      write!(
        output,
        "  Declaration: {} interface={:?}, ttl={:?}, NoDelete={:?}",
        declaration.source, declaration.interface, declaration.ttl, declaration.no_delete,
      )
      .expect("writing to String cannot fail");
      write_settings(output, &declaration.settings);
      output.push('\n');
    }
    if let Some(desired) = &record.desired {
      // A blocked record keeps its merged values for the explanation, but nothing
      // of them is written, for example after a rejected overlap.
      let label = if record.action == RecordAction::Blocked {
        "Desired (not applied while blocked)"
      } else {
        "Desired"
      };
      write!(
        output,
        "  {label}: interface={:?}, address={:?}, ttl={:?}, NoDelete={}",
        desired.interface, desired.address, desired.ttl, desired.no_delete,
      )
      .expect("writing to String cannot fail");
      write_settings(output, &desired.settings);
      output.push('\n');
      for (field, source) in &desired.sources {
        writeln!(
          output,
          "  Source: {field} <- {source} declaration for {}",
          record.key.name
        )
        .expect("writing to String cannot fail");
      }
    }
    render_observed(output, &record.observed);
    if let Some(change) = &record.change {
      match &record.write {
        Some(WriteStatus::Applied) => {
          output.push_str("  Applied change: ");
          write_change(output, record, change);
          output.push('\n');
        }
        Some(WriteStatus::Failed(error)) => {
          output.push_str("  Failed change: ");
          write_change(output, record, change);
          writeln!(output, "; error: {error}").expect("writing to String cannot fail");
        }
        _ => {
          output.push_str("  Proposed change (unapplied): ");
          write_change(output, record, change);
          output.push('\n');
        }
      }
    }
  }
}

/// Writes the provider observation section of one rendered record.
fn render_observed(output: &mut String, observation: &Observation<Vec<ProviderRecord>>) {
  if let Some(error) = &observation.error {
    writeln!(output, "  Provider observation stale/unknown: {error}")
      .expect("writing to String cannot fail");
  }
  match &observation.value {
    Some(observed) if observed.is_empty() => {
      output.push_str("  Observed: no matching provider records.\n")
    }
    Some(observed) => {
      for observed in observed {
        write!(
          output,
          "  Observed: id={:?}, address={:?}, ttl={:?}",
          observed.id.as_str(),
          observed.address,
          observed.ttl,
        )
        .expect("writing to String cannot fail");
        write_settings(output, &observed.settings);
        output.push('\n');
      }
    }
    None => output.push_str("  Observed: no successful provider observation.\n"),
  }
}

/// Appends `, key=value` for each setting, in key order; writes nothing when empty.
fn write_settings<V: Display>(output: &mut String, settings: &BTreeMap<String, V>) {
  for (key, value) in settings {
    write!(output, ", {key}={value}").expect("writing to String cannot fail");
  }
}

/// The record line's action: the planned action combined with what the cycle
/// did with the change, for example `created`, `update failed`, or
/// `create (proposed, unapplied)`.
pub(crate) fn action_text(record: &RecordReport) -> &'static str {
  match (record.action, &record.write) {
    (RecordAction::Create, Some(WriteStatus::Applied)) => "created",
    (RecordAction::Create, Some(WriteStatus::Failed(_))) => "create failed",
    (RecordAction::Create, _) => "create (proposed, unapplied)",
    (RecordAction::Update, Some(WriteStatus::Applied)) => "updated",
    (RecordAction::Update, Some(WriteStatus::Failed(_))) => "update failed",
    (RecordAction::Update, _) => "update (proposed, unapplied)",
    (RecordAction::Delete, Some(WriteStatus::Applied)) => "deleted",
    (RecordAction::Delete, Some(WriteStatus::Failed(_))) => "delete failed",
    (RecordAction::Delete, _) => "delete (proposed, unapplied)",
    (RecordAction::Unchanged, _) => "unchanged (matches requested state)",
    (RecordAction::Blocked, _) => "blocked",
    (RecordAction::LeftUnmanaged, _) => "left unmanaged",
  }
}

/// One line for a proposed write, for example
/// `update zone/1: address "192.0.2.1" -> "192.0.2.10", comment removed` or
/// `create: address 192.0.2.10, ttl: 1 (provider default)`.
pub(crate) fn change_text(record: &RecordReport, change: &Change) -> String {
  let mut output = String::new();
  write_change(&mut output, record, change);
  output
}

/// Appends the one-line description of `change` directly into `output`.
fn write_change(output: &mut String, record: &RecordReport, change: &Change) {
  match change {
    Change::Create(new) => {
      let defaults = record.create_defaults.as_ref();
      let label = |default: bool| if default { " (provider default)" } else { "" };
      write!(output, "create: address {}", new.address).expect("writing to String cannot fail");
      if let Some(ttl) = new.ttl {
        let default = defaults.is_some_and(|defaults| defaults.ttl == Some(ttl));
        write!(output, ", ttl: {ttl}{}", label(default)).expect("writing to String cannot fail");
      }
      for (key, value) in &new.settings {
        let default = defaults.is_some_and(|defaults| defaults.settings.contains_key(key));
        write!(output, ", {key}: {value}{}", label(default))
          .expect("writing to String cannot fail");
      }
    }
    Change::Update(id, _) => {
      write!(output, "update {id}: ").expect("writing to String cannot fail");
      for (index, difference) in record.differences.iter().enumerate() {
        if index > 0 {
          output.push_str(", ");
        }
        match difference.requested {
          FieldValue::Removed => write!(output, "{} removed", difference.field),
          _ => write!(
            output,
            "{} {} -> {}",
            difference.field, difference.observed, difference.requested
          ),
        }
        .expect("writing to String cannot fail");
      }
    }
    Change::Delete(id) => {
      write!(output, "delete {id}").expect("writing to String cannot fail");
    }
  }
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
pub(crate) fn make_report(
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
  let Some(address) = desired.address else {
    report.reason = Some("No usable current IPv4 address".into());
    return report;
  };
  match observed.as_slice() {
    [] => {
      let (change, defaults) = diff::create_record(desired, address, provider);
      report.change = Some(change);
      report.create_defaults = Some(defaults);
      report.action = RecordAction::Create;
    }
    [single] => {
      let change = diff::desired_change(single, desired, address);
      report.differences = diff::field_differences(single, &change);
      if report.differences.is_empty() {
        report.action = RecordAction::Unchanged;
      } else {
        report.action = RecordAction::Update;
        report.change = Some(Change::Update(single.id.clone(), change));
      }
    }
    multiple => {
      report.reason = Some(format!(
        "{} matching provider records are ambiguous; exactly one IPv4 record is supported",
        multiple.len()
      ));
    }
  }
  report
}
