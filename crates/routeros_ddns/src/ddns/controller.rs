//! Stateful reconciliation controller orchestrating reads, planning, writes,
//! and snapshot persistence.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Instant;

use tracing::Instrument;
use tracing::field::Empty;

use super::diff;
use super::lifecycle::{self, Deletions};
use super::merge::{
  InvalidDeclaration, check_request_budget, declarations_for, merge_declarations,
  sort_declarations, worst_case_writes,
};
use super::report::{CycleReport, RecordReport, UserError, WriteStatus, make_report};
use super::state::{
  self, CurrentState, Declaration, DesiredRecord, ManagedRecord, Observation, Origin,
  PendingDeletion, ProviderRecord, RecordKey, RouterSnapshot, Source,
};
use super::{CycleOptions, DDNSControllerError, RouterReadError, RouterReader};
use crate::db::Store;
use crate::provider::{Change, Provider, ProviderError, WriteCheck};
use crate::telemetry;
use crate::telemetry::metrics::{
  self, CycleOutcome, OperationOutcome, ProviderOperation, StoreOperation,
};

/// The reason given to each change that a failed strict pre-flight holds back.
const STRICT_PREFLIGHT: &str = "Not applied: in strict mode the first cycle writes nothing while it finds a problem the configuration must fix";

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

/// Result of reading RouterOS annotations in phase 1 of a cycle.
struct AnnotationRead {
  /// New validated annotations when the read succeeded; `None` when disabled or
  /// failed (in which case the cycle continues borrowing `self.annotations`).
  updated: Option<(Vec<Declaration>, Vec<InvalidDeclaration>)>,
  /// Failure text when the annotation read failed or returned invalid data.
  failure: Option<String>,
}

impl AnnotationRead {
  /// Active accepted and refused annotations for this cycle, borrowing `self`
  /// when no new read replaced them.
  fn active<'a>(
    &'a self,
    previous: Option<&'a [Declaration]>,
    previous_invalid: &'a [InvalidDeclaration],
  ) -> (Option<&'a [Declaration]>, &'a [InvalidDeclaration]) {
    match &self.updated {
      Some((annotations, invalid)) => (Some(annotations.as_slice()), invalid.as_slice()),
      None => (previous, previous_invalid),
    }
  }
}

/// Owned state changes extracted after persistence succeeds and all borrows of
/// `self` have ended, ready to commit atomically to the controller.
struct CommittedCycle {
  state: Option<CurrentState>,
  annotations: Option<(Vec<Declaration>, Vec<InvalidDeclaration>)>,
  coverage: Option<Option<(BTreeSet<RecordKey>, Vec<UserError>)>>,
  read_errors: Option<Vec<UserError>>,
  write_errors: Option<Vec<UserError>>,
  restart_cancelled: Option<BTreeSet<RecordKey>>,
  router_failed: bool,
  has_current_annotations: bool,
}

/// Candidate snapshot staged during a cycle using copy-on-write maps so idle
/// polling cycles never clone unchanged provider, managed, or deletion maps.
struct StagedState<'a> {
  declarations: Vec<Declaration>,
  desired: Vec<DesiredRecord>,
  router: Observation<RouterSnapshot>,
  provider: Cow<'a, BTreeMap<RecordKey, Observation<Vec<ProviderRecord>>>>,
  unmanaged: Vec<RecordKey>,
  managed: Cow<'a, BTreeMap<RecordKey, ManagedRecord>>,
  pending_deletions: Cow<'a, BTreeMap<RecordKey, PendingDeletion>>,
}

impl StagedState<'_> {
  /// Materializes an owned [`CurrentState`] only when persistence is required.
  fn into_current_state(self) -> CurrentState {
    CurrentState {
      declarations: self.declarations,
      desired: self.desired,
      router: self.router,
      provider: self.provider.into_owned(),
      unmanaged: self.unmanaged,
      managed: self.managed.into_owned(),
      pending_deletions: self.pending_deletions.into_owned(),
    }
  }
}

/// Result of the synchronous planning phase.
struct CyclePlan {
  records: Vec<RecordReport>,
  external_changes: Vec<String>,
  writable: Vec<usize>,
  preflight_failed: bool,
  applying: bool,
}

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
    let (desired, _, _) = merge_declarations(&declarations, &[], &[], options, provider.as_ref());
    let started = Instant::now();
    let loaded = store.load().await;
    metrics::record_store_operation(StoreOperation::Load, loaded.is_ok(), started.elapsed());
    let mut state = loaded?;
    // A pending deletion never stays authorized across a restart: cancel them
    // all; the first successful reads decide what to report.
    let restart_cancelled: BTreeSet<RecordKey> = state.pending_deletions.keys().cloned().collect();
    state.pending_deletions.clear();
    if let Some(interval) = options.provider_reads_every {
      // The first cycle reads the declared names and the formerly managed ones.
      let names: BTreeSet<&RecordKey> = desired
        .iter()
        .map(|record| &record.key)
        .chain(state.unmanaged.iter())
        .collect();
      let names: Vec<RecordKey> = names.into_iter().cloned().collect();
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
  /// ([`super::RecordAction::Delete`]), while all other formerly managed keys are
  /// reported as [`super::RecordAction::LeftUnmanaged`] and left untouched.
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
    let started = Instant::now();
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

  /// Runs one complete reconciliation cycle inside the active `rosddns.cycle` span.
  ///
  /// Every read, planning, write, and persistence step runs through `&self`
  /// with copy-on-write staged fields so the borrow checker prevents mutating
  /// `self` until `store.save` succeeds, and idle 5-second polls avoid cloning
  /// unchanged maps and error lists.
  async fn cycle(&mut self, refresh_provider: bool) -> Result<CycleReport, DDNSControllerError> {
    let mut errors = Vec::new();
    let mut read_errors = Cow::Borrowed(self.read_errors.as_slice());
    let mut write_errors = Cow::Borrowed(self.write_errors.as_slice());
    let mut restart_cancelled = Cow::Borrowed(&self.restart_cancelled);

    // 1. Read RouterOS annotations (when enabled) and merge with CLI/env inputs.
    let annotation_read = self.read_annotations(&mut errors).await?;
    let (declarations, mut desired, mut warnings) =
      self.merge_inputs(&annotation_read, &mut errors);

    // 2. Verify provider credential coverage and run the one-time write probe.
    let updated_coverage = self.check_credentials(&mut desired, &mut warnings).await;
    if let Some((_, coverage_errors)) = updated_coverage.as_ref().unwrap_or(&self.coverage) {
      errors.extend(coverage_errors.iter().cloned());
    }
    if self.options.apply_changes && self.options.write_check && !self.initialized {
      self
        .check_writes(&mut desired, &mut warnings, &mut errors)
        .await;
    }

    // 3. Read RouterOS interface addresses and populate each desired IPv4 target.
    let router = self
      .resolve_desired_addresses(
        &declarations,
        &mut desired,
        annotation_read.failure.as_deref(),
        &mut warnings,
      )
      .await?;

    // 4. Stage candidate state with copy-on-write maps, check the request
    //    budget, refresh provider observations if needed, and build the plan.
    let unmanaged = self.unmanaged_keys(&desired);
    let refresh_provider = refresh_provider
      || !self.initialized
      || declarations != self.state.declarations
      || desired != self.state.desired;
    tracing::Span::current().record("rosddns.cycle.provider_refresh", refresh_provider);
    let mut staged = StagedState {
      declarations,
      desired,
      router,
      provider: Cow::Borrowed(&self.state.provider),
      unmanaged,
      managed: Cow::Borrowed(&self.state.managed),
      pending_deletions: Cow::Borrowed(&self.state.pending_deletions),
    };
    let router_failed = annotation_read.failure.is_some() || staged.router.error.is_some();
    let has_current_annotations = self.options.annotations && annotation_read.failure.is_none();
    let mut plan = self
      .refresh_and_plan(
        &annotation_read,
        &mut staged,
        refresh_provider,
        router_failed,
        has_current_annotations,
        &errors,
        &mut read_errors,
        &mut write_errors,
        &mut restart_cancelled,
        &mut warnings,
      )
      .await?;
    tracing::Span::current().record("rosddns.cycle.applying", plan.applying);

    // 5. Send all planned creates, updates, and deletes in one provider call.
    if plan.applying && !plan.writable.is_empty() {
      self
        .apply(
          &mut staged,
          &mut plan.records,
          &plan.writable,
          &mut warnings,
          &mut write_errors,
        )
        .await?;
    }
    errors.extend(read_errors.iter().cloned());
    errors.extend(write_errors.iter().cloned());
    errors.sort_by(|a, b| (&a.key, &a.message).cmp(&(&b.key, &b.message)));
    errors.dedup();

    // 6. Persist the snapshot (skipping no-op rewrites), append write history,
    //    and commit staged state to `self` only after persistence succeeds.
    if !plan.preflight_failed {
      let saved_state = self
        .persist_snapshot_and_history(staged, &plan.records, plan.applying, &mut warnings)
        .await?;
      let committed = CommittedCycle {
        state: saved_state,
        annotations: annotation_read.updated,
        coverage: updated_coverage,
        read_errors: into_owned_if_changed(read_errors),
        write_errors: into_owned_if_changed(write_errors),
        restart_cancelled: into_owned_if_changed(restart_cancelled),
        router_failed,
        has_current_annotations,
      };
      self.commit_cycle(committed);
    }

    warnings.sort();
    warnings.dedup();
    Ok(CycleReport {
      records: plan.records,
      warnings,
      errors,
      strict: self.options.strict,
      applying: plan.applying,
      external_changes: plan.external_changes,
    })
  }

  /// Publishes staged cycle changes onto `self` after persistence has succeeded.
  fn commit_cycle(&mut self, committed: CommittedCycle) {
    if let Some(snapshot) = committed.state {
      self.state = snapshot;
    }
    if committed.router_failed {
      self.router_gap = true;
    } else if committed.has_current_annotations {
      self.router_gap = false;
    }
    if let Some((annotations, invalid_annotations)) = committed.annotations {
      self.annotations = Some(annotations);
      self.invalid_annotations = invalid_annotations;
    }
    if let Some(coverage) = committed.coverage {
      self.coverage = coverage;
    }
    if let Some(read_errors) = committed.read_errors {
      self.read_errors = read_errors;
    }
    if let Some(write_errors) = committed.write_errors {
      self.write_errors = write_errors;
    }
    if let Some(restart_cancelled) = committed.restart_cancelled {
      self.restart_cancelled = restart_cancelled;
    }
    self.initialized = true;
  }

  /// Checks the request budget, refreshes provider observations when needed,
  /// and runs the synchronous planning phase with borrowed key sets.
  #[allow(clippy::too_many_arguments)]
  async fn refresh_and_plan(
    &self,
    annotation_read: &AnnotationRead,
    staged: &mut StagedState<'_>,
    refresh_provider: bool,
    router_failed: bool,
    has_current_annotations: bool,
    errors: &[UserError],
    read_errors: &mut Cow<'_, [UserError]>,
    write_errors: &mut Cow<'_, [UserError]>,
    restart_cancelled: &mut Cow<'_, BTreeSet<RecordKey>>,
    warnings: &mut Vec<String>,
  ) -> Result<CyclePlan, DDNSControllerError> {
    let keys: BTreeSet<&RecordKey> = staged
      .desired
      .iter()
      .map(|record| &record.key)
      .chain(staged.unmanaged.iter())
      .collect();
    self.check_cycle_budget(&keys, &staged.desired)?;
    let fresh = self
      .refresh_provider_observations(
        &keys,
        &staged.desired,
        errors,
        refresh_provider,
        &mut staged.provider,
        read_errors,
        write_errors,
      )
      .await;
    let current_annotations = has_current_annotations.then(|| {
      let (active_annotations, active_invalid) =
        annotation_read.active(self.annotations.as_deref(), &self.invalid_annotations);
      lifecycle::annotation_keys(active_annotations, active_invalid)
    });
    Ok(self.build_plan(
      &keys,
      &staged.declarations,
      &staged.desired,
      &staged.provider,
      &mut staged.managed,
      &mut staged.pending_deletions,
      current_annotations.as_ref(),
      router_failed,
      refresh_provider,
      &fresh,
      errors,
      read_errors,
      restart_cancelled,
      write_errors,
      warnings,
    ))
  }

  /// Phase 1: reads RouterOS `@ddns(...)` annotations when enabled and
  /// validates their provider settings.
  async fn read_annotations(
    &self,
    errors: &mut Vec<UserError>,
  ) -> Result<AnnotationRead, DDNSControllerError> {
    if !self.options.annotations {
      return Ok(AnnotationRead {
        updated: None,
        failure: None,
      });
    }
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
        Ok(AnnotationRead {
          updated: Some((current, invalid)),
          failure: None,
        })
      }
      Err(RouterReadError::Read(error)) => Ok(AnnotationRead {
        updated: None,
        failure: Some(error),
      }),
      // An unreadable comment is confined like a failed read: the last accepted
      // annotations stay, as stale, and only the records they declare are blocked.
      Err(RouterReadError::Invalid(error)) => {
        errors.push(UserError {
          key: None,
          message: format!("RouterOS annotations cannot be used: {error}"),
        });
        Ok(AnnotationRead {
          updated: None,
          failure: Some(error),
        })
      }
    }
  }

  /// Combines CLI/environment inputs with active annotations and merges
  /// per-field settings by source priority.
  fn merge_inputs(
    &self,
    annotation_read: &AnnotationRead,
    errors: &mut Vec<UserError>,
  ) -> (Vec<Declaration>, Vec<DesiredRecord>, Vec<String>) {
    let (active_annotations, active_invalid) =
      annotation_read.active(self.annotations.as_deref(), &self.invalid_annotations);
    let extra = active_annotations.map_or(0, <[Declaration]>::len);
    let mut declarations = Vec::with_capacity(self.inputs.len() + extra);
    declarations.extend(self.inputs.iter().cloned());
    if let Some(annotations) = active_annotations {
      declarations.extend(annotations.iter().cloned());
    }
    sort_declarations(&mut declarations);
    let (desired, mut warnings, declaration_errors) = merge_declarations(
      &declarations,
      &self.invalid_inputs,
      active_invalid,
      self.options,
      self.provider.as_ref(),
    );
    // A duplicate within one source is reported above; only the first one of
    // each (record, source) is kept, as storage has one row per pair.
    declarations.dedup_by(|later, first| later.key == first.key && later.source == first.source);
    errors.extend(declaration_errors);
    if let Some(error) = &annotation_read.failure {
      warnings.push(format!(
        "Annotation read failed; {}: {error}",
        if active_annotations.is_some() {
          "retaining the last successful declarations as stale"
        } else {
          "no current-run annotation baseline; historical annotations are not active"
        }
      ));
    }
    (declarations, desired, warnings)
  }

  /// Ask the provider whether the credentials cover the declared names
  /// ([`Provider::check_credentials`]) at the first cycle and whenever the set
  /// of declared names changes, then block the names it reports.
  ///
  /// Returns `Some(new_coverage)` only when the check ran; returning `None`
  /// reuses `self.coverage` without cloning.
  async fn check_credentials(
    &self,
    desired: &mut [DesiredRecord],
    warnings: &mut Vec<String>,
  ) -> Option<Option<(BTreeSet<RecordKey>, Vec<UserError>)>> {
    // 1. Re-run the provider credential check only on the first cycle or when
    //    the set of declared record keys changed.
    let names: BTreeSet<&RecordKey> = desired.iter().map(|record| &record.key).collect();
    let unchanged = self.coverage.as_ref().is_some_and(|(checked, _)| {
      checked.len() == names.len() && checked.iter().all(|key| names.contains(key))
    });
    let updated = if unchanged {
      None
    } else {
      let list: Vec<RecordKey> = names.iter().map(|key| (*key).clone()).collect();
      let span = tracing::info_span!(
        "rosddns.provider.credentials.check",
        rosddns.provider.name = self.provider.name(),
        rosddns.record.count = telemetry::count(list.len()),
        error.type = Empty,
        otel.status_code = Empty,
      );
      let started = Instant::now();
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
          let checked_names: BTreeSet<RecordKey> = list.into_iter().collect();
          Some(Some((checked_names, errors)))
        }
        Err(error) => {
          warnings.push(format!(
            "The credential check with provider {} failed; the reads show which names work: {error}",
            self.provider.name()
          ));
          Some(None)
        }
      }
    };

    // 3. Block every desired record whose key failed the credential check.
    let active = updated.as_ref().unwrap_or(&self.coverage);
    if let Some((_, errors)) = active {
      block_uncovered_records(desired, errors);
    }
    updated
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
    let started = Instant::now();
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
          if let Ok(index) = desired.binary_search_by(|record| record.key.cmp(&key)) {
            let record = &mut desired[index];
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

  /// Phase 3: reads RouterOS interface addresses and resolves each desired
  /// record's IPv4 target (or blocks it when unavailable or stale).
  async fn resolve_desired_addresses(
    &self,
    declarations: &[Declaration],
    desired: &mut [DesiredRecord],
    annotation_failure: Option<&str>,
    warnings: &mut Vec<String>,
  ) -> Result<Observation<RouterSnapshot>, DDNSControllerError> {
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
    let annotated_keys: BTreeSet<&RecordKey> = if annotation_failure.is_some() {
      declarations
        .iter()
        .filter(|declaration| declaration.source == Source::Annotation)
        .map(|declaration| &declaration.key)
        .collect()
    } else {
      BTreeSet::new()
    };
    for record in desired {
      // A configuration or credential problem found above stays the first reason.
      let mut blocked: Vec<String> = record.blocked.take().into_iter().collect();
      if let Some(error) = &router.error {
        blocked.push(format!("Router address read failed: {error}"));
      } else if let Some(snapshot) = &router.value {
        if let Some(reason) = snapshot.unavailable.get(&record.interface) {
          blocked.push(reason.clone());
        } else if let Some(address) = snapshot.addresses.get(&record.interface) {
          match address.parse::<Ipv4Addr>() {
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
      if let Some(error) = annotation_failure
        && annotated_keys.contains(&record.key)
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
    Ok(router)
  }

  /// Keys that were previously declared, desired, or unmanaged and are no
  /// longer present in `desired`.
  fn unmanaged_keys(&self, desired: &[DesiredRecord]) -> Vec<RecordKey> {
    let current_keys: BTreeSet<&RecordKey> = desired.iter().map(|record| &record.key).collect();
    let formerly_managed: BTreeSet<&RecordKey> = self
      .state
      .declarations
      .iter()
      .map(|declaration| &declaration.key)
      .chain(self.state.desired.iter().map(|record| &record.key))
      .chain(self.state.unmanaged.iter())
      .collect();
    formerly_managed
      .difference(&current_keys)
      .map(|key| (*key).clone())
      .collect()
  }

  /// Verifies that periodic provider reads and worst-case writes still fit the
  /// provider's declared request budget.
  fn check_cycle_budget(
    &self,
    keys: &BTreeSet<&RecordKey>,
    desired: &[DesiredRecord],
  ) -> Result<(), DDNSControllerError> {
    let Some(interval) = self.options.provider_reads_every else {
      return Ok(());
    };
    let names: Vec<RecordKey> = keys.iter().map(|key| (*key).clone()).collect();
    let writes = worst_case_writes(self.options, desired.iter().map(|record| &record.key));
    check_request_budget(self.provider.as_ref(), &names, &writes, interval)
      .map_err(DDNSControllerError::Validation)
  }

  /// Phase 4: prunes dropped keys and, when `refresh_provider` is `true`, reads
  /// fresh observations from the DNS provider.
  ///
  /// Returns the subset of `keys` read successfully in this cycle (empty on
  /// non-refresh polls).
  #[allow(clippy::too_many_arguments)]
  async fn refresh_provider_observations<'k>(
    &self,
    keys: &BTreeSet<&'k RecordKey>,
    desired: &[DesiredRecord],
    errors: &[UserError],
    refresh_provider: bool,
    observations: &mut Cow<'_, BTreeMap<RecordKey, Observation<Vec<ProviderRecord>>>>,
    read_errors: &mut Cow<'_, [UserError]>,
    write_errors: &mut Cow<'_, [UserError]>,
  ) -> BTreeSet<&'k RecordKey> {
    if observations.keys().any(|key| !keys.contains(key)) {
      observations.to_mut().retain(|key, _| keys.contains(key));
    }
    if !refresh_provider {
      return BTreeSet::new();
    }

    // One read for every key: the provider decides how failures are scoped,
    // and a failed name keeps its previous value as stale evidence.
    // A name with a configuration or credential error is not read: the read
    // could not succeed, and its request would count against the limits.
    let skipped: BTreeSet<&RecordKey> = errors
      .iter()
      .filter_map(|error| error.key.as_ref())
      .collect();
    let requested: Vec<&'k RecordKey> = keys
      .iter()
      .copied()
      .filter(|key| !skipped.contains(key))
      .collect();
    let names: Vec<RecordKey> = requested.iter().map(|key| (*key).clone()).collect();
    if !read_errors.is_empty() {
      read_errors.to_mut().clear();
    }
    // The fresh read comes before any new attempt, which reports its own errors.
    if !write_errors.is_empty() {
      write_errors.to_mut().clear();
    }

    let span = tracing::info_span!(
      "rosddns.provider.read",
      rosddns.provider.name = self.provider.name(),
      rosddns.record.count = telemetry::count(names.len()),
      error.type = Empty,
      otel.status_code = Empty,
    );
    let started = Instant::now();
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

    self.record_provider_observations(
      &requested,
      names,
      desired,
      result,
      observations,
      read_errors,
    )
  }

  /// Incorporates the result of [`Provider::read`] into staged observations and
  /// returns the keys that succeeded.
  fn record_provider_observations<'k>(
    &self,
    requested: &[&'k RecordKey],
    names: Vec<RecordKey>,
    desired: &[DesiredRecord],
    result: Result<crate::provider::ReadResult, ProviderError>,
    observations: &mut Cow<'_, BTreeMap<RecordKey, Observation<Vec<ProviderRecord>>>>,
    read_errors: &mut Cow<'_, [UserError]>,
  ) -> BTreeSet<&'k RecordKey> {
    let declared: BTreeSet<&RecordKey> = desired.iter().map(|record| &record.key).collect();
    let provider_name = self.provider.name();
    let mut record_read_error = |key: &RecordKey, error: &ProviderError| {
      if user_fixable(error) && declared.contains(key) {
        read_errors.to_mut().push(UserError {
          key: Some(key.clone()),
          message: format!(
            "Cannot read {} from provider {provider_name}: {error}",
            key.name
          ),
        });
      }
      error.to_string()
    };

    let (found, mut failures) = match result {
      Ok(result) => {
        let failures: BTreeMap<RecordKey, String> = result
          .failures
          .into_iter()
          .map(|(key, error)| {
            let text = record_read_error(&key, &error);
            (key, text)
          })
          .collect();
        (result.records, failures)
      }
      Err(error) => {
        let failures: BTreeMap<RecordKey, String> = names
          .iter()
          .map(|key| (key.clone(), record_read_error(key, &error)))
          .collect();
        (Vec::new(), failures)
      }
    };

    // Group IPv4 records by key in a single pass rather than rescanning per key.
    let mut found_by_key: BTreeMap<RecordKey, Vec<ProviderRecord>> = BTreeMap::new();
    for record in found {
      if record.address.is_ipv4() {
        let mapped = ProviderRecord::from(&record);
        found_by_key.entry(record.key).or_default().push(mapped);
      }
    }

    let mut fresh = BTreeSet::new();
    let observations_mut = observations.to_mut();
    for (&borrowed_key, owned_key) in requested.iter().zip(names) {
      let observation = match failures.remove(&owned_key) {
        Some(error) => {
          let previous = observations_mut
            .remove(&owned_key)
            .and_then(|observation| observation.value);
          Observation::failed(previous, error)
        }
        None => {
          fresh.insert(borrowed_key);
          let mut records = found_by_key.remove(&owned_key).unwrap_or_default();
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
      observations_mut.insert(owned_key, observation);
    }
    fresh
  }

  /// Phase 5: builds per-record reports, detects external edits, adopts
  /// unambiguous records, and applies deletion rules synchronously inside
  /// `rosddns.plan`.
  #[allow(clippy::too_many_arguments)]
  fn build_plan(
    &self,
    keys: &BTreeSet<&RecordKey>,
    declarations: &[Declaration],
    desired: &[DesiredRecord],
    provider_observations: &BTreeMap<RecordKey, Observation<Vec<ProviderRecord>>>,
    managed: &mut Cow<'_, BTreeMap<RecordKey, ManagedRecord>>,
    pending_deletions: &mut Cow<'_, BTreeMap<RecordKey, PendingDeletion>>,
    current_annotations: Option<&BTreeSet<&RecordKey>>,
    router_failed: bool,
    refresh_provider: bool,
    fresh: &BTreeSet<&RecordKey>,
    errors: &[UserError],
    read_errors: &[UserError],
    restart_cancelled: &mut Cow<'_, BTreeSet<RecordKey>>,
    write_errors: &mut Cow<'_, [UserError]>,
    warnings: &mut Vec<String>,
  ) -> CyclePlan {
    let span = tracing::info_span!(
      "rosddns.plan",
      rosddns.record.count = telemetry::count(keys.len()),
      rosddns.change.count = Empty,
    );
    let _planning = span.enter();

    let mut records = Vec::with_capacity(keys.len());
    for &key in keys {
      // Both `desired` and `declarations` are sorted by key.
      let record_desired = desired
        .binary_search_by(|record| record.key.cmp(key))
        .ok()
        .map(|index| desired[index].clone());
      let observed = provider_observations
        .get(key)
        .cloned()
        .unwrap_or_else(|| Observation::failed(None, "Provider has not been read"));
      let start = declarations.partition_point(|declaration| &declaration.key < key);
      let record_declarations: Vec<Declaration> = declarations[start..]
        .iter()
        .take_while(|declaration| &declaration.key == key)
        .cloned()
        .collect();
      records.push(make_report(
        key.clone(),
        record_desired,
        observed,
        record_declarations,
        self.provider.as_ref(),
      ));
    }

    let external_changes = diff::external_changes(
      self.initialized,
      &self.state.managed,
      &self.state.provider,
      self.provider.as_ref(),
      &records,
      fresh,
    );
    // Keep the exact external-change lines in `warnings` so callers can match
    // `CycleReport::external_changes` against `CycleReport::warnings` directly.
    warnings.extend(external_changes.iter().cloned());

    // Strict mode: the first cycle is the pre-flight check. When it finds a
    // problem the user must fix, it writes nothing, leaves the database and
    // controller state untouched, and the caller refuses to start.
    let preflight_failed =
      self.options.strict && !self.initialized && !(errors.is_empty() && read_errors.is_empty());
    let applying = self.options.apply_changes && !preflight_failed;
    lifecycle::adopt(managed, &mut records, applying);
    lifecycle::plan_deletions(
      desired,
      provider_observations,
      managed,
      pending_deletions,
      &mut records,
      Deletions {
        current_annotations,
        previous_annotations: self.annotations.as_deref(),
        previous_invalid_annotations: &self.invalid_annotations,
        previous_desired: &self.state.desired,
        router_gap: self.router_gap,
        router_failed,
        annotations_enabled: self.options.annotations,
        applying,
        refresh_provider,
        fresh,
      },
      restart_cancelled,
      write_errors,
      warnings,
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
    span.record("rosddns.change.count", telemetry::count(writable.len()));
    CyclePlan {
      records,
      external_changes,
      writable,
      preflight_failed,
      applying,
    }
  }

  /// Phase 6: sends the changes of `records[writable]` in one [`Provider::apply`]
  /// call and records each outcome in `state` and in its report.
  async fn apply(
    &self,
    state: &mut StagedState<'_>,
    records: &mut [RecordReport],
    writable: &[usize],
    warnings: &mut Vec<String>,
    write_errors: &mut Cow<'_, [UserError]>,
  ) -> Result<(), DDNSControllerError> {
    // 1. Send all planned changes in one `Provider::apply` call and normalize
    //    mismatched outcome counts or outer errors into per-change failures.
    let changes: Vec<Change> = writable
      .iter()
      .filter_map(|&index| records[index].change.clone())
      .collect();
    let provider = self.provider.name();
    let (mut creates, mut updates, mut deletes) = (0usize, 0usize, 0usize);
    for change in &changes {
      match change {
        Change::Create(_) => creates += 1,
        Change::Update(..) => updates += 1,
        Change::Delete(_) => deletes += 1,
      }
    }
    let span = tracing::info_span!(
      "rosddns.provider.apply",
      rosddns.provider.name = provider,
      rosddns.change.count = telemetry::count(changes.len()),
      rosddns.change.creates = telemetry::count(creates),
      rosddns.change.updates = telemetry::count(updates),
      rosddns.change.deletes = telemetry::count(deletes),
      error.type = Empty,
      otel.status_code = Empty,
    );
    let started = Instant::now();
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
    let mut deleted_keys = BTreeSet::new();
    for ((&index, change), outcome) in writable.iter().zip(&changes).zip(outcomes) {
      let record = &mut records[index];
      if matches!(record.change, Some(Change::Delete(_))) {
        if record_delete_outcome(
          provider,
          change,
          outcome,
          state,
          record,
          warnings,
          write_errors,
        ) {
          deleted_keys.insert(record.key.clone());
        }
      } else {
        record_upsert_outcome(
          provider,
          now,
          change,
          outcome,
          state,
          record,
          warnings,
          write_errors,
        );
      }
    }
    if !deleted_keys.is_empty() {
      // Drop completed deletions from `unmanaged` too: this cycle's
      // `RecordReport` already reports the completed deletion, and keeping the
      // key in `unmanaged` would make later cycles treat it as left unmanaged,
      // keep reading it from the provider, and keep counting it in the budget.
      state
        .unmanaged
        .retain(|unmanaged| !deleted_keys.contains(unmanaged));
    }
    Ok(())
  }

  /// Phase 7: saves the snapshot when this is the first cycle or the staged
  /// state changed, then appends write history entries.
  ///
  /// Returns `Some(snapshot)` when a new snapshot was saved and must replace
  /// `self.state`, or `None` when `self.state` is already identical.
  async fn persist_snapshot_and_history(
    &self,
    staged: StagedState<'_>,
    records: &[RecordReport],
    applying: bool,
    warnings: &mut Vec<String>,
  ) -> Result<Option<CurrentState>, DDNSControllerError> {
    // Skip rewriting the snapshot when nothing changed after the first cycle:
    // otherwise polling every 5 seconds turns into ~121,000 full delete+insert
    // transactions per week on SurrealDB.
    let saved_state = if !self.initialized || self.state_changed(&staged) {
      let snapshot = staged.into_current_state();
      let span = tracing::info_span!(
        "rosddns.store.save",
        error.type = Empty,
        otel.status_code = Empty,
      );
      let started = Instant::now();
      let saved = self.store.save(&snapshot).instrument(span.clone()).await;
      metrics::record_store_operation(StoreOperation::Save, saved.is_ok(), started.elapsed());
      if saved.is_err() {
        telemetry::record_error(&span, "storage");
      }
      saved?;
      Some(snapshot)
    } else {
      None
    };

    // History records what the cycle changed, after the snapshot is saved; it
    // is not part of the snapshot, so a failure here only warns.
    if applying {
      let entries = diff::history_entries(records);
      if !entries.is_empty() {
        let span = tracing::info_span!(
          "rosddns.store.history.append",
          rosddns.history.entries = telemetry::count(entries.len()),
          error.type = Empty,
          otel.status_code = Empty,
        );
        let started = Instant::now();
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
    Ok(saved_state)
  }

  /// Checks whether `staged` differs from `self.state`, skipping map equality
  /// checks on borrowed maps that were never mutated during the cycle.
  fn state_changed(&self, staged: &StagedState<'_>) -> bool {
    staged.declarations != self.state.declarations
      || staged.desired != self.state.desired
      || staged.router != self.state.router
      || staged.unmanaged != self.state.unmanaged
      || (matches!(staged.provider, Cow::Owned(_)) && *staged.provider != self.state.provider)
      || (matches!(staged.managed, Cow::Owned(_)) && *staged.managed != self.state.managed)
      || (matches!(staged.pending_deletions, Cow::Owned(_))
        && *staged.pending_deletions != self.state.pending_deletions)
  }
}

/// Blocks every desired record whose key appears in credential-check `errors`.
fn block_uncovered_records(desired: &mut [DesiredRecord], errors: &[UserError]) {
  if errors.is_empty() {
    return;
  }
  let mut reasons_by_key: BTreeMap<&RecordKey, Vec<&str>> = BTreeMap::new();
  for error in errors {
    if let Some(key) = &error.key {
      reasons_by_key
        .entry(key)
        .or_default()
        .push(error.message.as_str());
    }
  }
  if reasons_by_key.is_empty() {
    return;
  }
  for record in desired {
    let Some(reasons) = reasons_by_key.get(&record.key) else {
      continue;
    };
    let joined = reasons.join("; ");
    record.blocked = Some(match record.blocked.take() {
      Some(previous) => format!("{previous}; {joined}"),
      None => joined,
    });
  }
}

/// Reconciles one delete outcome against staged state and its report.
/// Returns `true` when the deletion finished (succeeded or `NotFound`).
fn record_delete_outcome(
  provider: &str,
  change: &Change,
  outcome: Result<Option<crate::provider::ProviderRecord>, WriteFailure>,
  state: &mut StagedState<'_>,
  record: &mut RecordReport,
  warnings: &mut Vec<String>,
  write_errors: &mut Cow<'_, [UserError]>,
) -> bool {
  let key = &record.key;
  match outcome {
    Ok(_) => {}
    Err(failure) if failure.not_found => {}
    Err(failure) => {
      metrics::record_write(provider, change, Some(failure.error_type));
      if let Some(pending) = state.pending_deletions.to_mut().remove(key) {
        state
          .pending_deletions
          .to_mut()
          .insert(key.clone(), pending.with_failure(failure.text.clone()));
      }
      if failure.user_fixable {
        write_errors.to_mut().push(UserError {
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
      return false;
    }
  }
  // A deleted record, or one already gone (`NotFound`), ends the deletion.
  metrics::record_write(provider, change, None);
  state.pending_deletions.to_mut().remove(key);
  state.managed.to_mut().remove(key);
  state.provider.to_mut().remove(key);
  record.write = Some(WriteStatus::Applied);
  true
}

/// Reconciles one create or update outcome against staged state and its report.
#[allow(clippy::too_many_arguments)]
fn record_upsert_outcome(
  provider: &str,
  now: u64,
  change: &Change,
  outcome: Result<Option<crate::provider::ProviderRecord>, WriteFailure>,
  state: &mut StagedState<'_>,
  record: &mut RecordReport,
  warnings: &mut Vec<String>,
  write_errors: &mut Cow<'_, [UserError]>,
) {
  let key = &record.key;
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
        state.managed.to_mut().insert(
          key.clone(),
          ManagedRecord::new(written.id.as_str(), Origin::Created, now),
        );
      }
      state.provider.to_mut().insert(
        key.clone(),
        Observation::success(vec![ProviderRecord::from(&written)]),
      );
      record.write = Some(WriteStatus::Applied);
    }
    Err(failure) => {
      metrics::record_write(provider, change, Some(failure.error_type));
      if failure.not_found && !creating {
        // The record is gone, so ownership ends; the next read
        // decides whether a create is needed.
        state.managed.to_mut().remove(key);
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
          write_errors.to_mut().push(UserError {
            key: Some(key.clone()),
            message,
          });
        } else {
          warnings.push(message);
        }
      }
      let previous = state
        .provider
        .to_mut()
        .remove(key)
        .and_then(|observation| observation.value);
      state.provider.to_mut().insert(
        key.clone(),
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

/// Extracts an owned value from a copy-on-write staging slot only when the
/// cycle actually mutated it, ending any borrow of `self`.
fn into_owned_if_changed<B: ToOwned + ?Sized>(value: Cow<'_, B>) -> Option<B::Owned> {
  match value {
    Cow::Borrowed(_) => None,
    Cow::Owned(owned) => Some(owned),
  }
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
