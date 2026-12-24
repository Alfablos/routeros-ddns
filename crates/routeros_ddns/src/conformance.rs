//! Conformance suite: checks that a provider keeps the promises of [`Provider`].
//!
//! The compiler checks only the method signatures of the trait. Several promises
//! cannot be expressed in types, for example that [`Provider::read`] returns only
//! the requested names. [`check`] verifies them by running the provider: it
//! creates, reads, updates and deletes records on names reserved for the test, and
//! deletes what it created, also when a check fails.
//!
//! <div class="warning">
//!
//! **Unstable until version 1.0.** The checks and the shape of
//! [`ConformanceConfig`] may change in any release; pin the library version in the
//! tests that use this module. Available only with the Cargo feature `conformance`.
//!
//! The suite **writes** to the provider. Point it at a zone dedicated to tests,
//! never at records that matter.
//!
//! </div>
//!
//! The suite also observes the telemetry of the provider while it runs: spans,
//! events and metrics. Build the provider with a credential made up for the test
//! and list it in [`ConformanceConfig::forbidden_strings`], also in any encoded
//! form the provider sends (Basic authentication uses base64). What the provider
//! emits from a task or thread it spawns itself is not observed, and neither is an
//! instrument it created before the run.
//!
//! During the run the suite is the `tracing` subscriber of the calling task and the
//! global meter provider of the process, and it stays the meter provider
//! afterwards. Keep it out of a test process that needs its own meter provider.
//!
//! Example with a user's provider, in an integration test:
//!
//! ```ignore
//! use routeros_ddns::conformance::{ConformanceConfig, check};
//! use routeros_ddns::ddns::state::RecordKey;
//!
//! let config = ConformanceConfig::new(
//!   [
//!     RecordKey::new("conformance-a.test.example", 4),
//!     RecordKey::new("conformance-b.test.example", 4),
//!     RecordKey::new("conformance-c.test.example", 4),
//!   ],
//!   "192.0.2.10".parse().unwrap(),
//!   "192.0.2.20".parse().unwrap(),
//! );
//! check(&my_provider, &config).await.unwrap();
//! ```

use crate::ddns::state::RecordKey;
use crate::provider::{
  Change, NewRecord, Provider, ProviderError, ProviderRecord, RecordChange, RecordId,
  SettingChange, SettingKind, SettingValue,
};
use std::collections::BTreeMap;
use std::net::IpAddr;
use tracing::Dispatch;
use tracing::instrument::WithSubscriber;

mod observer;

/// Not a provider promise: the configuration itself is unusable. Nothing is written.
pub const VALID_CONFIGURATION: &str =
  "the configuration names three distinct names and two different addresses";
/// Promise: reading an absent name returns no record and no failure.
pub const ABSENT_NAMES_READ_EMPTY: &str = "reading an absent name returns no record and no failure";
/// Promise: a read of names the provider can access succeeds.
pub const READ_SUCCEEDS: &str = "a read of accessible names succeeds";
/// Promise: `create` returns the record, and `read` returns the same record.
pub const CREATE_THEN_READ_MATCHES: &str =
  "create returns the record, and read returns the same identifier, address, TTL and settings";
/// Promise: `read` returns only the requested names (privacy rule).
pub const READ_ONLY_REQUESTED_NAMES: &str = "read returns only the requested names";
/// Promise: a record identifier stays the same between reads.
pub const STABLE_RECORD_ID: &str = "a record identifier stays the same between reads";
/// Promise: an update changes only the requested fields.
pub const UPDATE_CHANGES_ONLY_REQUESTED_FIELDS: &str =
  "an update changes only the requested fields";
/// Promise: `SettingChange::Remove` makes the setting absent.
pub const REMOVE_CLEARS_SETTING: &str = "SettingChange::Remove makes the setting absent";
/// Promise: `apply` returns one outcome per change, in order.
pub const APPLY_ONE_OUTCOME_PER_CHANGE: &str = "apply returns one outcome per change, in order";
/// Promise: after `delete`, a read returns no record.
pub const DELETE_REMOVES_RECORD: &str = "after delete, a read returns no record";
/// Promise: `update` or `delete` of a deleted identifier returns `NotFound`.
pub const DELETED_ID_IS_NOT_FOUND: &str =
  "update or delete of a deleted identifier returns ProviderError::NotFound";
/// Promise: no error message or record identifier contains a secret.
pub const NO_SECRETS_IN_OUTPUT: &str = "no error message or record identifier contains a secret";
/// Promise: no span, event or metric attribute contains a secret.
pub const NO_SECRETS_IN_TELEMETRY: &str = "no span, event or metric attribute contains a secret";
/// Promise: metrics use only the attribute keys of
/// [`ATTRIBUTES`](crate::telemetry::metrics::ATTRIBUTES), and no value holds
/// the name or the address of a record.
pub const LOW_CARDINALITY_METRICS: &str =
  "metric attributes use only the allowed keys and hold no record name or address";

/// What the suite may use. Unstable until 1.0; see the [module warning](self).
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ConformanceConfig {
  /// Three distinct names that exist nowhere yet, inside a zone dedicated to tests.
  pub names: [RecordKey; 3],
  /// Address of the created records.
  pub first_address: IpAddr,
  /// Address used by updates; must differ from `first_address`.
  pub second_address: IpAddr,
  /// TTL of the created records; `None` uses the provider default.
  pub ttl: Option<u32>,
  /// Strings that must never appear in an error message, a record identifier, a
  /// span, an event or a metric attribute, for example the token used by the test.
  pub forbidden_strings: Vec<String>,
  /// Value given to the first clearable text setting the provider declares, if any.
  pub text_setting_value: String,
}

impl ConformanceConfig {
  /// Configuration with no TTL, no forbidden strings and the text value `conformance`.
  pub fn new(names: [RecordKey; 3], first_address: IpAddr, second_address: IpAddr) -> Self {
    Self {
      names,
      first_address,
      second_address,
      ttl: None,
      forbidden_strings: Vec::new(),
      text_setting_value: "conformance".into(),
    }
  }
}

/// A promise the provider did not keep.
#[derive(Debug, thiserror::Error)]
#[error("provider {provider} broke the promise \"{promise}\": {detail}")]
pub struct ConformanceFailure {
  /// Name of the provider under test.
  pub provider: String,
  /// The broken promise, one of the constants of this module.
  pub promise: &'static str,
  /// What the suite observed.
  pub detail: String,
}

/// Run every check against `provider`, then delete what the suite created.
///
/// Cleanup runs even after a failure; its own errors are ignored, though any
/// telemetry it emits is still observed.
///
/// Observed spans, events and metrics are always checked, even when a
/// functional check fails. Error paths are a common place for credentials or
/// record values to leak into telemetry, so a functional failure must not hide
/// a telemetry violation. When a run breaks more than one promise, the suite
/// reports them in this order:
///
/// 1. [`NO_SECRETS_IN_TELEMETRY`]: a forbidden string appeared in a span,
///    event or metric attribute.
/// 2. [`NO_SECRETS_IN_OUTPUT`]: a forbidden string appeared in an error
///    message or record identifier.
/// 3. [`LOW_CARDINALITY_METRICS`]: a metric used an attribute key outside
///    [`ATTRIBUTES`](crate::telemetry::metrics::ATTRIBUTES) or put a record
///    name or address in an attribute value.
/// 4. The functional check failure (or [`VALID_CONFIGURATION`]).
pub async fn check<P: Provider>(
  provider: &P,
  config: &ConformanceConfig,
) -> Result<(), ConformanceFailure> {
  let mut run = Run {
    provider,
    config,
    created: Vec::new(),
  };
  let records = config
    .names
    .iter()
    .map(|key| key.name().to_string())
    .chain([config.first_address, config.second_address].map(|address| address.to_string()))
    .collect();
  let dispatch = Dispatch::new(observer::Observer::new(&config.forbidden_strings, records));
  observer::observe_metrics();
  let result = async {
    let result = run.checks().await;
    for id in run.created.iter().rev() {
      let _ = provider.delete(id).await;
    }
    result
  }
  .with_subscriber(dispatch.clone())
  .await;
  let observer = dispatch
    .downcast_ref::<observer::Observer>()
    .expect("the dispatch holds the observer");
  // Always read telemetry findings before returning `result`. Error paths are
  // where providers most easily attach credentials or record values to spans,
  // events or metrics, so a failing call must not hide a secret leak or a
  // disallowed metric attribute.
  //
  // Precedence:
  // 1. `NO_SECRETS_IN_TELEMETRY` (forbidden string in a span, event or metric)
  // 2. `NO_SECRETS_IN_OUTPUT` (forbidden string in an error message or record ID)
  // 3. `LOW_CARDINALITY_METRICS` (disallowed metric attribute key or record value)
  // 4. Any other failure from `run.checks()`
  let secret_leak = observer.secret();
  let metric_violation = observer.metric();
  let broken = |promise, detail| ConformanceFailure {
    provider: provider.name().to_string(),
    promise,
    detail,
  };
  if let Some(place) = secret_leak {
    let detail = format!("a forbidden string appeared in {place}");
    return Err(broken(NO_SECRETS_IN_TELEMETRY, detail));
  }
  if result
    .as_ref()
    .is_err_and(|failure| failure.promise == NO_SECRETS_IN_OUTPUT)
  {
    return result;
  }
  if let Some(detail) = metric_violation {
    return Err(broken(LOW_CARDINALITY_METRICS, detail));
  }
  result
}

struct Run<'a, P> {
  provider: &'a P,
  config: &'a ConformanceConfig,
  created: Vec<RecordId>,
}

impl<P: Provider> Run<'_, P> {
  fn fail(&self, promise: &'static str, detail: impl Into<String>) -> ConformanceFailure {
    ConformanceFailure {
      provider: self.provider.name().to_string(),
      promise,
      detail: detail.into(),
    }
  }

  /// Fail if `text` (an error message or an identifier) contains a forbidden string.
  fn inspect(&self, text: &str) -> Result<(), ConformanceFailure> {
    match self
      .config
      .forbidden_strings
      .iter()
      .find(|secret| !secret.is_empty() && text.contains(secret.as_str()))
    {
      Some(_) => Err(self.fail(
        NO_SECRETS_IN_OUTPUT,
        "a forbidden string appeared in an error message or an identifier",
      )),
      None => Ok(()),
    }
  }

  fn inspect_error(&self, error: &ProviderError) -> Result<(), ConformanceFailure> {
    self.inspect(&error.to_string())
  }

  /// Inspect `error` for leaked secrets before turning it into a failure for `promise`.
  ///
  /// Secret inspection runs first so that [`NO_SECRETS_IN_OUTPUT`] takes precedence
  /// over the functional promise and no leaked secret is copied into the failure detail.
  fn fail_on_error(
    &self,
    error: &ProviderError,
    promise: &'static str,
    context: impl std::fmt::Display,
  ) -> ConformanceFailure {
    if let Err(secret_failure) = self.inspect_error(error) {
      return secret_failure;
    }
    self.fail(promise, format!("{context}: {error}"))
  }

  /// Require a provider call to succeed, inspecting any error for secrets before
  /// blaming `promise`.
  fn expect_ok<T>(
    &self,
    result: Result<T, ProviderError>,
    promise: &'static str,
    action: &str,
  ) -> Result<T, ConformanceFailure> {
    result.map_err(|error| self.fail_on_error(&error, promise, format_args!("{action} failed")))
  }

  /// Require a provider call on a deleted record to return [`ProviderError::NotFound`],
  /// inspecting any unexpected error for secrets first.
  fn expect_not_found<T>(
    &self,
    result: Result<T, ProviderError>,
    action: &str,
  ) -> Result<(), ConformanceFailure> {
    match result {
      Err(ProviderError::NotFound { .. }) => Ok(()),
      Err(error) => Err(self.fail_on_error(
        &error,
        DELETED_ID_IS_NOT_FOUND,
        format_args!("{action} returned another error"),
      )),
      Ok(_) => Err(self.fail(DELETED_ID_IS_NOT_FOUND, format!("{action} succeeded"))),
    }
  }

  fn track(&mut self, record: &ProviderRecord) -> Result<(), ConformanceFailure> {
    self.inspect(record.id.as_str())?;
    if !self.created.contains(&record.id) {
      self.created.push(record.id.clone());
    }
    Ok(())
  }

  /// Read the given names and require a successful read without failures.
  async fn read(&self, names: &[RecordKey]) -> Result<Vec<ProviderRecord>, ConformanceFailure> {
    let result = self.expect_ok(self.provider.read(names).await, READ_SUCCEEDS, "read")?;
    if let Some((key, error)) = result.failures.iter().next() {
      return Err(self.fail_on_error(
        error,
        READ_SUCCEEDS,
        format_args!("read of {} failed", key.name()),
      ));
    }
    for record in &result.records {
      self.inspect(record.id.as_str())?;
    }
    Ok(result.records)
  }

  /// Read one name and require exactly one record.
  async fn read_one(
    &self,
    key: &RecordKey,
    promise: &'static str,
  ) -> Result<ProviderRecord, ConformanceFailure> {
    let records = self.read(std::slice::from_ref(key)).await?;
    match records.as_slice() {
      [record] if &record.key == key => Ok(record.clone()),
      _ => Err(self.fail(
        promise,
        format!(
          "expected one record for {}, read {}",
          key.name(),
          records.len()
        ),
      )),
    }
  }

  /// Return the key of the first clearable text setting the provider declares, if any.
  fn first_clearable_text_setting(&self) -> Option<&'static str> {
    self
      .provider
      .settings()
      .iter()
      .find(|spec| matches!(spec.kind, SettingKind::Text { clearable: true }))
      .map(|spec| spec.key)
  }

  async fn checks(&mut self) -> Result<(), ConformanceFailure> {
    // Validate the test configuration before sending any request to the provider.
    self.check_configuration()?;

    // Refuse to write anything if any of the reserved test names already exist.
    self.check_absent_names_read_empty().await?;

    let [a, b, c] = self.config.names.clone();
    let clearable_setting = self.first_clearable_text_setting();

    // Create record A and read it back to check field fidelity and ID stability.
    let read_a = self.check_create_and_read(&a, clearable_setting).await?;

    // Create record B, then read A alone to check read isolation and stable IDs.
    let created_b = self.check_read_isolation_and_stable_id(&read_a, &b).await?;

    // Update only A's address and check that TTL, settings, and ID stay intact.
    self
      .check_address_update_preserves_other_fields(&read_a)
      .await?;

    // If the provider declares a clearable text setting, check that Remove clears it.
    if let Some(setting_key) = clearable_setting {
      self
        .check_remove_clears_setting(&read_a, setting_key)
        .await?;
    }

    // Apply a mixed batch (create C, update B, delete B) and check ordered outcomes.
    self.check_apply_outcomes(&c, &b, &created_b.id).await?;

    // Delete A and check that reads are empty and later mutations return NotFound.
    self.check_delete_and_not_found(&read_a).await?;

    Ok(())
  }

  /// Check that the test configuration names three distinct records and two distinct addresses.
  fn check_configuration(&self) -> Result<(), ConformanceFailure> {
    let [a, b, c] = &self.config.names;
    if self.config.first_address == self.config.second_address || a == b || b == c || a == c {
      return Err(self.fail(
        VALID_CONFIGURATION,
        "the configuration needs three distinct names and two different addresses",
      ));
    }
    Ok(())
  }

  /// Check that reading unused names returns no records and no failures.
  async fn check_absent_names_read_empty(&self) -> Result<(), ConformanceFailure> {
    let records = self.read(&self.config.names).await?;
    if !records.is_empty() {
      return Err(self.fail(
        ABSENT_NAMES_READ_EMPTY,
        format!(
          "{} records exist for names that must be unused",
          records.len()
        ),
      ));
    }
    Ok(())
  }

  /// Create the first test record and verify that a subsequent read returns the same
  /// identifier, address, TTL, and settings.
  async fn check_create_and_read(
    &mut self,
    key: &RecordKey,
    clearable_setting: Option<&str>,
  ) -> Result<ProviderRecord, ConformanceFailure> {
    // Attach the first clearable text setting (if any) so later update and removal
    // checks can verify setting preservation and clearing on the same record.
    let mut settings = BTreeMap::new();
    if let Some(setting_key) = clearable_setting {
      settings.insert(
        setting_key.to_string(),
        SettingValue::Text(self.config.text_setting_value.clone()),
      );
    }
    let new_record = NewRecord {
      key: key.clone(),
      address: self.config.first_address,
      ttl: self.config.ttl,
      settings,
    };

    // Create the record and immediately track its identifier for guaranteed cleanup.
    let created = self.expect_ok(
      self.provider.create(&new_record).await,
      CREATE_THEN_READ_MATCHES,
      "create",
    )?;
    self.track(&created)?;

    // Check that the record returned by create matches what was requested.
    if created.key != *key || created.address != self.config.first_address {
      return Err(self.fail(
        CREATE_THEN_READ_MATCHES,
        "the record returned by create has another name or address",
      ));
    }
    if self.config.ttl.is_some() && created.ttl != self.config.ttl {
      return Err(self.fail(
        CREATE_THEN_READ_MATCHES,
        "the record returned by create has another TTL",
      ));
    }

    // Read the record back and confirm its identifier and fields match create.
    let read_back = self.read_one(key, CREATE_THEN_READ_MATCHES).await?;
    if read_back.id != created.id {
      return Err(self.fail(
        STABLE_RECORD_ID,
        "read returned another identifier than create",
      ));
    }
    if read_back.address != created.address
      || read_back.ttl != created.ttl
      || read_back.settings != created.settings
    {
      return Err(self.fail(
        CREATE_THEN_READ_MATCHES,
        "read returned another address, TTL or settings than create",
      ));
    }
    Ok(read_back)
  }

  /// Create a second record and verify that reading the first name returns only
  /// that name and keeps the same record identifier across repeated reads.
  async fn check_read_isolation_and_stable_id(
    &mut self,
    existing: &ProviderRecord,
    other_key: &RecordKey,
  ) -> Result<ProviderRecord, ConformanceFailure> {
    // Create a second record in the zone so a provider that leaks extra records
    // during read has another record to return.
    let new_other = NewRecord {
      key: other_key.clone(),
      address: self.config.first_address,
      ttl: self.config.ttl,
      settings: BTreeMap::new(),
    };
    let created_other = self.expect_ok(
      self.provider.create(&new_other).await,
      CREATE_THEN_READ_MATCHES,
      "create",
    )?;
    self.track(&created_other)?;

    // Reading only the first name must not include the second record.
    let records = self.read(std::slice::from_ref(&existing.key)).await?;
    if records.iter().any(|record| record.key != existing.key) {
      return Err(self.fail(
        READ_ONLY_REQUESTED_NAMES,
        "reading one name returned records of other names",
      ));
    }

    // A second read of the same name must keep the same identifier.
    let again = self
      .read_one(&existing.key, CREATE_THEN_READ_MATCHES)
      .await?;
    if again.id != existing.id {
      return Err(self.fail(STABLE_RECORD_ID, "two reads returned different identifiers"));
    }
    Ok(created_other)
  }

  /// Check that an address-only update changes the address while leaving TTL,
  /// settings, and the record identifier unchanged.
  async fn check_address_update_preserves_other_fields(
    &self,
    record: &ProviderRecord,
  ) -> Result<(), ConformanceFailure> {
    let change = change_address(self.config.second_address);
    self.expect_ok(
      self.provider.update(&record.id, &change).await,
      UPDATE_CHANGES_ONLY_REQUESTED_FIELDS,
      "update",
    )?;

    let updated = self
      .read_one(&record.key, UPDATE_CHANGES_ONLY_REQUESTED_FIELDS)
      .await?;
    if updated.address != self.config.second_address {
      return Err(self.fail(
        UPDATE_CHANGES_ONLY_REQUESTED_FIELDS,
        "the address did not change",
      ));
    }
    if updated.ttl != record.ttl || updated.settings != record.settings {
      return Err(self.fail(
        UPDATE_CHANGES_ONLY_REQUESTED_FIELDS,
        "an address-only update changed the TTL or the settings",
      ));
    }
    if updated.id != record.id {
      return Err(self.fail(STABLE_RECORD_ID, "an update changed the identifier"));
    }
    Ok(())
  }

  /// Check that [`SettingChange::Remove`] clears a previously set clearable setting.
  async fn check_remove_clears_setting(
    &self,
    record: &ProviderRecord,
    setting_key: &str,
  ) -> Result<(), ConformanceFailure> {
    let change = RecordChange {
      settings: BTreeMap::from([(setting_key.to_string(), SettingChange::Remove)]),
      ..RecordChange::default()
    };
    self.expect_ok(
      self.provider.update(&record.id, &change).await,
      REMOVE_CLEARS_SETTING,
      "update",
    )?;

    let cleared = self.read_one(&record.key, REMOVE_CLEARS_SETTING).await?;
    if cleared.settings.contains_key(setting_key) {
      return Err(self.fail(
        REMOVE_CLEARS_SETTING,
        format!("setting {setting_key} is still present after Remove"),
      ));
    }
    Ok(())
  }

  /// Check that [`Provider::apply`] returns one outcome per change in input order
  /// and that a deletion inside `apply` removes the record.
  async fn check_apply_outcomes(
    &mut self,
    create_key: &RecordKey,
    target_key: &RecordKey,
    target_id: &RecordId,
  ) -> Result<(), ConformanceFailure> {
    // Submit a three-step batch covering create, update, and delete in order.
    let changes = [
      Change::Create(NewRecord {
        key: create_key.clone(),
        address: self.config.first_address,
        ttl: self.config.ttl,
        settings: BTreeMap::new(),
      }),
      Change::Update(
        target_id.clone(),
        change_address(self.config.second_address),
      ),
      Change::Delete(target_id.clone()),
    ];
    let outcomes = self.expect_ok(
      self.provider.apply(&changes).await,
      APPLY_ONE_OUTCOME_PER_CHANGE,
      "apply",
    )?;

    // Inspect every per-change error for leaked secrets before checking outcome shape
    // so secret leaks always take precedence over functional failures.
    for outcome in &outcomes {
      if let Err(error) = outcome {
        self.inspect_error(error)?;
      }
    }

    let [first, second, third] = outcomes.as_slice() else {
      return Err(self.fail(
        APPLY_ONE_OUTCOME_PER_CHANGE,
        format!(
          "{} changes produced {} outcomes",
          changes.len(),
          outcomes.len()
        ),
      ));
    };

    // Verify each outcome matches its corresponding change in order and track
    // the newly created record for cleanup.
    match first {
      Ok(Some(record)) if record.key == *create_key => self.track(record)?,
      other => {
        return Err(self.fail(
          APPLY_ONE_OUTCOME_PER_CHANGE,
          format!(
            "the first outcome is not the created record: {}",
            describe(other)
          ),
        ));
      }
    }
    if !matches!(second, Ok(Some(record)) if record.key == *target_key) {
      return Err(self.fail(
        APPLY_ONE_OUTCOME_PER_CHANGE,
        format!(
          "the second outcome is not the updated record: {}",
          describe(second)
        ),
      ));
    }
    if !matches!(third, Ok(None)) {
      return Err(self.fail(
        APPLY_ONE_OUTCOME_PER_CHANGE,
        format!("the third outcome is not a deletion: {}", describe(third)),
      ));
    }

    // Confirm the record deleted by the third batch item is no longer readable.
    if !self
      .read(std::slice::from_ref(target_key))
      .await?
      .is_empty()
    {
      return Err(self.fail(
        DELETE_REMOVES_RECORD,
        "the record deleted by apply is still read",
      ));
    }
    Ok(())
  }

  /// Check that deleting a record removes it from reads and that later delete or
  /// update calls using the deleted identifier return [`ProviderError::NotFound`].
  async fn check_delete_and_not_found(
    &self,
    record: &ProviderRecord,
  ) -> Result<(), ConformanceFailure> {
    // Delete the record and verify a subsequent read returns nothing.
    self.expect_ok(
      self.provider.delete(&record.id).await,
      DELETE_REMOVES_RECORD,
      "delete",
    )?;
    if !self
      .read(std::slice::from_ref(&record.key))
      .await?
      .is_empty()
    {
      return Err(self.fail(DELETE_REMOVES_RECORD, "a deleted record is still read"));
    }

    // Both a repeated delete and an update against the deleted ID must report NotFound.
    self.expect_not_found(self.provider.delete(&record.id).await, "a second delete")?;
    self.expect_not_found(
      self
        .provider
        .update(&record.id, &change_address(self.config.first_address))
        .await,
      "an update of a deleted record",
    )?;
    Ok(())
  }
}

fn change_address(address: IpAddr) -> RecordChange {
  RecordChange {
    address: Some(address),
    ..RecordChange::default()
  }
}

fn describe(outcome: &crate::provider::ChangeOutcome) -> String {
  match outcome {
    Ok(Some(record)) => format!("record for {}", record.key.name()),
    Ok(None) => "no record".into(),
    Err(error) => format!("error {error}"),
  }
}
