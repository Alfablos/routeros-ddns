//! The conformance suite against the in-memory reference provider.
//!
//! A correct `MemoryProvider` passes, and each deliberate bug makes the suite fail
//! with the promise that the bug breaks. That tests the suite itself.

mod support;

use routeros_ddns::conformance::{self, ConformanceConfig, check};
use routeros_ddns::ddns::state::RecordKey;
use support::{Breakage, MEMORY_SECRET, MemoryProvider};

fn config() -> ConformanceConfig {
  let mut config = ConformanceConfig::new(
    [
      RecordKey::new("conformance-a.test.example", 4),
      RecordKey::new("conformance-b.test.example", 4),
      RecordKey::new("conformance-c.test.example", 4),
    ],
    "192.0.2.10".parse().unwrap(),
    "192.0.2.20".parse().unwrap(),
  );
  config.forbidden_strings = vec![MEMORY_SECRET.into()];
  config
}

#[tokio::test]
async fn a_correct_provider_passes_and_the_suite_cleans_up() {
  let provider = MemoryProvider::new(Breakage::None);
  check(&provider, &config()).await.unwrap();
  assert_eq!(provider.stored(), 0, "the suite left records behind");
}

#[tokio::test]
async fn each_broken_promise_is_reported_by_name() {
  for (breakage, promise) in [
    (
      Breakage::ReadsEverything,
      conformance::READ_ONLY_REQUESTED_NAMES,
    ),
    (Breakage::UnstableIds, conformance::STABLE_RECORD_ID),
    (
      Breakage::UpdateResetsTtl,
      conformance::UPDATE_CHANGES_ONLY_REQUESTED_FIELDS,
    ),
    (Breakage::IgnoresRemove, conformance::REMOVE_CLEARS_SETTING),
    (
      Breakage::DeleteUnknownSucceeds,
      conformance::DELETED_ID_IS_NOT_FOUND,
    ),
    (
      Breakage::ApplyDropsOutcome,
      conformance::APPLY_ONE_OUTCOME_PER_CHANGE,
    ),
    (Breakage::LeaksSecret, conformance::NO_SECRETS_IN_OUTPUT),
    (
      Breakage::LeaksSecretInSpan,
      conformance::NO_SECRETS_IN_TELEMETRY,
    ),
    (
      Breakage::LeaksSecretInCurrentSpan,
      conformance::NO_SECRETS_IN_TELEMETRY,
    ),
    (
      Breakage::LeaksSecretInEvent,
      conformance::NO_SECRETS_IN_TELEMETRY,
    ),
    (
      Breakage::LeaksSecretInMetric,
      conformance::NO_SECRETS_IN_TELEMETRY,
    ),
    (
      Breakage::UnknownMetricAttribute,
      conformance::LOW_CARDINALITY_METRICS,
    ),
    (
      Breakage::RecordNameInMetric,
      conformance::LOW_CARDINALITY_METRICS,
    ),
  ] {
    let provider = MemoryProvider::new(breakage);
    let failure = check(&provider, &config())
      .await
      .expect_err(&format!("{breakage:?} passed the suite"));
    assert_eq!(failure.promise, promise, "{breakage:?}: {failure}");
    assert_eq!(failure.provider, "memory");
    assert!(
      !failure.to_string().contains(MEMORY_SECRET),
      "the failure repeated the secret: {failure}"
    );
  }
}

#[tokio::test]
async fn names_that_already_exist_are_refused_before_any_write() {
  let provider = MemoryProvider::new(Breakage::None);
  let config = config();
  // Pre-create a record on the first name through the provider itself.
  use routeros_ddns::provider::{NewRecord, Provider};
  provider
    .create(&NewRecord {
      key: config.names[0].clone(),
      address: config.first_address,
      ttl: None,
      settings: Default::default(),
    })
    .await
    .unwrap();
  let failure = check(&provider, &config).await.unwrap_err();
  assert_eq!(failure.promise, conformance::ABSENT_NAMES_READ_EMPTY);
  assert_eq!(
    provider.stored(),
    1,
    "the suite deleted a record it did not create"
  );
}

#[tokio::test]
async fn an_unusable_configuration_is_refused_before_any_request() {
  let provider = MemoryProvider::new(Breakage::None);
  let mut repeated = config();
  repeated.names[2] = repeated.names[0].clone();
  let mut same_address = config();
  same_address.second_address = same_address.first_address;
  for config in [repeated, same_address] {
    let failure = check(&provider, &config).await.unwrap_err();
    assert_eq!(failure.promise, conformance::VALID_CONFIGURATION);
  }
  assert_eq!(provider.stored(), 0);
}

#[tokio::test]
async fn telemetry_violations_on_failing_calls_are_not_hidden_behind_functional_errors() {
  for (breakage, promise) in [
    (Breakage::FailsCreate, conformance::CREATE_THEN_READ_MATCHES),
    (
      Breakage::FailsAndLeaksSecretInSpan,
      conformance::NO_SECRETS_IN_TELEMETRY,
    ),
    (
      Breakage::FailsAndLeaksSecretInEvent,
      conformance::NO_SECRETS_IN_TELEMETRY,
    ),
    (
      Breakage::FailsAndLeaksSecretInMetric,
      conformance::NO_SECRETS_IN_TELEMETRY,
    ),
    (
      Breakage::FailsWithUnknownMetricAttribute,
      conformance::LOW_CARDINALITY_METRICS,
    ),
    (
      Breakage::FailsWithRecordNameInMetric,
      conformance::LOW_CARDINALITY_METRICS,
    ),
    (
      Breakage::FailsWithSecretInOutputAndUnknownMetricAttribute,
      conformance::NO_SECRETS_IN_OUTPUT,
    ),
  ] {
    let provider = MemoryProvider::new(breakage);
    let failure = check(&provider, &config())
      .await
      .expect_err(&format!("{breakage:?} passed the suite"));
    assert_eq!(failure.promise, promise, "{breakage:?}: {failure}");
    assert_eq!(failure.provider, "memory");
    assert!(
      !failure.to_string().contains(MEMORY_SECRET),
      "the failure repeated the secret: {failure}"
    );
    assert_eq!(provider.stored(), 0, "{breakage:?} left records behind");
  }
}
