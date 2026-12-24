//! The DNS provider contract: what the library asks of every provider.
//!
//! A provider connects the library to one DNS service (Cloudflare, a home DNS
//! server, ...). The library decides *what* the records should look like; the
//! provider reads and writes records. The library is
//! generic over [`Provider`] (static dispatch), so a user can pass their own type
//! without trait objects.
//!
//! # Guarantees a provider must keep
//!
//! The compiler checks only the method signatures. These rules are part of the
//! contract as well, and the library relies on them:
//!
//! - [`Provider::read`] changes nothing and returns records **only for the
//!   requested names**, even when the credentials could read more. A provider
//!   never lists a zone to find records (privacy rule): the application must not
//!   handle more data than it needs.
//! - A [`RecordId`] stays the same between reads and contains no secret. The
//!   database stores it, so changing its format between versions orphans every
//!   stored row.
//! - Errors are classified by **who can fix them**, not by HTTP status. See
//!   [`ProviderError`] for the table and an example.
//!
//! # Two levels of failure
//!
//! [`Provider::read`] and [`Provider::check_credentials`] report failures in two
//! ways. An outer `Err` means nothing could be read for any name, for example
//! because the network is down. Otherwise the call returns `Ok` with a per-name
//! map of failures: the names that worked are used, and each failed name keeps
//! its own category. Only the provider knows how its credentials map to zones,
//! so the scope of a failure is its decision. Example: with one token for
//! `zone1.example` and one for `zone2.example`, a revoked first token fails only
//! the names in `zone1.example`.
//!
//! # How the library writes
//!
//! [`Provider::create`], [`Provider::update`], [`Provider::delete`] and
//! [`Provider::apply`] define the write contract. When
//! [`crate::ddns::CycleOptions::apply_mode`] is [`crate::ddns::ApplyMode::Apply`],
//! each cycle passes all its
//! changes to **one** [`Provider::apply`] call; the reports show the same
//! [`Change`] values ([`crate::ddns::RecordReport::change`]). The library relies
//! on these rules:
//!
//! - `apply` returns one outcome per change, in order. A different count fails
//!   every change of the call.
//! - A create or update returns the record **as the provider stored it**. The
//!   library stores it as the new observation and compares the next cycle with
//!   it, so a record that differs from what was requested shows up as a new
//!   difference instead of being hidden.
//! - An update of an identifier that no longer exists returns
//!   [`ProviderError::NotFound`]. The library then stops managing that record and
//!   reads its name again.
//! - The error category decides what the user sees: a write refused for a user
//!   value or for the credentials ([`ProviderError::InvalidSetting`],
//!   [`ProviderError::CredentialsRejected`], [`ProviderError::AccessDenied`]) is a
//!   user error in every cycle; other failures are warnings. The library does not
//!   retry inside a cycle: the record is read again before the next attempt.
//! - A deletion goes through `apply` like the other writes, only when the
//!   library's deletion rules allow it. `delete` of a record that no longer
//!   exists returns [`ProviderError::NotFound`], which counts as deleted.
//!
//! To write a provider, follow the [provider guide](../../../provider-guide.html):
//! it walks through a complete example (`examples/custom_provider.rs`), explains
//! how to classify errors, declare settings and enforce request limits, and how
//! to run the conformance suite (module `conformance`, Cargo feature
//! `conformance`). The reasons for each rule
//! are in the [architecture guide](../../../architecture.html#provider-reads).

use crate::ddns::state::RecordKey;
use std::collections::BTreeMap;
use std::fmt::{Display, Formatter};
use std::future::Future;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::time::Duration;

/// Opaque identifier of one record at the provider, chosen by the provider.
///
/// Examples: Cloudflare `zone_id/record_id`, a Route 53 `Z123/home.example.com./A`,
/// a DynDNS service the hostname. The library stores it to know which records it
/// manages.
///
/// <div class="warning">
///
/// The format is part of the provider's stability promise: the database stores
/// it, so a new format in a later version orphans every stored row. It must not
/// contain a secret, because it is stored and printed in reports.
///
/// </div>
#[derive(
  Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(transparent)]
pub struct RecordId(String);

impl RecordId {
  /// Wrap the provider's identifier.
  #[must_use]
  pub fn new(id: impl Into<String>) -> Self {
    Self(id.into())
  }

  /// The identifier as text, exactly as the provider created it.
  #[must_use]
  pub fn as_str(&self) -> &str {
    &self.0
  }
}

impl From<String> for RecordId {
  fn from(id: String) -> Self {
    Self(id)
  }
}

impl From<&str> for RecordId {
  fn from(id: &str) -> Self {
    Self(id.to_owned())
  }
}

impl AsRef<str> for RecordId {
  fn as_ref(&self) -> &str {
    &self.0
  }
}

impl Display for RecordId {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    f.write_str(&self.0)
  }
}

/// Kind of a provider setting declared in [`SettingSpec`].
///
/// `#[non_exhaustive]` so that a kind (for example a list for Cloudflare tags)
/// can be added without breaking providers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SettingKind {
  /// `true` or `false`.
  Bool,
  /// A signed integer.
  Int,
  /// Free text.
  ///
  /// <div class="warning">
  ///
  /// With `clearable: true`, a user can write `key=` to **remove** the current
  /// value. The library then sends [`SettingChange::Remove`]; it never sends an
  /// empty string, and an empty value can never be created.
  ///
  /// </div>
  Text {
    /// Whether `key=` may remove the value.
    clearable: bool,
  },
}

/// Value of a provider setting.
///
/// Stored as a native SurrealDB `bool`, `int` or `string` (untagged), so the
/// kinds stay distinct without a `{kind, value}` wrapper. Clearing a setting in
/// a declaration, desired record, or update is represented explicitly by
/// [`SettingChange::Remove`] rather than an empty string.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
#[non_exhaustive]
pub enum SettingValue {
  /// A [`SettingKind::Bool`] value.
  Bool(bool),
  /// A [`SettingKind::Int`] value.
  Int(i64),
  /// A [`SettingKind::Text`] value; never empty when the library sends it.
  Text(String),
}

impl Display for SettingValue {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Bool(value) => write!(f, "{value}"),
      Self::Int(value) => write!(f, "{value}"),
      Self::Text(value) => write!(f, "{value:?}"),
    }
  }
}

/// A setting the provider accepts besides the typed core (name, address, TTL).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingSpec {
  /// Setting name used in declarations, for example `proxied`.
  pub key: &'static str,
  /// Value kind, including whether a text value can be cleared.
  pub kind: SettingKind,
  /// Value the provider uses when a record is created without this setting.
  /// Reports show it as "(provider default)".
  pub create_default: Option<SettingValue>,
}

/// Requested state of one setting in a declaration, desired record, or
/// [`RecordChange`].
///
/// For SurrealDB schema v1 compatibility, [`Self::Set`] serializes as its
/// native [`SettingValue`] (`bool`, `int`, or `string`) and [`Self::Remove`]
/// serializes as an empty string (`""`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettingChange {
  /// Set this value. Never holds an empty [`SettingValue::Text`].
  Set(SettingValue),
  /// Remove the current value (the user wrote `key=` or bare `key` for a
  /// clearable key).
  ///
  /// <div class="warning">
  ///
  /// Remove the value at the provider; do not store an empty one.
  ///
  /// </div>
  Remove,
}

impl Display for SettingChange {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Set(value) => Display::fmt(value, f),
      Self::Remove => f.write_str("removed"),
    }
  }
}

impl serde::Serialize for SettingChange {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    match self {
      Self::Set(value) => value.serialize(serializer),
      // SurrealDB schema v1 stores cleared settings as an empty string in
      // `settings.*` (`bool | int | string`).
      Self::Remove => serializer.serialize_str(""),
    }
  }
}

impl<'de> serde::Deserialize<'de> for SettingChange {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    match SettingValue::deserialize(deserializer)? {
      SettingValue::Text(text) if text.is_empty() => Ok(Self::Remove),
      value => Ok(Self::Set(value)),
    }
  }
}

/// One DNS record as the provider returned it, used directly for comparison,
/// reporting, and persistence.
///
/// The provider-assigned [`Self::id`] is stored separately from [`RecordKey`]
/// (serialized under `"provider_id"` to match SurrealDB schema v1). Multiple
/// provider records can share a key, so observations hold a vector rather than
/// choosing one or overwriting duplicates in a map.
///
/// Settings here describe what the provider reported, not what a user requested.
/// An absent key must not be interpreted as an instruction to clear a field or
/// substitute a desired value. Application policies such as `NoDelete` are not
/// stored on observed provider records.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProviderRecord {
  /// Normalized name and IP version.
  pub key: RecordKey,
  /// The provider's identifier for this record.
  #[serde(rename = "provider_id")]
  pub id: RecordId,
  /// Address the record points to.
  pub address: IpAddr,
  /// TTL in seconds, when the provider reports one.
  pub ttl: Option<u32>,
  /// Declared settings the provider reports for this record; other keys are left out.
  pub settings: BTreeMap<String, SettingValue>,
}

impl ProviderRecord {
  /// Assemble an observed record with no optional settings populated.
  #[must_use]
  pub fn new(key: RecordKey, id: impl Into<RecordId>, address: IpAddr) -> Self {
    Self {
      key,
      id: id.into(),
      address,
      ttl: None,
      settings: BTreeMap::new(),
    }
  }

  /// Attach the provider's optional field values without applying desired settings.
  #[must_use]
  pub fn with_settings(
    mut self,
    ttl: Option<u32>,
    settings: BTreeMap<String, SettingValue>,
  ) -> Self {
    self.ttl = ttl;
    self.settings = settings;
    self
  }

  /// The normalized name and IP version of the observed record.
  #[must_use]
  pub fn key(&self) -> &RecordKey {
    &self.key
  }

  /// Opaque identity assigned by the provider, not the logical reconciliation key.
  #[must_use]
  pub fn id(&self) -> &RecordId {
    &self.id
  }

  /// Opaque provider-assigned identifier as text.
  #[must_use]
  pub fn provider_id(&self) -> &str {
    self.id.as_str()
  }

  /// Observed IP address returned by the provider.
  #[must_use]
  pub fn address(&self) -> IpAddr {
    self.address
  }

  /// TTL in seconds, when the provider reports one.
  #[must_use]
  pub fn ttl(&self) -> Option<u32> {
    self.ttl
  }

  /// Settings the provider reported for this record.
  #[must_use]
  pub fn settings(&self) -> &BTreeMap<String, SettingValue> {
    &self.settings
  }
}

/// Result of [`Provider::read`] when at least one name could be read.
///
/// A requested name that appears in neither `records` nor `failures` was read
/// successfully and has no record: the library may propose to create it.
#[derive(Debug, Default)]
pub struct ReadResult {
  /// Records found for the requested names.
  pub records: Vec<ProviderRecord>,
  /// Names that could not be read, with the reason.
  pub failures: BTreeMap<RecordKey, ProviderError>,
}

/// Record to create. A cleared setting is absent, never an empty value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewRecord {
  /// Name and IP version of the new record.
  pub key: RecordKey,
  /// Address the record points to.
  pub address: IpAddr,
  /// Requested TTL; `None` uses the provider default.
  pub ttl: Option<u32>,
  /// Requested settings.
  pub settings: BTreeMap<String, SettingValue>,
}

/// Fields to change on an existing record; everything else stays as it is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecordChange {
  /// New address, if it changes.
  pub address: Option<IpAddr>,
  /// New TTL, if it changes.
  pub ttl: Option<u32>,
  /// Settings to set or remove.
  pub settings: BTreeMap<String, SettingChange>,
}

/// One write for [`Provider::apply`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
  /// Create a record.
  Create(NewRecord),
  /// Change the record with this identifier.
  Update(RecordId, RecordChange),
  /// Delete the record with this identifier.
  Delete(RecordId),
}

/// Outcome of one [`Change`]: the resulting record, or `None` for a delete.
pub type ChangeOutcome = Result<Option<ProviderRecord>, ProviderError>;

/// Result of [`Provider::check_writes`].
#[derive(Debug)]
pub enum WriteCheck {
  /// The provider has no write check; the library warns once.
  Unsupported,
  /// The check ran: the names whose writes failed, with the reason. Empty when
  /// every name can be written.
  Checked(BTreeMap<RecordKey, ProviderError>),
}

/// One request limit: at most `requests` requests in any window of length `per`.
///
/// Providers report their effective limits through [`Provider::request_budget`]
/// and enforce them with a rate limiter of their choice (for example,
/// `sliding_log_limiter::RateLimiter`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RequestLimit {
  /// Maximum number of requests allowed in any window of length `per`.
  pub requests: NonZeroU32,
  /// Length of the sliding window.
  pub per: Duration,
}

impl RequestLimit {
  /// Create a request limit of at most `requests` requests in any window of
  /// length `per`.
  #[must_use]
  pub const fn new(requests: NonZeroU32, per: Duration) -> Self {
    Self { requests, per }
  }
}

/// The requests one cycle would send, for [`Provider::estimate_requests`].
#[derive(Clone, Copy, Debug)]
pub struct RequestPlan<'a> {
  /// Names to read.
  pub reads: &'a [RecordKey],
  /// Writes to apply, as [`Provider::apply`] would receive them.
  pub writes: &'a [Change],
}

/// Which request limits a provider enforces, chosen by the user.
///
/// Built-in providers take it at construction; [`Provider::request_budget`] then
/// returns the effective limits, so a startup check and the limiter use the same
/// numbers. With any choice the provider still honours HTTP 429 and `Retry-After`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum RequestLimits {
  /// The limits the provider documents, for example Cloudflare's 1,200 per 5
  /// minutes and 200 per second.
  #[default]
  Declared,
  /// The user's own limits, for example a lower one when other tools use the
  /// same account, or a higher one after the provider raised its limit.
  Custom(Vec<RequestLimit>),
  /// No limiter: requests are sent as fast as the cycle asks.
  Off,
}

/// Provider failure, classified by who can fix it.
///
/// The category is a promise from the provider to the library, which decides
/// strict and non-strict behaviour from it. Choose it by who can fix the error,
/// not by the HTTP status:
///
/// | Category | Who can fix it | Examples |
/// | --- | --- | --- |
/// | [`Self::CredentialsRejected`] | the user | 401, token revoked or expired |
/// | [`Self::AccessDenied`] | the user | 403, no credential or no access for this zone |
/// | [`Self::InvalidSetting`] | the user | bad setting value, TTL refused by [`Provider::validate_ttl`], provider 400 about a user value |
/// | [`Self::Temporary`] | nobody; it passes | timeout, 5xx, 429 |
/// | [`Self::InvalidRequest`] | the developer | HTTP 400 or 422 not caused by a user value |
/// | [`Self::Other`] | unknown | an unexpected or ambiguous response |
/// | [`Self::NotFound`] | nobody; the library handles it | `update` or `delete` of an identifier that no longer exists |
///
/// <div class="warning">
///
/// Example: a provider 400 caused by a value the user wrote in a setting is
/// [`Self::InvalidSetting`], not [`Self::InvalidRequest`]. With the wrong
/// category, strict mode would let a configuration error pass. No `detail` may
/// contain a secret.
///
/// </div>
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProviderError {
  /// The provider refused the credentials.
  #[error("credentials rejected: {detail}")]
  CredentialsRejected {
    /// Explanation without secrets.
    detail: String,
  },
  /// The credentials do not grant access, or no credential covers the name.
  #[error("access denied{}: {detail}", .zone.as_ref().map(|zone| format!(" for zone {zone}")).unwrap_or_default())]
  AccessDenied {
    /// Zone concerned, when known.
    zone: Option<String>,
    /// Explanation without secrets.
    detail: String,
  },
  /// The identifier names no record any more.
  #[error("record {id} not found")]
  NotFound {
    /// The identifier that was not found.
    id: RecordId,
  },
  /// The provider rejected a request that the user did not cause.
  #[error("invalid request: {detail}")]
  InvalidRequest {
    /// Explanation without secrets.
    detail: String,
  },
  /// A value the user declared is not acceptable.
  #[error("invalid setting {key}: {detail}")]
  InvalidSetting {
    /// Setting name, for example `ttl`.
    key: String,
    /// Explanation without secrets.
    detail: String,
  },
  /// A failure expected to pass by itself.
  #[error("temporary failure: {detail}")]
  Temporary {
    /// Explanation without secrets.
    detail: String,
    /// How long the provider asked to wait, when it said so.
    retry_after: Option<Duration>,
  },
  /// An unexpected or ambiguous failure.
  #[error("{0}")]
  Other(Box<dyn std::error::Error + Send + Sync>),
}

/// A DNS provider: everything the library calls during a reconciliation cycle.
///
/// Five methods are required; the others have defaults, so a minimal provider
/// without settings implements `name`, `read`, `create`, `update` and `delete`.
/// Construction is not part of the trait: each provider has its own constructor
/// and parses its own credentials.
///
/// Methods return `Send` futures, so implementers can write `async fn` in their
/// `impl` block. Read the [module documentation](self) for the guarantees every
/// provider must keep.
pub trait Provider: Send + Sync {
  /// Stable lowercase name, for example `cloudflare`. Stored in the database to
  /// refuse a provider change, and used in messages.
  fn name(&self) -> &str;

  /// Read the records for exactly these names, and nothing else.
  ///
  /// Must not change anything. Outer `Err`: nothing could be read for any name.
  /// A name absent from both [`ReadResult::records`] and
  /// [`ReadResult::failures`] was read successfully and has no record.
  fn read(
    &self,
    names: &[RecordKey],
  ) -> impl Future<Output = Result<ReadResult, ProviderError>> + Send;

  /// Create a record and return it as the provider stored it.
  fn create(
    &self,
    record: &NewRecord,
  ) -> impl Future<Output = Result<ProviderRecord, ProviderError>> + Send;

  /// Change a record and return it as the provider stored it.
  /// Returns [`ProviderError::NotFound`] when the identifier names no record.
  fn update(
    &self,
    id: &RecordId,
    change: &RecordChange,
  ) -> impl Future<Output = Result<ProviderRecord, ProviderError>> + Send;

  /// Delete a record. Returns [`ProviderError::NotFound`] when the identifier
  /// names no record; the library treats that as success.
  fn delete(&self, id: &RecordId) -> impl Future<Output = Result<(), ProviderError>> + Send;

  /// Apply several changes with as few requests as the provider allows.
  ///
  /// Returns one outcome per change, in order. The default calls `create`,
  /// `update` and `delete` once per change.
  fn apply(
    &self,
    changes: &[Change],
  ) -> impl Future<Output = Result<Vec<ChangeOutcome>, ProviderError>> + Send {
    async move {
      let mut outcomes = Vec::with_capacity(changes.len());
      for change in changes {
        outcomes.push(match change {
          Change::Create(record) => self.create(record).await.map(Some),
          Change::Update(id, change) => self.update(id, change).await.map(Some),
          Change::Delete(id) => self.delete(id).await.map(|()| None),
        });
      }
      Ok(outcomes)
    }
  }

  /// Settings accepted besides name, address and TTL. Default: none.
  ///
  /// A declaration that supplies an undeclared key is a configuration error.
  fn settings(&self) -> &[SettingSpec] {
    &[]
  }

  /// Convert the text a user wrote after `key=` into a value of the declared kind.
  ///
  /// The library calls this only for a key listed in [`Self::settings`] and only
  /// with non-empty text: it handles a bare `key` and an empty `key=` itself (see
  /// [`SettingKind`]). The default parses by kind: `true`/`false` for
  /// [`SettingKind::Bool`], a signed integer for [`SettingKind::Int`], and the text
  /// unchanged for [`SettingKind::Text`]. Override it to normalize values or to
  /// name the accepted values in the error; return
  /// [`ProviderError::InvalidSetting`] for a refused value.
  fn parse_setting(&self, key: &str, raw: &str) -> Result<SettingValue, ProviderError> {
    let invalid = |detail: &str| ProviderError::InvalidSetting {
      key: key.to_string(),
      detail: format!("{detail}, got {raw:?}"),
    };
    match self
      .settings()
      .iter()
      .find(|spec| spec.key == key)
      .map(|spec| spec.kind)
    {
      Some(SettingKind::Bool) => raw
        .parse()
        .map(SettingValue::Bool)
        .map_err(|_| invalid("expected true or false")),
      Some(SettingKind::Int) => raw
        .parse()
        .map(SettingValue::Int)
        .map_err(|_| invalid("expected an integer")),
      Some(SettingKind::Text { .. }) => Ok(SettingValue::Text(raw.to_string())),
      None => Err(invalid("not a setting of this provider")),
    }
  }

  /// Check a TTL the user declared. Default: accept every value.
  ///
  /// Return [`ProviderError::InvalidSetting`] with key `ttl` for a refused value.
  fn validate_ttl(&self, _ttl: u32) -> Result<(), ProviderError> {
    Ok(())
  }

  /// TTL the provider uses when a record is created without one, shown in
  /// reports as a provider default. Default: none.
  fn default_ttl(&self) -> Option<u32> {
    None
  }

  /// The request limits this provider instance enforces, after the user's
  /// [`RequestLimits`] choice. Default: none (for example a home DNS server).
  ///
  /// <div class="warning">
  ///
  /// A provider that declares limits must enforce them itself, before every
  /// request, and must always honour HTTP 429 and `Retry-After`, also when the
  /// user turned its limiter off. The limiter delays requests; it never fails
  /// them. The provider can count only its own requests: other clients of the
  /// same account share the limit at the provider.
  ///
  /// </div>
  fn request_budget(&self) -> Vec<RequestLimit> {
    Vec::new()
  }

  /// How often the caller should read this provider to notice changes made by
  /// others. Default: 60 seconds, a conservative value for a provider that
  /// declares nothing.
  ///
  /// This is not how fast an address change is applied: a change of the desired
  /// state forces a read and the write in the same cycle, whatever this interval.
  /// The request-budget check uses this interval, so choose one at which the
  /// periodic reads fit [`Self::request_budget`]. `rosddns` lets the user
  /// replace it with `--provider-read-interval`.
  fn read_interval(&self) -> Duration {
    Duration::from_secs(60)
  }

  /// How many API requests `plan` costs, counting the provider's own batching
  /// and lookups. Default: one request per name read and one per write.
  fn estimate_requests(&self, plan: &RequestPlan<'_>) -> u32 {
    u32::try_from(plan.reads.len() + plan.writes.len()).unwrap_or(u32::MAX)
  }

  /// Check before any read whether the current credentials cover these names.
  ///
  /// Returns every uncovered name with its reason; an empty map means all are
  /// covered. Outer `Err`: the check could not run at all. The default returns an
  /// empty map, so the first real call reports problems.
  fn check_credentials(
    &self,
    _names: &[RecordKey],
  ) -> impl Future<Output = Result<BTreeMap<RecordKey, ProviderError>, ProviderError>> + Send {
    async { Ok(BTreeMap::new()) }
  }

  /// Prove, before the first real write, that the credentials can write where
  /// these names live, for example with a probe record per zone.
  ///
  /// The library calls it once, in the first cycle of a run that applies
  /// changes, after the credential check and before any write. Failures with a
  /// category the user can fix block the names in that cycle; in strict mode
  /// they refuse the start before anything is written. Outer `Err`: the check
  /// could not run; the library warns and goes on.
  ///
  /// The default returns [`WriteCheck::Unsupported`], and the library warns that
  /// this provider does not support the write check.
  ///
  /// <div class="warning">
  ///
  /// The check writes to the user's zone. Touch only a record name of your own,
  /// make it idempotent, and remove a probe left by an interrupted run: deleting
  /// it already proves the write access. Never read or change another record
  /// (privacy rule).
  ///
  /// </div>
  fn check_writes(
    &self,
    _names: &[RecordKey],
  ) -> impl Future<Output = Result<WriteCheck, ProviderError>> + Send {
    async { Ok(WriteCheck::Unsupported) }
  }
}
