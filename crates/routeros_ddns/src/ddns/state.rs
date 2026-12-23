//! Application values shared by reconciliation, reporting, and persistence.
//!
//! # Why these are separate models
//!
//! The user’s declarations, the desired state, and the observed DNS records are separate values.
//! Keeping them separate lets the application report proposed and failed changes
//! without claiming they succeeded, preserve provider settings the user did not request,
//! and recover from failed reads without confusing failure with record absence.
//!
//! | Type | Question it answers | What it must not be treated as |
//! | --- | --- | --- |
//! | [`RecordKey`] | Which DNS name and IP version are involved? | A provider-assigned ID or an interface identity. |
//! | [`Declaration`] | What did one input source explicitly request? | A complete desired record with defaults already filled in. |
//! | [`DesiredRecord`] | What IP address and settings should the record have? | Evidence that a provider write succeeded. |
//! | [`ProviderRecord`] | What did the provider return for one record? | A requested setting or an instruction to write it back. |
//! | [`Observation`] | Was a read successful, unknown, or failed with an optional stale value? | A successful empty result just because no current value is usable. |
//! | [`RouterSnapshot`] | Which interfaces have usable addresses, and which are unavailable? | Active declarations or a fallback cache of usable targets after failure. |
//! | [`CurrentState`] | What is the complete current reconciliation snapshot? | An event log, work queue, or history of past cycles. |
//! | [`ProviderMetadata`] | Which DNS provider does this database's stored state belong to? | Raw secrets, proof of account ownership, or permission to call the provider. |
//!
//! # Ownership and validation
//!
//! These are owned, serializable values, independent of network clients and
//! SurrealDB record IDs. Public getters borrow strings and collections where
//! possible. Constructors and consuming `with_*` methods assemble values; they
//! do not run reconciliation, perform I/O, or generally validate business rules.
//!
//! Parsing validates declarations; the controller rejects duplicate and
//! conflicting inputs, merges explicitly supplied fields, and resolves current
//! observations. [`crate::db`] handles storage layout, compatibility, and the
//! provider check. The types here can represent intermediate or inconsistent
//! values, so creating or deserializing a value is not proof that a
//! reconciliation cycle accepted it. Derived deserialization also bypasses
//! constructor normalization.
//!
//! # Presence is part of the request
//!
//! Declarations and desired records hold `ttl` and a map of provider settings.
//! A key absent from the map, like a `None` TTL, means "do not choose this setting
//! here". A present key is a request: `proxied: false` disables proxying, and an
//! empty text value `comment: ""` requests **removal** of the current value
//! (never an empty value). For an existing provider record, a setting omitted by
//! all declarations is preserved, not overwritten with a local default.
//!
//! The provider declares which settings exist and their kinds
//! ([`crate::provider::Provider::settings`]); [`Declaration::from_subdomain`]
//! applies the generic rules when a declaration meets the provider.
//!
//! For example, when cross-source merging is enabled, an annotation supplying
//! only proxying can combine with a CLI TTL and comment and an environment
//! `NoDelete` setting. The controller records the supplying [`Source`]
//! separately for each effective field. It retains the declarations too, so
//! removal of a higher-priority field can reveal a still-current lower-priority
//! value.
//!
//! `NoDelete` follows the same explicit-presence rule in [`Declaration`], but is
//! a resolved `bool` in [`DesiredRecord`], defaulting to `true` when no
//! declaration supplies it. It is an application policy rather than a DNS
//! provider setting: the controller uses it, together with [`PendingDeletion`],
//! to decide whether removing a RouterOS annotation during a run authorizes
//! deleting the managed DNS record at the provider.
//!
//! # Lifecycle and persistence
//!
//! A successful read produces [`Observation::success`]; a failure produces
//! [`Observation::failed`] with the caller's last successful value, if any. The
//! controller must not reuse a stale router address as a valid desired target.
//! Provider observations remain separate, so a later provider failure can block
//! comparison while preserving useful last-known record details for reporting.
//!
//! The controller assembles a complete [`CurrentState`] and publishes it in
//! memory only after storage accepts it. A restart reuses observations for
//! continuity, but old stored declarations are not automatically current input:
//! CLI and environment mappings plus the first successful annotation baseline
//! establish that. A key that is no longer requested without an authorized
//! deletion moves to `unmanaged`, where retained provider observations explain
//! what was left untouched. Authorized in-run deletions are tracked separately
//! in `pending_deletions`.
//!
//! `BTreeMap` gives keyed collections deterministic iteration order. Vectors
//! preserve caller order, and derived equality includes that order; the controller
//! sorts where needed for stable comparisons. There are no stored "synced"
//! flags. The custom keyed-map serialization below preserves compound keys in
//! JSON; the database's row adapters are separately documented in [`crate::db`].
//!
//! When changing these types, review the controller's merge and report logic
//! together with the database schema and adapters. Existing coverage lives in
//! `tests/reconciliation.rs` and `tests/storage.rs`. A change to a serializable
//! field may affect retained data even when its Rust getter is unchanged.
//!
//! Read the [state-model walkthrough](../../../../architecture.html#state-model)
//! to see these values used in one cycle, and the
//! [source-merge example](../../../../operator-guide.html#source-merging)
//! for inputs, field suppliers and recalculation after annotation changes.
//!
use crate::ddns::Subdomain;
use crate::provider::{Provider, SettingKind, SettingValue};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::BTreeMap;

/// Declaration priority: Annotation > CLI > Env.
///
/// `#[non_exhaustive]` so that a configuration-file source can be added
/// without breaking code outside this crate that matches on the variants.
///
/// Ordering expresses declaration priority, not chronological order or a
/// preferred router interface. It is used only after validation permits source
/// overlap. The controller picks a supplier per field rather than selecting one
/// entire winning declaration. Annotation removal can expose a retained CLI or
/// environment value; competing interfaces are never treated as failover.
#[derive(Serialize, Deserialize, Debug, Eq, Hash, PartialEq, Clone, Copy)]
#[non_exhaustive]
pub enum Source {
  /// An `@ddns(...)` annotation in a RouterOS interface comment; highest priority.
  Annotation,
  /// A command-line mapping such as `-m wan:home.example.com`.
  CLI,
  /// An environment-variable mapping; lowest priority.
  Env,
}

impl std::fmt::Display for Source {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match *self {
      Source::Annotation => write!(f, "Annotation"),
      Source::CLI => write!(f, "CLI"),
      Source::Env => write!(f, "Env"),
    }
  }
}

impl PartialOrd<Self> for Source {
  fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
    Some(self.cmp(other))
  }
}

impl Ord for Source {
  fn cmp(&self, other: &Self) -> Ordering {
    match self {
      Source::Annotation => {
        if other == &Source::Annotation {
          Ordering::Equal
        } else {
          Ordering::Greater
        }
      }
      Source::CLI => match *other {
        Source::Annotation => Ordering::Less,
        Source::CLI => Ordering::Equal,
        _ => Ordering::Greater,
      },
      Source::Env => match *other {
        Source::Env => Ordering::Equal,
        _ => Ordering::Less,
      },
    }
  }
}

/// Provider-independent identity of a desired or observed DNS record.
///
/// Name plus IP version permits matching before a provider has assigned an ID.
/// It deliberately excludes source and interface: conflicting declarations must
/// be recognized as requests for the same record, not stored as different keys.
/// Equality, ordering, and hashing compare both stored fields.
///
/// The model can represent IPv6, but that does not enable IPv6 reconciliation:
/// declarations currently enter this pipeline as IPv4. See [`Self::new`] for
/// the limited normalization performed here and its validation responsibilities.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RecordKey {
  /// DNS name; constructor strips trailing dots and lowercases ASCII characters.
  pub(crate) name: String,
  /// IP family number (normally 4 or 6), not a DNS-provider record type string.
  pub(crate) ip_version: u8,
}

impl RecordKey {
  /// Remove trailing dots and ASCII case differences while retaining IP version.
  ///
  /// This does not trim whitespace, validate DNS labels, or restrict the version
  /// to 4 or 6. Callers must validate input before treating the key as supported.
  /// Deserializing a key does not call this constructor or normalize its fields.
  pub fn new(name: impl Into<String>, ip_version: u8) -> Self {
    Self {
      name: name.into().trim_end_matches('.').to_ascii_lowercase(),
      ip_version,
    }
  }
  /// Stored name; normalized only when constructed through [`Self::new`].
  pub fn name(&self) -> &str {
    &self.name
  }
  /// Stored IP family number; inspect caller validation before assuming support.
  pub fn ip_version(&self) -> u8 {
    self.ip_version
  }
}

/// One source's request for a record on a RouterOS interface.
///
/// All declarations are retained, rather than only a winning one, because the
/// controller merges per field and may later need lower-priority fallback.
/// `(key, source)` is the declaration identity; the controller rejects duplicates
/// within a source and rejects competing interfaces across sources.
///
/// `None`, or a key absent from `settings`, means the source did not supply that
/// setting. In particular, a cleared text setting (`""`), `proxied=false`, and
/// `NoDelete=false` are not omissions. No defaults are applied here; see
/// [`DesiredRecord`] for the effective merged result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Declaration {
  /// Record requested by this declaration, independent of its source.
  pub(crate) key: RecordKey,
  /// Interface whose current IPv4 address should supply the record's target.
  pub(crate) interface: String,
  /// Origin of the request, used by the controller's per-field priority rules.
  pub(crate) source: Source,
  /// Explicit TTL request; `None` leaves lower-priority or provider values available.
  pub(crate) ttl: Option<u32>,
  /// Explicit application policy; omission is resolved only after source merging.
  pub(crate) no_delete: Option<bool>,
  /// Explicit provider settings by key; an empty text value means "clear".
  pub(crate) settings: BTreeMap<String, SettingValue>,
}

impl Declaration {
  /// Assemble a declaration with no settings, for code that builds state directly.
  ///
  /// Nothing is checked against a provider; user input goes through
  /// [`Self::from_subdomain`].
  pub fn new(key: RecordKey, interface: impl Into<String>, source: Source) -> Self {
    Self {
      key,
      interface: interface.into(),
      source,
      ttl: None,
      no_delete: None,
      settings: BTreeMap::new(),
    }
  }
  /// Replace the explicit TTL, deletion policy and provider settings, unchecked.
  pub fn with_settings(
    mut self,
    ttl: Option<u32>,
    no_delete: Option<bool>,
    settings: BTreeMap<String, SettingValue>,
  ) -> Self {
    self.ttl = ttl;
    self.no_delete = no_delete;
    self.settings = settings;
    self
  }
  /// Check a parsed declaration against the provider's settings and copy it into
  /// the persisted model, without filling defaults.
  ///
  /// A missing settings block and a block omitting a particular field both yield
  /// an omission. The record key is currently always IPv4. Each provider setting
  /// follows the generic rules:
  ///
  /// | Written | `Bool` key | `Int` key | `Text { clearable: true }` | `Text { clearable: false }` |
  /// | --- | --- | --- | --- | --- |
  /// | omitted | no change | no change | no change | no change |
  /// | `key=value` | [`Provider::parse_setting`] | [`Provider::parse_setting`] | [`Provider::parse_setting`] | [`Provider::parse_setting`] |
  /// | bare `key` | `true` | error | cleared (`""`) | error |
  /// | `key=` | error | error | cleared (`""`) | error |
  ///
  /// A key the provider does not declare is an error that names the provider.
  /// Errors are configuration errors; the controller reports them all at once.
  pub fn from_subdomain(subdomain: &Subdomain, provider: &impl Provider) -> Result<Self, String> {
    let config = subdomain.config();
    let mut settings = BTreeMap::new();
    let mut errors = Vec::new();
    for (key, raw) in config.into_iter().flat_map(|config| config.settings()) {
      match declared_setting(provider, key, raw.as_deref()) {
        Ok(value) => {
          settings.insert(key.clone(), value);
        }
        Err(error) => errors.push(format!(
          "{error} (in the {} declaration for {})",
          subdomain.source(),
          subdomain.name()
        )),
      }
    }
    if !errors.is_empty() {
      return Err(errors.join("; "));
    }
    Ok(Self {
      key: RecordKey::new(subdomain.name(), 4),
      interface: subdomain.interface().into(),
      source: *subdomain.source(),
      ttl: config.and_then(|config| *config.ttl()),
      no_delete: config.and_then(|config| config.no_delete()),
      settings,
    })
  }
  /// The normalized name and IP version this declaration requests.
  pub fn key(&self) -> &RecordKey {
    &self.key
  }
  /// The interface whose IPv4 address the record should carry.
  pub fn interface(&self) -> &str {
    &self.interface
  }
  /// Where the declaration came from: annotation, CLI or environment.
  pub fn source(&self) -> Source {
    self.source
  }
  /// Explicit TTL, if supplied by this source; not a provider or default TTL.
  pub fn ttl(&self) -> Option<u32> {
    self.ttl
  }
  /// Explicit deletion-policy value, before the effective default is resolved.
  pub fn no_delete(&self) -> Option<bool> {
    self.no_delete
  }
  /// Explicit provider settings; an empty text value requests clearing.
  pub fn settings(&self) -> &BTreeMap<String, SettingValue> {
    &self.settings
  }
}

/// Apply the generic setting rules to one key as written (see
/// [`Declaration::from_subdomain`]).
fn declared_setting(
  provider: &impl Provider,
  key: &str,
  raw: Option<&str>,
) -> Result<SettingValue, String> {
  let Some(spec) = provider.settings().iter().find(|spec| spec.key == key) else {
    return Err(format!(
      "Field {key} is unsupported by provider {}",
      provider.name()
    ));
  };
  let not_clearable = || {
    format!(
      "Field {key} of provider {} needs a value; only clearable text settings accept `{key}=` or a bare `{key}`",
      provider.name()
    )
  };
  match (raw, spec.kind) {
    (None, SettingKind::Bool) => Ok(SettingValue::Bool(true)),
    (None | Some(""), SettingKind::Text { clearable: true }) => {
      Ok(SettingValue::Text(String::new()))
    }
    (None | Some(""), _) => Err(not_clearable()),
    (Some(raw), _) => provider.parse_setting(key, raw).map_err(|error| {
      format!(
        "Field {key} is invalid for provider {}: {error}",
        provider.name()
      )
    }),
  }
}

/// Effective requirements for a record, computed from current declarations.
///
/// This is desired state, not a copy of a provider record. Unspecified provider
/// settings stay absent from `settings` after merging, so existing values are preserved.
/// Provider defaults used in a proposed create belong to the report, not here.
///
/// `sources` explains which declaration supplied each effective field. `blocked`
/// records why this record cannot be reconciled from the current inputs and
/// router state, such as a configuration error, missing credentials, a stale
/// annotation, or an unavailable interface address. Provider-read errors live in
/// the separate [`Observation`] instead, so an otherwise usable desired target
/// can still produce a blocked report.
///
/// The builders do not enforce consistency between address, sources, and blocked
/// reason. In accepted controller state, a blocked desired record has no usable
/// address; callers must not infer readiness solely from object existence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesiredRecord {
  /// Record identity shared with declarations and observations.
  pub(crate) key: RecordKey,
  /// Resolved interface; source priority is not interface failover.
  pub(crate) interface: String,
  /// Current usable IPv4 address from the router, absent when this record is blocked.
  pub(crate) address: Option<String>,
  /// Requested TTL after merging, still absent if no declaration supplies it.
  pub(crate) ttl: Option<u32>,
  /// Effective deletion-protection policy (`true` when every declaration omits
  /// `NoDelete`; `false` allows deletion if the annotation is removed during a run).
  pub(crate) no_delete: bool,
  /// Requested provider settings after merging, per key; an empty text value
  /// requests clearing, and an absent key leaves the provider value alone.
  pub(crate) settings: BTreeMap<String, SettingValue>,
  /// Effective field name to supplying source; implicit defaults have no entry.
  pub(crate) sources: BTreeMap<String, Source>,
  /// Reason this record cannot be reconciled from current inputs or router state
  /// (separate from provider-read failures).
  pub(crate) blocked: Option<String>,
}

impl DesiredRecord {
  /// Assemble an unresolved target with no address, settings, sources, or reason.
  ///
  /// Initializes the effective policy to `no_delete=true`. The absence of a
  /// blocked reason here does not mean resolution succeeded: this is a starting
  /// value for callers to populate, not an accepted reconciliation result.
  pub fn new(key: RecordKey, interface: impl Into<String>) -> Self {
    Self {
      key,
      interface: interface.into(),
      address: None,
      ttl: None,
      no_delete: true,
      settings: BTreeMap::new(),
      sources: BTreeMap::new(),
      blocked: None,
    }
  }
  /// Replace the target address without parsing it or changing the blocked reason.
  pub fn with_address(mut self, address: Option<String>) -> Self {
    self.address = address;
    self
  }
  /// Replace all merged settings and the already-resolved application policy.
  ///
  /// This is not a priority merge: `None` replaces the previous value. The caller
  /// must resolve declarations and keep [`Self::sources`] consistent separately.
  pub fn with_settings(
    mut self,
    ttl: Option<u32>,
    settings: BTreeMap<String, SettingValue>,
    no_delete: bool,
  ) -> Self {
    self.ttl = ttl;
    self.settings = settings;
    self.no_delete = no_delete;
    self
  }
  /// Replace per-field source attribution without validating field names or values.
  pub fn with_sources(mut self, sources: BTreeMap<String, Source>) -> Self {
    self.sources = sources;
    self
  }
  /// Replace the block reason without clearing the address automatically.
  pub fn with_blocked(mut self, blocked: Option<String>) -> Self {
    self.blocked = blocked;
    self
  }
  /// The normalized name and IP version of the record.
  pub fn key(&self) -> &RecordKey {
    &self.key
  }
  /// The interface chosen by the merged declarations.
  pub fn interface(&self) -> &str {
    &self.interface
  }
  /// Target address, not a provider observation or evidence of synchronization.
  pub fn address(&self) -> Option<&str> {
    self.address.as_deref()
  }
  /// Merged TTL requirement; `None` leaves the provider value unspecified.
  pub fn ttl(&self) -> Option<u32> {
    self.ttl
  }
  /// Merged provider settings; an empty text value requests clearing.
  pub fn settings(&self) -> &BTreeMap<String, SettingValue> {
    &self.settings
  }
  /// Effective deletion-protection policy (`true` by default when omitted).
  ///
  /// When `true`, the controller never deletes this record. When `false`,
  /// removing the record's RouterOS annotation during the current run can
  /// authorize deleting the managed DNS record at the provider if no other
  /// declaration still requires it.
  pub fn no_delete(&self) -> bool {
    self.no_delete
  }
  /// Maps each effective field name to the [`Source`] that supplied it.
  ///
  /// The controller records entries for `interface`, `address`, `ttl`,
  /// `no_delete`, and every merged provider setting key (`ttl` and `NoDelete`
  /// are reserved by the library, so provider keys cannot collide with them).
  /// For `address`, the source names the declaration that chose the router
  /// interface; the numeric IP itself comes from RouterOS. Implicit defaults,
  /// such as an omitted `NoDelete`, have no entry.
  pub fn sources(&self) -> &BTreeMap<String, Source> {
    &self.sources
  }
  /// Why this record cannot be reconciled from current inputs or router state
  /// (for example a configuration error, missing credentials, or an unavailable
  /// interface address). Provider-read failures are tracked separately in
  /// [`Observation::error`].
  pub fn blocked(&self) -> Option<&str> {
    self.blocked.as_deref()
  }
}

/// A DNS record returned by the provider, storing the fields needed for
/// comparison and reporting.
///
/// The provider-assigned ID is stored separately from [`RecordKey`]. Multiple
/// provider records can share a key, so observations hold a vector rather than
/// choosing one or overwriting duplicates in a map. The controller can report
/// that ambiguity instead of silently picking a record.
///
/// Settings here describe what the provider reported, not what a user requested.
/// An absent key must not be interpreted as an instruction to clear a field or
/// substitute a desired value. Application policies such as `NoDelete` are not
/// stored on observed provider records.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderRecord {
  /// Normalized DNS name and IP version used to associate this record with a lookup.
  pub(crate) key: RecordKey,
  /// Opaque provider-assigned ID, useful even when multiple records share a key.
  pub(crate) provider_id: String,
  /// Observed IP address string returned by the provider, not the desired address.
  pub(crate) address: String,
  /// Observed TTL when exposed by the provider adapter.
  pub(crate) ttl: Option<u32>,
  /// Declared settings the provider reported for this record.
  pub(crate) settings: BTreeMap<String, SettingValue>,
}

impl ProviderRecord {
  /// Assemble an observed record with no optional settings populated.
  ///
  /// Does not validate content as an IP address or look up the provider ID.
  pub fn new(key: RecordKey, provider_id: impl Into<String>, address: impl Into<String>) -> Self {
    Self {
      key,
      provider_id: provider_id.into(),
      address: address.into(),
      ttl: None,
      settings: BTreeMap::new(),
    }
  }
  /// Attach the provider's optional field values without applying desired settings.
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
  pub fn key(&self) -> &RecordKey {
    &self.key
  }
  /// Opaque identity assigned by the provider, not the logical reconciliation key.
  pub fn provider_id(&self) -> &str {
    &self.provider_id
  }
  /// Observed IP address string exactly as supplied to the model.
  pub fn address(&self) -> &str {
    &self.address
  }
  /// TTL in seconds, when the provider reports one.
  pub fn ttl(&self) -> Option<u32> {
    self.ttl
  }
  /// Settings the provider reported for this record.
  pub fn settings(&self) -> &BTreeMap<String, SettingValue> {
    &self.settings
  }
}

/// Copy a record returned by a [`crate::provider::Provider`] into the stored
/// observation model.
///
/// The provider identifier, address, TTL and every reported setting are copied.
impl From<&crate::provider::ProviderRecord> for ProviderRecord {
  fn from(record: &crate::provider::ProviderRecord) -> Self {
    Self::new(
      record.key.clone(),
      record.id.as_str(),
      record.address.to_string(),
    )
    .with_settings(record.ttl, record.settings.clone())
  }
}

/// Last successful read value plus the latest recorded read failure, if any.
///
/// Keeping value and error separate retains useful stale data without turning a
/// failed lookup into confirmed absence. These four combinations are meaningful:
///
/// | `value` | `error` | Meaning |
/// | --- | --- | --- |
/// | `None` | `None` | Unknown: no read recorded yet (the default). |
/// | `Some(value)` | `None` | Successful read, including a successfully empty value. |
/// | `None` | `Some(error)` | Failed read with no successful value to retain. |
/// | `Some(value)` | `Some(error)` | Failed read with an explicitly stale previous value. |
///
/// For a provider lookup, `Some(vec![])` with no error means no matching records;
/// `None` does not. For a router, stale addresses remain reportable but must not
/// supply a usable current target. No timestamp, expiry, or retry policy is
/// encoded here: the controller decides when to read again.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation<T> {
  /// Last successful value, if one exists; check `error` before treating it as usable.
  pub(crate) value: Option<T>,
  /// Read failure that makes a retained value stale, not an instruction to discard it.
  pub(crate) error: Option<String>,
}

impl<T> Default for Observation<T> {
  /// Construct the unknown state, not a successful empty observation.
  fn default() -> Self {
    Self {
      value: None,
      error: None,
    }
  }
}

impl<T> Observation<T> {
  /// Record a successful read and clear any prior error.
  ///
  /// An empty collection is still a successful observation, not a failure.
  pub fn success(value: T) -> Self {
    Self {
      value: Some(value),
      error: None,
    }
  }
  /// Record failure while retaining exactly the previous value the caller supplies.
  ///
  /// This neither fetches nor validates a cached value. Passing `None` means no
  /// successful value is available; passing a value makes it stale with this error.
  pub fn failed(previous_value: Option<T>, error: impl Into<String>) -> Self {
    Self {
      value: previous_value,
      error: Some(error.into()),
    }
  }
  /// Last successful value, which may be stale when [`Self::error`] is present.
  pub fn value(&self) -> Option<&T> {
    self.value.as_ref()
  }
  /// Recorded read failure; `None` alone does not imply a value was ever read.
  pub fn error(&self) -> Option<&str> {
    self.error.as_deref()
  }
}

/// Router address availability from one successful read, indexed by interface.
///
/// A usable address and an unavailable reason are kept separately so the operator
/// can distinguish a known disabled or unusable interface from a missing one.
/// Absence from both maps means the snapshot supplies neither an address nor a
/// specific reason; the controller treats the requested interface as unavailable.
///
/// This model holds at most one address per interface. The RouterOS reader
/// rejects unsupported multiple-address input rather than selecting a winner.
/// Construction does not enforce valid IPv4 strings or disjoint maps; if both
/// maps contain an interface, the controller gives `unavailable` precedence.
///
/// An empty snapshot is legitimate successful emptiness only when wrapped in
/// [`Observation::success`]. A request failure belongs in [`Observation::failed`]
/// and must not be represented by silently replacing the snapshot with empty maps.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouterSnapshot {
  /// Interface name to usable address string from the reader.
  pub(crate) addresses: BTreeMap<String, String>,
  /// Interface name to explanation of why its address cannot be used.
  pub(crate) unavailable: BTreeMap<String, String>,
}

impl RouterSnapshot {
  /// Assemble reader-provided maps without validation, fallback, or network I/O.
  pub fn new(addresses: BTreeMap<String, String>, unavailable: BTreeMap<String, String>) -> Self {
    Self {
      addresses,
      unavailable,
    }
  }
  /// Addresses from this snapshot, not historical fallback targets.
  pub fn addresses(&self) -> &BTreeMap<String, String> {
    &self.addresses
  }
  /// Explicit unavailability reasons, taking precedence over addresses in conflicts.
  pub fn unavailable(&self) -> &BTreeMap<String, String> {
    &self.unavailable
  }
}

/// Complete current application snapshot passed to [`crate::db::Store`].
///
/// Declarations, merged targets, and observations remain distinct so none can be
/// mistaken for a successful synchronization. The controller builds this value;
/// the store persists it atomically without re-running merge or reporting logic.
/// The constructor and deserializer do not enforce cross-collection consistency.
///
/// Accepted controller snapshots keep declaration `(key, source)` pairs unique,
/// desired keys unique, and desired and unmanaged keys disjoint. Provider observations
/// can belong to either desired or unmanaged keys, so they are not restricted to
/// records that would currently receive an update proposal.
///
/// `unmanaged` retains formerly requested keys for "left unmanaged" reporting.
/// It is neither a deletion queue nor a list of unrelated provider records to
/// adopt; authorized in-run deletions are tracked separately in
/// `pending_deletions`. Reappearing current declarations can make unmanaged keys
/// desired again.
///
/// Derived `Default` is an empty snapshot with an unknown router observation.
/// Credential metadata lives separately because a normal snapshot replacement
/// must not reset the database's accepted provider identity.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CurrentState {
  /// Explicit source inputs retained for merge attribution and fallback.
  pub(crate) declarations: Vec<Declaration>,
  /// Effective current requirements, including records blocked by configuration,
  /// credential, or router-address problems.
  pub(crate) desired: Vec<DesiredRecord>,
  /// Router read state; successful and stale snapshots use the same payload type.
  pub(crate) router: Observation<RouterSnapshot>,
  /// Record key to lookup observation, including retained unmanaged records.
  ///
  /// Whole-snapshot serialization uses a sequence of `[key, observation]` pairs
  /// because JSON object keys cannot encode a compound RecordKey. The store uses
  /// its own row representation; see the private serialization module below.
  #[serde(with = "keyed_map")]
  pub(crate) provider: BTreeMap<RecordKey, Observation<Vec<ProviderRecord>>>,
  /// Formerly desired keys with no current declaration, retained for reporting only.
  pub(crate) unmanaged: Vec<RecordKey>,
  /// Records the application owns, by key: created by it or adopted.
  #[serde(default, with = "keyed_map")]
  pub(crate) managed: BTreeMap<RecordKey, ManagedRecord>,
  /// Deletions authorized during the current run and not yet completed.
  #[serde(default, with = "keyed_map")]
  pub(crate) pending_deletions: BTreeMap<RecordKey, PendingDeletion>,
}

impl CurrentState {
  /// Assemble a snapshot without sorting, deduplication, or source reconciliation.
  ///
  /// Callers must supply a consistent accepted state. Vectors retain the order
  /// supplied, so reordering them changes equality even if their contents match.
  pub fn new(
    declarations: Vec<Declaration>,
    desired: Vec<DesiredRecord>,
    router: Observation<RouterSnapshot>,
    provider: BTreeMap<RecordKey, Observation<Vec<ProviderRecord>>>,
    unmanaged: Vec<RecordKey>,
  ) -> Self {
    Self {
      declarations,
      desired,
      router,
      provider,
      unmanaged,
      managed: BTreeMap::new(),
      pending_deletions: BTreeMap::new(),
    }
  }
  /// Replace the managed records; see [`Self::managed`].
  pub fn with_managed(mut self, managed: BTreeMap<RecordKey, ManagedRecord>) -> Self {
    self.managed = managed;
    self
  }
  /// Replace the pending deletions; see [`Self::pending_deletions`].
  pub fn with_pending_deletions(
    mut self,
    pending_deletions: BTreeMap<RecordKey, PendingDeletion>,
  ) -> Self {
    self.pending_deletions = pending_deletions;
    self
  }
  /// All retained declarations, not just those supplying an effective field.
  pub fn declarations(&self) -> &[Declaration] {
    &self.declarations
  }
  /// Current requirements, not provider observations or a pending-write list.
  pub fn desired(&self) -> &[DesiredRecord] {
    &self.desired
  }
  /// Latest router read state (unknown, successful, or failed with a stale value).
  pub fn router(&self) -> &Observation<RouterSnapshot> {
    &self.router
  }
  /// Lookup results for managed or formerly managed keys.
  ///
  /// A missing key is not confirmed provider absence; inspect each observation's
  /// value and error to distinguish successful empty results from failed reads.
  pub fn provider(&self) -> &BTreeMap<RecordKey, Observation<Vec<ProviderRecord>>> {
    &self.provider
  }
  /// Formerly managed keys that are no longer requested and are left untouched.
  pub fn unmanaged(&self) -> &[RecordKey] {
    &self.unmanaged
  }
  /// Records the application owns, by key, with the provider identifier that
  /// links each one to the provider record (ownership by identifier).
  /// Only these records are updated or deleted; other records are never touched.
  pub fn managed(&self) -> &BTreeMap<RecordKey, ManagedRecord> {
    &self.managed
  }
  /// Deletions authorized during the current run (when an annotation with
  /// `NoDelete=false` disappears without a RouterOS read gap and no other
  /// declaration requires the key). Authorization ends at restart: a stored
  /// entry records unfinished work so the next startup can warn, never
  /// permission to delete after a restart.
  pub fn pending_deletions(&self) -> &BTreeMap<RecordKey, PendingDeletion> {
    &self.pending_deletions
  }
}

/// Serde adapter for the compound-keyed maps in [`CurrentState`].
///
/// JSON object member names must be strings. Turning a [`RecordKey`] into a
/// handcrafted string would introduce another encoding and escaping rule.
/// Instead, encode the map as `[[key_object, observation_object], ...]`; an empty
/// map is `[]`. `BTreeMap` traversal gives deterministic key order on serialization.
///
/// Deserialization rejects duplicate stored keys rather than letting the last
/// observation silently overwrite an earlier one. Equality uses stored key
/// fields: this adapter does not normalize names or validate addresses or IP
/// versions. It is used for serializing a whole `CurrentState`, not for
/// SurrealDB's table rows, whose conversion is owned by [`crate::db`].
// JSON object keys cannot represent RecordKey; serialize these entries as pairs.
mod keyed_map {
  use super::RecordKey;
  use serde::{Deserialize, Deserializer, Serialize, Serializer};
  use std::collections::BTreeMap;

  /// Stream borrowed map entries as key-value pairs without first cloning a vector.
  pub fn serialize<S: Serializer, V: Serialize>(
    value: &BTreeMap<RecordKey, V>,
    serializer: S,
  ) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(value)
  }
  /// Decode a pair sequence, building the map and refusing exact duplicate keys.
  pub fn deserialize<'de, D: Deserializer<'de>, V: Deserialize<'de>>(
    deserializer: D,
  ) -> Result<BTreeMap<RecordKey, V>, D::Error> {
    let entries = Vec::<(RecordKey, V)>::deserialize(deserializer)?;
    let mut map = BTreeMap::new();
    for (key, value) in entries {
      if map.insert(key, value).is_some() {
        return Err(serde::de::Error::custom("duplicate record key"));
      }
    }
    Ok(map)
  }
}

/// Milliseconds since the Unix epoch, the time unit of stored timestamps.
///
/// An integer keeps the stored value exact and comparable in queries (for
/// example history pruning) without a date library.
pub fn unix_millis(time: std::time::SystemTime) -> u64 {
  time
    .duration_since(std::time::UNIX_EPOCH)
    .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
    .unwrap_or(0)
}

/// How the application came to own a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Origin {
  /// The application created the record.
  Created,
  /// The record existed and the application took it over.
  Adopted,
}

/// A provider record the application owns.
///
/// Ownership is by provider identifier: the application updates or
/// deletes only records listed here, and only through this identifier.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedRecord {
  pub(crate) provider_id: String,
  pub(crate) origin: Origin,
  pub(crate) since: u64,
}

impl ManagedRecord {
  /// A record owned since `since` (milliseconds since the Unix epoch, see
  /// [`unix_millis`]).
  pub fn new(provider_id: impl Into<String>, origin: Origin, since: u64) -> Self {
    Self {
      provider_id: provider_id.into(),
      origin,
      since,
    }
  }
  /// The provider's identifier of the record ([`crate::provider::RecordId`] text).
  pub fn provider_id(&self) -> &str {
    &self.provider_id
  }
  /// Whether the application created or adopted the record.
  pub fn origin(&self) -> Origin {
    self.origin
  }
  /// When ownership started, in milliseconds since the Unix epoch.
  pub fn since(&self) -> u64 {
    self.since
  }
}

/// A deletion authorized during the current run and not yet completed.
///
/// A deletion is authorized only when a managed record's RouterOS annotation
/// disappears during the current run with effective `NoDelete=false`, no
/// RouterOS read gap occurred, and no other declaration still requires the key.
/// A restart cancels any unfinished pending deletion so a stale state cannot
/// delete live DNS records unexpectedly. The effective `NoDelete` of a pending
/// deletion is always `false`, so it is not stored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingDeletion {
  pub(crate) provider_id: String,
  pub(crate) authorized_at: u64,
  pub(crate) failed_attempts: u32,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub(crate) last_error: Option<String>,
}

impl PendingDeletion {
  /// A deletion of `provider_id` authorized at `authorized_at` (milliseconds
  /// since the Unix epoch), with no failed attempt yet.
  pub fn new(provider_id: impl Into<String>, authorized_at: u64) -> Self {
    Self {
      provider_id: provider_id.into(),
      authorized_at,
      failed_attempts: 0,
      last_error: None,
    }
  }
  /// Record one more failed attempt and its error (never a secret).
  pub fn with_failure(mut self, error: impl Into<String>) -> Self {
    self.failed_attempts = self.failed_attempts.saturating_add(1);
    self.last_error = Some(error.into());
    self
  }
  /// The provider's identifier of the record to delete.
  pub fn provider_id(&self) -> &str {
    &self.provider_id
  }
  /// When the deletion was authorized, in milliseconds since the Unix epoch.
  pub fn authorized_at(&self) -> u64 {
    self.authorized_at
  }
  /// How many delete attempts failed so far.
  pub fn failed_attempts(&self) -> u32 {
    self.failed_attempts
  }
  /// The error of the last failed attempt, if any.
  pub fn last_error(&self) -> Option<&str> {
    self.last_error.as_deref()
  }
}

/// What a history entry records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HistoryAction {
  /// A record was created.
  Create,
  /// A record was updated.
  Update,
  /// An existing record was adopted.
  Adopt,
  /// A record was deleted.
  Delete,
}

/// Whether the recorded action succeeded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HistoryOutcome {
  /// The provider accepted the change.
  Applied,
  /// The provider refused the change, or it could not be sent.
  Failed,
}

/// One applied or attempted write, kept for the configured retention.
///
/// History records changes, not polls: unchanged and blocked records add none.
/// It lives outside the snapshot ([`crate::db::Store::append_history`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryEntry {
  pub(crate) at: u64,
  pub(crate) key: RecordKey,
  pub(crate) action: HistoryAction,
  pub(crate) change: String,
  pub(crate) outcome: HistoryOutcome,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub(crate) detail: Option<String>,
}

impl HistoryEntry {
  /// An entry at `at` (milliseconds since the Unix epoch); `change` is the
  /// change as the report prints it, and `detail` an error or note without
  /// secrets.
  pub fn new(
    at: u64,
    key: RecordKey,
    action: HistoryAction,
    change: impl Into<String>,
    outcome: HistoryOutcome,
    detail: Option<String>,
  ) -> Self {
    Self {
      at,
      key,
      action,
      change: change.into(),
      outcome,
      detail,
    }
  }
  /// When the write was attempted, in milliseconds since the Unix epoch.
  pub fn at(&self) -> u64 {
    self.at
  }
  /// The record the write concerned.
  pub fn key(&self) -> &RecordKey {
    &self.key
  }
  /// What was attempted.
  pub fn action(&self) -> HistoryAction {
    self.action
  }
  /// The change, as the report prints it.
  pub fn change(&self) -> &str {
    &self.change
  }
  /// Whether the provider accepted it.
  pub fn outcome(&self) -> HistoryOutcome {
    self.outcome
  }
  /// The error of a failed write, or a note.
  pub fn detail(&self) -> Option<&str> {
    self.detail.as_deref()
  }
}

/// Identity of the DNS provider whose stored state this database holds.
///
/// This is separate from [`CurrentState`] so saving a reconciliation snapshot
/// cannot overwrite the provider check. [`crate::db::Store::check_provider`]
/// compares only `provider`: stored provider settings have no meaning for
/// another provider, so a different provider is refused.
///
/// This value stores no credential data, proves no account ownership, and grants no provider access:
/// the provider decides access on every call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderMetadata {
  /// Provider identity, lowercased by the constructor.
  pub(crate) provider: String,
}

impl ProviderMetadata {
  /// Assemble metadata, lowercasing the provider name.
  ///
  /// Normal startup in `rosddns` uses its `configuration::provider_metadata`.
  pub fn new(provider: impl Into<String>) -> Self {
    Self {
      provider: provider.into().to_ascii_lowercase(),
    }
  }
  /// Provider identity compared by the provider check.
  pub fn provider(&self) -> &str {
    &self.provider
  }
}
