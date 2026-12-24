//! Reconciliation of DNS declarations, desired records, and observed state.
//!
//! Current CLI and environment declarations together with fresh RouterOS
//! annotations are the inputs; stored observations are evidence, never
//! replacement configuration. Each accepted cycle builds a complete snapshot,
//! applies creates, updates, and authorized deletes when
//! [`CycleOptions::apply_mode`] is [`ApplyMode::Apply`], saves the snapshot,
//! publishes it in memory, and returns a [`CycleReport`]. A record is deleted
//! only when its RouterOS annotation is removed during the current run with
//! effective `NoDelete=false`, no RouterOS read gap occurred, and no other
//! declaration still requires it.
//!
//! See the [cycle walkthrough](../../../architecture.html#cycle),
//! [source-merging examples](../../../operator-guide.html#source-merging) and
//! [polling recovery rules](../../../operator-guide.html#polling-recovery).

use std::time::Duration;
use thiserror::Error;

use crate::db;
use state::RouterSnapshot;

mod controller;
mod diff;
mod lifecycle;
mod merge;
pub(crate) mod model;
mod report;
pub mod state;

pub use controller::DDNSController;
pub use diff::external_change;
pub use merge::{InvalidDeclaration, check_request_budget, declarations_for};
pub use model::{Subdomain, SubdomainConfig};
pub use report::{
  CreateDefaults, CycleReport, CycleReportDiff, FieldDifference, FieldValue, RecordAction,
  RecordReport, UserError, WriteStatus,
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
  /// comments, tagged with [`state::Source::Annotation`]. An empty successful result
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
#[non_exhaustive]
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

/// Whether reconciliation cycles only report proposed changes or apply them at
/// the DNS provider.
///
/// Encoding the write-permission probe inside [`Self::Apply`] prevents
/// combining dry-run mode with a write probe.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ApplyMode {
  /// Read, compare, and report without writing to the DNS provider.
  #[default]
  DryRun,
  /// Apply planned creates, updates, and authorized deletions.
  Apply {
    /// Run the one-time provider write-permission probe before applying
    /// ([`crate::provider::Provider::check_writes`]).
    write_check: bool,
  },
}

impl ApplyMode {
  /// Returns `true` when this mode writes changes to the DNS provider.
  #[must_use]
  pub const fn is_applying(self) -> bool {
    matches!(self, Self::Apply { .. })
  }

  /// Returns `true` when this mode runs the one-time provider write probe
  /// before applying changes.
  #[must_use]
  pub const fn write_check(self) -> bool {
    matches!(self, Self::Apply { write_check: true })
  }
}

/// Options for each reconciliation cycle, built by the caller.
///
/// The library never reads CLI flags, environment variables or files: the
/// caller fills this value. It is `#[non_exhaustive]` so that a new option is not
/// a breaking change; start from [`Default`] and chain builder methods:
///
/// ```
/// use routeros_ddns::ddns::{CycleOptions, OverlapPolicy};
///
/// let options = CycleOptions::default()
///   .with_overlap_policy(OverlapPolicy::MergeByPriority)
///   .applying(true);
/// assert!(options.annotations());
/// assert!(options.is_applying());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
  /// Whether each cycle only proposes changes ([`ApplyMode::DryRun`], the
  /// default) or applies creates, updates, and authorized deletes at the DNS
  /// provider ([`ApplyMode::Apply`]).
  pub apply_mode: ApplyMode,
}

impl Default for CycleOptions {
  /// Rejects cross-source overlaps, reads annotations, skips the budget check
  /// and runs in [`ApplyMode::DryRun`].
  fn default() -> Self {
    Self {
      overlap: OverlapPolicy::Reject,
      annotations: true,
      strict: false,
      provider_reads_every: None,
      apply_mode: ApplyMode::DryRun,
    }
  }
}

impl CycleOptions {
  /// Sets how cross-source overlapping declarations are handled.
  #[must_use]
  pub const fn with_overlap_policy(mut self, overlap: OverlapPolicy) -> Self {
    self.overlap = overlap;
    self
  }

  /// Sets whether RouterOS `@ddns(...)` interface annotations are read.
  #[must_use]
  pub const fn with_annotations(mut self, annotations: bool) -> Self {
    self.annotations = annotations;
    self
  }

  /// Enables or disables strict first-cycle pre-flight checking.
  #[must_use]
  pub const fn with_strict(mut self, strict: bool) -> Self {
    self.strict = strict;
    self
  }

  /// Sets the periodic provider read interval used for request-budget checks.
  #[must_use]
  pub const fn with_provider_reads_every(mut self, interval: Option<Duration>) -> Self {
    self.provider_reads_every = interval;
    self
  }

  /// Sets whether cycles dry-run or apply changes at the DNS provider.
  #[must_use]
  pub const fn with_apply_mode(mut self, apply_mode: ApplyMode) -> Self {
    self.apply_mode = apply_mode;
    self
  }

  /// Enables applying changes at the DNS provider, optionally running the
  /// one-time write-permission probe before applying.
  #[must_use]
  pub const fn applying(mut self, write_check: bool) -> Self {
    self.apply_mode = ApplyMode::Apply { write_check };
    self
  }

  /// The configured cross-source overlap policy.
  #[must_use]
  pub const fn overlap(&self) -> OverlapPolicy {
    self.overlap
  }

  /// Whether RouterOS `@ddns(...)` interface annotations are read.
  #[must_use]
  pub const fn annotations(&self) -> bool {
    self.annotations
  }

  /// Whether strict first-cycle pre-flight checking is enabled.
  #[must_use]
  pub const fn strict(&self) -> bool {
    self.strict
  }

  /// The periodic provider read interval used for request-budget checks.
  #[must_use]
  pub const fn provider_reads_every(&self) -> Option<Duration> {
    self.provider_reads_every
  }

  /// The configured dry-run or apply mode.
  #[must_use]
  pub const fn apply_mode(&self) -> ApplyMode {
    self.apply_mode
  }

  /// Returns `true` when cycles apply creates, updates, and authorized deletes.
  #[must_use]
  pub const fn is_applying(&self) -> bool {
    self.apply_mode.is_applying()
  }

  /// Returns `true` when the first applying cycle runs the provider write probe.
  #[must_use]
  pub const fn should_write_check(&self) -> bool {
    self.apply_mode.write_check()
  }
}

/// Failure of a complete cycle or construction, never a partially accepted report.
///
/// Validation can be retried by a loop-mode caller; storage failure is propagated
/// separately so it cannot be mistaken for stale network evidence.
#[derive(Debug, Error)]
#[non_exhaustive]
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
