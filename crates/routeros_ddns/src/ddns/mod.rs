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
pub use model::{Interface, Subdomain, SubdomainConfig};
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
  /// the DNS provider ([`crate::provider::Provider::apply`]). `false` (the default)
  /// only reports them as proposals, so a library user opts in to writes.
  /// `rosddns` sets it for a normal run and leaves it off for `preview`.
  pub apply_changes: bool,
  /// Whether the first cycle that applies changes asks the provider to prove
  /// write access first ([`crate::provider::Provider::check_writes`]). Default
  /// `true`; `rosddns` turns it off with `--skip-write-check`.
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
