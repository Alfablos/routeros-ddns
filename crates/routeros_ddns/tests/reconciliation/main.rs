//! Reconciliation tests using an in-memory router and DNS provider.
//!
//! Each module covers one part of the reconciliation cycle:
//! - `merging`: declaration parsing, field-level merging, conflicts, request
//!   budgets, read failures, and read-only reports.
//! - `writes`: creates, updates, adoption, write checks, strict mode, external
//!   changes, and persistence failures.
//! - `deletions`: deletion policies, pending retries, restarts, unmanaged
//!   cleanup, and change history.

mod deletions;
mod fixture;
mod merging;
mod writes;
