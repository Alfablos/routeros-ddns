//! Read-only RouterOS-to-DNS reconciliation with persisted current state.
//!
//! # Read the process, then the contract
//!
//! The [operator guide](../../operator-guide.html) explains configuration,
//! worked source merges, authentication, reports and recovery.
//! The [architecture guide](../../architecture.html) follows startup and a
//! complete cycle, including the reasons for separating declarations, desired
//! state and observed records. This API reference repeats enough context to
//! explain each module on its own, then gives its exact contracts and limits.
//!
//! ## Reading map
//!
//! - [`db`]: storage ownership, schema compatibility, transactions, the stored
//!   provider check, and the database serialization adapters.
//! - [`ddns::state`]: declarations, desired state, observed values, and current
//!   snapshots, including field meanings and validation limits.
//! - [`ddns`]: controller, reader, and reporting APIs.
//! - [`provider`]: the DNS provider contract that built-in and user providers
//!   implement; the [provider guide](../../provider-guide.html) explains how.
//! - [`parser`]: the declaration syntax shared by `rosddns` and annotations.
//! - [`routeros`]: RouterOS authentication, interface/address values, and reads.
//! - [`transport`]: the HTTPS/HTTP policy shared by RouterOS and provider clients.
//! - [`validators`]: DNS-name validation and normalization.
//! - `conformance` (Cargo feature `conformance`): checks that a provider keeps
//!   the contract.
//!
//! This package has no built-in provider and reads no CLI flags or environment
//! variables. Cloudflare lives in `routeros_ddns_providers`; command-line and
//! environment parsing live in the `rosddns` executable.
//!
//! Generate with `just docs` inside `nix develop` to include the
//! private helpers used by maintainers. For working links in both directions,
//! follow the [combined documentation build](../../development.html#documentation):
//! it copies the Cargo API output under `docs/generated/`. The
//! [documentation index](../../index.html) maps first-phase decisions to
//! explanations; API listings alone are not a complete account of the design.

#[cfg(feature = "conformance")]
pub mod conformance;
pub mod db;
pub mod ddns;
pub mod parser;
pub mod provider;
pub mod routeros;
pub mod transport;
mod utils;
pub mod validators;
