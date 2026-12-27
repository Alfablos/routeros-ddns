//! Core library for reconciling MikroTik RouterOS IPv4 addresses with a DNS
//! provider while persisting current state through a [`db::Store`].
//!
//! `routeros_ddns` reads interface comments and IPv4 addresses from a RouterOS
//! router, merges them with declarations supplied by the caller, compares the
//! resulting desired records with what the DNS provider currently serves, and
//! optionally creates, updates, or deletes DNS records to match. Each accepted
//! cycle saves a snapshot of declarations, desired records, observations, and
//! record ownership so restarts preserve continuity and failed reads are never
//! mistaken for missing DNS records.
//!
//! # Workspace crates
//!
//! This crate contains only the core reconciliation engine, storage layer,
//! RouterOS REST client, and DNS provider contract. It ships no built-in DNS
//! provider and reads no command-line flags or environment variables:
//!
//! - `routeros_ddns_providers`: built-in [`provider::Provider`] implementations
//!   (such as Cloudflare).
//! - `rosddns`: the CLI executable that parses flags and environment variables,
//!   configures logging and telemetry, and runs the polling loop.
//! - `sliding_log_limiter`: the exact sliding-window rate limiter used by
//!   providers to enforce API request budgets.
//!
//! # Example
//!
//! The function below wires a pure-Rust [`db::MemoryStore`], a read-only
//! [`routeros::ROSClient`], and any [`provider::Provider`] implementation into
//! a [`ddns::DDNSController`], runs a single reconciliation cycle, and prints
//! the human-readable report.
//!
//! ```no_run
//! use std::sync::Arc;
//!
//! use routeros_ddns::db::{MemoryStore, Store};
//! use routeros_ddns::ddns::state::{Declaration, ProviderMetadata, RecordKey, Source};
//! use routeros_ddns::ddns::{CycleOptions, DDNSController};
//! use routeros_ddns::provider::Provider;
//! use routeros_ddns::routeros::{ROSAuth, ROSClient, TransportPolicy};
//!
//! async fn reconcile_once<P: Provider>(
//!   provider: Arc<P>,
//! ) -> Result<(), Box<dyn std::error::Error>> {
//!   // Open storage (use `db::open` for an external SurrealDB server) and record
//!   // which DNS provider owns this store.
//!   let store = Arc::new(MemoryStore::new());
//!   store
//!     .check_provider(&ProviderMetadata::new(provider.name()))
//!     .await?;
//!
//!   // Build a read-only RouterOS REST client using verified HTTPS.
//!   let router = Arc::new(ROSClient::new(
//!     ROSAuth::new(
//!       "https://router.example".into(),
//!       "ddns".into(),
//!       "router-password".into(),
//!     ),
//!     TransportPolicy::default(),
//!   )?);
//!
//!   // Declare a DNS record tied to the `ether1` interface and enable writes.
//!   let declarations = vec![Declaration::new(
//!     RecordKey::new("home.example.com", 4),
//!     "ether1",
//!     Source::CLI,
//!   )];
//!   let options = CycleOptions::default().applying(true);
//!
//!   // Create the controller, run one cycle with a fresh provider read, and
//!   // render the full report.
//!   let mut controller =
//!     DDNSController::new(store, router, provider, options, declarations).await?;
//!   let report = controller.poll(true).await?;
//!   print!("{}", report.render(None, true));
//!   Ok(())
//! }
//! ```
//!
//! # Modules
//!
//! - [`ddns`]: reconciliation controller ([`ddns::DDNSController`]), cycle
//!   options, router reader trait, and human-readable cycle reports.
//! - [`ddns::state`]: serializable data types for declarations, merged desired
//!   records, router and provider observations, ownership, pending deletions,
//!   and write history.
//! - [`provider`]: the [`provider::Provider`] trait and error taxonomy shared by
//!   built-in and custom DNS providers.
//! - [`db`]: backend-agnostic [`db::Store`] contract, pure-Rust
//!   [`db::MemoryStore`], optional SurrealDB backend (feature `surrealdb`),
//!   schema checks, opt-in migrations, and isolated preview stores.
//! - [`routeros`]: read-only RouterOS REST client for reading interfaces,
//!   `@ddns(...)` annotations, and IPv4 addresses.
//! - [`parser`]: declaration syntax shared by CLI mappings, environment
//!   mappings, and RouterOS interface annotations.
//! - [`transport`]: HTTPS and WebSocket TLS verification policies shared by the
//!   RouterOS client, providers, and external database connections.
//! - [`telemetry`]: `tracing` spans and OpenTelemetry metric helpers.
//! - [`validators`]: DNS-name normalization and input validation helpers.
//! - `conformance` (enabled by the `conformance` Cargo feature): black-box test
//!   suite that checks whether a [`provider::Provider`] keeps the trait
//!   contract.

#[cfg(feature = "conformance")]
pub mod conformance;
pub mod db;
pub mod ddns;
pub mod parser;
pub mod provider;
pub mod routeros;
pub mod telemetry;
pub mod transport;
mod utils;
pub mod validators;
