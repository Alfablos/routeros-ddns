//! Built-in DNS providers for `routeros_ddns`, enabled one Cargo feature per
//! provider.
//!
//! Each provider in this crate implements [`routeros_ddns::provider::Provider`]
//! using only the public API of `routeros_ddns`, the same way an external
//! provider crate does. Keeping built-in providers outside the core crate
//! ensures that any gap in the public provider contract surfaces here as a
//! compile error.
//!
//! Cloudflare (`cloudflare::CloudFlareClient`) is the first built-in provider;
//! future DNS providers will live in sibling modules behind their own Cargo
//! features.
//!
//! # How this crate fits into the workspace
//!
//! - `routeros_ddns`: the core library defining the
//!   [`Provider`](routeros_ddns::provider::Provider) trait, RouterOS client,
//!   SurrealDB state store, and reconciliation controller.
//! - `rosddns`: the command-line executable that parses CLI flags, environment
//!   variables, and TOML configuration files, then wires a provider from this
//!   crate into `routeros_ddns`.
//! - `sliding_log_limiter`: the exact sliding-window rate limiter used by this
//!   crate's shared HTTP layer to enforce provider API quotas.
//!
//! # Feature flags
//!
//! Default features are empty (`default = []`) so callers only pull dependencies
//! for the providers they enable.
//!
//! | Feature | Provider | What it enables |
//! | --- | --- | --- |
//! | `cloudflare` | `cloudflare::CloudFlareClient` | Cloudflare v4 DNS provider, HTTPS transport, rate limiting, retries, and OpenTelemetry tracing. |
//!
//! # Example
//!
//! With the `cloudflare` feature enabled, parse credentials into
//! `cloudflare::CloudflareAuth`, construct a `cloudflare::CloudFlareClient`,
//! and call methods from [`routeros_ddns::provider::Provider`]:
//!
//! ```no_run
//! # #[cfg(feature = "cloudflare")]
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! use routeros_ddns::ddns::state::RecordKey;
//! use routeros_ddns::provider::Provider;
//! use routeros_ddns::transport::TransportPolicy;
//! use routeros_ddns_providers::cloudflare::{CloudFlareClient, CloudflareAuth};
//!
//! let auth: CloudflareAuth = "token:example.com:YOUR_API_TOKEN".parse()?;
//! let client = CloudFlareClient::new(auth, None, TransportPolicy::default())?;
//!
//! let result = client.read(&[RecordKey::new("home.example.com", 4)]).await?;
//! for record in result.records {
//!     println!("{} -> {}", record.key.name(), record.address);
//! }
//! # Ok(())
//! # }
//! ```

#[cfg(feature = "cloudflare")]
pub mod cloudflare;
#[cfg(feature = "cloudflare")]
pub(crate) mod http;
