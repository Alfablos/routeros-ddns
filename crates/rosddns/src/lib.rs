//! Configuration loading, validation, and read-only HTTP API for the `rosddns`
//! executable.
//!
//! This crate merges defaults, an optional TOML configuration file (including
//! inline secrets or `*_file` secret paths), environment variables, and
//! command-line flags, then converts the merged settings into the typed values
//! expected by `routeros_ddns` and `routeros_ddns_providers`. It also provides
//! the optional read-only HTTP server (`http_api`) for inspecting live state,
//! write history, and portable store exports.
//!
//! This library target exists so that integration tests can call the
//! configuration and HTTP API code directly; it is not a public API.

pub mod configuration;
pub mod http_api;

// The executable is useless without a provider: fail the build with a clear
// message instead of a list of unresolved imports.
#[cfg(not(feature = "cloudflare"))]
compile_error!("rosddns needs at least one provider feature, for example `cloudflare`");
