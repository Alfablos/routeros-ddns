//! Configuration code of the `rosddns` executable.
//!
//! The executable reads CLI flags and environment variables, merges them, and
//! turns them into the typed values that the `routeros_ddns` library receives.
//! This library target exists so that integration tests can call that code; it
//! is not a public API.

pub mod configuration;

// The executable is useless without a provider: fail the build with a clear
// message instead of a list of unresolved imports.
#[cfg(not(feature = "cloudflare"))]
compile_error!("rosddns needs at least one provider feature, for example `cloudflare`");
