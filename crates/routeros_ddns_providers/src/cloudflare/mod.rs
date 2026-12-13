//! Cloudflare DNS provider.
//!
//! [`CloudFlareClient`] implements [`routeros_ddns::provider::Provider`] with
//! exact-name reads and with create, update, delete and batch writes. The
//! normal run sends its creates and updates through one batch per zone; preview
//! only reads. Build it with
//! [`CloudFlareClient::new`] from a [`CloudflareAuth`] parsed with `str::parse`.

mod api;
mod auth;
mod client;
mod errors;
mod requests;
pub use auth::CloudflareAuth;
pub use client::CloudFlareClient;
pub use errors::{AuthError, DNSClientError, DNSProviderError};

/// [`routeros_ddns::provider::Provider::name`], also the provider name in the metrics.
const PROVIDER_NAME: &str = "cloudflare";
pub(crate) const CLOUDFLARE_DEFAULT_TTL: u32 = 1;
const CLOUDFLARE_BASEURL: &str = "https://api.cloudflare.com/client/v4/";
