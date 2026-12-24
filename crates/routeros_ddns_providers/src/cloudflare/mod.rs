//! Cloudflare DNS provider.
//!
//! [`CloudFlareClient`] implements [`routeros_ddns::provider::Provider`] with
//! exact-name reads and with create, update, delete and batch writes. The
//! normal run sends its creates and updates through one batch per zone; preview
//! only reads. Build it with
//! [`CloudFlareClient::new`] from a [`CloudflareAuth`] parsed with `str::parse`.

mod api;
mod auth;
mod batch;
mod client;
mod errors;
mod request;
mod wire;
mod zones;
pub use auth::CloudflareAuth;
pub use client::CloudFlareClient;
pub use errors::{AuthError, DNSClientError, DNSProviderError};

use routeros_ddns::provider::RequestLimit;
use std::num::NonZeroU32;
use std::time::Duration;

/// [`routeros_ddns::provider::Provider::name`], also the provider name in the metrics.
const PROVIDER_NAME: &str = "cloudflare";
const PROVIDER_DISPLAY: &str = "Cloudflare";
pub(crate) const CLOUDFLARE_DEFAULT_TTL: u32 = 1;
const CLOUDFLARE_BASEURL: &str = "https://api.cloudflare.com/client/v4/";

/// Cloudflare's documented limits: 1,200 requests per 5 minutes per user or token,
/// and 200 requests per second per client IP
/// (<https://developers.cloudflare.com/fundamentals/api/reference/limits/>).
pub(crate) fn declared_limits() -> Vec<RequestLimit> {
  vec![
    RequestLimit {
      requests: NonZeroU32::new(1200).expect("non-zero"),
      per: Duration::from_secs(300),
    },
    RequestLimit {
      requests: NonZeroU32::new(200).expect("non-zero"),
      per: Duration::from_secs(1),
    },
  ]
}
