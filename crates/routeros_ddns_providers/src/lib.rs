//! Built-in DNS providers for `routeros_ddns`, one Cargo feature per provider.
//!
//! Each provider implements [`routeros_ddns::provider::Provider`] using only the
//! public API of the core library, exactly like a provider written by a user.
//! That is the reason this package is separate from the core: a gap in the public
//! contract shows up here as a compile error.
//!
//! | Feature | Provider |
//! | --- | --- |
//! | `cloudflare` | [`cloudflare::CloudFlareClient`] |

#[cfg(feature = "cloudflare")]
pub mod cloudflare;
#[cfg(feature = "cloudflare")]
pub(crate) mod http;
