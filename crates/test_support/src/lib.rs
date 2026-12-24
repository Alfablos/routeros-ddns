//! Shared dev-only test harnesses for the workspace.
//!
//! This internal crate centralizes test infrastructure used across
//! `routeros_ddns`, `rosddns`, and `sliding_log_limiter` so integration tests do
//! not duplicate OpenTelemetry exporters or local HTTP/HTTPS server boilerplate.
//! It is only ever listed under `[dev-dependencies]` and is never published.
//!
//! - [`otel`] provides in-memory OpenTelemetry span and metric capture
//!   ([`otel::SpanCapture`] and [`otel::MetricCapture`]) plus assertion helpers.
//! - `http` (enabled with the `http` Cargo feature) provides a real Axum
//!   HTTP/HTTPS `TestServer`, test TLS certificates, and stateful fakes
//!   for Cloudflare (`FakeCloudflare`) and RouterOS (`FakeRouterOS`).
//! - [`TempDir`] creates an isolated temporary directory that is deleted
//!   automatically when dropped, even if a test panics.
//!
//! # Example
//!
//! ```
//! use test_support::otel::SpanCapture;
//!
//! let capture = SpanCapture::start();
//! {
//!   let _span = tracing::info_span!("example.work").entered();
//! }
//! assert_eq!(capture.spans().len(), 1);
//! ```

#[cfg(feature = "http")]
pub mod http;
pub mod otel;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

/// A unique temporary directory under [`std::env::temp_dir`] that deletes
/// itself on [`Drop`], so test files are cleaned up even when a test panics.
pub struct TempDir(PathBuf);

impl TempDir {
  /// Create a fresh temporary directory whose name starts with `prefix`.
  pub fn new(prefix: &str) -> Self {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
      "{prefix}-{}-{}",
      std::process::id(),
      NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&path).expect("create temporary test directory");
    Self(path)
  }

  /// Path to the directory.
  pub fn path(&self) -> &Path {
    &self.0
  }

  /// Path to a child entry inside this temporary directory.
  pub fn join(&self, name: &str) -> PathBuf {
    self.0.join(name)
  }

  /// Write `contents` to `name` inside this directory and return its path.
  pub fn write(&self, name: &str, contents: &str) -> PathBuf {
    let path = self.join(name);
    std::fs::write(&path, contents).expect("write temporary test file");
    path
  }
}

impl Drop for TempDir {
  fn drop(&mut self) {
    let _ = std::fs::remove_dir_all(&self.0);
  }
}
