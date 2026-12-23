//! OTLP export of traces, metrics and logs, configured by the standard `OTEL_*`
//! environment variables only.
//!
//! The libraries of this workspace record through `tracing` and the
//! `opentelemetry` API; nothing leaves the process until [`start`] installs the
//! providers. It does so only for the signals with an endpoint, so without
//! `OTEL_*` variables the program behaves as if this module did not exist.
//!
//! Export never stops or delays a cycle: the OpenTelemetry SDK sends from its own
//! threads, through bounded queues that drop data when they are full. An invalid
//! `OTEL_*` variable, however, fails startup rather than letting the exporters
//! silently ignore it.
//!
//! The Cargo feature `otlp` (on by default) contains the exporters. Without it
//! [`start`] only warns when an endpoint is set.

#[cfg(feature = "otlp")]
mod export;
#[cfg(feature = "otlp")]
mod settings;

use std::collections::BTreeMap;
#[cfg(not(feature = "otlp"))]
use std::path::PathBuf;

#[cfg(feature = "otlp")]
pub use export::{Telemetry, start};

/// Prefix of every variable of the OpenTelemetry specification.
const PREFIX: &str = "OTEL_";
/// Shown in place of a value that is or may hold a secret.
const REDACTED: &str = "[REDACTED]";

/// Why telemetry cannot start. The text never holds the value of a variable.
#[derive(Debug, thiserror::Error)]
#[error("Invalid telemetry configuration: {0}")]
pub struct TelemetryError(String);

/// The `OTEL_*` variables of the process. An empty variable counts as unset, as
/// the OpenTelemetry specification asks.
#[derive(Default)]
pub struct Environment(BTreeMap<String, String>);

impl Environment {
  /// Read the process environment. A value that is not Unicode is an error that
  /// names the variable.
  pub fn read() -> Result<Self, TelemetryError> {
    let mut variables = BTreeMap::new();
    for (name, value) in std::env::vars_os() {
      let Ok(name) = name.into_string() else {
        continue;
      };
      if !name.starts_with(PREFIX) || value.is_empty() {
        continue;
      }
      let value = value
        .into_string()
        .map_err(|_| TelemetryError(format!("{name} is not valid Unicode")))?;
      variables.insert(name, value);
    }
    Ok(Self(variables))
  }

  /// The variables for `dump-config`. The values of header variables are
  /// redacted, and an endpoint loses its user, password, query and fragment.
  pub fn redacted(&self) -> serde_json::Map<String, serde_json::Value> {
    self
      .0
      .iter()
      .map(|(name, value)| {
        let shown = if name.ends_with("_HEADERS") {
          REDACTED.to_string()
        } else if name.ends_with("_ENDPOINT") {
          redacted_endpoint(value)
        } else {
          value.clone()
        };
        (name.clone(), shown.into())
      })
      .collect()
  }
}

#[cfg(test)]
impl<const N: usize> From<[(&str, &str); N]> for Environment {
  fn from(variables: [(&str, &str); N]) -> Self {
    Self(
      variables
        .into_iter()
        .filter(|(_, value)| !value.is_empty())
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect(),
    )
  }
}

/// `value` without credentials, query, or fragment. A text that is not a URL
/// with a host, or whose credentials cannot be cleared, fails closed to
/// `[REDACTED]`, because a user and a password could be anywhere in it.
pub fn redacted_endpoint(value: &str) -> String {
  match url::Url::parse(value) {
    Ok(mut endpoint) if endpoint.has_host() => {
      if endpoint.set_username("").is_err() || endpoint.set_password(None).is_err() {
        return REDACTED.to_string();
      }
      endpoint.set_query(None);
      endpoint.set_fragment(None);
      endpoint.into()
    }
    _ => REDACTED.to_string(),
  }
}

/// Telemetry of a binary built without the `otlp` feature: nothing to export.
#[cfg(not(feature = "otlp"))]
pub struct Telemetry {
  /// What the operator must know; the caller prints it.
  pub warnings: Vec<String>,
}

/// Warn once when an OTLP endpoint is set, because this binary cannot use it.
#[cfg(not(feature = "otlp"))]
pub fn start(
  environment: &Environment,
  _root_bundle: Option<PathBuf>,
) -> Result<Telemetry, TelemetryError> {
  let endpoint = environment
    .0
    .keys()
    .find(|name| name.starts_with("OTEL_EXPORTER_OTLP_") && name.ends_with("_ENDPOINT"));
  Ok(Telemetry {
    warnings: endpoint
      .map(|name| {
        format!(
          "{name} is set, but this binary was built without OTLP export (Cargo feature `otlp`). No telemetry is sent."
        )
      })
      .into_iter()
      .collect(),
  })
}

#[cfg(not(feature = "otlp"))]
impl Telemetry {
  /// Nothing to send.
  pub async fn shutdown(self) {}
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn dump_hides_headers_and_the_credentials_of_endpoints() {
    let shown = Environment::from([
      ("OTEL_EXPORTER_OTLP_HEADERS", "authorization=Basic c2VjcmV0"),
      ("OTEL_EXPORTER_OTLP_LOGS_HEADERS", "x-key=c2VjcmV0"),
      (
        "OTEL_EXPORTER_OTLP_ENDPOINT",
        "https://user:c2VjcmV0@otlp.example:4318/base?key=c2VjcmV0#c2VjcmV0",
      ),
      // Parsed as the scheme `user`: there is no password to remove.
      (
        "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
        "user:c2VjcmV0@otlp.example:4317",
      ),
      ("OTEL_SERVICE_NAME", "home"),
    ])
    .redacted();
    assert!(!format!("{shown:?}").contains("c2VjcmV0"), "{shown:?}");
    assert_eq!(shown["OTEL_EXPORTER_OTLP_HEADERS"], REDACTED);
    assert_eq!(shown["OTEL_EXPORTER_OTLP_LOGS_HEADERS"], REDACTED);
    assert_eq!(
      shown["OTEL_EXPORTER_OTLP_ENDPOINT"],
      "https://otlp.example:4318/base"
    );
    assert_eq!(shown["OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"], REDACTED);
    assert_eq!(shown["OTEL_SERVICE_NAME"], "home");
  }

  #[cfg(not(feature = "otlp"))]
  #[test]
  fn without_the_feature_an_endpoint_gives_one_warning() {
    let warnings = |environment: Environment| start(&environment, None).unwrap().warnings;
    assert!(warnings(Environment::default()).is_empty());
    let found = warnings(Environment::from([
      ("OTEL_EXPORTER_OTLP_ENDPOINT", "https://otlp.example"),
      ("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "https://logs.example"),
    ]));
    assert_eq!(found.len(), 1);
    assert!(found[0].contains("built without OTLP export"), "{found:?}");
  }
}
