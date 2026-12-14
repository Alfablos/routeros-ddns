//! What the `OTEL_*` variables ask for, checked before any exporter exists.
//!
//! A variable for one signal (`OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`) replaces the
//! generic one (`OTEL_EXPORTER_OTLP_ENDPOINT`). The variables of a signal that is
//! not exported are not checked. An error names the variable and never its value.

use std::path::PathBuf;
use std::time::Duration;

use reqwest::header::{HeaderName, HeaderValue};
use secrecy::{ExposeSecret, SecretString};

use super::{Environment, TelemetryError};

/// Time limit of one export when no variable sets it, from the specification.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
/// `service.name` when the operator gives none.
const DEFAULT_SERVICE_NAME: &str = "rosddns";

/// One of the three kinds of telemetry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signal {
  Traces,
  Metrics,
  Logs,
}

impl Signal {
  /// The name in log messages and in the HTTP path.
  pub fn name(self) -> &'static str {
    match self {
      Self::Traces => "traces",
      Self::Metrics => "metrics",
      Self::Logs => "logs",
    }
  }

  /// The name of the generic variable `name` for this signal only, for example
  /// `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT` for `OTEL_EXPORTER_OTLP_ENDPOINT`.
  fn variable(self, name: &str) -> String {
    let prefix = "OTEL_EXPORTER_OTLP_";
    let signal = self.name().to_ascii_uppercase();
    name.replacen(prefix, &format!("{prefix}{signal}_"), 1)
  }
}

/// How OTLP messages travel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
  Grpc,
  HttpProtobuf,
  HttpJson,
}

/// The export of one signal.
#[derive(Debug)]
pub struct Export {
  pub signal: Signal,
  /// For HTTP the complete URL, with the path of the signal.
  pub endpoint: String,
  pub protocol: Protocol,
  pub headers: Vec<(String, SecretString)>,
  pub timeout: Duration,
  /// PEM file with CAs to trust besides the usual roots.
  pub certificate: Option<PathBuf>,
  /// PEM files with the client certificate and its key.
  pub client_identity: Option<(PathBuf, PathBuf)>,
}

impl Export {
  /// Whether the connection uses TLS.
  pub fn is_tls(&self) -> bool {
    self.endpoint.starts_with("https://")
  }
}

/// The checked configuration of the three signals.
#[derive(Debug)]
pub struct Settings {
  pub traces: Option<Export>,
  pub metrics: Option<Export>,
  pub logs: Option<Export>,
  pub service_name: String,
  /// What the operator must know; the caller prints it.
  pub warnings: Vec<String>,
}

impl Settings {
  /// Check `environment`. `OTEL_SDK_DISABLED=true` ignores every other variable.
  pub fn new(environment: &Environment) -> Result<Self, TelemetryError> {
    let mut warnings = Vec::new();
    let disabled = match environment.get("OTEL_SDK_DISABLED") {
      Some(value) if value.eq_ignore_ascii_case("true") => true,
      Some(value) if !value.eq_ignore_ascii_case("false") => {
        // The specification: any other value means false, with a warning.
        warnings.push("OTEL_SDK_DISABLED is neither true nor false; it is ignored.".to_string());
        false
      }
      _ => false,
    };
    let export = |signal| {
      if disabled {
        Ok(None)
      } else {
        environment.export(signal)
      }
    };
    let settings = Self {
      traces: export(Signal::Traces)?,
      metrics: export(Signal::Metrics)?,
      logs: export(Signal::Logs)?,
      service_name: environment.service_name(),
      warnings,
    };
    Ok(settings.with_export_warnings(environment))
  }

  /// The exports in use.
  pub fn exports(&self) -> impl Iterator<Item = &Export> {
    [&self.traces, &self.metrics, &self.logs]
      .into_iter()
      .flatten()
  }

  fn with_export_warnings(mut self, environment: &Environment) -> Self {
    if self.exports().any(|export| !export.is_tls()) {
      self.warnings.push(
        "OTLP export uses plain http://. Telemetry and its headers are sent without TLS encryption; use https://."
          .to_string(),
      );
    }
    let compressed = self.exports().any(|export| {
      environment
        .signal_value(export.signal, "OTEL_EXPORTER_OTLP_COMPRESSION")
        .is_some_and(|(_, value)| !value.eq_ignore_ascii_case("none"))
    });
    if compressed {
      self.warnings.push(
        "OTLP compression is not supported; OTEL_EXPORTER_OTLP_COMPRESSION is ignored.".to_string(),
      );
    }
    self
  }
}

impl Environment {
  fn get(&self, name: &str) -> Option<&str> {
    self.0.get(name).map(String::as_str)
  }

  /// The variable in effect for `signal`, with its name: the one of the signal,
  /// else the `generic` one.
  fn signal_value(&self, signal: Signal, generic: &str) -> Option<(String, &str)> {
    [signal.variable(generic), generic.to_string()]
      .into_iter()
      .find_map(|name| {
        let value = self.get(&name)?;
        Some((name, value))
      })
  }

  /// The export of `signal`, or `None` without an endpoint or with the exporter
  /// `none`.
  fn export(&self, signal: Signal) -> Result<Option<Export>, TelemetryError> {
    let Some((endpoint_variable, endpoint)) =
      self.signal_value(signal, "OTEL_EXPORTER_OTLP_ENDPOINT")
    else {
      return Ok(None);
    };
    let exporter_variable = format!("OTEL_{}_EXPORTER", signal.name().to_ascii_uppercase());
    match self.get(&exporter_variable) {
      Some(value) if value.eq_ignore_ascii_case("none") => return Ok(None),
      Some(value) if !value.eq_ignore_ascii_case("otlp") => {
        return Err(TelemetryError(format!(
          "{exporter_variable} must be `otlp` or `none`"
        )));
      }
      _ => {}
    }
    let protocol = self.protocol(signal)?;
    let is_generic = endpoint_variable == "OTEL_EXPORTER_OTLP_ENDPOINT";
    let mut endpoint = checked_endpoint(&endpoint_variable, endpoint)?;
    // Only the generic endpoint is a base; the one of a signal is used as it is.
    if protocol != Protocol::Grpc && is_generic {
      endpoint = format!("{}/v1/{}", endpoint.trim_end_matches('/'), signal.name());
    }
    Ok(Some(Export {
      signal,
      endpoint,
      protocol,
      headers: match self.signal_value(signal, "OTEL_EXPORTER_OTLP_HEADERS") {
        Some((name, value)) => headers(&name, value)?,
        None => Vec::new(),
      },
      timeout: match self.signal_value(signal, "OTEL_EXPORTER_OTLP_TIMEOUT") {
        Some((name, value)) => timeout(&name, value)?,
        None => DEFAULT_TIMEOUT,
      },
      certificate: self
        .signal_value(signal, "OTEL_EXPORTER_OTLP_CERTIFICATE")
        .map(|(_, path)| path.into()),
      client_identity: self.client_identity(signal)?,
    }))
  }

  fn protocol(&self, signal: Signal) -> Result<Protocol, TelemetryError> {
    let Some((name, value)) = self.signal_value(signal, "OTEL_EXPORTER_OTLP_PROTOCOL") else {
      return Ok(Protocol::HttpProtobuf);
    };
    match value.to_ascii_lowercase().as_str() {
      "grpc" => Ok(Protocol::Grpc),
      "http/protobuf" => Ok(Protocol::HttpProtobuf),
      "http/json" => Ok(Protocol::HttpJson),
      _ => Err(TelemetryError(format!(
        "{name} must be `grpc`, `http/protobuf` or `http/json`"
      ))),
    }
  }

  fn client_identity(&self, signal: Signal) -> Result<Option<(PathBuf, PathBuf)>, TelemetryError> {
    match (
      self.signal_value(signal, "OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE"),
      self.signal_value(signal, "OTEL_EXPORTER_OTLP_CLIENT_KEY"),
    ) {
      (None, None) => Ok(None),
      (Some((_, certificate)), Some((_, key))) => Ok(Some((certificate.into(), key.into()))),
      (Some((name, _)), None) => Err(TelemetryError(format!(
        "{name} needs OTEL_EXPORTER_OTLP_CLIENT_KEY"
      ))),
      (None, Some((name, _))) => Err(TelemetryError(format!(
        "{name} needs OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE"
      ))),
    }
  }

  /// `OTEL_SERVICE_NAME`, else `service.name` in `OTEL_RESOURCE_ATTRIBUTES`, else
  /// `rosddns`. As in the SDK, the last of two equal attributes counts.
  fn service_name(&self) -> String {
    self
      .get("OTEL_SERVICE_NAME")
      .or_else(|| {
        self
          .get("OTEL_RESOURCE_ATTRIBUTES")?
          .split(',')
          .filter_map(|attribute| attribute.split_once('='))
          .rfind(|(key, value)| key.trim() == "service.name" && !value.trim().is_empty())
          .map(|(_, value)| value.trim())
      })
      .unwrap_or(DEFAULT_SERVICE_NAME)
      .to_string()
  }
}

/// An absolute `http://` or `https://` URL. Credentials and queries are refused:
/// the URL can appear in an error, and the headers are the place for a secret.
fn checked_endpoint(name: &str, value: &str) -> Result<String, TelemetryError> {
  let endpoint = url::Url::parse(value)
    .ok()
    .filter(|url| url.has_host() && matches!(url.scheme(), "http" | "https"))
    .ok_or_else(|| {
      TelemetryError(format!(
        "{name} must be an http:// or https:// URL with a host, for gRPC too"
      ))
    })?;
  if !endpoint.username().is_empty()
    || endpoint.password().is_some()
    || endpoint.query().is_some()
    || endpoint.fragment().is_some()
  {
    return Err(TelemetryError(format!(
      "{name} must not contain a user, a password, a query or a fragment; send credentials with OTEL_EXPORTER_OTLP_HEADERS"
    )));
  }
  Ok(endpoint.into())
}

fn timeout(name: &str, value: &str) -> Result<Duration, TelemetryError> {
  match value.trim().parse() {
    Ok(milliseconds) if milliseconds > 0 => Ok(Duration::from_millis(milliseconds)),
    _ => Err(TelemetryError(format!(
      "{name} must be a number of milliseconds greater than 0"
    ))),
  }
}

/// `key=value` pairs separated by commas, with percent-encoded values.
///
/// The exporters drop a malformed entry in silence, and a wrong credential would
/// only show as a refused export. An error gives the key, or only the position
/// when there is no valid key: the text could then be a part of a secret.
fn headers(name: &str, value: &str) -> Result<Vec<(String, SecretString)>, TelemetryError> {
  let mut headers = Vec::new();
  for (index, entry) in value.split(',').enumerate() {
    if entry.trim().is_empty() {
      continue;
    }
    let position = index + 1;
    let (key, value) = entry.split_once('=').ok_or_else(|| {
      TelemetryError(format!(
        "{name}: entry {position} is not `key=value`; write a comma inside a value as %2C"
      ))
    })?;
    let key = HeaderName::try_from(key.trim()).map_err(|_| {
      TelemetryError(format!(
        "{name}: entry {position} has an invalid header name"
      ))
    })?;
    let value = percent_decoded(value.trim())
      .filter(|value| !value.expose_secret().is_empty())
      .filter(|value| HeaderValue::from_str(value.expose_secret()).is_ok())
      .ok_or_else(|| {
        TelemetryError(format!(
          "{name}: the value of header `{key}` is empty or malformed; write a space as %20 and a percent sign as %25"
        ))
      })?;
    headers.push((key.as_str().to_string(), value));
  }
  Ok(headers)
}

/// `None` when a `%` is not followed by two hexadecimal digits, or when the result
/// is not UTF-8.
fn percent_decoded(value: &str) -> Option<SecretString> {
  let mut decoded = Vec::with_capacity(value.len());
  let mut bytes = value.bytes();
  while let Some(byte) = bytes.next() {
    decoded.push(if byte == b'%' {
      let mut digit = || char::from(bytes.next()?).to_digit(16);
      let (high, low) = (digit()?, digit()?);
      u8::try_from(high * 16 + low).ok()?
    } else {
      byte
    });
  }
  String::from_utf8(decoded).ok().map(SecretString::from)
}

#[cfg(test)]
mod tests {
  use super::*;

  const ENDPOINT: (&str, &str) = ("OTEL_EXPORTER_OTLP_ENDPOINT", "https://otlp.example:4318");

  fn settings<const N: usize>(variables: [(&str, &str); N]) -> Settings {
    Settings::new(&Environment::from(variables)).unwrap()
  }

  fn error<const N: usize>(variables: [(&str, &str); N]) -> String {
    Settings::new(&Environment::from(variables))
      .unwrap_err()
      .to_string()
  }

  fn signals(settings: &Settings) -> Vec<Signal> {
    settings.exports().map(|export| export.signal).collect()
  }

  #[test]
  fn a_signal_is_exported_only_with_an_endpoint() {
    assert!(signals(&settings([])).is_empty());
    assert!(signals(&settings([("OTEL_EXPORTER_OTLP_ENDPOINT", "")])).is_empty());
    // Without an endpoint nothing is exported, so the other variables do not matter.
    assert!(signals(&settings([("OTEL_TRACES_EXPORTER", "console")])).is_empty());
    assert_eq!(
      signals(&settings([ENDPOINT])),
      [Signal::Traces, Signal::Metrics, Signal::Logs]
    );
    assert_eq!(
      signals(&settings([(
        "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
        "https://logs.example/x"
      )])),
      [Signal::Logs]
    );
  }

  #[test]
  fn none_and_disabled_turn_export_off() {
    assert_eq!(
      signals(&settings([ENDPOINT, ("OTEL_METRICS_EXPORTER", "None")])),
      [Signal::Traces, Signal::Logs]
    );
    assert_eq!(
      signals(&settings([ENDPOINT, ("OTEL_METRICS_EXPORTER", "OTLP")])).len(),
      3
    );
    assert!(
      error([ENDPOINT, ("OTEL_LOGS_EXPORTER", "console")]).contains("OTEL_LOGS_EXPORTER must be")
    );
    let off = settings([
      ENDPOINT,
      ("OTEL_SDK_DISABLED", "TRUE"),
      ("OTEL_EXPORTER_OTLP_PROTOCOL", "invalid"),
    ]);
    assert!(signals(&off).is_empty() && off.warnings.is_empty());
    let ignored = settings([ENDPOINT, ("OTEL_SDK_DISABLED", "1")]);
    assert_eq!(signals(&ignored).len(), 3);
    assert!(ignored.warnings[0].contains("OTEL_SDK_DISABLED"));
  }

  #[test]
  fn the_protocol_ignores_case_and_defaults_to_http_protobuf() {
    let protocol = |value| {
      settings([ENDPOINT, ("OTEL_EXPORTER_OTLP_PROTOCOL", value)])
        .traces
        .unwrap()
        .protocol
    };
    assert_eq!(protocol(""), Protocol::HttpProtobuf);
    assert_eq!(protocol("HTTP/Protobuf"), Protocol::HttpProtobuf);
    assert_eq!(protocol("http/JSON"), Protocol::HttpJson);
    assert_eq!(protocol("gRPC"), Protocol::Grpc);
    let mixed = settings([
      ENDPOINT,
      ("OTEL_EXPORTER_OTLP_PROTOCOL", "grpc"),
      ("OTEL_EXPORTER_OTLP_LOGS_PROTOCOL", "http/json"),
    ]);
    assert_eq!(mixed.traces.unwrap().protocol, Protocol::Grpc);
    assert_eq!(mixed.logs.unwrap().protocol, Protocol::HttpJson);
    assert!(
      error([ENDPOINT, ("OTEL_EXPORTER_OTLP_LOGS_PROTOCOL", "http")])
        .contains("OTEL_EXPORTER_OTLP_LOGS_PROTOCOL must be")
    );
  }

  #[test]
  fn only_the_generic_http_endpoint_gets_the_path_of_the_signal() {
    let found = settings([
      ("OTEL_EXPORTER_OTLP_ENDPOINT", "https://otlp.example/base/"),
      (
        "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
        "https://logs.example/push",
      ),
    ]);
    assert_eq!(
      found.traces.unwrap().endpoint,
      "https://otlp.example/base/v1/traces"
    );
    assert_eq!(
      found.metrics.unwrap().endpoint,
      "https://otlp.example/base/v1/metrics"
    );
    assert_eq!(found.logs.unwrap().endpoint, "https://logs.example/push");
    let grpc = settings([ENDPOINT, ("OTEL_EXPORTER_OTLP_PROTOCOL", "grpc")]);
    assert_eq!(grpc.traces.unwrap().endpoint, "https://otlp.example:4318/");
  }

  #[test]
  fn other_schemes_and_credentials_in_an_endpoint_are_refused() {
    for endpoint in [
      "grpcs://otlp.example",
      "grpc://otlp.example",
      "unix:///run/otlp",
      "otlp.example:4317",
      "user:c2VjcmV0@otlp.example:4317",
    ] {
      let error = error([("OTEL_EXPORTER_OTLP_ENDPOINT", endpoint)]);
      assert!(
        error.contains("OTEL_EXPORTER_OTLP_ENDPOINT must be an http:// or https:// URL"),
        "{error}"
      );
      assert!(!error.contains("c2VjcmV0"), "{error}");
    }
    for endpoint in [
      "https://user:c2VjcmV0@otlp.example",
      "https://otlp.example?key=c2VjcmV0",
    ] {
      let error = error([("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", endpoint)]);
      assert!(error.contains("OTEL_EXPORTER_OTLP_HEADERS"), "{error}");
      assert!(!error.contains("c2VjcmV0"), "{error}");
    }
  }

  #[test]
  fn plain_http_gives_one_warning() {
    let plain = settings([("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:4318")]);
    assert_eq!(plain.warnings.len(), 1);
    assert!(plain.warnings[0].contains("without TLS encryption"));
    assert!(settings([ENDPOINT]).warnings.is_empty());
  }

  #[test]
  fn compression_is_ignored_with_a_warning() {
    let compressed = settings([ENDPOINT, ("OTEL_EXPORTER_OTLP_COMPRESSION", "gzip")]);
    assert_eq!(compressed.warnings.len(), 1);
    let none = settings([ENDPOINT, ("OTEL_EXPORTER_OTLP_COMPRESSION", "none")]);
    assert!(none.warnings.is_empty());
  }

  #[test]
  fn headers_are_decoded_and_the_signal_variable_replaces_the_generic_one() {
    let found = settings([
      ENDPOINT,
      (
        "OTEL_EXPORTER_OTLP_HEADERS",
        "Authorization=Basic%20YTpi==, x-tenant = home ,",
      ),
      ("OTEL_EXPORTER_OTLP_LOGS_HEADERS", "x-tenant=logs"),
    ]);
    let shown = |export: Option<Export>| -> Vec<(String, String)> {
      export
        .unwrap()
        .headers
        .into_iter()
        .map(|(key, value)| (key, value.expose_secret().to_string()))
        .collect()
    };
    let pair = |key: &str, value: &str| (key.to_string(), value.to_string());
    assert_eq!(
      shown(found.traces),
      [
        pair("authorization", "Basic YTpi=="),
        pair("x-tenant", "home")
      ]
    );
    assert_eq!(shown(found.logs), [pair("x-tenant", "logs")]);
  }

  #[test]
  fn a_malformed_header_is_an_error_without_its_value() {
    for (headers, expected) in [
      ("x-a=1,c2VjcmV0", "entry 2 is not `key=value`"),
      ("c2Vj cmV0=c2VjcmV0", "entry 1 has an invalid header name"),
      ("x-key=c2VjcmV0%2", "value of header `x-key`"),
      ("x-key=c2VjcmV0%zz", "value of header `x-key`"),
      ("x-key=c2VjcmV0%0A", "value of header `x-key`"),
      ("x-key=c2VjcmV0%ff", "value of header `x-key`"),
      ("x-key=", "value of header `x-key`"),
    ] {
      let error = error([ENDPOINT, ("OTEL_EXPORTER_OTLP_HEADERS", headers)]);
      assert!(
        error.contains("OTEL_EXPORTER_OTLP_HEADERS") && error.contains(expected),
        "{error}"
      );
      assert!(
        !error.contains("c2VjcmV0") && !error.contains("cmV0"),
        "{error}"
      );
    }
  }

  #[test]
  fn headers_do_not_appear_in_debug_output() {
    let found = settings([ENDPOINT, ("OTEL_EXPORTER_OTLP_HEADERS", "x-key=c2VjcmV0")]);
    assert!(!format!("{found:?}").contains("c2VjcmV0"));
  }

  #[test]
  fn the_timeout_is_in_milliseconds() {
    let timeout = |value| {
      settings([ENDPOINT, ("OTEL_EXPORTER_OTLP_TIMEOUT", value)])
        .traces
        .unwrap()
        .timeout
    };
    assert_eq!(timeout(""), DEFAULT_TIMEOUT);
    assert_eq!(timeout("2500"), Duration::from_millis(2500));
    for invalid in ["10s", "0", "-1"] {
      assert!(
        error([ENDPOINT, ("OTEL_EXPORTER_OTLP_TIMEOUT", invalid)])
          .contains("OTEL_EXPORTER_OTLP_TIMEOUT must be")
      );
    }
  }

  #[test]
  fn a_client_certificate_needs_its_key() {
    let certificate = ("OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE", "/c.pem");
    let key = ("OTEL_EXPORTER_OTLP_TRACES_CLIENT_KEY", "/k.pem");
    assert!(error([ENDPOINT, certificate]).contains("needs OTEL_EXPORTER_OTLP_CLIENT_KEY"));
    assert!(error([ENDPOINT, key]).contains("needs OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE"));
    let found = settings([
      ENDPOINT,
      certificate,
      ("OTEL_EXPORTER_OTLP_CLIENT_KEY", "/k.pem"),
    ]);
    assert_eq!(
      found.traces.unwrap().client_identity,
      Some(("/c.pem".into(), "/k.pem".into()))
    );
  }

  #[test]
  fn the_service_name_comes_from_its_variable_then_the_attributes_then_the_default() {
    let name = |variable, attributes| {
      settings([
        ("OTEL_SERVICE_NAME", variable),
        ("OTEL_RESOURCE_ATTRIBUTES", attributes),
      ])
      .service_name
    };
    assert_eq!(name("home", "service.name=other"), "home");
    assert_eq!(name("", "a=b, service.name = other "), "other");
    assert_eq!(name("", "service.name=,a=b"), "rosddns");
    assert_eq!(name("", ""), "rosddns");
  }
}
