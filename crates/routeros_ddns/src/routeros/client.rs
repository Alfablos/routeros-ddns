//! RouterOS REST reads adapted to declarations and IPv4 availability snapshots.
//!
//! An annotation syntax error is invalid input and a failed read is a read
//! failure; in both cases the controller keeps the last accepted annotations as
//! stale and blocks only their records.
//! A successful snapshot can still mark individual interfaces unavailable.
//! See [polling recovery](../../../../operator-guide.html#polling-recovery) and
//! [transport security](../../../../operator-guide.html#transport-security).

use super::{ROS_API_ADDRESS_PATH, ROS_API_INTERFACE_PATH};
use crate::ddns::state::RouterSnapshot;
use crate::ddns::{Interface, RouterReadError, RouterReader, Subdomain};
use crate::routeros::Error;
use crate::routeros::address::ROSIpAddress;
use crate::routeros::auth::ROSAuth;
use crate::routeros::interface::ROSInterface;
use crate::telemetry;
use crate::transport::{TransportError, TransportPolicy};
use reqwest::{Client as HttpClient, Method};
use serde::de::DeserializeOwned;
use std::collections::HashMap;
use std::time::Duration;
use tracing::Instrument;

/// A read-only RouterOS REST client; all requests use GET.
///
/// HTTPS verifies server identity by default. The caller must explicitly select
/// unverified TLS or plain HTTP; neither is an automatic fallback.
#[derive(Debug)]
pub struct ROSClient {
  endpoint: String,
  auth: ROSAuth,
  client: HttpClient,
}

impl ROSClient {
  /// Builds a client with Basic authentication and a 30-second request timeout.
  ///
  /// Validates the endpoint URL against `transport` and loads any extra PEM CA
  /// certificates before sending any requests. Extra CA roots extend the
  /// trusted roots without disabling normal hostname verification. Invalid
  /// URLs, mismatched policies, and unreadable or invalid CA files fail here.
  ///
  /// HTTPS-only stays enforced across redirects, even in unverified TLS mode.
  /// Construction performs no network I/O; runtime TLS and connection failures
  /// are reported when [`ROSClient::get_addresses`] or [`RouterReader`] methods
  /// run.
  pub fn new(ros_auth: ROSAuth, transport: TransportPolicy) -> Result<Self, Error> {
    let invalid = |error: TransportError| Error::TransportConfig(format!("RouterOS {error}"));
    let url =
      url::Url::parse(ros_auth.endpoint()).map_err(|_| invalid(TransportError::InvalidEndpoint))?;
    transport.validate_endpoint(&url).map_err(invalid)?;
    let endpoint = url.as_str().trim_end_matches('/').to_owned();
    crate::transport::install_crypto_provider();
    let builder = HttpClient::builder().timeout(Duration::from_secs(30));
    let client = apply_transport(builder, &transport)
      .map_err(invalid)?
      .build()
      .map_err(|error| Error::HTTPClientBuildError(error.to_string()))?;
    Ok(Self {
      endpoint,
      auth: ros_auth,
      client,
    })
  }

  /// Reads address rows without selecting a usable address or interpreting availability.
  pub async fn get_addresses(&self) -> Result<Vec<ROSIpAddress>, Error> {
    self.get(ROS_API_ADDRESS_PATH).await
  }

  /// Index by name only after rejecting duplicates, avoiding arbitrary overwrite.
  async fn get_interfaces(&self) -> Result<HashMap<String, ROSInterface>, Error> {
    let interfaces: Vec<ROSInterface> = self.get(ROS_API_INTERFACE_PATH).await?;
    index_interfaces(interfaces)
  }

  /// Parses interface comments into [`crate::ddns::state::Source::Annotation`]
  /// declarations.
  ///
  /// Text outside `@ddns(...)` tags is ignored, while any malformed `@ddns(...)`
  /// annotation returns an error rather than silently dropping requested
  /// records. Merging with CLI or environment declarations and validating
  /// provider settings happen later in the controller.
  pub async fn get_annotated_interface_mapping(
    &self,
  ) -> Result<HashMap<Interface, Vec<Subdomain>>, Error> {
    let mut mapping = HashMap::new();
    for interface in self.get_interfaces().await?.into_values() {
      if let Some(declarations) = interface.parse_domains().map_err(Error::ParseError)? {
        mapping.extend(declarations);
      }
    }
    Ok(mapping)
  }

  /// Keep the network operation GET-only; status and JSON failures remain errors
  /// rather than being misrepresented as successful empty snapshots.
  ///
  /// Each request is recorded in `http.client.request.duration` and has an HTTP
  /// client span (see [`crate::telemetry`]) with the
  /// router's host and the REST path; the URL never holds credentials, which
  /// travel in the `Authorization` header.
  async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, Error> {
    let url = format!("{}{path}", self.endpoint);
    let parsed = url::Url::parse(&url).ok();
    let template = parsed.as_ref().map_or(path, url::Url::path);
    let host = parsed
      .as_ref()
      .and_then(url::Url::host_str)
      .unwrap_or_default();
    let port = parsed.as_ref().and_then(url::Url::port_or_known_default);
    let span = telemetry::http_client_span(Method::GET.as_str(), host, port, template, 1);
    let started = std::time::Instant::now();
    let mut status = None;
    let mut error_type = None;
    let result = async {
      #[allow(clippy::disallowed_methods)] // RouterOS client owns its own HTTP span and metrics.
      let response = self
        .client
        .get(&url)
        // reqwest marks this header as sensitive.
        .basic_auth(self.auth.username(), Some(self.auth.password()))
        .send()
        .await;
      if let Ok(response) = &response {
        telemetry::record_http_status(&span, response.status().as_u16());
        status = Some(response.status().as_u16());
      }
      let response = response
        .and_then(reqwest::Response::error_for_status)
        .map_err(|source| {
          if source.status().is_none() {
            let kind = telemetry::transport_error_type(&source);
            telemetry::record_error(&span, kind);
            error_type = Some(kind);
          }
          // Strip reqwest's internal URL so a redirected target with query
          // parameters or credentials cannot leak into logs or stored errors.
          Error::HTTPClientError {
            source: source.without_url(),
            url: url.clone(),
            method: Method::GET,
          }
        })?;
      response.json().await.map_err(|source| {
        telemetry::record_error(&span, "invalid_response");
        error_type = Some("invalid_response");
        Error::ROSApiError {
          source: source.without_url(),
          path: path.to_owned(),
          method: Method::GET,
        }
      })
    }
    .instrument(span.clone())
    .await;
    telemetry::metrics::record_http_request(
      Method::GET.as_str(),
      host,
      port,
      template,
      status,
      error_type,
      started.elapsed(),
    );
    result
  }
}

impl RouterReader for ROSClient {
  /// Annotation syntax errors and duplicate interface names are returned as
  /// [`RouterReadError::Invalid`]; network, HTTP status, and JSON decoding
  /// errors are returned as [`RouterReadError::Read`].
  async fn annotations(&self) -> Result<Vec<Subdomain>, RouterReadError> {
    self
      .get_annotated_interface_mapping()
      .await
      .map(|mapping| mapping.into_values().flatten().collect())
      .map_err(|error| match error {
        Error::ParseError(_) | Error::DuplicateInterfaceNameDetectedError(_) => {
          RouterReadError::Invalid(error.to_string())
        }
        _ => RouterReadError::Read(error.to_string()),
      })
  }

  /// Reads interfaces, then IPv4 address rows, and builds an availability map.
  ///
  /// Missing or disabled interfaces, disabled or malformed IPv4 addresses, and
  /// multiple address rows on one interface are recorded as unavailable in the
  /// returned snapshot rather than failing the whole read. Multiple rows on one
  /// interface remain ambiguous even if one of them is disabled, so the client
  /// never guesses a winner. Address rows for unknown interfaces are ignored.
  /// Failure of either REST request (including duplicate interface names) fails
  /// the entire snapshot read.
  async fn addresses(&self) -> Result<RouterSnapshot, RouterReadError> {
    let interfaces = self
      .get_interfaces()
      .await
      .map_err(|error| RouterReadError::Read(error.to_string()))?;
    let addresses = self
      .get_addresses()
      .await
      .map_err(|error| RouterReadError::Read(error.to_string()))?;
    Ok(classify_addresses(&interfaces, &addresses))
  }
}

/// Indexes RouterOS interfaces by name, failing if two rows share a name.
fn index_interfaces(interfaces: Vec<ROSInterface>) -> Result<HashMap<String, ROSInterface>, Error> {
  let mut by_name = HashMap::with_capacity(interfaces.len());
  for interface in interfaces {
    if by_name.contains_key(interface.name()) {
      return Err(Error::DuplicateInterfaceNameDetectedError(
        interface.name().to_owned(),
      ));
    }
    by_name.insert(interface.name().to_owned(), interface);
  }
  Ok(by_name)
}

/// Classifies RouterOS address rows against known interfaces into a
/// per-interface availability snapshot.
///
/// Every known interface starts as unavailable (disabled or missing an IPv4
/// address) and moves to `snapshot.addresses` only when it is enabled and has
/// exactly one enabled row with a valid IPv4 address. Rows for unknown
/// interfaces are ignored, and multiple rows on one interface always mark it
/// unavailable even when one of the rows is disabled.
fn classify_addresses(
  interfaces: &HashMap<String, ROSInterface>,
  addresses: &[ROSIpAddress],
) -> RouterSnapshot {
  let mut snapshot = RouterSnapshot::default();
  // Seed every known interface with its default unavailability reason so
  // interfaces with no matching rows remain explicitly reported.
  for (name, interface) in interfaces {
    let reason = if interface.enabled() {
      format!("Interface {name} has no IPv4 address")
    } else {
      format!("Interface {name} is disabled")
    };
    snapshot.unavailable.insert(name.clone(), reason);
  }
  let mut counts: HashMap<&str, usize> = HashMap::new();
  for address in addresses {
    let name = address.interface();
    let Some(interface) = interfaces.get(name) else {
      continue;
    };
    let count = counts.entry(name).or_insert(0);
    *count += 1;
    if *count > 1 {
      snapshot.addresses.remove(name);
      snapshot.unavailable.insert(
        name.to_owned(),
        format!("Interface {name} has multiple IPv4 addresses; only one is supported"),
      );
    } else if !interface.enabled() {
      continue;
    } else if !address.enabled() {
      snapshot.unavailable.insert(
        name.to_owned(),
        format!("The IPv4 address on interface {name} is disabled"),
      );
    } else {
      match address.parse_ipv4() {
        Some(ip) => {
          snapshot.addresses.insert(name.to_owned(), ip.to_string());
          snapshot.unavailable.remove(name);
        }
        None => {
          snapshot.unavailable.insert(
            name.to_owned(),
            format!("Interface {name} has an invalid IPv4 address"),
          );
        }
      }
    }
  }
  snapshot
}

/// Apply a transport policy to a `reqwest` client builder.
///
/// HTTPS-only stays enforced (also on redirects) unless the policy is
/// [`TransportPolicy::Http`]. TLS uses [`TransportPolicy::rustls_config`], the one
/// configuration every connection shares, so the trusted roots never come from
/// the operating system. [`TransportPolicy::Http`] gets the built-in roots:
/// without a configuration, `reqwest` builds one from the operating system's
/// store and fails when `SSL_CERT_FILE` names an unreadable file. Kept private on
/// purpose: a public `reqwest` helper would tie the library's API to `reqwest`
/// versions; providers keep their own copy.
fn apply_transport(
  builder: reqwest::ClientBuilder,
  transport: &TransportPolicy,
) -> Result<reqwest::ClientBuilder, TransportError> {
  let builder = builder.https_only(!matches!(transport, TransportPolicy::Http));
  let tls = match transport.rustls_config()? {
    Some(tls) => tls,
    None => TransportPolicy::default()
      .rustls_config()?
      .expect("the default policy verifies TLS"),
  };
  Ok(builder.tls_backend_preconfigured(tls))
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::collections::BTreeMap;
  use std::io::{BufRead, BufReader, Write};
  use std::net::{SocketAddr, TcpListener, TcpStream};
  use std::sync::Arc;
  use std::sync::atomic::{AtomicBool, Ordering};
  use std::thread::{self, JoinHandle};

  /// Minimal loopback HTTP/1.1 server for testing [`ROSClient`] without extra
  /// dev-dependencies. Each connection closes after one response.
  struct StubRouterServer {
    addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
  }

  impl StubRouterServer {
    fn start(interfaces_body: impl Into<String>, addresses_body: impl Into<String>) -> Self {
      let listener = TcpListener::bind("127.0.0.1:0").unwrap();
      let addr = listener.local_addr().unwrap();
      let shutdown = Arc::new(AtomicBool::new(false));
      let stop = Arc::clone(&shutdown);
      let interfaces_body = interfaces_body.into();
      let addresses_body = addresses_body.into();

      let handle = thread::spawn(move || {
        for stream in listener.incoming() {
          if stop.load(Ordering::Acquire) {
            break;
          }
          let Ok(mut stream) = stream else {
            break;
          };
          let mut reader = BufReader::new(&mut stream);
          let mut request_line = String::new();
          if reader.read_line(&mut request_line).is_err() || request_line.is_empty() {
            continue;
          }
          // Drain request headers before writing the response so the client
          // does not observe an early TCP reset.
          let mut line = String::new();
          loop {
            line.clear();
            match reader.read_line(&mut line) {
              Ok(0) | Err(_) => break,
              Ok(_) if line == "\r\n" || line == "\n" => break,
              Ok(_) => {}
            }
          }
          let path = request_line.split_whitespace().nth(1).unwrap_or_default();
          let (status, body) = match path {
            ROS_API_INTERFACE_PATH => ("200 OK", interfaces_body.as_str()),
            ROS_API_ADDRESS_PATH => ("200 OK", addresses_body.as_str()),
            _ => ("404 Not Found", r#"{"error":"unexpected route"}"#),
          };
          let response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
          );
          let _ = stream.write_all(response.as_bytes());
          let _ = stream.flush();
        }
      });

      Self {
        addr,
        shutdown,
        handle: Some(handle),
      }
    }

    fn client(&self) -> ROSClient {
      let auth = ROSAuth::new(
        format!("http://{}", self.addr),
        "reader".into(),
        "test-only-password".into(),
      );
      ROSClient::new(auth, TransportPolicy::Http).unwrap()
    }
  }

  impl Drop for StubRouterServer {
    fn drop(&mut self) {
      self.shutdown.store(true, Ordering::Release);
      // Wake the blocking `accept()` call so the server thread exits cleanly.
      let _ = TcpStream::connect(self.addr);
      if let Some(handle) = self.handle.take() {
        let _ = handle.join();
      }
    }
  }

  #[test]
  fn constructor_rejects_endpoint_credentials_query_and_fragment_without_leaking_them() {
    for endpoint in [
      "https://admin:secret@192.168.88.1",
      "https://admin@192.168.88.1",
      "https://192.168.88.1?token=secret",
      "https://192.168.88.1#frag",
      "https://192.168.88.1#frag-secret",
    ] {
      let auth = ROSAuth::new(endpoint.into(), "reader".into(), "router-pass".into());
      let error = ROSClient::new(auth, TransportPolicy::default()).unwrap_err();
      assert!(matches!(error, Error::TransportConfig(_)), "{error}");
      let text = error.to_string();
      for sensitive in [
        "admin",
        "secret",
        "token",
        "frag-secret",
        "router-pass",
        "192.168.88.1",
      ] {
        assert!(
          !text.contains(sensitive),
          "ROSClient::new error for {endpoint} leaked {sensitive}: {text}"
        );
      }
    }
  }

  #[tokio::test]
  async fn empty_and_slash_only_addresses_only_affect_their_own_interface() {
    let server = StubRouterServer::start(
      r#"[
        {".id": "*1", "name": "wan", "disabled": "false"},
        {".id": "*2", "name": "disabled_if", "disabled": "true"},
        {".id": "*3", "name": "disabled_row_if", "disabled": "false"},
        {".id": "*4", "name": "empty_managed", "disabled": "false"},
        {".id": "*5", "name": "slash_managed", "disabled": "false"}
      ]"#,
      r#"[
        {".id": "*10", "interface": "wan", "address": "198.51.100.10/24", "disabled": "false"},
        {".id": "*11", "interface": "unrelated_empty", "address": "", "disabled": "false"},
        {".id": "*12", "interface": "unrelated_slash", "address": "/", "disabled": "false"},
        {".id": "*13", "interface": "disabled_if", "address": "", "disabled": "false"},
        {".id": "*14", "interface": "disabled_row_if", "address": "/", "disabled": "true"},
        {".id": "*15", "interface": "empty_managed", "address": "", "disabled": "false"},
        {".id": "*16", "interface": "slash_managed", "address": "/", "disabled": "false"}
      ]"#,
    );

    let snapshot = server.client().addresses().await.unwrap();
    assert_eq!(
      snapshot.addresses(),
      &BTreeMap::from([("wan".to_owned(), "198.51.100.10".to_owned())])
    );
    assert_eq!(
      snapshot.unavailable(),
      &BTreeMap::from([
        (
          "disabled_if".to_owned(),
          "Interface disabled_if is disabled".to_owned()
        ),
        (
          "disabled_row_if".to_owned(),
          "The IPv4 address on interface disabled_row_if is disabled".to_owned()
        ),
        (
          "empty_managed".to_owned(),
          "Interface empty_managed has an invalid IPv4 address".to_owned()
        ),
        (
          "slash_managed".to_owned(),
          "Interface slash_managed has an invalid IPv4 address".to_owned()
        ),
      ])
    );
  }

  #[tokio::test]
  async fn leading_slash_and_malformed_cidr_values_are_rejected_as_invalid() {
    let server = StubRouterServer::start(
      r#"[
        {".id": "*1", "name": "leading", "disabled": "false"},
        {".id": "*2", "name": "bad_prefix", "disabled": "false"},
        {".id": "*3", "name": "empty_prefix", "disabled": "false"},
        {".id": "*4", "name": "extra_slash", "disabled": "false"},
        {".id": "*5", "name": "bare_valid", "disabled": "false"}
      ]"#,
      r#"[
        {".id": "*10", "interface": "leading", "address": "/192.0.2.1", "disabled": "false"},
        {".id": "*11", "interface": "bad_prefix", "address": "192.0.2.1/33", "disabled": "false"},
        {".id": "*12", "interface": "empty_prefix", "address": "192.0.2.1/", "disabled": "false"},
        {".id": "*13", "interface": "extra_slash", "address": "192.0.2.1/24/8", "disabled": "false"},
        {".id": "*14", "interface": "bare_valid", "address": "203.0.113.7", "disabled": "false"}
      ]"#,
    );

    let snapshot = server.client().addresses().await.unwrap();
    assert_eq!(
      snapshot.addresses(),
      &BTreeMap::from([("bare_valid".to_owned(), "203.0.113.7".to_owned())])
    );
    for name in ["leading", "bad_prefix", "empty_prefix", "extra_slash"] {
      assert_eq!(
        snapshot.unavailable().get(name).map(String::as_str),
        Some(format!("Interface {name} has an invalid IPv4 address").as_str()),
        "expected invalid IPv4 reason for {name}"
      );
    }
  }

  #[tokio::test]
  async fn disabled_interfaces_and_missing_or_non_ipv4_rows_are_marked_unavailable() {
    let server = StubRouterServer::start(
      r#"[
        {".id": "*1", "name": "disabled_with_ip", "disabled": "true"},
        {".id": "*2", "name": "disabled_no_ip", "disabled": "true"},
        {".id": "*3", "name": "missing_rows", "disabled": "false"},
        {".id": "*4", "name": "ipv6_only", "disabled": "false"},
        {".id": "*5", "name": "disabled_addr", "disabled": "false"}
      ]"#,
      r#"[
        {".id": "*10", "interface": "disabled_with_ip", "address": "192.0.2.1/24", "disabled": "false"},
        {".id": "*11", "interface": "ipv6_only", "address": "2001:db8::1/64", "disabled": "false"},
        {".id": "*12", "interface": "disabled_addr", "address": "192.0.2.2/24", "disabled": "true"}
      ]"#,
    );

    let snapshot = server.client().addresses().await.unwrap();
    assert!(snapshot.addresses().is_empty());
    assert_eq!(
      snapshot.unavailable(),
      &BTreeMap::from([
        (
          "disabled_addr".to_owned(),
          "The IPv4 address on interface disabled_addr is disabled".to_owned()
        ),
        (
          "disabled_no_ip".to_owned(),
          "Interface disabled_no_ip is disabled".to_owned()
        ),
        (
          "disabled_with_ip".to_owned(),
          "Interface disabled_with_ip is disabled".to_owned()
        ),
        (
          "ipv6_only".to_owned(),
          "Interface ipv6_only has an invalid IPv4 address".to_owned()
        ),
        (
          "missing_rows".to_owned(),
          "Interface missing_rows has no IPv4 address".to_owned()
        ),
      ])
    );
  }

  #[tokio::test]
  async fn multiple_rows_on_one_interface_are_ambiguous_even_when_one_is_disabled() {
    let server = StubRouterServer::start(
      r#"[
        {".id": "*1", "name": "two_active", "disabled": "false"},
        {".id": "*2", "name": "active_then_disabled", "disabled": "false"},
        {".id": "*3", "name": "disabled_then_active", "disabled": "false"},
        {".id": "*4", "name": "healthy", "disabled": "false"}
      ]"#,
      r#"[
        {".id": "*10", "interface": "two_active", "address": "192.0.2.1/24", "disabled": "false"},
        {".id": "*11", "interface": "two_active", "address": "192.0.2.2/24", "disabled": "false"},
        {".id": "*12", "interface": "active_then_disabled", "address": "192.0.2.3/24", "disabled": "false"},
        {".id": "*13", "interface": "active_then_disabled", "address": "192.0.2.4/24", "disabled": "true"},
        {".id": "*14", "interface": "disabled_then_active", "address": "192.0.2.5/24", "disabled": "true"},
        {".id": "*15", "interface": "disabled_then_active", "address": "192.0.2.6/24", "disabled": "false"},
        {".id": "*16", "interface": "healthy", "address": "192.0.2.9/24", "disabled": "false"}
      ]"#,
    );

    let snapshot = server.client().addresses().await.unwrap();
    assert_eq!(
      snapshot.addresses(),
      &BTreeMap::from([("healthy".to_owned(), "192.0.2.9".to_owned())])
    );
    for name in ["two_active", "active_then_disabled", "disabled_then_active"] {
      assert_eq!(
        snapshot.unavailable().get(name).map(String::as_str),
        Some(
          format!("Interface {name} has multiple IPv4 addresses; only one is supported").as_str()
        ),
        "expected multi-address ambiguity for {name}"
      );
    }
  }

  #[tokio::test]
  async fn duplicate_interface_names_return_invalid_for_annotations_and_read_error_for_addresses() {
    let server = StubRouterServer::start(
      r#"[
        {".id": "*1", "name": "wan", "disabled": "false", "comment": "@ddns(a.example.com)"},
        {".id": "*2", "name": "wan", "disabled": "false", "comment": "@ddns(b.example.com)"}
      ]"#,
      "[]",
    );
    let client = server.client();

    match client.annotations().await {
      Err(RouterReadError::Invalid(message)) => {
        assert!(
          message.contains("Duplicate interface name detected: wan"),
          "{message}"
        );
      }
      other => panic!("expected RouterReadError::Invalid, got {other:?}"),
    }

    match client.addresses().await {
      Err(RouterReadError::Read(message)) => {
        assert!(
          message.contains("Duplicate interface name detected: wan"),
          "{message}"
        );
      }
      other => panic!("expected RouterReadError::Read, got {other:?}"),
    }
  }

  #[tokio::test]
  async fn malformed_json_returns_read_error() {
    let bad_interfaces = StubRouterServer::start("not-valid-json", "[]");
    let client = bad_interfaces.client();
    assert!(matches!(
      client.annotations().await,
      Err(RouterReadError::Read(_))
    ));
    assert!(matches!(
      client.addresses().await,
      Err(RouterReadError::Read(_))
    ));

    let bad_addresses = StubRouterServer::start(
      r#"[{".id": "*1", "name": "wan", "disabled": "false"}]"#,
      "not-valid-json",
    );
    assert!(matches!(
      bad_addresses.client().addresses().await,
      Err(RouterReadError::Read(_))
    ));
  }
}
