//! Database transport policy over real TLS: the external SurrealDB connection
//! trusts the built-in roots plus an extra CA, refuses a wrong hostname even
//! with that CA, skips verification only when asked, and keeps `ws://` and
//! `wss://` to their policies.
//!
//! The fixture is an HTTPS server, not SurrealDB. A connection that passes
//! certificate verification reaches it as a WebSocket upgrade request and then
//! fails at the WebSocket step; a refused certificate never reaches it.

mod support;

use routeros_ddns::db::{
  self, AuthScope, DatabaseOptions, Error, ExternalDatabase, MigrationPolicy,
};
use routeros_ddns::transport::{TransportError, TransportPolicy};
use secrecy::SecretString;
use serde_json::json;
use std::time::Duration;
use support::{Certificate, TestServer, asset_path};

const PASSWORD: &str = "db-transport-test-password";

fn options(endpoint: String, transport: TransportPolicy) -> DatabaseOptions {
  DatabaseOptions::External(ExternalDatabase {
    endpoint,
    transport,
    scope: AuthScope::Root,
    username: "root".into(),
    password: SecretString::from(PASSWORD),
    namespace: "ddns".into(),
    database: "ddns".into(),
  })
}

fn trusted_ca() -> TransportPolicy {
  TransportPolicy::Verified {
    ca_cert: Some(asset_path("ca.pem")),
    root_bundle: None,
  }
}

/// Open the database and report whether the connection reached the fixture,
/// that is, whether TLS verification accepted the server.
async fn reaches(server: &TestServer, endpoint: String, transport: TransportPolicy) -> bool {
  let before = server.requests().len();
  // A failure deadline: the fixture answers at once, so this never waits.
  let result = tokio::time::timeout(
    Duration::from_secs(20),
    db::open(&options(endpoint, transport), MigrationPolicy::Refuse),
  )
  .await
  .expect("the connection attempt did not finish");
  assert!(result.is_err(), "the fixture is not a SurrealDB server");
  let requests = server.requests();
  for request in &requests {
    assert!(!format!("{request:?}").contains(PASSWORD));
  }
  requests.len() > before
}

fn server(certificate: Certificate) -> TestServer {
  TestServer::https(certificate, |_| (404, json!({"error": "not SurrealDB"})))
}

#[tokio::test]
async fn built_in_roots_alone_refuse_a_private_ca() {
  let server = server(Certificate::Valid);
  let endpoint = format!("wss://{}", server.address());
  assert!(!reaches(&server, endpoint, TransportPolicy::default()).await);
}

/// The database connection follows the same root rule as the HTTP clients.
#[tokio::test]
async fn a_root_bundle_replaces_the_built_in_roots() {
  let server = server(Certificate::Valid);
  let endpoint = format!("wss://{}", server.address());
  let bundle = |file: &str| TransportPolicy::Verified {
    ca_cert: None,
    root_bundle: Some(asset_path(file)),
  };
  assert!(reaches(&server, endpoint.clone(), bundle("ca.pem")).await);
  assert!(!reaches(&server, endpoint, bundle("unrelated-ca.pem")).await);
}

#[tokio::test]
async fn an_extra_ca_is_trusted_for_matching_dns_and_ip_names() {
  let server = server(Certificate::Valid);
  for endpoint in [
    format!("wss://{}", server.address()),
    format!("wss://localhost:{}", server.address().port()),
  ] {
    assert!(reaches(&server, endpoint, trusted_ca()).await);
  }
}

#[tokio::test]
async fn a_hostname_mismatch_is_refused_even_with_the_ca() {
  let server = server(Certificate::HostnameMismatch);
  let endpoint = format!("wss://{}", server.address());
  assert!(!reaches(&server, endpoint, trusted_ca()).await);
}

#[tokio::test]
async fn skipping_verification_accepts_a_self_signed_certificate_only_when_asked() {
  let server = server(Certificate::SelfSigned);
  let endpoint = format!("wss://{}", server.address());
  assert!(!reaches(&server, endpoint.clone(), TransportPolicy::default()).await);
  assert!(reaches(&server, endpoint, TransportPolicy::Unverified).await);
}

#[tokio::test]
async fn plain_ws_connects_without_tls_with_the_plain_policy() {
  let server = TestServer::http(|_| (404, json!({"error": "not SurrealDB"})));
  let endpoint = format!("ws://{}", server.address());
  assert!(reaches(&server, endpoint, TransportPolicy::Http).await);
}

#[tokio::test]
async fn mismatched_schemes_and_unreadable_cas_fail_before_connecting() {
  let cases = [
    (
      "ws://127.0.0.1:1",
      TransportPolicy::default(),
      TransportError::HttpNotPermitted,
    ),
    (
      "wss://127.0.0.1:1",
      TransportPolicy::Http,
      TransportError::HttpPermissionWithHttps,
    ),
    (
      "https://127.0.0.1:1",
      TransportPolicy::default(),
      TransportError::InvalidWebSocketEndpoint,
    ),
  ];
  for (endpoint, transport, expected) in cases {
    match db::open(
      &options(endpoint.into(), transport),
      MigrationPolicy::Refuse,
    )
    .await
    {
      Err(Error::Transport(error)) => assert_eq!(error, expected, "{endpoint}"),
      Err(other) => panic!("{endpoint}: expected a transport error, got {other}"),
      Ok(_) => panic!("{endpoint}: the mismatched transport was accepted"),
    }
  }
  let unreadable = TransportPolicy::Verified {
    ca_cert: Some(asset_path("does-not-exist.pem")),
    root_bundle: None,
  };
  assert!(matches!(
    db::open_preview(&options("wss://127.0.0.1:1".into(), unreadable)).await,
    Err(Error::Transport(TransportError::CaUnreadable(_)))
  ));
  let not_a_certificate = TransportPolicy::Verified {
    ca_cert: Some(asset_path("generate.sh")),
    root_bundle: None,
  };
  assert!(matches!(
    db::open(
      &options("wss://127.0.0.1:1".into(), not_a_certificate),
      MigrationPolicy::Refuse
    )
    .await,
    Err(Error::Transport(TransportError::CaInvalid))
  ));
}
