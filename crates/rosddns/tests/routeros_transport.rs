//! RouterOS transport policy over real TLS: certificate checks, private CAs,
//! explicit unverified HTTPS and HTTP, redirects, and recovery after TLS failures.

mod support;

use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use config::Config;
use rosddns_config::configuration;
use routeros_ddns::db::{Store, SurrealStore};
use routeros_ddns::ddns::{
  CycleOptions, DDNSController, RecordAction, RouterReadError, RouterReader,
};
use routeros_ddns::routeros::{Error, ROSAuth, ROSClient, TransportPolicy};
use serde_json::{Value, json};
use std::sync::Arc;
use support::{Certificate, Request, TestServer, asset_path};

#[tokio::test]
async fn default_client_rejects_untrusted_certificate_before_authentication() {
  let server = TestServer::https(Certificate::Valid, |_| (200, json!([])));
  let client = ROSClient::new(
    ROSAuth::new(server.base(), "reader".into(), "test-only-password".into()),
    TransportPolicy::default(),
  )
  .unwrap();

  assert!(client.get_addresses().await.is_err());
  assert!(server.requests().is_empty());
}

/// A failed request names its cause, not only reqwest's "error sending request",
/// and never the password.
#[tokio::test]
async fn a_failed_request_names_its_cause_without_the_password() {
  let server = TestServer::https(Certificate::SelfSigned, |_| (200, json!([])));
  let client = ROSClient::new(
    ROSAuth::new(server.base(), "reader".into(), "test-only-password".into()),
    TransportPolicy::default(),
  )
  .unwrap();
  let text = client.get_addresses().await.unwrap_err().to_string();
  assert!(text.contains("error sending request"), "{text}");
  assert!(text.contains("certificate"), "{text}");
  assert!(!text.contains("test-only-password"), "{text}");
}

fn auth(server: &TestServer) -> ROSAuth {
  ROSAuth::new(server.base(), "reader".into(), "test-only-password".into())
}

fn trusted_transport() -> TransportPolicy {
  TransportPolicy::Verified {
    ca_cert: Some(asset_path("ca.pem")),
    root_bundle: None,
  }
}

fn router_reply(request: Request) -> (u16, Value) {
  match request.path.as_str() {
    "/rest/interface" => (
      200,
      json!([{
        ".id": "*1", "name": "wan", "disabled": "false",
        "comment": "@ddns(home.example.com)"
      }]),
    ),
    "/rest/ip/address" => (
      200,
      json!([{
        ".id": "*2", "interface": "wan", "disabled": "false",
        "address": "198.51.100.10/24"
      }]),
    ),
    _ => (404, json!({"error": "unexpected route"})),
  }
}

/// The root bundle (`SSL_CERT_FILE`) replaces the built-in roots, and a CA file
/// still adds to it. The fixture certificate is signed by `ca.pem`.
#[tokio::test]
async fn a_root_bundle_replaces_the_built_in_roots_and_a_ca_file_adds_to_it() {
  let server = TestServer::https(Certificate::Valid, router_reply);
  let policy = |ca: Option<&str>, bundle: &str| TransportPolicy::Verified {
    ca_cert: ca.map(asset_path),
    root_bundle: Some(asset_path(bundle)),
  };
  for (transport, trusted) in [
    // The bundle holds the signing CA: trusted without any CA file.
    (policy(None, "ca.pem"), true),
    // The bundle holds another CA only: nothing else is trusted, not even the
    // built-in roots or the operating system's.
    (policy(None, "unrelated-ca.pem"), false),
    // A CA file adds to the bundle.
    (policy(Some("ca.pem"), "unrelated-ca.pem"), true),
  ] {
    let client = ROSClient::new(auth(&server), transport.clone()).unwrap();
    assert_eq!(
      client.get_addresses().await.is_ok(),
      trusted,
      "{transport:?}"
    );
  }

  for (bundle, expected) in [
    (
      "does-not-exist.pem",
      "unable to read the root certificate bundle",
    ),
    (
      "generate.sh",
      "the root certificate bundle must contain PEM certificates",
    ),
  ] {
    let Err(error) = ROSClient::new(auth(&server), policy(None, bundle)) else {
      panic!("an unusable root bundle {bundle} was accepted");
    };
    let error = error.to_string();
    assert!(error.contains(expected), "{error}");
  }
}

#[tokio::test]
async fn explicitly_trusted_ca_allows_matching_dns_and_ip_names() {
  let server = TestServer::https(Certificate::Valid, router_reply);
  for endpoint in [
    server.base(),
    format!("https://localhost:{}", server.address().port()),
  ] {
    let client = ROSClient::new(
      ROSAuth::new(endpoint, "reader".into(), "test-only-password".into()),
      trusted_transport(),
    )
    .unwrap();
    let addresses = client.get_addresses().await.unwrap();
    assert_eq!(addresses.len(), 1);
    assert_eq!(addresses[0].address(), "198.51.100.10");
    assert_eq!(addresses[0].interface(), "wan");
  }
  let requests = server.requests();
  assert_eq!(requests.len(), 2);
  for request in requests {
    assert_eq!(request.method, "GET");
    assert_eq!(request.path, "/rest/ip/address");
    assert_eq!(
      request.authorization.as_deref(),
      Some("Basic cmVhZGVyOnRlc3Qtb25seS1wYXNzd29yZA==")
    );
  }
}

#[tokio::test]
async fn unrelated_ca_expiry_hostname_and_self_signed_fail_before_http_authentication() {
  for (certificate, transport) in [
    (
      Certificate::Valid,
      TransportPolicy::Verified {
        ca_cert: Some(asset_path("unrelated-ca.pem")),
        root_bundle: None,
      },
    ),
    (Certificate::Expired, trusted_transport()),
    (Certificate::HostnameMismatch, trusted_transport()),
    (Certificate::SelfSigned, TransportPolicy::default()),
  ] {
    let server = TestServer::https(certificate, router_reply);
    let client = ROSClient::new(auth(&server), transport).unwrap();
    assert!(matches!(
      client.annotations().await,
      Err(RouterReadError::Read(_))
    ));
    assert!(
      server.requests().is_empty(),
      "invalid TLS must not expose credentials"
    );
  }
}

#[tokio::test]
async fn explicit_unverified_mode_allows_invalid_certificates_without_changing_to_http() {
  for certificate in [
    Certificate::SelfSigned,
    Certificate::Expired,
    Certificate::HostnameMismatch,
  ] {
    let server = TestServer::https(certificate, router_reply);
    let client = ROSClient::new(auth(&server), TransportPolicy::Unverified).unwrap();
    let addresses = client.get_addresses().await.unwrap();
    assert_eq!(addresses[0].address(), "198.51.100.10");
    assert_eq!(server.requests()[0].path, "/rest/ip/address");
  }
}

#[tokio::test]
async fn http_requires_explicit_permission_even_for_direct_library_callers() {
  let server = TestServer::http(router_reply);
  for transport in [
    TransportPolicy::default(),
    trusted_transport(),
    TransportPolicy::Unverified,
  ] {
    assert!(matches!(
      ROSClient::new(auth(&server), transport),
      Err(Error::TransportConfig(_))
    ));
  }
  assert!(server.requests().is_empty());
  let client = ROSClient::new(auth(&server), TransportPolicy::Http).unwrap();
  assert_eq!(
    client.get_addresses().await.unwrap()[0].address(),
    "198.51.100.10"
  );
  assert_eq!(server.requests().len(), 1);
}

#[test]
fn ca_loading_errors_are_fatal_before_any_request() {
  let server = TestServer::https(Certificate::Valid, router_reply);
  for name in ["does-not-exist.pem", "generate.sh", "localhost-key.pem"] {
    let transport = TransportPolicy::Verified {
      ca_cert: Some(asset_path(name)),
      root_bundle: None,
    };
    assert!(matches!(
      ROSClient::new(auth(&server), transport),
      Err(Error::TransportConfig(_))
    ));
  }
  assert!(server.requests().is_empty());
}

#[tokio::test]
async fn https_redirects_never_send_credentials_to_plain_http() {
  let destination = TestServer::http(router_reply);
  let target = format!("{}/rest/ip/address", destination.base());
  let origin = TestServer::https_response(Certificate::Valid, move |_| {
    (StatusCode::FOUND, [(header::LOCATION, target.clone())]).into_response()
  });
  for transport in [trusted_transport(), TransportPolicy::Unverified] {
    let client = ROSClient::new(auth(&origin), transport).unwrap();
    assert!(client.get_addresses().await.is_err());
    assert!(destination.requests().is_empty());
  }
  assert_eq!(origin.requests().len(), 2);
}

/// Redirected status and JSON-decoding errors strip reqwest's internal URL so
/// query tokens from a redirect target cannot leak into error messages.
#[tokio::test]
async fn redirected_status_and_decode_errors_strip_redirect_url_secrets() {
  for (path, status, body) in [
    ("/status-fail", StatusCode::INTERNAL_SERVER_ERROR, "error"),
    ("/decode-fail", StatusCode::OK, "not-valid-json"),
  ] {
    let server = TestServer::https_response(Certificate::Valid, move |request| {
      if request.path == "/rest/ip/address" {
        (
          StatusCode::FOUND,
          [(header::LOCATION, format!("{path}?token=redirect-secret"))],
        )
          .into_response()
      } else {
        (status, body).into_response()
      }
    });
    let client = ROSClient::new(auth(&server), trusted_transport()).unwrap();
    let error = client.get_addresses().await.unwrap_err().to_string();
    assert!(
      !error.contains("redirect-secret"),
      "RouterOS error for {path} leaked redirect query secret: {error}"
    );
  }
}

#[tokio::test]
async fn tls_failure_keeps_last_observation_stale_then_recovers() {
  let router_server = TestServer::https(Certificate::Valid, router_reply);
  let provider_server = TestServer::http(|request| {
    let result = if request.path == "/zones" {
      json!([{"id": "zone-example", "name": "example.com"}])
    } else {
      assert_eq!(request.path, "/zones/zone-example/dns_records");
      json!([])
    };
    (
      200,
      json!({"success": true, "errors": [], "messages": [], "result": result,
      "result_info": {"page": 1, "total_pages": 1}}),
    )
  });
  let provider_config = Config::builder()
    .set_override("dns.provider", "cloudflare")
    .unwrap()
    .set_override("dns.endpoint", provider_server.base())
    .unwrap()
    .set_override("provider_transport.allow_http", true)
    .unwrap()
    .set_override("dns.credentials", "global:reader@example.com:test-only-key")
    .unwrap()
    .build()
    .unwrap();
  let store = Arc::new(SurrealStore::memory().await.unwrap());
  let mut controller = DDNSController::new(
    store.clone(),
    Arc::new(ROSClient::new(auth(&router_server), trusted_transport()).unwrap()),
    Arc::new(
      configuration::provider_from_config(&provider_config)
        .await
        .unwrap(),
    ),
    CycleOptions::default(),
    Vec::new(),
  )
  .await
  .unwrap();

  let initial = controller.poll(true).await.unwrap();
  assert_eq!(initial.records()[0].action(), RecordAction::Create);
  let accepted = store.load().await.unwrap();
  let observation = accepted.router().value().unwrap().clone();
  let request_count = router_server.requests().len();

  router_server
    .reload_certificate(Certificate::HostnameMismatch)
    .await;
  let failed = controller.poll(true).await.unwrap();
  assert_eq!(failed.records()[0].action(), RecordAction::Blocked);
  let state = store.load().await.unwrap();
  assert_eq!(state.router().value(), Some(&observation));
  assert!(state.router().error().is_some());
  assert_eq!(state.declarations(), accepted.declarations());
  assert_eq!(state.desired()[0].address(), None);
  assert_eq!(router_server.requests().len(), request_count);

  router_server.reload_certificate(Certificate::Valid).await;
  let recovered = controller.poll(true).await.unwrap();
  assert_eq!(recovered.records()[0].action(), RecordAction::Create);
  let state = store.load().await.unwrap();
  assert!(state.router().error().is_none());
  assert_eq!(state.router().value(), Some(&observation));
}
