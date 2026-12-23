//! Cloudflare reads through the provider contract, against a local fixture.
//!
//! These tests call `Provider::read` directly, so they check what the Cloudflare
//! provider itself requests and how it scopes failures, without a controller.

mod support;

use config::Config;
use rosddns_config::configuration;
use routeros_ddns::ddns::state::RecordKey;
use routeros_ddns::provider::{Provider, ProviderError};
use routeros_ddns::transport::TransportPolicy;
use routeros_ddns_providers::cloudflare::CloudFlareClient;
use serde_json::{Value, json};
use support::{Certificate, Request, TestServer, asset_path};

const GLOBAL_KEY: &str = "global-secret-never-log";
const GOOD_TOKEN: &str = "good-zone-token-never-log";
const REVOKED_TOKEN: &str = "revoked-zone-token-never-log";

fn cloudflare(result: Value) -> Value {
  let count = result.as_array().map_or(0, Vec::len);
  json!({
    "success": true,
    "errors": [],
    "result": result,
    "result_info": {"page": 1, "total_pages": u32::from(count > 0)},
  })
}

/// Two zones, `one.example` and `two.example`, each with one A record for `home`.
/// The fixture honours the `name` filter on `/zones`, like Cloudflare, and answers
/// 401 to the revoked token.
fn fixture(request: Request) -> (u16, Value) {
  if request.authorization.as_deref() == Some(&format!("Bearer {REVOKED_TOKEN}")) {
    return (401, json!({"success": false, "errors": [{"code": 10000}]}));
  }
  let url = request.url();
  let query = |key: &str| {
    url
      .query_pairs()
      .find(|(name, _)| name == key)
      .map(|(_, value)| value.into_owned())
  };
  let zones = [("zone-one", "one.example"), ("zone-two", "two.example")];
  match url.path() {
    "/client/v4/zones" => {
      let selected: Vec<Value> = zones
        .iter()
        .filter(|(_, name)| query("name").is_none_or(|filter| filter == *name))
        .map(|(id, name)| json!({"id": id, "name": name}))
        .collect();
      (200, cloudflare(json!(selected)))
    }
    path => {
      let Some((id, zone)) = zones
        .iter()
        .find(|(id, _)| path == format!("/client/v4/zones/{id}/dns_records"))
      else {
        return (404, json!({"error": "unexpected fixture path"}));
      };
      let name = format!("home.{zone}");
      let records = if query("name.exact").as_deref() == Some(name.as_str()) {
        json!([{
          "id": format!("record-{id}"),
          "name": name,
          "type": "A",
          "content": "192.0.2.10",
          "ttl": 1,
          "proxied": false,
        }])
      } else {
        json!([])
      };
      (200, cloudflare(records))
    }
  }
}

async fn provider(server: &TestServer, method: &str, zones: Value) -> CloudFlareClient {
  let config = Config::builder()
    .add_source(config::File::from_str(
      &json!({
        "dns": {
          "provider": "cloudflare",
          "endpoint": format!("{}/client/v4", server.base()),
          "credentials": support::cloudflare_credentials(method, &zones)
        },
        "provider_transport": {"allow_http": true}
      })
      .to_string(),
      config::FileFormat::Json,
    ))
    .build()
    .unwrap();
  configuration::provider_from_config(&config).await.unwrap()
}

/// Privacy rule: a global API key finds zones by name and never lists the account.
#[tokio::test]
async fn global_key_looks_zones_up_by_name_and_never_lists_them() {
  let server = TestServer::http(fixture);
  let provider = provider(
    &server,
    "global_api_key",
    json!({"global": format!("operator@example.com:{GLOBAL_KEY}")}),
  )
  .await;
  let names = [
    RecordKey::new("home.one.example", 4),
    RecordKey::new("other.one.example", 4),
  ];
  let result = provider.read(&names).await.unwrap();
  assert!(result.failures.is_empty(), "{:?}", result.failures);
  assert_eq!(result.records.len(), 1);
  assert_eq!(result.records[0].key, names[0]);
  assert_eq!(result.records[0].id.as_str(), "zone-one/record-zone-one");

  let zone_requests: Vec<Request> = server
    .requests()
    .into_iter()
    .filter(|request| request.path == "/client/v4/zones")
    .collect();
  assert!(!zone_requests.is_empty());
  for request in &zone_requests {
    assert!(
      request.url().query_pairs().any(|(key, _)| key == "name"),
      "unfiltered zone listing: {:?}",
      request.query
    );
  }
  // Both names are in one zone, so its lookup is not repeated within one read.
  assert_eq!(
    zone_requests
      .iter()
      .filter(|request| request
        .query
        .as_deref()
        .unwrap_or_default()
        .contains("name=one.example"))
      .count(),
    1
  );
}

/// A rejected token fails only the names in its zone; the other zone is still read.
#[tokio::test]
async fn a_rejected_token_fails_only_the_names_of_its_zone() {
  let server = TestServer::http(fixture);
  let provider = provider(
    &server,
    "api_token",
    json!({"one.example": REVOKED_TOKEN, "two.example": GOOD_TOKEN}),
  )
  .await;
  let one = RecordKey::new("home.one.example", 4);
  let two = RecordKey::new("home.two.example", 4);
  let uncovered = RecordKey::new("home.three.example", 4);
  let result = provider
    .read(&[one.clone(), two.clone(), uncovered.clone()])
    .await
    .unwrap();

  assert!(matches!(
    result.failures.get(&one),
    Some(ProviderError::CredentialsRejected { .. })
  ));
  assert!(matches!(
    result.failures.get(&uncovered),
    Some(ProviderError::AccessDenied { .. })
  ));
  assert!(!result.failures.contains_key(&two));
  assert_eq!(result.records.len(), 1);
  assert_eq!(result.records[0].key, two);

  for error in result.failures.values() {
    let text = error.to_string();
    for secret in [REVOKED_TOKEN, GOOD_TOKEN] {
      assert!(!text.contains(secret), "error exposed a token: {text}");
    }
  }
}

/// Cloudflare accepts TTL 1 (automatic) or 60 to 86400 seconds; 30 to 59 are
/// Enterprise-only and refused on every account.
#[tokio::test]
async fn cloudflare_ttl_rules_are_checked_by_the_provider() {
  let server = TestServer::http(fixture);
  let provider = provider(&server, "api_token", json!({"one.example": GOOD_TOKEN})).await;
  for ttl in [1, 60, 300, 86400] {
    assert!(provider.validate_ttl(ttl).is_ok(), "refused {ttl}");
  }
  for ttl in [0, 2, 30, 59, 86401] {
    let error = provider.validate_ttl(ttl).unwrap_err();
    assert!(
      matches!(&error, ProviderError::InvalidSetting { key, .. } if key == "ttl"),
      "{ttl}: {error:?}"
    );
    assert!(error.to_string().contains("60 to 86400"), "{error}");
  }
  assert_eq!(provider.default_ttl(), Some(1));
  assert!(server.requests().is_empty());
}

/// The parsed credentials never show their secrets, and parse errors never repeat them.
#[test]
fn parsed_credentials_hide_secrets_in_debug_and_errors() {
  use routeros_ddns_providers::cloudflare::CloudflareAuth;

  let global: CloudflareAuth = format!("global:operator@example.com:{GLOBAL_KEY}")
    .parse()
    .unwrap();
  assert_eq!(global.method(), "global_api_key");
  let tokens: CloudflareAuth =
    format!("token:one.example:{GOOD_TOKEN},token:TWO.example.:{REVOKED_TOKEN}")
      .parse()
      .unwrap();
  assert_eq!(tokens.method(), "api_token");
  for text in [format!("{global:?}"), format!("{tokens:?}")] {
    for secret in [
      GLOBAL_KEY,
      GOOD_TOKEN,
      REVOKED_TOKEN,
      "operator@example.com",
    ] {
      assert!(!text.contains(secret), "Debug exposed {secret}: {text}");
    }
  }
  assert!(format!("{tokens:?}").contains("two.example"));
  let error = format!("token:bad zone:{GOOD_TOKEN}")
    .parse::<CloudflareAuth>()
    .unwrap_err()
    .to_string();
  assert!(
    !error.contains(GOOD_TOKEN),
    "error exposed the token: {error}"
  );
}

fn provider_with(
  server: &TestServer,
  transport: TransportPolicy,
) -> Result<CloudFlareClient, String> {
  let auth = format!("token:one.example:{GOOD_TOKEN}").parse().unwrap();
  CloudFlareClient::new(
    auth,
    Some(&format!("{}/client/v4", server.base())),
    transport,
  )
  .map_err(|error| error.to_string())
}

/// A failed request names its cause, not only reqwest's "error sending request",
/// and never the token.
#[tokio::test]
async fn a_failed_request_names_its_cause_without_the_token() {
  let server = TestServer::https(Certificate::SelfSigned, fixture);
  let name = RecordKey::new("home.one.example", 4);
  let result = provider_with(&server, TransportPolicy::default())
    .unwrap()
    .read(std::slice::from_ref(&name))
    .await
    .unwrap();
  let text = result.failures[&name].to_string();
  assert!(text.contains("error sending request"), "{text}");
  assert!(text.contains("certificate"), "{text}");
  assert!(!text.contains(GOOD_TOKEN), "{text}");
}

/// The provider follows the same transport matrix as RouterOS.
#[tokio::test]
async fn provider_tls_uses_the_transport_policy() {
  let name = [RecordKey::new("home.one.example", 4)];
  let trusted = || TransportPolicy::Verified {
    ca_cert: Some(asset_path("ca.pem")),
    root_bundle: None,
  };

  // A private CA added with --provider-ca-cert is trusted, hostname checks included.
  let server = TestServer::https(Certificate::Valid, fixture);
  let result = provider_with(&server, trusted())
    .unwrap()
    .read(&name)
    .await
    .unwrap();
  assert!(result.failures.is_empty(), "{:?}", result.failures);
  assert_eq!(result.records.len(), 1);

  // Hostname mismatch, unrelated CA and default roots fail before any request.
  for (certificate, transport) in [
    (Certificate::HostnameMismatch, trusted()),
    (
      Certificate::Valid,
      TransportPolicy::Verified {
        ca_cert: Some(asset_path("unrelated-ca.pem")),
        root_bundle: None,
      },
    ),
    (Certificate::SelfSigned, TransportPolicy::default()),
  ] {
    let server = TestServer::https(certificate, fixture);
    let result = provider_with(&server, transport)
      .unwrap()
      .read(&name)
      .await
      .unwrap();
    assert!(matches!(
      result.failures.get(&name[0]),
      Some(ProviderError::Temporary { .. })
    ));
    assert!(
      server.requests().is_empty(),
      "invalid TLS must not send the token"
    );
  }

  // Skipped verification accepts an invalid certificate and stays on HTTPS.
  let server = TestServer::https(Certificate::SelfSigned, fixture);
  let result = provider_with(&server, TransportPolicy::Unverified)
    .unwrap()
    .read(&name)
    .await
    .unwrap();
  assert_eq!(result.records.len(), 1);

  // Plain HTTP needs the explicit policy, and that policy refuses HTTPS.
  let http = TestServer::http(fixture);
  for transport in [
    TransportPolicy::default(),
    trusted(),
    TransportPolicy::Unverified,
  ] {
    assert!(provider_with(&http, transport).is_err());
  }
  assert!(provider_with(&server, TransportPolicy::Http).is_err());
  assert!(http.requests().is_empty());

  // An unreadable or invalid CA file is a construction error.
  for file in ["does-not-exist.pem", "generate.sh"] {
    let transport = TransportPolicy::Verified {
      ca_cert: Some(asset_path(file)),
      root_bundle: None,
    };
    assert!(provider_with(&server, transport).is_err());
  }
}

/// Multi-page record reads follow pagination until `page == total_pages` and
/// reject inconsistent pagination metadata.
#[tokio::test]
async fn paginate_reads_all_pages_and_rejects_inconsistent_metadata() {
  let server = TestServer::http(|request| {
    let url = request.url();
    let query = |key: &str| {
      url
        .query_pairs()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.into_owned())
    };
    match url.path() {
      "/client/v4/zones" => (
        200,
        cloudflare(json!([{"id": "zone-one", "name": "one.example"}])),
      ),
      "/client/v4/zones/zone-one/dns_records" => match query("page").as_deref() {
        Some("1") => (
          200,
          json!({
            "success": true,
            "errors": [],
            "result": [{
              "id": "rec-page-1",
              "name": "home.one.example",
              "type": "A",
              "content": "192.0.2.10",
              "ttl": 1,
              "proxied": false,
            }],
            "result_info": {"page": 1, "total_pages": 2},
          }),
        ),
        Some("2") => (
          200,
          json!({
            "success": true,
            "errors": [],
            "result": [{
              "id": "rec-page-2",
              "name": "home.one.example",
              "type": "A",
              "content": "192.0.2.11",
              "ttl": 1,
              "proxied": false,
            }],
            "result_info": {"page": 2, "total_pages": 2},
          }),
        ),
        _ => (404, json!({"success": false, "errors": [{"code": 7003}]})),
      },
      _ => (404, json!({"success": false, "errors": [{"code": 7003}]})),
    }
  });
  let name = RecordKey::new("home.one.example", 4);
  let result = provider_with(&server, TransportPolicy::Http)
    .unwrap()
    .read(std::slice::from_ref(&name))
    .await
    .unwrap();
  assert!(result.failures.is_empty(), "{:?}", result.failures);
  let ids: Vec<&str> = result
    .records
    .iter()
    .map(|record| record.id.as_str())
    .collect();
  assert_eq!(ids, ["zone-one/rec-page-1", "zone-one/rec-page-2"]);

  let pages: Vec<String> = server
    .requests()
    .into_iter()
    .filter(|request| request.path == "/client/v4/zones/zone-one/dns_records")
    .filter_map(|request| {
      request
        .url()
        .query_pairs()
        .find(|(key, _)| key == "page")
        .map(|(_, value)| value.into_owned())
    })
    .collect();
  assert_eq!(pages, ["1", "2"]);

  // Changing `total_pages` mid-read fails the read instead of returning partial results.
  let inconsistent = TestServer::http(|request| {
    let url = request.url();
    let page = url
      .query_pairs()
      .find(|(name, _)| name == "page")
      .map(|(_, value)| value.into_owned());
    match url.path() {
      "/client/v4/zones" => (
        200,
        cloudflare(json!([{"id": "zone-one", "name": "one.example"}])),
      ),
      "/client/v4/zones/zone-one/dns_records" => match page.as_deref() {
        Some("1") => (
          200,
          json!({
            "success": true,
            "errors": [],
            "result": [{
              "id": "rec-page-1",
              "name": "home.one.example",
              "type": "A",
              "content": "192.0.2.10",
              "ttl": 1,
              "proxied": false,
            }],
            "result_info": {"page": 1, "total_pages": 2},
          }),
        ),
        _ => (
          200,
          json!({
            "success": true,
            "errors": [],
            "result": [],
            "result_info": {"page": 2, "total_pages": 3},
          }),
        ),
      },
      _ => (404, json!({"success": false, "errors": [{"code": 7003}]})),
    }
  });
  let result = provider_with(&inconsistent, TransportPolicy::Http)
    .unwrap()
    .read(std::slice::from_ref(&name))
    .await
    .unwrap();
  assert!(result.records.is_empty());
  assert!(
    matches!(result.failures.get(&name), Some(ProviderError::Other(_))),
    "{:?}",
    result.failures
  );
}

/// HTTP 200 responses with `success: false` fail with numeric API codes only and
/// never leak echoed response messages or tokens.
#[tokio::test]
async fn http_200_with_success_false_fails_with_safe_diagnostics() {
  let name = RecordKey::new("home.one.example", 4);
  let cases = [
    (
      json!({
        "success": false,
        "errors": [{"code": 10000, "message": "echoed-secret-detail"}],
        "result": null,
      }),
      "Cloudflare API error 10000",
    ),
    (
      json!({
        "success": false,
        "errors": [],
        "result": null,
      }),
      "success=false",
    ),
  ];

  for (error_body, expected_fragment) in cases {
    let server = TestServer::http(move |request| match request.path.as_str() {
      "/client/v4/zones" => (
        200,
        cloudflare(json!([{"id": "zone-one", "name": "one.example"}])),
      ),
      "/client/v4/zones/zone-one/dns_records" => (200, error_body.clone()),
      _ => (404, json!({"success": false, "errors": [{"code": 7003}]})),
    });
    let result = provider_with(&server, TransportPolicy::Http)
      .unwrap()
      .read(std::slice::from_ref(&name))
      .await
      .unwrap();
    assert!(result.records.is_empty());
    let error = result
      .failures
      .get(&name)
      .expect("expected failure for success=false");
    assert!(matches!(error, ProviderError::Other(_)), "{error:?}");
    let text = error.to_string();
    assert!(text.contains(expected_fragment), "{text}");
    assert!(!text.contains("echoed-secret-detail"), "{text}");
    assert!(!text.contains(GOOD_TOKEN), "{text}");
  }
}

/// Truncated or malformed JSON on a 200 response fails cleanly as an unexpected
/// response rather than returning empty records or panicking.
#[tokio::test]
async fn truncated_or_malformed_json_fails_the_read() {
  use axum::http::StatusCode;
  use axum::response::IntoResponse;

  let name = RecordKey::new("home.one.example", 4);
  for raw_body in [
    "{\"success\": true, \"result\": [{\"id\": \"rec-1\"",
    "not json at all",
  ] {
    let server = TestServer::http_response(move |request| match request.path.as_str() {
      "/client/v4/zones" => axum::Json(cloudflare(
        json!([{"id": "zone-one", "name": "one.example"}]),
      ))
      .into_response(),
      "/client/v4/zones/zone-one/dns_records" => (StatusCode::OK, raw_body).into_response(),
      _ => (StatusCode::NOT_FOUND, "not found").into_response(),
    });
    let result = provider_with(&server, TransportPolicy::Http)
      .unwrap()
      .read(std::slice::from_ref(&name))
      .await
      .unwrap();
    assert!(result.records.is_empty());
    let error = result
      .failures
      .get(&name)
      .expect("expected failure for invalid JSON");
    assert!(matches!(error, ProviderError::Other(_)), "{error:?}");
    let text = error.to_string();
    assert!(text.contains("Invalid Cloudflare response JSON"), "{text}");
    assert!(!text.contains(GOOD_TOKEN), "{text}");
  }
}
