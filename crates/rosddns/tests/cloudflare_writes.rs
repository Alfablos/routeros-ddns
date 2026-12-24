//! Cloudflare writes against a stateful fake Cloudflare API.
//!
//! The conformance suite proves the provider contract; request-level tests prove
//! the exact HTTP method, path and body Cloudflare receives. The fake reflects our
//! reading of Cloudflare's documentation; only a live test can show that this
//! reading is right.

mod support;

use routeros_ddns::conformance::{ConformanceConfig, check};
use routeros_ddns::ddns::state::RecordKey;
use routeros_ddns::provider::{
  Change, NewRecord, Provider, ProviderError, RecordChange, RecordId, SettingChange, SettingValue,
};
use routeros_ddns::transport::TransportPolicy;
use routeros_ddns_providers::cloudflare::{CloudFlareClient, CloudflareAuth};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use support::{FakeCloudflare, Request, TestServer};

const TOKEN: &str = "write-test-token-never-log";
const GLOBAL_KEY: &str = "write-test-global-key-never-log";

fn fake() -> (FakeCloudflare, TestServer) {
  let fake = FakeCloudflare::new(&[
    ("zone-test", "test.example"),
    ("zone-other", "other.example"),
  ]);
  let server = TestServer::http(fake.handler());
  (fake, server)
}

fn client(server: &TestServer, credentials: &str) -> CloudFlareClient {
  let auth: CloudflareAuth = credentials.parse().unwrap();
  CloudFlareClient::new(
    auth,
    Some(&format!("{}/client/v4", server.base())),
    TransportPolicy::Http,
  )
  .unwrap()
}

fn token_client(server: &TestServer) -> CloudFlareClient {
  client(
    server,
    &format!("token:test.example:{TOKEN},token:other.example:{TOKEN}"),
  )
}

fn conformance_config() -> ConformanceConfig {
  let mut config = ConformanceConfig::new(
    [
      RecordKey::new("conformance-a.test.example", 4),
      RecordKey::new("conformance-b.test.example", 4),
      RecordKey::new("conformance-c.test.example", 4),
    ],
    "192.0.2.10".parse().unwrap(),
    "192.0.2.20".parse().unwrap(),
  );
  config.forbidden_strings = vec![
    TOKEN.into(),
    GLOBAL_KEY.into(),
    "operator@example.com".into(),
  ];
  config
}

fn writes(server: &TestServer) -> Vec<Request> {
  server
    .requests()
    .into_iter()
    .filter(|request| request.method != "GET")
    .collect()
}

#[tokio::test]
async fn cloudflare_passes_the_conformance_suite_with_tokens_and_a_global_key() {
  for credentials in [
    format!("token:test.example:{TOKEN}"),
    format!("global:operator@example.com:{GLOBAL_KEY}"),
  ] {
    let (fake, server) = fake();
    check(&client(&server, &credentials), &conformance_config())
      .await
      .unwrap();
    assert!(fake.records().is_empty(), "the suite left records behind");
    for request in server.requests() {
      let body = request
        .body
        .map(|body| body.to_string())
        .unwrap_or_default();
      assert!(!body.contains(TOKEN) && !body.contains(GLOBAL_KEY));
    }
  }
}

fn new_record(name: &str, settings: &[(&str, SettingValue)]) -> NewRecord {
  NewRecord {
    key: RecordKey::new(name, 4),
    address: "192.0.2.10".parse().unwrap(),
    ttl: Some(300),
    settings: settings
      .iter()
      .map(|(key, value)| (key.to_string(), value.clone()))
      .collect(),
  }
}

#[tokio::test]
async fn create_update_and_delete_send_the_documented_requests() {
  let (_fake, server) = fake();
  let provider = token_client(&server);
  let created = provider
    .create(&new_record(
      "home.test.example",
      &[
        ("proxied", SettingValue::Bool(false)),
        ("comment", SettingValue::Text("router".into())),
      ],
    ))
    .await
    .unwrap();
  assert_eq!(created.id.as_str(), "zone-test/rec-1");

  // An address-only update sends only the address.
  provider
    .update(
      &created.id,
      &RecordChange {
        address: Some("192.0.2.20".parse().unwrap()),
        ..RecordChange::default()
      },
    )
    .await
    .unwrap();
  // A cleared comment is sent as null, never as an empty string.
  let cleared = provider
    .update(
      &created.id,
      &RecordChange {
        settings: BTreeMap::from([("comment".to_string(), SettingChange::Remove)]),
        ..RecordChange::default()
      },
    )
    .await
    .unwrap();
  assert!(!cleared.settings.contains_key("comment"));
  provider.delete(&created.id).await.unwrap();

  let writes = writes(&server);
  let summary: Vec<(String, String, Option<Value>)> = writes
    .into_iter()
    .map(|request| (request.method, request.path, request.body))
    .collect();
  assert_eq!(
    summary,
    vec![
      (
        "POST".into(),
        "/client/v4/zones/zone-test/dns_records".into(),
        Some(json!({
          "type": "A", "name": "home.test.example", "content": "192.0.2.10",
          "ttl": 300, "proxied": false, "comment": "router"
        })),
      ),
      (
        "PATCH".into(),
        "/client/v4/zones/zone-test/dns_records/rec-1".into(),
        Some(json!({"content": "192.0.2.20"})),
      ),
      (
        "PATCH".into(),
        "/client/v4/zones/zone-test/dns_records/rec-1".into(),
        Some(json!({"comment": null})),
      ),
      (
        "DELETE".into(),
        "/client/v4/zones/zone-test/dns_records/rec-1".into(),
        None,
      ),
    ]
  );
}

#[tokio::test]
async fn an_empty_comment_is_never_sent_and_unknown_settings_are_refused() {
  let (_fake, server) = fake();
  let provider = token_client(&server);
  for settings in [
    vec![("comment", SettingValue::Text(String::new()))],
    vec![("tags", SettingValue::Text("home".into()))],
    vec![("proxied", SettingValue::Text("yes".into()))],
  ] {
    assert!(matches!(
      provider
        .create(&new_record("home.test.example", &settings))
        .await,
      Err(ProviderError::InvalidSetting { .. })
    ));
  }
  assert!(writes(&server).is_empty());
}

#[tokio::test]
async fn missing_records_are_not_found_and_unknown_zones_need_a_read_first() {
  let (_fake, server) = fake();
  let provider = token_client(&server);
  let created = provider
    .create(&new_record("home.test.example", &[]))
    .await
    .unwrap();
  provider.delete(&created.id).await.unwrap();
  assert!(matches!(
    provider.delete(&created.id).await,
    Err(ProviderError::NotFound { .. })
  ));
  assert!(matches!(
    provider.update(&created.id, &RecordChange::default()).await,
    Err(ProviderError::NotFound { .. })
  ));
  // A fresh client with tokens has not looked up zone-other yet.
  let fresh = token_client(&server);
  assert!(matches!(
    fresh.delete(&RecordId::new("zone-other/rec-9")).await,
    Err(ProviderError::AccessDenied { .. })
  ));
  assert!(matches!(
    fresh.delete(&RecordId::new("not-a-cloudflare-id")).await,
    Err(ProviderError::InvalidRequest { .. })
  ));
}

#[tokio::test]
async fn independent_changes_in_one_zone_use_one_batch_and_keep_their_order() {
  let (fake, server) = fake();
  let provider = token_client(&server);
  let a = provider
    .create(&new_record("a.test.example", &[]))
    .await
    .unwrap();
  let b = provider
    .create(&new_record("b.test.example", &[]))
    .await
    .unwrap();
  let before = writes(&server).len();

  let changes = [
    Change::Create(new_record("c.test.example", &[])),
    Change::Update(
      b.id.clone(),
      RecordChange {
        address: Some("192.0.2.20".parse().unwrap()),
        ..RecordChange::default()
      },
    ),
    Change::Delete(a.id.clone()),
  ];
  let outcomes = provider.apply(&changes).await.unwrap();
  assert_eq!(outcomes.len(), 3);
  assert_eq!(
    outcomes[0].as_ref().unwrap().as_ref().unwrap().key,
    RecordKey::new("c.test.example", 4)
  );
  assert_eq!(
    outcomes[1].as_ref().unwrap().as_ref().unwrap().address,
    "192.0.2.20".parse::<std::net::IpAddr>().unwrap()
  );
  assert!(outcomes[2].as_ref().unwrap().is_none());

  let batch = &writes(&server)[before..];
  assert_eq!(batch.len(), 1, "expected exactly one batch request");
  assert_eq!(
    batch[0].path,
    "/client/v4/zones/zone-test/dns_records/batch"
  );
  assert_eq!(
    batch[0].body,
    Some(json!({
      "deletes": [{"id": "rec-1"}],
      "patches": [{"id": "rec-2", "content": "192.0.2.20"}],
      "posts": [{"type": "A", "name": "c.test.example", "content": "192.0.2.10", "ttl": 300}],
    }))
  );
  let names: Vec<String> = fake
    .records()
    .iter()
    .map(|record| record["name"].as_str().unwrap().to_string())
    .collect();
  assert_eq!(names, vec!["b.test.example", "c.test.example"]);
}

#[tokio::test]
async fn changes_to_the_same_record_run_one_by_one_in_order() {
  let (_fake, server) = fake();
  let provider = token_client(&server);
  let b = provider
    .create(&new_record("b.test.example", &[]))
    .await
    .unwrap();
  let before = writes(&server).len();
  // Cloudflare runs deletes before patches; batching these would fail the patch.
  let outcomes = provider
    .apply(&[
      Change::Update(
        b.id.clone(),
        RecordChange {
          address: Some("192.0.2.20".parse().unwrap()),
          ..RecordChange::default()
        },
      ),
      Change::Delete(b.id.clone()),
    ])
    .await
    .unwrap();
  assert!(outcomes.iter().all(Result::is_ok));
  let methods: Vec<String> = writes(&server)[before..]
    .iter()
    .map(|request| request.method.clone())
    .collect();
  assert_eq!(methods, vec!["PATCH", "DELETE"]);
}

#[test]
fn cloudflare_declares_proxied_and_a_clearable_comment_and_refuses_other_keys() {
  use routeros_ddns::ddns::state::{Declaration, Source};
  use routeros_ddns::parser::parse_domain_spec;
  let (_fake, server) = fake();
  let cloudflare = token_client(&server);
  let typed = |annotation: &str| {
    let subdomain = parse_domain_spec(annotation, "wan", Source::Annotation).unwrap();
    Declaration::from_subdomain(&subdomain, &cloudflare).map(|d| d.settings().clone())
  };
  assert_eq!(
    typed("home.example.com<proxied;comment>").unwrap(),
    BTreeMap::from([
      ("comment".to_string(), SettingChange::Remove),
      (
        "proxied".to_string(),
        SettingChange::Set(SettingValue::Bool(true))
      ),
    ])
  );
  let error = typed("home.example.com<tags=a>").unwrap_err();
  assert!(
    error.contains("unsupported by provider cloudflare"),
    "{error}"
  );
}

#[tokio::test]
async fn a_429_with_retry_after_is_waited_out_and_retried_also_with_the_limiter_off() {
  use axum::http::{StatusCode, header};
  use axum::response::IntoResponse;
  use routeros_ddns::provider::RequestLimits;
  use std::sync::atomic::{AtomicBool, Ordering};
  use std::time::{Duration, Instant};
  for limits in [RequestLimits::Declared, RequestLimits::Off] {
    let fake = FakeCloudflare::new(&[("zone-test", "test.example")]);
    let handler = fake.handler();
    let refused = AtomicBool::new(false);
    let server = TestServer::http_response(move |request| {
      // The first request is refused with HTTP 429 and `Retry-After: 1`.
      if !refused.swap(true, Ordering::SeqCst) {
        return (
          StatusCode::TOO_MANY_REQUESTS,
          [(header::RETRY_AFTER, "1")],
          axum::Json(json!({"success": false, "errors": [{"code": 10000}]})),
        )
          .into_response();
      }
      let (status, body) = handler(request);
      (StatusCode::from_u16(status).unwrap(), axum::Json(body)).into_response()
    });
    let cloudflare = token_client(&server).with_request_limits(limits).unwrap();
    let started = Instant::now();
    let result = cloudflare
      .read(&[RecordKey::new("home.test.example", 4)])
      .await
      .unwrap();
    assert!(result.failures.is_empty(), "{:?}", result.failures);
    assert!(started.elapsed() >= Duration::from_secs(1));
    // The refused zone lookup was sent again; nothing else was repeated.
    let lookups = server
      .requests()
      .iter()
      .filter(|request| request.url().path().ends_with("/zones"))
      .count();
    assert_eq!(lookups, 2);
  }
}

#[test]
fn cloudflare_declares_its_limits_and_estimates_lookups_and_batches() {
  use routeros_ddns::provider::{RequestLimit, RequestLimits, RequestPlan};
  use std::num::NonZeroU32;
  use std::time::Duration;
  let (_fake, server) = fake();
  let limit = |requests, seconds| RequestLimit {
    requests: NonZeroU32::new(requests).unwrap(),
    per: Duration::from_secs(seconds),
  };
  let tokens = token_client(&server);
  assert_eq!(tokens.request_budget(), [limit(1200, 300), limit(200, 1)]);
  let reads = [
    RecordKey::new("a.test.example", 4),
    RecordKey::new("b.test.example", 4),
    RecordKey::new("c.other.example", 4),
  ];
  // Tokens name the zone: two lookups (one per zone) plus one request per name.
  let plan = RequestPlan {
    reads: &reads,
    writes: &[],
  };
  assert_eq!(tokens.estimate_requests(&plan), 2 + 3);
  // A global key tries every parent name: a.test.example, test.example,
  // b.test.example, c.other.example, other.example.
  let global = client(&server, &format!("global:ops@example.com:{GLOBAL_KEY}"));
  assert_eq!(global.estimate_requests(&plan), 5 + 3);
  // Writes: one batch per zone; a repeated record identifier forbids the batch.
  let update = |id: &str| {
    Change::Update(
      RecordId::new(id),
      RecordChange {
        address: Some("192.0.2.30".parse().unwrap()),
        ..RecordChange::default()
      },
    )
  };
  let writes = [
    update("zone-test/r1"),
    update("zone-test/r2"),
    update("zone-other/r3"),
  ];
  let plan = RequestPlan {
    reads: &[],
    writes: &writes,
  };
  assert_eq!(tokens.estimate_requests(&plan), 2);
  let repeated = [update("zone-test/r1"), update("zone-test/r1")];
  let plan = RequestPlan {
    reads: &[],
    writes: &repeated,
  };
  assert_eq!(tokens.estimate_requests(&plan), 2);
  // Custom limits replace the declared ones; Off removes them.
  let custom = token_client(&server)
    .with_request_limits(RequestLimits::Custom(vec![limit(600, 300)]))
    .unwrap();
  assert_eq!(custom.request_budget(), [limit(600, 300)]);
  let off = token_client(&server)
    .with_request_limits(routeros_ddns::provider::RequestLimits::Off)
    .unwrap();
  assert!(off.request_budget().is_empty());
}

#[tokio::test]
async fn a_batch_refused_for_one_value_is_sent_again_one_change_at_a_time() {
  let (fake, server) = fake();
  let provider = token_client(&server);
  fake.refuse_comment("refused");
  let changes = [
    Change::Create(new_record(
      "bad.test.example",
      &[("comment", SettingValue::Text("refused".into()))],
    )),
    Change::Create(new_record("good.test.example", &[])),
  ];
  let outcomes = provider.apply(&changes).await.unwrap();
  // The refusal stays with its change; the other record is created.
  assert!(
    matches!(outcomes[0], Err(ProviderError::InvalidRequest { .. })),
    "{:?}",
    outcomes[0]
  );
  assert_eq!(
    outcomes[1].as_ref().unwrap().as_ref().unwrap().key,
    RecordKey::new("good.test.example", 4)
  );
  let sent: Vec<String> = writes(&server)
    .iter()
    .map(|request| format!("{} {}", request.method, request.path))
    .collect();
  assert_eq!(
    sent,
    [
      "POST /client/v4/zones/zone-test/dns_records/batch",
      "POST /client/v4/zones/zone-test/dns_records",
      "POST /client/v4/zones/zone-test/dns_records",
    ]
  );
  let names: Vec<_> = fake
    .records()
    .iter()
    .map(|record| record["name"].as_str().unwrap().to_string())
    .collect();
  assert_eq!(names, ["good.test.example"]);
}

#[tokio::test]
async fn a_batch_that_fails_for_another_reason_is_not_sent_again() {
  let (fake, server) = fake();
  let provider = token_client(&server);
  fake.fail_batches(503);
  let changes = [
    Change::Create(new_record("a.test.example", &[])),
    Change::Create(new_record("b.test.example", &[])),
  ];
  let outcomes = provider.apply(&changes).await.unwrap();
  for outcome in &outcomes {
    assert!(
      matches!(outcome, Err(ProviderError::Temporary { .. })),
      "{outcome:?}"
    );
  }
  // A POST may already have been applied after a 5xx, so it is not repeated.
  assert_eq!(writes(&server).len(), 1);
  assert!(fake.records().is_empty());
}

#[test]
fn a_comment_over_the_free_plan_limit_or_with_a_line_break_is_refused() {
  let (_fake, server) = fake();
  let cloudflare = token_client(&server);
  let at_limit = "c".repeat(100);
  assert_eq!(
    cloudflare.parse_setting("comment", &at_limit).unwrap(),
    SettingValue::Text(at_limit.clone())
  );
  // Characters are counted, not bytes: 100 two-byte characters are accepted.
  assert!(
    cloudflare
      .parse_setting("comment", &"é".repeat(100))
      .is_ok()
  );
  let error = cloudflare
    .parse_setting("comment", &"c".repeat(101))
    .unwrap_err();
  assert!(
    matches!(&error, ProviderError::InvalidSetting { key, .. } if key == "comment"),
    "{error:?}"
  );
  assert!(
    error.to_string().contains("at most 100 characters"),
    "{error}"
  );
  assert!(error.to_string().contains("do not declare it"), "{error}");
  assert!(cloudflare.parse_setting("comment", "two\nlines").is_err());
  assert_eq!(
    cloudflare.parse_setting("proxied", "true").unwrap(),
    SettingValue::Bool(true)
  );
  assert!(cloudflare.parse_setting("proxied", "yes").is_err());
}

#[test]
fn a_20_second_read_interval_fits_what_5_seconds_could_not() {
  use routeros_ddns::ddns::check_request_budget;
  use std::time::Duration;
  let (_fake, server) = fake();
  let cloudflare = token_client(&server);
  assert_eq!(cloudflare.read_interval(), Duration::from_secs(20));
  // 40 names in one zone, all written in the worst case: 1 zone lookup,
  // 40 reads and 1 batch = 42 requests per cycle.
  let names: Vec<RecordKey> = (0..40)
    .map(|index| RecordKey::new(format!("host{index}.test.example"), 4))
    .collect();
  let writes: Vec<Change> = names
    .iter()
    .map(|key| {
      Change::Create(NewRecord {
        key: key.clone(),
        address: "192.0.2.10".parse().unwrap(),
        ttl: None,
        settings: BTreeMap::new(),
      })
    })
    .collect();
  // Every 5 s: 60 cycles in 5 minutes, 42 * 60 = 2,520 requests, over 1,200.
  let error =
    check_request_budget(&cloudflare, &names, &writes, Duration::from_secs(5)).unwrap_err();
  assert!(error.contains("costs 42 requests"), "{error}");
  // Every 20 s: 15 cycles in 5 minutes, 42 * 15 = 630 requests.
  check_request_budget(&cloudflare, &names, &writes, cloudflare.read_interval()).unwrap();
}

/// `METHOD path` of every write request, in order.
fn write_lines(server: &TestServer) -> Vec<String> {
  writes(server)
    .iter()
    .map(|request| format!("{} {}", request.method, request.path))
    .collect()
}

#[tokio::test]
async fn the_write_check_creates_and_deletes_one_txt_probe_per_zone() {
  use routeros_ddns::provider::WriteCheck;
  let (fake, server) = fake();
  let provider = token_client(&server);
  let names = [
    RecordKey::new("a.test.example", 4),
    RecordKey::new("b.test.example", 4),
    RecordKey::new("c.other.example", 4),
  ];
  let WriteCheck::Checked(failures) = provider.check_writes(&names).await.unwrap() else {
    panic!("Cloudflare supports the write check");
  };
  assert!(failures.is_empty(), "{failures:?}");
  assert_eq!(
    write_lines(&server),
    [
      "POST /client/v4/zones/zone-other/dns_records",
      "DELETE /client/v4/zones/zone-other/dns_records/rec-1",
      "POST /client/v4/zones/zone-test/dns_records",
      "DELETE /client/v4/zones/zone-test/dns_records/rec-2",
    ]
  );
  let probe = writes(&server)[0].body.clone().unwrap();
  assert_eq!(
    probe,
    json!({"type": "TXT", "name": "_rosddns-write-check.other.example",
      "content": "\"rosddns write check; safe to delete\""})
  );
  // Each zone's probe name is read with an exact TXT filter, and nothing stays.
  let reads: Vec<String> = server
    .requests()
    .iter()
    .filter(|request| request.method == "GET" && request.path.ends_with("/dns_records"))
    .map(|request| request.query.clone().unwrap_or_default())
    .collect();
  assert_eq!(reads.len(), 2);
  assert!(
    reads
      .iter()
      .all(|query| query.contains("name.exact=_rosddns-write-check.") && query.contains("type=TXT")),
    "{reads:?}"
  );
  assert!(fake.records().is_empty());
}

#[tokio::test]
async fn a_leftover_probe_is_only_deleted() {
  use routeros_ddns::provider::WriteCheck;
  let (fake, server) = fake();
  fake.add_record(
    "zone-test",
    json!({"type": "TXT", "name": "_rosddns-write-check.test.example",
      "content": "\"rosddns write check; safe to delete\""}),
  );
  let provider = token_client(&server);
  let result = provider
    .check_writes(&[RecordKey::new("a.test.example", 4)])
    .await
    .unwrap();
  assert!(matches!(result, WriteCheck::Checked(failures) if failures.is_empty()));
  assert_eq!(
    write_lines(&server),
    ["DELETE /client/v4/zones/zone-test/dns_records/rec-1"]
  );
  assert!(fake.records().is_empty());
}

#[tokio::test]
async fn a_token_that_cannot_write_fails_the_names_of_its_zone() {
  use routeros_ddns::provider::WriteCheck;
  let (fake, server) = fake();
  fake.deny_writes();
  let provider = token_client(&server);
  let names = [
    RecordKey::new("a.test.example", 4),
    RecordKey::new("b.test.example", 4),
  ];
  let WriteCheck::Checked(failures) = provider.check_writes(&names).await.unwrap() else {
    panic!("Cloudflare supports the write check");
  };
  assert_eq!(failures.len(), 2);
  for name in &names {
    assert!(
      matches!(failures[name], ProviderError::AccessDenied { .. }),
      "{:?}",
      failures[name]
    );
  }
  // One refused create per zone; no A record was touched.
  assert_eq!(
    write_lines(&server),
    ["POST /client/v4/zones/zone-test/dns_records"]
  );
}

#[tokio::test]
async fn a_write_check_reports_a_failure_when_zone_lookup_fails() {
  use routeros_ddns::provider::WriteCheck;
  // Closed local port: Cloudflare is unreachable during zone lookup.
  let provider = CloudFlareClient::new(
    "token:test.example:write-test-token".parse().unwrap(),
    Some("http://127.0.0.1:1/client/v4"),
    TransportPolicy::Http,
  )
  .unwrap()
  .with_request_limits(routeros_ddns::provider::RequestLimits::Off)
  .unwrap();
  let key = RecordKey::new("a.test.example", 4);
  let WriteCheck::Checked(failures) = provider
    .check_writes(std::slice::from_ref(&key))
    .await
    .unwrap()
  else {
    panic!("Cloudflare supports the write check");
  };
  assert!(
    matches!(failures.get(&key), Some(ProviderError::Temporary { .. })),
    "expected Temporary failure when Cloudflare is unreachable, got: {failures:?}"
  );
}

/// A Cloudflare API that knows the zone `test.example` and answers every other
/// request with `status` and `body`.
fn refusing(status: u16, body: Value) -> TestServer {
  TestServer::http(move |request| {
    if request.method == "GET" && request.path == "/client/v4/zones" {
      return (
        200,
        json!({"success": true, "errors": [], "messages": [],
          "result": [{"id": "zone-test", "name": "test.example"}],
          "result_info": {"page": 1, "total_pages": 1}}),
      );
    }
    (status, body.clone())
  })
}

/// The error of creating `a.test.example` against `server`.
async fn refused_create(server: &TestServer) -> ProviderError {
  token_client(server)
    .create(&new_record("a.test.example", &[]))
    .await
    .unwrap_err()
}

fn errors_body(entries: &[(u64, String)]) -> Value {
  json!({"success": false, "result": null, "errors": entries
    .iter()
    .map(|(code, message)| json!({"code": code, "message": message}))
    .collect::<Vec<_>>()})
}

#[tokio::test]
async fn a_refused_request_shows_cloudflares_codes_and_messages() {
  let server = refusing(
    400,
    errors_body(&[
      (
        9005,
        "Content for A record must be a valid IPv4 address.".into(),
      ),
      (1004, "DNS Validation Error".into()),
    ]),
  );
  let error = refused_create(&server).await;
  assert!(
    matches!(error, ProviderError::InvalidRequest { .. }),
    "{error:?}"
  );
  let text = error.to_string();
  assert!(
    text.contains("Cloudflare refused `POST ")
      && text.contains("/zones/zone-test/dns_records` (400 Bad Request)"),
    "{text}"
  );
  assert!(
    text.ends_with(
      ": 9005 Content for A record must be a valid IPv4 address.; 1004 DNS Validation Error"
    ),
    "{text}"
  );
  assert!(!text.contains(TOKEN), "{text}");
}

#[tokio::test]
async fn long_and_many_messages_are_cut() {
  let long = "x".repeat(400);
  let server = refusing(400, errors_body(&[(9005, long)]));
  let text = refused_create(&server).await.to_string();
  assert!(
    text.ends_with(&format!(": 9005 {}", "x".repeat(300))),
    "{text}"
  );

  let many: Vec<(u64, String)> = (1..=7).map(|code| (code, format!("m{code}"))).collect();
  let server = refusing(400, errors_body(&many));
  let text = refused_create(&server).await.to_string();
  assert!(text.ends_with(": 1 m1; 2 m2; 3 m3; 4 m4; 5 m5"), "{text}");
}

#[tokio::test]
async fn a_body_that_is_not_cloudflares_envelope_shows_only_the_status() {
  use axum::response::IntoResponse;
  let server = TestServer::http_response(|request| {
    if request.method == "GET" && request.path == "/client/v4/zones" {
      return axum::Json(json!({"success": true, "errors": [], "messages": [],
        "result": [{"id": "zone-test", "name": "test.example"}],
        "result_info": {"page": 1, "total_pages": 1}}))
      .into_response();
    }
    (
      axum::http::StatusCode::BAD_REQUEST,
      "<html>proxy error</html>",
    )
      .into_response()
  });
  let text = refused_create(&server).await.to_string();
  assert!(text.ends_with("(400 Bad Request)"), "{text}");
  assert!(!text.contains("proxy error"), "{text}");
}

#[tokio::test]
async fn the_classification_of_refused_requests_is_unchanged() {
  let body = errors_body(&[(1000, "message".into())]);
  for (status, expected) in [
    (400, "InvalidRequest"),
    (401, "CredentialsRejected"),
    (403, "AccessDenied"),
    (503, "Temporary"),
  ] {
    let server = refusing(status, body.clone());
    let error = refused_create(&server).await;
    let category = match &error {
      ProviderError::InvalidRequest { .. } => "InvalidRequest",
      ProviderError::CredentialsRejected { .. } => "CredentialsRejected",
      ProviderError::AccessDenied { .. } => "AccessDenied",
      ProviderError::Temporary { .. } => "Temporary",
      _ => "other",
    };
    assert_eq!(category, expected, "{status}: {error}");
    assert!(error.to_string().contains(": 1000 message"), "{error}");
  }
}

/// Build a server that serves `zone-test` lookups and answers every batch request
/// with the given JSON `result` object.
fn batch_result_server(batch_result: Value) -> TestServer {
  TestServer::http(move |request| {
    if request.method == "GET" && request.path == "/client/v4/zones" {
      return (
        200,
        json!({
          "success": true,
          "errors": [],
          "result": [{"id": "zone-test", "name": "test.example"}],
          "result_info": {"page": 1, "total_pages": 1},
        }),
      );
    }
    if request.method == "GET" && request.path == "/client/v4/zones/zone-test/dns_records" {
      return (
        200,
        json!({
          "success": true,
          "errors": [],
          "result": [],
          "result_info": {"page": 1, "total_pages": 0},
        }),
      );
    }
    if request.method == "POST" && request.path == "/client/v4/zones/zone-test/dns_records/batch" {
      return (
        200,
        json!({
          "success": true,
          "errors": [],
          "result": batch_result,
        }),
      );
    }
    (404, json!({"success": false, "errors": [{"code": 7003}]}))
  })
}

fn cf_record(id: &str, name: &str, content: &str) -> Value {
  json!({
    "id": id,
    "type": "A",
    "name": name,
    "content": content,
    "ttl": 300,
    "proxied": false,
  })
}

fn zone_lookup_count(server: &TestServer) -> usize {
  server
    .requests()
    .into_iter()
    .filter(|request| request.method == "GET" && request.path == "/client/v4/zones")
    .count()
}

#[tokio::test]
async fn a_batch_matches_reversed_patches_and_posts_by_identity() {
  // Return deletes, patches, and posts in reversed order, with uppercase and
  // trailing dots on post names to verify normalized matching.
  let server = batch_result_server(json!({
    "deletes": [{"id": "rec-del-2"}, {"id": "rec-del-1"}],
    "patches": [
      cf_record("rec-patch-2", "b.test.example", "192.0.2.22"),
      cf_record("rec-patch-1", "a.test.example", "192.0.2.21"),
    ],
    "posts": [
      cf_record("rec-post-d", "D.TEST.EXAMPLE.", "192.0.2.24"),
      cf_record("rec-post-c", "C.test.example.", "192.0.2.23"),
    ],
  }));
  let provider = token_client(&server);
  // Populate zone-test in the client's zone map before issuing updates/deletes.
  provider
    .read(&[RecordKey::new("a.test.example", 4)])
    .await
    .unwrap();

  let changes = [
    Change::Update(
      RecordId::new("zone-test/rec-patch-1"),
      RecordChange {
        address: Some("192.0.2.21".parse().unwrap()),
        ..RecordChange::default()
      },
    ),
    Change::Update(
      RecordId::new("zone-test/rec-patch-2"),
      RecordChange {
        address: Some("192.0.2.22".parse().unwrap()),
        ..RecordChange::default()
      },
    ),
    Change::Create(new_record("c.test.example", &[])),
    Change::Create(new_record("d.test.example", &[])),
    Change::Delete(RecordId::new("zone-test/rec-del-1")),
    Change::Delete(RecordId::new("zone-test/rec-del-2")),
  ];
  let outcomes = provider.apply(&changes).await.unwrap();
  assert_eq!(outcomes.len(), 6);

  let patch_1 = outcomes[0].as_ref().unwrap().as_ref().unwrap();
  let patch_2 = outcomes[1].as_ref().unwrap().as_ref().unwrap();
  let post_c = outcomes[2].as_ref().unwrap().as_ref().unwrap();
  let post_d = outcomes[3].as_ref().unwrap().as_ref().unwrap();

  assert_eq!(patch_1.id.as_str(), "zone-test/rec-patch-1");
  assert_eq!(patch_1.address.to_string(), "192.0.2.21");
  assert_eq!(patch_2.id.as_str(), "zone-test/rec-patch-2");
  assert_eq!(patch_2.address.to_string(), "192.0.2.22");
  assert_eq!(post_c.id.as_str(), "zone-test/rec-post-c");
  assert_eq!(post_c.key, RecordKey::new("c.test.example", 4));
  assert_eq!(post_d.id.as_str(), "zone-test/rec-post-d");
  assert_eq!(post_d.key, RecordKey::new("d.test.example", 4));
  assert!(outcomes[4].as_ref().unwrap().is_none());
  assert!(outcomes[5].as_ref().unwrap().is_none());
}

#[tokio::test]
async fn a_batch_with_mismatched_duplicate_or_wrong_length_results_fails_cleanly() {
  let valid_deletes = json!([{"id": "rec-del-1"}]);
  let valid_patches = json!([
    cf_record("rec-patch-1", "a.test.example", "192.0.2.21"),
    cf_record("rec-patch-2", "b.test.example", "192.0.2.22"),
  ]);
  let valid_posts = json!([
    cf_record("rec-post-c", "c.test.example", "192.0.2.10"),
    cf_record("rec-post-d", "d.test.example", "192.0.2.10"),
  ]);

  let bad_payloads = [
    (
      "mismatched patch id",
      json!({
        "deletes": valid_deletes,
        "patches": [
          cf_record("rec-patch-1", "a.test.example", "192.0.2.21"),
          cf_record("rec-wrong", "b.test.example", "192.0.2.22"),
        ],
        "posts": valid_posts,
      }),
    ),
    (
      "duplicate patch id",
      json!({
        "deletes": valid_deletes,
        "patches": [
          cf_record("rec-patch-1", "a.test.example", "192.0.2.21"),
          cf_record("rec-patch-1", "b.test.example", "192.0.2.22"),
        ],
        "posts": valid_posts,
      }),
    ),
    (
      "mismatched post name",
      json!({
        "deletes": valid_deletes,
        "patches": valid_patches,
        "posts": [
          cf_record("rec-post-c", "c.test.example", "192.0.2.10"),
          cf_record("rec-post-d", "unexpected.test.example", "192.0.2.10"),
        ],
      }),
    ),
    (
      "duplicate post name",
      json!({
        "deletes": valid_deletes,
        "patches": valid_patches,
        "posts": [
          cf_record("rec-post-c", "c.test.example", "192.0.2.10"),
          cf_record("rec-post-d", "C.TEST.EXAMPLE.", "192.0.2.10"),
        ],
      }),
    ),
    (
      "mismatched delete id",
      json!({
        "deletes": [{"id": "rec-wrong"}],
        "patches": valid_patches,
        "posts": valid_posts,
      }),
    ),
    (
      "short patches array",
      json!({
        "deletes": valid_deletes,
        "patches": [cf_record("rec-patch-1", "a.test.example", "192.0.2.21")],
        "posts": valid_posts,
      }),
    ),
    (
      "extra post entry",
      json!({
        "deletes": valid_deletes,
        "patches": valid_patches,
        "posts": [
          cf_record("rec-post-c", "c.test.example", "192.0.2.10"),
          cf_record("rec-post-d", "d.test.example", "192.0.2.10"),
          cf_record("rec-post-e", "e.test.example", "192.0.2.10"),
        ],
      }),
    ),
    (
      "missing delete entry",
      json!({
        "deletes": [],
        "patches": valid_patches,
        "posts": valid_posts,
      }),
    ),
  ];

  let changes = [
    Change::Delete(RecordId::new("zone-test/rec-del-1")),
    Change::Update(
      RecordId::new("zone-test/rec-patch-1"),
      RecordChange {
        address: Some("192.0.2.21".parse().unwrap()),
        ..RecordChange::default()
      },
    ),
    Change::Update(
      RecordId::new("zone-test/rec-patch-2"),
      RecordChange {
        address: Some("192.0.2.22".parse().unwrap()),
        ..RecordChange::default()
      },
    ),
    Change::Create(new_record("c.test.example", &[])),
    Change::Create(new_record("d.test.example", &[])),
  ];

  for (case, payload) in bad_payloads {
    let server = batch_result_server(payload);
    let provider = token_client(&server);
    provider
      .read(&[RecordKey::new("a.test.example", 4)])
      .await
      .unwrap();
    let outcomes = provider.apply(&changes).await.unwrap();
    assert_eq!(outcomes.len(), changes.len(), "{case}");
    for outcome in &outcomes {
      assert!(
        matches!(outcome, Err(ProviderError::Other(_))),
        "{case}: expected ProviderError::Other, got {outcome:?}"
      );
    }
  }
}

#[tokio::test]
async fn a_batch_with_an_externally_deleted_record_falls_back_per_change() {
  let (fake, server) = fake();
  let provider = token_client(&server);
  let keep = provider
    .create(&new_record("keep.test.example", &[]))
    .await
    .unwrap();
  let gone_update = provider
    .create(&new_record("gone-update.test.example", &[]))
    .await
    .unwrap();
  let gone_delete = provider
    .create(&new_record("gone-delete.test.example", &[]))
    .await
    .unwrap();
  // Simulate external deletions at Cloudflare after the last read.
  provider.delete(&gone_update.id).await.unwrap();
  provider.delete(&gone_delete.id).await.unwrap();

  let before_writes = writes(&server).len();
  let before_lookups = zone_lookup_count(&server);
  let changes = [
    Change::Create(new_record("fresh.test.example", &[])),
    Change::Update(
      gone_update.id.clone(),
      RecordChange {
        address: Some("192.0.2.30".parse().unwrap()),
        ..RecordChange::default()
      },
    ),
    Change::Update(
      keep.id.clone(),
      RecordChange {
        address: Some("192.0.2.31".parse().unwrap()),
        ..RecordChange::default()
      },
    ),
    Change::Delete(gone_delete.id.clone()),
  ];
  let outcomes = provider.apply(&changes).await.unwrap();
  assert_eq!(outcomes.len(), 4);
  assert_eq!(
    outcomes[0].as_ref().unwrap().as_ref().unwrap().key,
    RecordKey::new("fresh.test.example", 4)
  );
  assert!(
    matches!(&outcomes[1], Err(ProviderError::NotFound { id }) if id == &gone_update.id),
    "{:?}",
    outcomes[1]
  );
  assert_eq!(
    outcomes[2].as_ref().unwrap().as_ref().unwrap().address,
    "192.0.2.31".parse::<std::net::IpAddr>().unwrap()
  );
  assert!(
    matches!(&outcomes[3], Err(ProviderError::NotFound { id }) if id == &gone_delete.id),
    "{:?}",
    outcomes[3]
  );

  // Batch returned 404, then each change ran individually without repeating zone lookup.
  assert_eq!(zone_lookup_count(&server) - before_lookups, 1);
  let sent: Vec<String> = writes(&server)[before_writes..]
    .iter()
    .map(|request| format!("{} {}", request.method, request.path))
    .collect();
  assert_eq!(
    sent,
    [
      "POST /client/v4/zones/zone-test/dns_records/batch",
      "POST /client/v4/zones/zone-test/dns_records",
      "PATCH /client/v4/zones/zone-test/dns_records/rec-2",
      "PATCH /client/v4/zones/zone-test/dns_records/rec-1",
      "DELETE /client/v4/zones/zone-test/dns_records/rec-3",
    ]
  );
  let names: Vec<String> = fake
    .records()
    .iter()
    .map(|record| record["name"].as_str().unwrap().to_string())
    .collect();
  assert_eq!(names, ["keep.test.example", "fresh.test.example"]);
}

#[tokio::test]
async fn apply_and_check_writes_share_one_zone_lookup_per_zone() {
  use routeros_ddns::provider::WriteCheck;

  // 1. Batchable apply with 3 creates in one zone issues only 1 GET /zones.
  let (_fake, server) = fake();
  let provider = token_client(&server);
  let outcomes = provider
    .apply(&[
      Change::Create(new_record("a.test.example", &[])),
      Change::Create(new_record("b.test.example", &[])),
      Change::Create(new_record("c.test.example", &[])),
    ])
    .await
    .unwrap();
  assert!(outcomes.iter().all(Result::is_ok));
  assert_eq!(zone_lookup_count(&server), 1);

  // 2. Per-change fallback after a refused batch does not repeat GET /zones.
  let (fake_fallback, server_fallback) = fake();
  fake_fallback.refuse_comment("refused");
  let provider_fallback = token_client(&server_fallback);
  let outcomes = provider_fallback
    .apply(&[
      Change::Create(new_record(
        "bad.test.example",
        &[("comment", SettingValue::Text("refused".into()))],
      )),
      Change::Create(new_record("good1.test.example", &[])),
      Change::Create(new_record("good2.test.example", &[])),
    ])
    .await
    .unwrap();
  assert!(matches!(
    outcomes[0],
    Err(ProviderError::InvalidRequest { .. })
  ));
  assert!(outcomes[1].is_ok());
  assert!(outcomes[2].is_ok());
  assert_eq!(zone_lookup_count(&server_fallback), 1);

  // 3. Non-batchable sequential apply reuses the shared zone cache without double-lookup.
  let (_fake_seq, server_seq) = fake();
  let provider_seq = token_client(&server_seq);
  let outcomes = provider_seq
    .apply(&[
      Change::Create(new_record("a.test.example", &[])),
      Change::Create(new_record("b.test.example", &[])),
      Change::Create(new_record("c.test.example", &[])),
      // Forces sequential execution because zone-other has not been looked up yet.
      Change::Delete(RecordId::new("zone-other/rec-99")),
    ])
    .await
    .unwrap();
  assert!(outcomes[0].is_ok());
  assert!(outcomes[1].is_ok());
  assert!(outcomes[2].is_ok());
  assert!(matches!(
    outcomes[3],
    Err(ProviderError::AccessDenied { .. })
  ));
  assert_eq!(zone_lookup_count(&server_seq), 1);

  // 4. check_writes with 3 names in one zone issues only 1 GET /zones.
  let (_fake_check, server_check) = fake();
  let provider_check = token_client(&server_check);
  let names = [
    RecordKey::new("a.test.example", 4),
    RecordKey::new("b.test.example", 4),
    RecordKey::new("c.test.example", 4),
  ];
  let WriteCheck::Checked(failures) = provider_check.check_writes(&names).await.unwrap() else {
    panic!("Cloudflare supports the write check");
  };
  assert!(failures.is_empty(), "{failures:?}");
  assert_eq!(zone_lookup_count(&server_check), 1);
}

#[tokio::test]
async fn a_batch_isolates_invalid_settings_and_applies_valid_changes() {
  let (fake, server) = fake();
  let provider = token_client(&server);
  let existing = provider
    .create(&new_record("existing.test.example", &[]))
    .await
    .unwrap();
  let before_writes = writes(&server).len();

  let changes = [
    Change::Create(new_record(
      "bad.test.example",
      &[("comment", SettingValue::Text(String::new()))],
    )),
    Change::Create(new_record("good.test.example", &[])),
    Change::Update(
      existing.id.clone(),
      RecordChange {
        address: Some("192.0.2.20".parse().unwrap()),
        ..RecordChange::default()
      },
    ),
  ];
  let outcomes = provider.apply(&changes).await.unwrap();
  assert_eq!(outcomes.len(), 3);
  assert!(
    matches!(&outcomes[0], Err(ProviderError::InvalidSetting { key, .. }) if key == "comment"),
    "{:?}",
    outcomes[0]
  );
  assert_eq!(
    outcomes[1].as_ref().unwrap().as_ref().unwrap().key,
    RecordKey::new("good.test.example", 4)
  );
  assert_eq!(
    outcomes[2].as_ref().unwrap().as_ref().unwrap().address,
    "192.0.2.20".parse::<std::net::IpAddr>().unwrap()
  );

  // Only one batch request was sent, containing the two valid changes.
  let batch = &writes(&server)[before_writes..];
  assert_eq!(batch.len(), 1);
  assert_eq!(
    batch[0].path,
    "/client/v4/zones/zone-test/dns_records/batch"
  );
  assert_eq!(
    batch[0].body,
    Some(json!({
      "deletes": [],
      "patches": [{"id": "rec-1", "content": "192.0.2.20"}],
      "posts": [{"type": "A", "name": "good.test.example", "content": "192.0.2.10", "ttl": 300}],
    }))
  );
  let names: Vec<String> = fake
    .records()
    .iter()
    .map(|record| record["name"].as_str().unwrap().to_string())
    .collect();
  assert_eq!(names, ["existing.test.example", "good.test.example"]);

  // A zone where every change fails validation sends no batch request at all.
  let before_invalid_only = writes(&server).len();
  let invalid_only = provider
    .apply(&[Change::Update(
      existing.id.clone(),
      RecordChange {
        settings: BTreeMap::from([(
          "tags".to_string(),
          SettingChange::Set(SettingValue::Text("home".into())),
        )]),
        ..RecordChange::default()
      },
    )])
    .await
    .unwrap();
  assert!(
    matches!(&invalid_only[0], Err(ProviderError::InvalidSetting { key, .. }) if key == "tags"),
    "{:?}",
    invalid_only[0]
  );
  assert_eq!(writes(&server).len(), before_invalid_only);
}
