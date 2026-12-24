//! The spans of the RouterOS and Cloudflare clients, observed through an in-memory
//! span exporter: names, parents, the HTTP client attributes, failure status, and
//! that no credential, header or URL query reaches a span.
//!
//! These tests check what our clients emit, not the OpenTelemetry crates used to
//! observe it.

use routeros_ddns::ddns::state::RecordKey;
use routeros_ddns::provider::{Change, NewRecord, Provider, ProviderError};
use routeros_ddns::routeros::{ROSAuth, ROSClient};
use routeros_ddns::transport::TransportPolicy;
use routeros_ddns_providers::cloudflare::{CloudFlareClient, CloudflareAuth};
use serde_json::json;
use test_support::http::{FakeCloudflare, TestServer};
use test_support::otel::opentelemetry::Value;
use test_support::otel::opentelemetry::trace::{SpanId, SpanKind, Status};
use test_support::otel::{
  SpanCapture, SpanData, span_attribute as attribute, span_children as children, span_text as text,
  spans_named as named,
};

const TOKEN: &str = "span-test-token-never-export";
const PASSWORD: &str = "span-test-password-never-export";
const FORBIDDEN: &[&str] = &[TOKEN, PASSWORD, "Bearer", "Basic", "name.exact", "per_page"];

fn spans_of(capture: &SpanCapture) -> Vec<SpanData> {
  capture.spans_without_secrets(FORBIDDEN)
}

fn cloudflare() -> (FakeCloudflare, TestServer, CloudFlareClient) {
  let fake = FakeCloudflare::new(&[("zone-test", "test.example")]);
  let server = TestServer::http(fake.handler());
  let auth: CloudflareAuth = format!("token:test.example:{TOKEN}").parse().unwrap();
  let client = CloudFlareClient::new(
    auth,
    Some(&format!("{}/client/v4", server.base())),
    TransportPolicy::Http,
  )
  .unwrap();
  (fake, server, client)
}

fn create(name: &str) -> Change {
  Change::Create(NewRecord {
    key: RecordKey::new(name, 4),
    address: "192.0.2.10".parse().unwrap(),
    ttl: Some(300),
    settings: Default::default(),
  })
}

#[tokio::test]
async fn a_cloudflare_read_has_a_zone_span_a_record_span_and_one_span_per_request() {
  let (_fake, server, client) = cloudflare();
  let capture = SpanCapture::start_spans_only();
  client
    .read(&[RecordKey::new("home.test.example", 4)])
    .await
    .unwrap();
  let spans = spans_of(&capture);

  let [zone] = named(&spans, "rosddns.provider.zone.read")[..] else {
    panic!("one zone span: {spans:?}");
  };
  assert_eq!(attribute(zone, "rosddns.zone"), text("test.example"));
  assert_eq!(attribute(zone, "rosddns.record.count"), Some(Value::I64(1)));
  let [record] = children(&spans, zone)[..] else {
    panic!("one record span under the zone span: {spans:?}");
  };
  assert_eq!(record.name, "rosddns.provider.record.read");
  assert_eq!(
    attribute(record, "rosddns.record.name"),
    text("home.test.example")
  );
  assert_eq!(attribute(record, "rosddns.record.type"), text("A"));
  assert_eq!(attribute(record, "rosddns.zone"), text("test.example"));

  let requests = children(&spans, record);
  let templates: Vec<Option<Value>> = requests
    .iter()
    .map(|span| attribute(span, "url.template"))
    .collect();
  assert_eq!(
    templates,
    [
      text("/client/v4/zones"),
      text("/client/v4/zones/{zone_id}/dns_records"),
    ]
  );
  let port = i64::from(server.address().port());
  for (request, template) in requests
    .iter()
    .zip(["/client/v4/zones", "/client/v4/zones/{zone_id}/dns_records"])
  {
    assert_eq!(request.name, format!("GET {template}"));
    assert_eq!(request.span_kind, SpanKind::Client);
    assert_eq!(attribute(request, "http.request.method"), text("GET"));
    assert_eq!(attribute(request, "server.address"), text("127.0.0.1"));
    assert_eq!(attribute(request, "server.port"), Some(Value::I64(port)));
    assert_eq!(
      attribute(request, "http.response.status_code"),
      Some(Value::I64(200))
    );
    assert_eq!(attribute(request, "http.request.resend_count"), None);
    assert_eq!(request.status, Status::Unset);
  }
}

#[tokio::test]
async fn a_cloudflare_create_is_a_write_span_with_its_request_inside() {
  let (_fake, _server, client) = cloudflare();
  let capture = SpanCapture::start_spans_only();
  let Change::Create(record) = create("new.test.example") else {
    unreachable!()
  };
  client.create(&record).await.unwrap();
  let spans = spans_of(&capture);

  let [write] = named(&spans, "rosddns.provider.write")[..] else {
    panic!("one write span: {spans:?}");
  };
  assert_eq!(write.parent_span_id, SpanId::INVALID);
  assert_eq!(attribute(write, "rosddns.record.action"), text("create"));
  assert_eq!(
    attribute(write, "rosddns.record.name"),
    text("new.test.example")
  );
  assert_eq!(attribute(write, "rosddns.zone"), text("test.example"));
  let methods: Vec<(Option<Value>, Option<Value>)> = children(&spans, write)
    .iter()
    .map(|span| {
      (
        attribute(span, "http.request.method"),
        attribute(span, "url.template"),
      )
    })
    .collect();
  assert_eq!(
    methods,
    [
      (text("GET"), text("/client/v4/zones")),
      (text("POST"), text("/client/v4/zones/{zone_id}/dns_records")),
    ]
  );
  let post = children(&spans, write)[1];
  assert_eq!(post.name, "POST /client/v4/zones/{zone_id}/dns_records");
}

#[tokio::test]
async fn a_refused_batch_marks_its_span_and_holds_the_writes_sent_one_by_one() {
  let (fake, _server, client) = cloudflare();
  fake.fail_batches(400);
  let capture = SpanCapture::start_spans_only();
  client
    .apply(&[create("a.test.example"), create("b.test.example")])
    .await
    .unwrap();
  let spans = spans_of(&capture);

  let [batch] = named(&spans, "rosddns.provider.batch")[..] else {
    panic!("one batch span: {spans:?}");
  };
  assert_eq!(attribute(batch, "rosddns.zone"), text("test.example"));
  assert_eq!(
    attribute(batch, "rosddns.change.creates"),
    Some(Value::I64(2))
  );
  assert_eq!(
    attribute(batch, "rosddns.change.updates"),
    Some(Value::I64(0))
  );
  assert!(matches!(batch.status, Status::Error { .. }));
  assert_eq!(attribute(batch, "error.type"), text("400"));

  let inside = children(&spans, batch);
  let request = inside
    .iter()
    .find(|span| span.span_kind == SpanKind::Client)
    .expect("the batch request");
  assert_eq!(
    attribute(request, "url.template"),
    text("/client/v4/zones/{zone_id}/dns_records/batch")
  );
  assert_eq!(
    attribute(request, "http.response.status_code"),
    Some(Value::I64(400))
  );
  assert_eq!(attribute(request, "error.type"), text("400"));
  let writes: Vec<Option<Value>> = inside
    .iter()
    .filter(|span| span.name == "rosddns.provider.write")
    .map(|span| attribute(span, "rosddns.record.name"))
    .collect();
  assert_eq!(writes, [text("a.test.example"), text("b.test.example")]);
}

#[tokio::test]
async fn a_refused_write_marks_its_span_with_the_kind_of_error() {
  let (fake, _server, client) = cloudflare();
  fake.deny_writes();
  let capture = SpanCapture::start_spans_only();
  let Change::Create(record) = create("denied.test.example") else {
    unreachable!()
  };
  let error = client.create(&record).await.unwrap_err();
  assert!(
    matches!(error, ProviderError::AccessDenied { .. }),
    "{error:?}"
  );
  let spans = spans_of(&capture);

  let [write] = named(&spans, "rosddns.provider.write")[..] else {
    panic!("one write span: {spans:?}");
  };
  assert!(matches!(write.status, Status::Error { .. }));
  assert_eq!(attribute(write, "error.type"), text("access_denied"));
}

#[tokio::test]
async fn a_routeros_read_is_one_request_span_without_the_credentials() {
  let server = TestServer::http(|_| (200, json!([])));
  let client = ROSClient::new(
    ROSAuth::new(server.base(), "reader".into(), PASSWORD.into()),
    TransportPolicy::Http,
  )
  .unwrap();
  let capture = SpanCapture::start_spans_only();
  client.get_addresses().await.unwrap();
  let spans = spans_of(&capture);

  let [request] = &spans[..] else {
    panic!("one span: {spans:?}");
  };
  assert_eq!(request.span_kind, SpanKind::Client);
  assert_eq!(request.name, "GET /rest/ip/address");
  assert_eq!(attribute(request, "http.request.method"), text("GET"));
  assert_eq!(attribute(request, "url.template"), text("/rest/ip/address"));
  assert_eq!(attribute(request, "server.address"), text("127.0.0.1"));
  assert_eq!(
    attribute(request, "http.response.status_code"),
    Some(Value::I64(200))
  );
}

#[tokio::test]
async fn a_routeros_error_status_marks_the_request_span() {
  let server = TestServer::http(|_| (401, json!({"error": 401})));
  let client = ROSClient::new(
    ROSAuth::new(server.base(), "reader".into(), PASSWORD.into()),
    TransportPolicy::Http,
  )
  .unwrap();
  let capture = SpanCapture::start_spans_only();
  assert!(client.get_addresses().await.is_err());
  let spans = spans_of(&capture);

  let [request] = &spans[..] else {
    panic!("one span: {spans:?}");
  };
  assert_eq!(
    attribute(request, "http.response.status_code"),
    Some(Value::I64(401))
  );
  assert!(matches!(request.status, Status::Error { .. }));
  assert_eq!(attribute(request, "error.type"), text("401"));
}
