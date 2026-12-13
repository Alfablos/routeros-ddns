//! The metrics of the RouterOS and Cloudflare clients, observed through an in-memory
//! metric exporter: request durations, limiter waits and HTTP 429 responses.
//!
//! These tests check what our clients record, not the OpenTelemetry crates used to
//! observe it.

mod support;

use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use opentelemetry::KeyValue;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ScopeMetrics};
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, SdkMeterProvider};
use routeros_ddns::ddns::state::RecordKey;
use routeros_ddns::provider::{Provider, RequestLimit, RequestLimits};
use routeros_ddns::routeros::{ROSAuth, ROSClient};
use routeros_ddns::telemetry::metrics::ATTRIBUTES;
use routeros_ddns::transport::TransportPolicy;
use routeros_ddns_providers::cloudflare::{CloudFlareClient, CloudflareAuth};
use serde_json::json;
use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use support::{FakeCloudflare, TestServer};

/// One test at a time: the global meter provider belongs to the whole process.
static TURN: Mutex<()> = Mutex::new(());

/// The metrics recorded while it lives.
struct Capture {
  exporter: InMemoryMetricExporter,
  provider: SdkMeterProvider,
  _turn: MutexGuard<'static, ()>,
}

impl Capture {
  #[expect(
    clippy::disallowed_methods,
    reason = "a test is a program: it installs the meter provider it reads"
  )]
  fn start() -> Self {
    let turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    let exporter = InMemoryMetricExporter::default();
    let provider = SdkMeterProvider::builder()
      .with_periodic_exporter(exporter.clone())
      .build();
    opentelemetry::global::set_meter_provider(provider.clone());
    Self {
      exporter,
      provider,
      _turn: turn,
    }
  }

  /// Every series as `name [unit] key=value,…` with its value: a sum, a gauge, or the
  /// number of measurements and their sum for a histogram. Also checks that every
  /// attribute key is an allowed one.
  fn series(&self) -> BTreeMap<String, (u64, f64)> {
    self.exporter.reset();
    self.provider.force_flush().expect("flush");
    let mut series = BTreeMap::new();
    for resource in self.exporter.get_finished_metrics().expect("metrics") {
      for metric in resource.scope_metrics().flat_map(ScopeMetrics::metrics) {
        let mut add = |attributes: Vec<&KeyValue>, value: (u64, f64)| {
          let mut text: Vec<String> = attributes
            .iter()
            .map(|attribute| {
              let key = attribute.key.as_str();
              assert!(ATTRIBUTES.contains(&key), "{key} of {}", metric.name());
              format!("{key}={}", attribute.value)
            })
            .collect();
          text.sort();
          let name = format!("{} [{}] {}", metric.name(), metric.unit(), text.join(","));
          series.insert(name.trim_end().to_string(), value);
        };
        match metric.data() {
          AggregatedMetrics::U64(MetricData::Sum(sum)) => {
            for point in sum.data_points() {
              add(point.attributes().collect(), (point.value(), 0.0));
            }
          }
          AggregatedMetrics::U64(MetricData::Gauge(gauge)) => {
            for point in gauge.data_points() {
              add(point.attributes().collect(), (point.value(), 0.0));
            }
          }
          AggregatedMetrics::F64(MetricData::Histogram(histogram)) => {
            for point in histogram.data_points() {
              add(point.attributes().collect(), (point.count(), point.sum()));
            }
          }
          _ => panic!("unexpected instrument type of {}", metric.name()),
        }
      }
    }
    series
  }

  /// The series whose name starts with `prefix`, without the sum of histograms.
  fn counts(&self, prefix: &str) -> Vec<(String, u64)> {
    self
      .series()
      .into_iter()
      .filter(|(name, _)| name.starts_with(prefix))
      .map(|(name, (count, _))| (name, count))
      .collect()
  }
}

fn expected(series: &[(&str, u64)]) -> Vec<(String, u64)> {
  series
    .iter()
    .map(|(name, value)| (name.to_string(), *value))
    .collect()
}

fn client(server: &TestServer, limits: RequestLimits) -> CloudFlareClient {
  let auth: CloudflareAuth = "token:test.example:metric-test-token".parse().unwrap();
  CloudFlareClient::new(
    auth,
    Some(&format!("{}/client/v4", server.base())),
    TransportPolicy::Http,
  )
  .unwrap()
  .with_request_limits(limits)
  .unwrap()
}

fn one_request_per(per: Duration) -> RequestLimits {
  RequestLimits::Custom(vec![RequestLimit {
    requests: NonZeroU32::MIN,
    per,
  }])
}

fn names() -> [RecordKey; 1] {
  [RecordKey::new("home.test.example", 4)]
}

/// A fake Cloudflare API that refuses its first request with HTTP 429.
fn throttling_server() -> TestServer {
  let handler = FakeCloudflare::new(&[("zone-test", "test.example")]).handler();
  let refused = AtomicBool::new(false);
  TestServer::http_response(move |request| {
    if !refused.swap(true, Ordering::SeqCst) {
      return (
        StatusCode::TOO_MANY_REQUESTS,
        [(header::RETRY_AFTER, "0")],
        axum::Json(json!({"success": false, "errors": [{"code": 10000}]})),
      )
        .into_response();
    }
    let (status, body) = handler(request);
    (StatusCode::from_u16(status).unwrap(), axum::Json(body)).into_response()
  })
}

#[tokio::test]
async fn each_request_attempt_is_recorded_with_its_template_and_status() {
  let capture = Capture::start();
  let server = throttling_server();
  let cloudflare = client(&server, RequestLimits::Declared);
  assert!(cloudflare.read(&names()).await.unwrap().failures.is_empty());
  let router_server = TestServer::http(|_| (401, json!({"error": 401})));
  let router = ROSClient::new(
    ROSAuth::new(router_server.base(), "reader".into(), "password".into()),
    TransportPolicy::Http,
  )
  .unwrap();
  assert!(router.get_addresses().await.is_err());
  let (api, rest) = (server.address().port(), router_server.address().port());
  assert_eq!(
    capture.counts("http."),
    expected(&[
      (
        &format!(
          "http.client.request.duration [s] error.type=401,http.request.method=GET,http.response.status_code=401,server.address=127.0.0.1,server.port={rest},url.template=/rest/ip/address"
        ),
        1
      ),
      (
        &format!(
          "http.client.request.duration [s] error.type=429,http.request.method=GET,http.response.status_code=429,server.address=127.0.0.1,server.port={api},url.template=/client/v4/zones"
        ),
        1
      ),
      (
        &format!(
          "http.client.request.duration [s] http.request.method=GET,http.response.status_code=200,server.address=127.0.0.1,server.port={api},url.template=/client/v4/zones"
        ),
        1
      ),
      (
        &format!(
          "http.client.request.duration [s] http.request.method=GET,http.response.status_code=200,server.address=127.0.0.1,server.port={api},url.template=/client/v4/zones/{{zone_id}}/dns_records"
        ),
        1
      ),
    ])
  );
}

#[tokio::test]
async fn a_request_without_a_response_is_recorded_with_the_kind_of_failure() {
  let capture = Capture::start();
  // A port that nothing listens on: bound, then released.
  let address = std::net::TcpListener::bind("127.0.0.1:0")
    .unwrap()
    .local_addr()
    .unwrap();
  let router = ROSClient::new(
    ROSAuth::new(
      format!("http://{address}"),
      "reader".into(),
      "password".into(),
    ),
    TransportPolicy::Http,
  )
  .unwrap();
  assert!(router.get_addresses().await.is_err());
  assert_eq!(
    capture.counts("http."),
    expected(&[(
      &format!(
        "http.client.request.duration [s] error.type=connect,http.request.method=GET,server.address=127.0.0.1,server.port={},url.template=/rest/ip/address",
        address.port()
      ),
      1
    )])
  );
}

#[tokio::test]
async fn a_429_is_counted_by_whether_our_own_requests_explain_it() {
  for (limits, explained) in [
    // One request sent, 1,199 left.
    (RequestLimits::Declared, "no"),
    // The refused request used up the limit.
    (one_request_per(Duration::from_millis(200)), "yes"),
    // No limiter, no count.
    (RequestLimits::Off, "unknown"),
  ] {
    let capture = Capture::start();
    let server = throttling_server();
    client(&server, limits).read(&names()).await.unwrap();
    let series = format!(
      "rosddns.provider.throttled [{{response}}] rosddns.provider.name=cloudflare,rosddns.throttled.explained={explained}"
    );
    assert_eq!(
      capture.counts("rosddns.provider.throttled"),
      expected(&[(&series, 1)])
    );
  }
}

#[tokio::test]
async fn the_limiter_wait_is_recorded_for_every_request_that_passes_it() {
  let series = "rosddns.limiter.wait.duration [s] rosddns.provider.name=cloudflare";
  let fake = FakeCloudflare::new(&[("zone-test", "test.example")]);
  let server = TestServer::http(fake.handler());
  {
    let capture = Capture::start();
    // Two requests: the first passes at once, the second waits for the window.
    client(&server, one_request_per(Duration::from_secs(1)))
      .read(&names())
      .await
      .unwrap();
    let (count, waited) = capture.series()[series];
    assert_eq!(count, 2);
    assert!((0.5..1.5).contains(&waited), "waited {waited} s");
  }
  let capture = Capture::start();
  client(&server, RequestLimits::Off)
    .read(&names())
    .await
    .unwrap();
  assert!(!capture.series().contains_key(series));
}
