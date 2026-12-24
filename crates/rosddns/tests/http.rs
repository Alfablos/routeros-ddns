//! Full cycles over real HTTP against fake RouterOS and Cloudflare servers:
//! authentication, drift, failure and recovery, and proof that invalid
//! declarations never reach the provider and that a `DryRun` cycle sends only reads.

use rosddns_config::configuration::{self, RawConfig, RawDnsConfig, RawTransport};
use routeros_ddns::db::{Store, SurrealStore};
use routeros_ddns::ddns::state::{Declaration, RecordKey, Source};
use routeros_ddns::ddns::{
  CycleOptions, CycleReport, DDNSController, OverlapPolicy, RecordAction, RecordReport,
};
use routeros_ddns::provider::{SettingChange, SettingValue};
use routeros_ddns::routeros::{ROSAuth, ROSClient, TransportPolicy};
use routeros_ddns_providers::cloudflare::CloudFlareClient;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use test_support::http::{
  FakeCloudflare, FakeRouterOS, Request, TestServer, cloudflare_credentials,
};

const ROUTER_PASSWORD: &str = "cli-router-secret-never-log";
const GLOBAL_KEY: &str = "cli-global-secret-never-log";
const ZONE_TOKEN: &str = "cli-zone-secret-never-log";
const TARGET: &str = "198.51.100.10";
const HOME: &str = "home.example.com";

struct Endpoint {
  server: TestServer,
  router: FakeRouterOS,
  cloudflare: FakeCloudflare,
}

impl Endpoint {
  fn new(annotation: &str, records: Vec<Value>) -> Self {
    let router = FakeRouterOS::new("wan", &format!("{TARGET}/24")).with_comment(annotation);
    router.set_read_only(true);
    let cloudflare = FakeCloudflare::new(&[("zone-example", "example.com")]);
    cloudflare.set_read_only(true);
    cloudflare.set_records("zone-example", records);
    let server = TestServer::router_and_cloudflare(&router, &cloudflare);
    Self {
      server,
      router,
      cloudflare,
    }
  }

  async fn controller(
    &self,
    token: bool,
    options: CycleOptions,
    declarations: Vec<Declaration>,
    store: Arc<SurrealStore>,
  ) -> DDNSController<SurrealStore, ROSClient, CloudFlareClient> {
    let (method, zone, credential) = if token {
      ("api_token", "example.com", ZONE_TOKEN.to_owned())
    } else {
      (
        "global_api_key",
        "global",
        format!("operator@example.com:{GLOBAL_KEY}"),
      )
    };
    let config = RawConfig {
      dns: RawDnsConfig {
        provider: Some("cloudflare".into()),
        endpoint: Some(format!("{}/client/v4", self.server.base())),
        credentials: Some(cloudflare_credentials(method, &json!({zone: credential}))),
      },
      provider_transport: RawTransport {
        allow_http: Some(true),
        ..Default::default()
      },
      ..Default::default()
    };
    let provider = Arc::new(configuration::provider_from_config(&config).unwrap());
    let router = Arc::new(
      ROSClient::new(
        ROSAuth::new(self.server.base(), "fixture".into(), ROUTER_PASSWORD.into()),
        TransportPolicy::Http,
      )
      .unwrap(),
    );
    DDNSController::new(store, router, provider, options, declarations)
      .await
      .unwrap()
  }

  fn provider_requests(&self) -> Vec<Request> {
    self
      .server
      .requests()
      .into_iter()
      .filter(|request| request.path.starts_with("/client/v4/"))
      .collect()
  }

  fn assert_reads_since(&self, start: usize, names: &[&str]) {
    let requests = self.server.requests();
    let fresh = &requests[start..];
    assert!(
      fresh.iter().all(|request| request.method == "GET"),
      "mutation attempted: {fresh:?}"
    );
    let provider: Vec<_> = fresh
      .iter()
      .filter(|request| request.path.ends_with("/dns_records"))
      .collect();
    assert!(!provider.is_empty(), "provider was not read: {fresh:?}");
    for name in names {
      assert!(
        provider.iter().any(|request| request
          .url()
          .query_pairs()
          .any(|(key, value)| (key == "name" || key == "name.exact") && value == *name)),
        "record not read: {name}; {provider:?}"
      );
    }
  }
}

fn record(name: &str, address: &str) -> Value {
  json!({"id": format!("record-{name}"), "name": name, "type": "A", "content": address,
    "ttl": 60, "proxied": false, "comment": "", "tags": []})
}

fn declaration(name: &str, interface: &str, explicit: bool) -> Declaration {
  let declaration = Declaration::new(RecordKey::new(name, 4), interface, Source::CLI);
  if explicit {
    declaration.with_settings(
      Some(60),
      Some(false),
      BTreeMap::from([
        (
          "proxied".into(),
          SettingChange::Set(SettingValue::Bool(false)),
        ),
        ("comment".into(), SettingChange::Remove),
      ]),
    )
  } else {
    declaration
  }
}

fn result<'a>(report: &'a CycleReport, name: &str) -> &'a RecordReport {
  report
    .records()
    .iter()
    .find(|record| record.key() == &RecordKey::new(name, 4))
    .unwrap()
}

async fn cycle(
  controller: &mut DDNSController<SurrealStore, ROSClient, CloudFlareClient>,
  store: &SurrealStore,
) -> CycleReport {
  let report = controller.sync().await.unwrap();
  let rendered = report.render(None, true);
  let persisted = serde_json::to_string(&store.load().await.unwrap()).unwrap();
  for secret in [ROUTER_PASSWORD, GLOBAL_KEY, ZONE_TOKEN] {
    assert!(!rendered.contains(secret), "report exposed a secret");
    assert!(!persisted.contains(secret), "snapshot exposed a secret");
  }
  report
}

#[tokio::test]
async fn global_and_token_reads_authenticate_matching_explicit_settings_without_writes() {
  for token in [false, true] {
    let endpoint = Endpoint::new("", vec![record(HOME, TARGET)]);
    let store = Arc::new(SurrealStore::memory().await.unwrap());
    let mut controller = endpoint
      .controller(
        token,
        CycleOptions::default(),
        vec![declaration(HOME, "wan", true)],
        store.clone(),
      )
      .await;
    let report = cycle(&mut controller, &store).await;
    assert_eq!(result(&report, HOME).action(), RecordAction::Unchanged);
    assert!(result(&report, HOME).differences().is_empty());
    endpoint.assert_reads_since(0, &[HOME]);
    for request in endpoint.provider_requests() {
      if token {
        assert_eq!(
          request.headers.get("authorization"),
          Some(&format!("Bearer {ZONE_TOKEN}"))
        );
        assert!(!request.headers.contains_key("x-auth-key"));
        assert!(!request.headers.contains_key("x-auth-email"));
      } else {
        assert_eq!(
          request.headers.get("x-auth-key").map(String::as_str),
          Some(GLOBAL_KEY)
        );
        assert_eq!(
          request.headers.get("x-auth-email").map(String::as_str),
          Some("operator@example.com")
        );
        assert!(!request.headers.contains_key("authorization"));
      }
    }
  }
}

#[tokio::test]
async fn real_http_cycles_distinguish_drift_failure_absence_and_router_recovery_then_removal() {
  let endpoint = Endpoint::new("@ddns(home.example.com)", vec![record(HOME, TARGET)]);
  let store = Arc::new(SurrealStore::memory().await.unwrap());
  let mut controller = endpoint
    .controller(true, CycleOptions::default(), Vec::new(), store.clone())
    .await;
  let initial = cycle(&mut controller, &store).await;
  assert_eq!(result(&initial, HOME).action(), RecordAction::Unchanged);
  endpoint.assert_reads_since(0, &[HOME]);

  endpoint
    .cloudflare
    .set_records("zone-example", vec![record(HOME, "198.51.100.9")]);
  let start = endpoint.server.requests().len();
  let drift = cycle(&mut controller, &store).await;
  assert_eq!(result(&drift, HOME).action(), RecordAction::Update);
  assert_eq!(
    result(&drift, HOME).observed().value().unwrap()[0].address(),
    "198.51.100.9".parse::<std::net::IpAddr>().unwrap()
  );
  endpoint.assert_reads_since(start, &[HOME]);

  endpoint.cloudflare.set_read_failure(Some(503));
  let start = endpoint.server.requests().len();
  let failed = cycle(&mut controller, &store).await;
  assert_eq!(result(&failed, HOME).action(), RecordAction::Blocked);
  assert!(result(&failed, HOME).observed().error().is_some());
  assert_eq!(
    result(&failed, HOME).observed().value(),
    result(&drift, HOME).observed().value()
  );
  assert!(result(&failed, HOME).differences().is_empty());
  endpoint.assert_reads_since(start, &[HOME]);

  endpoint.cloudflare.set_read_failure(None);
  endpoint.cloudflare.clear_records();
  let start = endpoint.server.requests().len();
  let absent = cycle(&mut controller, &store).await;
  assert_eq!(result(&absent, HOME).action(), RecordAction::Create);
  assert!(result(&absent, HOME).observed().value().unwrap().is_empty());
  assert!(result(&absent, HOME).observed().error().is_none());
  endpoint.assert_reads_since(start, &[HOME]);

  endpoint.router.set_failure(Some(503));
  let start = endpoint.server.requests().len();
  let router_failed = cycle(&mut controller, &store).await;
  assert_eq!(result(&router_failed, HOME).action(), RecordAction::Blocked);
  assert!(
    result(&router_failed, HOME)
      .desired()
      .unwrap()
      .address()
      .is_none()
  );
  let state = store.load().await.unwrap();
  assert_eq!(state.declarations().len(), 1);
  assert!(state.unmanaged().is_empty());
  assert!(state.router().error().is_some());
  endpoint.assert_reads_since(start, &[HOME]);

  endpoint.router.set_failure(None);
  endpoint
    .cloudflare
    .set_records("zone-example", vec![record(HOME, TARGET)]);
  let start = endpoint.server.requests().len();
  let recovered = cycle(&mut controller, &store).await;
  assert_eq!(result(&recovered, HOME).action(), RecordAction::Unchanged);
  assert_eq!(
    result(&recovered, HOME).desired().unwrap().address(),
    Some(TARGET.parse().unwrap())
  );
  assert!(store.load().await.unwrap().router().error().is_none());
  endpoint.assert_reads_since(start, &[HOME]);

  endpoint.router.set_comment("");
  let start = endpoint.server.requests().len();
  let removed = cycle(&mut controller, &store).await;
  assert_eq!(result(&removed, HOME).action(), RecordAction::LeftUnmanaged);
  assert!(result(&removed, HOME).desired().is_none());
  let state = store.load().await.unwrap();
  assert!(state.declarations().is_empty());
  assert!(state.desired().is_empty());
  assert!(state.unmanaged().contains(&RecordKey::new(HOME, 4)));
  endpoint.assert_reads_since(start, &[HOME]);
}

fn merge_by_priority() -> CycleOptions {
  CycleOptions::default().with_overlap_policy(OverlapPolicy::MergeByPriority)
}

#[tokio::test]
async fn invalid_live_overlap_and_competing_interfaces_never_reach_provider_http() {
  for (options, interface) in [
    (CycleOptions::default(), "wan"),
    (merge_by_priority(), "other"),
  ] {
    let endpoint = Endpoint::new("@ddns(home.example.com)", Vec::new());
    let store = Arc::new(SurrealStore::memory().await.unwrap());
    let mut controller = endpoint
      .controller(
        false,
        options,
        vec![declaration(HOME, interface, false)],
        store.clone(),
      )
      .await;
    // The record is blocked with a user error; the cycle itself is accepted.
    let report = controller.sync().await.unwrap();
    assert_eq!(result(&report, HOME).action(), RecordAction::Blocked);
    let error = report
      .errors()
      .iter()
      .map(|error| error.message().to_string())
      .collect::<Vec<_>>()
      .join("\n");
    assert!(error.contains(HOME));
    if interface == "wan" {
      assert!(error.contains("CLI"));
      assert!(error.contains("Annotation"));
    } else {
      assert!(error.contains("wan"));
      assert!(error.contains("other"));
    }
    // A name with a configuration error is never read.
    assert!(endpoint.provider_requests().is_empty());
  }
}
