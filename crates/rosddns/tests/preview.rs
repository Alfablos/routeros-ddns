//! Preview against normal runs: the same proposals and blocking, the exact
//! `Change` values a normal run applies, no writes to stored state, and a normal
//! cycle that sends one batch to a stateful fake Cloudflare API while preview
//! only reads.

mod support;

use rosddns_config::configuration::{self, RawConfig, RawDnsConfig, RawTransport};
use routeros_ddns::db::{Store, SurrealStore};
use routeros_ddns::ddns::state::Source;
use routeros_ddns::ddns::state::{CurrentState, Declaration, RecordKey};
use routeros_ddns::ddns::{
  CycleOptions, CycleReport, DDNSController, FieldValue, RecordAction, RecordReport, WriteStatus,
};
use routeros_ddns::provider::{
  Change, NewRecord, RecordChange, RecordId, SettingChange, SettingValue,
};
use routeros_ddns::routeros::{ROSAuth, ROSClient, TransportPolicy};
use routeros_ddns_providers::cloudflare::CloudFlareClient;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::Mutex;
use support::TestServer;
use surrealdb::Surreal;
use surrealdb::engine::any::{self, Any};

const ADDRESS: &str = "198.51.100.10";
const OLD_ADDRESS: &str = "198.51.100.9";

#[derive(Clone)]
struct Responses {
  annotation: String,
  addresses: Vec<Value>,
  records: Vec<Value>,
  provider_failure: bool,
}

impl Responses {
  fn new(records: Vec<Value>) -> Self {
    Self {
      annotation: String::new(),
      addresses: vec![json!({".id": "*2", "interface": "wan", "disabled": "false",
        "address": format!("{ADDRESS}/24")})],
      records,
      provider_failure: false,
    }
  }
}

struct Endpoint {
  server: TestServer,
  responses: Arc<Mutex<Responses>>,
}

impl Endpoint {
  fn new(responses: Responses) -> Self {
    let responses = Arc::new(Mutex::new(responses));
    let server_responses = responses.clone();
    let server = TestServer::http(move |request| {
      let url = request.url();
      let responses = server_responses.lock().unwrap().clone();
      if request.method != "GET" {
        (405, json!({"error": "mutations are forbidden"}))
      } else {
        match url.path() {
          "/rest/interface" => (
            200,
            json!([{".id": "*1", "name": "wan",
            "disabled": "false", "comment": responses.annotation}]),
          ),
          "/rest/ip/address" => (200, json!(responses.addresses)),
          "/client/v4/zones" => (
            200,
            cloudflare(json!([
              {"id": "zone-example", "name": "example.com"}
            ])),
          ),
          "/client/v4/zones/zone-example/dns_records" if responses.provider_failure => (
            503,
            json!({"success": false, "errors": [{"code": 1000}], "result": null}),
          ),
          "/client/v4/zones/zone-example/dns_records" => {
            let names: Vec<_> = url
              .query_pairs()
              .filter(|(key, _)| key == "name" || key == "name.exact")
              .map(|(_, value)| value.into_owned())
              .collect();
            let selected: Vec<_> = responses
              .records
              .into_iter()
              .filter(|record| {
                names.is_empty() || names.iter().any(|name| record["name"] == name.as_str())
              })
              .collect();
            (200, cloudflare(json!(selected)))
          }
          _ => (404, json!({"error": "unexpected fixture path"})),
        }
      }
    });
    Self { server, responses }
  }

  fn base(&self) -> String {
    self.server.base()
  }

  fn config(&self, secret: &str) -> RawConfig {
    RawConfig {
      dns: RawDnsConfig {
        provider: Some("cloudflare".into()),
        endpoint: Some(format!("{}/client/v4", self.base())),
        credentials: Some(format!("global:operator@example.com:{secret}")),
      },
      provider_transport: RawTransport {
        allow_http: Some(true),
        ..Default::default()
      },
      ..Default::default()
    }
  }

  async fn controller(
    &self,
    store: Arc<SurrealStore>,
    declarations: Vec<Declaration>,
  ) -> DDNSController<SurrealStore, ROSClient, CloudFlareClient> {
    let router = Arc::new(
      ROSClient::new(
        ROSAuth::new(self.base(), "fixture".into(), "router-secret".into()),
        TransportPolicy::Http,
      )
      .unwrap(),
    );
    let provider =
      Arc::new(configuration::provider_from_config(&self.config("provider-secret")).unwrap());
    DDNSController::new(
      store,
      router,
      provider,
      CycleOptions::default(),
      declarations,
    )
    .await
    .unwrap()
  }

  fn assert_read_only(&self) {
    let requests = self.server.requests();
    let provider: Vec<_> = requests
      .iter()
      .filter(|request| request.path.starts_with("/client/v4/"))
      .collect();
    assert!(
      provider
        .iter()
        .any(|request| request.path.contains("/dns_records")),
      "records endpoint not exercised: {requests:?}"
    );
    assert!(
      provider.iter().all(|request| request.method == "GET"),
      "provider mutation attempted: {requests:?}"
    );
    assert!(
      requests.iter().all(|request| request.method == "GET"),
      "router mutation attempted: {requests:?}"
    );
  }
}

fn cloudflare(records: Value) -> Value {
  let count = records.as_array().unwrap().len();
  json!({"success": true, "errors": [], "messages": [], "result": records,
    "result_info": {"page": 1, "total_pages": 1, "per_page": 50, "count": count, "total_count": count}})
}

fn record(name: &str, address: &str, ttl: u32, proxied: bool, comment: &str) -> Value {
  json!({"id": format!("record-{name}"), "name": name, "type": "A", "content": address,
    "ttl": ttl, "proxied": proxied, "comment": comment, "tags": []})
}

fn declaration(
  name: &str,
  ttl: Option<u32>,
  proxied: Option<bool>,
  comment: Option<&str>,
) -> Declaration {
  let mut settings = BTreeMap::new();
  if let Some(proxied) = proxied {
    settings.insert(
      "proxied".into(),
      SettingChange::Set(SettingValue::Bool(proxied)),
    );
  }
  if let Some(comment) = comment {
    let value = if comment.is_empty() {
      SettingChange::Remove
    } else {
      SettingChange::Set(SettingValue::Text(comment.into()))
    };
    settings.insert("comment".into(), value);
  }
  Declaration::new(RecordKey::new(name, 4), "wan", Source::CLI).with_settings(
    ttl,
    Some(false),
    settings,
  )
}

fn result<'a>(report: &'a CycleReport, name: &str) -> &'a RecordReport {
  report
    .records()
    .iter()
    .find(|record| record.key() == &RecordKey::new(name, 4))
    .unwrap()
}

fn difference(record: &RecordReport, field: &str, observed: FieldValue, requested: FieldValue) {
  let difference = record
    .differences()
    .iter()
    .find(|difference| difference.field() == field)
    .unwrap();
  assert_eq!(difference.observed(), &observed);
  assert_eq!(difference.requested(), &requested);
}

async fn source() -> (Arc<Surreal<Any>>, Arc<SurrealStore>) {
  let db = Arc::new(any::connect("memory").await.unwrap());
  db.use_ns("preview-tests").use_db("source").await.unwrap();
  let store = Arc::new(SurrealStore::open(db.clone()).await.unwrap());
  (db, store)
}

/// Start the normal controller from the same snapshot rather than sharing the
/// source connection: normal publication must not mask writes by preview.
async fn pair(
  endpoint: &Endpoint,
  db: Arc<Surreal<Any>>,
  state: &CurrentState,
  declarations: Vec<Declaration>,
) -> (
  DDNSController<SurrealStore, ROSClient, CloudFlareClient>,
  DDNSController<SurrealStore, ROSClient, CloudFlareClient>,
  Arc<SurrealStore>,
) {
  let preview = Arc::new(SurrealStore::preview(db).await.unwrap());
  assert_eq!(&preview.load().await.unwrap(), state);
  let normal = Arc::new(SurrealStore::memory().await.unwrap());
  normal.save(state).await.unwrap();
  (
    endpoint
      .controller(preview.clone(), declarations.clone())
      .await,
    endpoint.controller(normal, declarations).await,
    preview,
  )
}

#[tokio::test]
async fn preview_matches_normal_proposals_repeated_reads_and_restart_removal_without_source_writes()
{
  let endpoint = Endpoint::new(Responses::new(vec![
    record(
      "change.example.com",
      OLD_ADDRESS,
      300,
      true,
      "provider-owned",
    ),
    record("keep.example.com", ADDRESS, 300, true, "provider-owned"),
    record("retired.example.com", ADDRESS, 300, true, "retained"),
  ]));
  let (db, source) = source().await;
  let credentials = configuration::provider_metadata(&endpoint.config("provider-secret")).unwrap();
  source.check_provider(&credentials).await.unwrap();
  // This persisted declaration is deliberately omitted when preview restarts.
  let mut seed = endpoint
    .controller(
      source.clone(),
      vec![declaration("retired.example.com", None, None, None)],
    )
    .await;
  seed.sync().await.unwrap();
  drop(seed);
  let before = source.load().await.unwrap();
  let credentials_row = || async {
    db.query("SELECT * FROM credentials;")
      .await
      .unwrap()
      .take::<surrealdb::types::Value>(0)
      .unwrap()
  };
  let credentials_before = credentials_row().await;
  let declarations = vec![
    declaration("new.example.com", None, None, None),
    declaration("change.example.com", Some(60), Some(false), Some("")),
    declaration("keep.example.com", None, None, None),
  ];
  let (mut preview, mut normal, isolated) =
    pair(&endpoint, db.clone(), &before, declarations).await;
  let rotated = configuration::provider_metadata(&endpoint.config("rotated-secret")).unwrap();
  isolated.check_provider(&rotated).await.unwrap();
  let first = preview.sync().await.unwrap();
  assert_eq!(first, normal.sync().await.unwrap());
  assert_eq!(
    result(&first, "new.example.com").action(),
    RecordAction::Create
  );
  assert_eq!(
    result(&first, "new.example.com")
      .create_defaults()
      .unwrap()
      .ttl(),
    Some(1)
  );
  let change = result(&first, "change.example.com");
  assert_eq!(change.action(), RecordAction::Update);
  assert_eq!(change.differences().len(), 4);
  difference(
    change,
    "address",
    FieldValue::Text(OLD_ADDRESS.into()),
    FieldValue::Text(ADDRESS.into()),
  );
  difference(
    change,
    "ttl",
    FieldValue::Number(300),
    FieldValue::Number(60),
  );
  difference(
    change,
    "proxied",
    FieldValue::Boolean(true),
    FieldValue::Boolean(false),
  );
  difference(
    change,
    "comment",
    FieldValue::Text("provider-owned".into()),
    FieldValue::Removed,
  );
  let keep = result(&first, "keep.example.com");
  assert_eq!(keep.action(), RecordAction::Unchanged);
  assert!(keep.differences().is_empty());
  let desired = keep.desired().unwrap();
  assert_eq!((desired.ttl(), desired.settings().is_empty()), (None, true));
  let retired = result(&first, "retired.example.com");
  assert_eq!(retired.action(), RecordAction::LeftUnmanaged);
  assert!(retired.desired().is_none());
  assert_eq!(source.load().await.unwrap(), before);
  // A proposal is not an observation: unchanged provider replies must still
  // produce the same create/update proposals on every fresh read.
  let second = preview.sync().await.unwrap();
  assert_eq!(second, normal.sync().await.unwrap());
  assert_eq!(second, first);
  assert_eq!(
    result(&second, "change.example.com").observed(),
    change.observed()
  );
  assert_eq!(source.load().await.unwrap(), before);
  assert_eq!(credentials_row().await, credentials_before);
  endpoint.assert_read_only();
}

#[tokio::test]
async fn preview_matches_normal_annotation_removal_and_keeps_seeded_source_state() {
  let mut responses = Responses::new(vec![record(
    "annotation.example.com",
    ADDRESS,
    60,
    false,
    "",
  )]);
  responses.annotation =
    "@ddns(annotation.example.com<ttl=60;proxied=false;comment=;NoDelete=false>)".into();
  let endpoint = Endpoint::new(responses);
  let (db, source) = source().await;
  let mut seed = endpoint.controller(source.clone(), Vec::new()).await;
  assert_eq!(
    result(&seed.sync().await.unwrap(), "annotation.example.com").action(),
    RecordAction::Unchanged
  );
  drop(seed);
  let before = source.load().await.unwrap();
  let (mut preview, mut normal, _) = pair(&endpoint, db, &before, Vec::new()).await;
  let present = preview.sync().await.unwrap();
  assert_eq!(present, normal.sync().await.unwrap());
  assert_eq!(
    result(&present, "annotation.example.com").action(),
    RecordAction::Unchanged
  );
  assert_eq!(source.load().await.unwrap(), before);
  endpoint.responses.lock().unwrap().annotation.clear();
  let removed = preview.sync().await.unwrap();
  assert_eq!(removed, normal.sync().await.unwrap());
  let annotation = result(&removed, "annotation.example.com");
  assert_eq!(annotation.action(), RecordAction::LeftUnmanaged);
  assert!(annotation.desired().is_none());
  assert!(annotation.declarations().is_empty());
  assert_eq!(source.load().await.unwrap(), before);
  endpoint.assert_read_only();
}

#[tokio::test]
async fn preview_matches_normal_blocking_for_unavailable_addresses_and_failed_provider_reads() {
  let endpoint = Endpoint::new(Responses::new(vec![record(
    "home.example.com",
    OLD_ADDRESS,
    300,
    false,
    "old",
  )]));
  let (db, source) = source().await;
  let declarations = vec![declaration("home.example.com", None, None, None)];
  let mut seed = endpoint
    .controller(source.clone(), declarations.clone())
    .await;
  seed.sync().await.unwrap();
  drop(seed);
  let before = source.load().await.unwrap();
  let (mut preview, mut normal, _) = pair(&endpoint, db, &before, declarations).await;
  endpoint.responses.lock().unwrap().addresses.clear();
  let unavailable = preview.sync().await.unwrap();
  assert_eq!(unavailable, normal.sync().await.unwrap());
  let home = result(&unavailable, "home.example.com");
  assert_eq!(home.action(), RecordAction::Blocked);
  assert!(home.desired().unwrap().address().is_none());
  assert!(home.reason().is_some());
  assert!(home.differences().is_empty());
  assert_eq!(source.load().await.unwrap(), before);
  {
    let mut responses = endpoint.responses.lock().unwrap();
    responses.addresses = Responses::new(Vec::new()).addresses;
    responses.provider_failure = true;
  }
  let failed = preview.sync().await.unwrap();
  assert_eq!(failed, normal.sync().await.unwrap());
  let home = result(&failed, "home.example.com");
  assert_eq!(home.action(), RecordAction::Blocked);
  assert_eq!(
    home.desired().unwrap().address(),
    Some(ADDRESS.parse().unwrap())
  );
  assert!(home.reason().is_some());
  assert!(home.differences().is_empty());
  assert_ne!(
    home.observed(),
    result(&unavailable, "home.example.com").observed()
  );
  assert!(home.observed().error().is_some());
  assert_eq!(
    home.observed().value(),
    result(&unavailable, "home.example.com").observed().value()
  );
  let retained = home.observed().value().unwrap();
  assert_eq!(retained.len(), 1);
  assert_eq!(
    retained[0].address(),
    OLD_ADDRESS.parse::<std::net::IpAddr>().unwrap()
  );
  assert_eq!(source.load().await.unwrap(), before);
  endpoint.assert_read_only();
}

#[tokio::test]
async fn preview_builds_the_update_a_later_epic_will_apply_and_renders_it() {
  // `home.example.com` points to the old address with `comment: old`; the
  // annotation clears the comment and RouterOS reports a new address.
  let mut responses = Responses::new(vec![record(
    "home.example.com",
    OLD_ADDRESS,
    60,
    false,
    "old",
  )]);
  responses.annotation = "@ddns(home.example.com<comment=>)".into();
  let endpoint = Endpoint::new(responses);
  let (db, source) = source().await;
  let before = source.load().await.unwrap();
  let (mut preview, mut normal, _) = pair(&endpoint, db, &before, Vec::new()).await;
  let report = preview.sync().await.unwrap();
  assert_eq!(report, normal.sync().await.unwrap());
  let home = result(&report, "home.example.com");
  assert_eq!(home.action(), RecordAction::Update);
  // Only the changed fields; the cleared comment is a removal, never `""`.
  assert_eq!(
    home.change(),
    Some(&Change::Update(
      RecordId::new("zone-example/record-home.example.com"),
      RecordChange {
        address: Some(ADDRESS.parse().unwrap()),
        ttl: None,
        settings: BTreeMap::from([("comment".to_string(), SettingChange::Remove)]),
      },
    ))
  );
  let text = report.render(None, true);
  assert!(
    text.contains(&format!(
      "  Proposed change (unapplied): update zone-example/record-home.example.com: \
       address \"{OLD_ADDRESS}\" -> \"{ADDRESS}\", comment removed\n"
    )),
    "{text}"
  );
  assert_eq!(source.load().await.unwrap(), before);
  endpoint.assert_read_only();
}

#[tokio::test]
async fn preview_builds_the_create_with_the_labelled_provider_defaults() {
  let mut responses = Responses::new(Vec::new());
  responses.annotation = "@ddns(new.example.com<comment=;proxied>)".into();
  let endpoint = Endpoint::new(responses);
  let (db, source) = source().await;
  let before = source.load().await.unwrap();
  let (mut preview, _, _) = pair(&endpoint, db, &before, Vec::new()).await;
  let report = preview.sync().await.unwrap();
  let new = result(&report, "new.example.com");
  assert_eq!(new.action(), RecordAction::Create);
  // A cleared comment is left out of a new record; the TTL is Cloudflare's default.
  assert_eq!(
    new.change(),
    Some(&Change::Create(NewRecord {
      key: RecordKey::new("new.example.com", 4),
      address: ADDRESS.parse().unwrap(),
      ttl: Some(1),
      settings: BTreeMap::from([("proxied".to_string(), SettingValue::Bool(true))]),
    }))
  );
  assert!(
    report.render(None, true).contains(&format!(
      "  Proposed change (unapplied): create: address {ADDRESS}, ttl: 1 (provider default), proxied: true\n"
    ))
  );
  endpoint.assert_read_only();
}

/// RouterOS answers from fixed data on `wan`; Cloudflare is the stateful fake.
fn writable_endpoint(fake: &support::FakeCloudflare) -> TestServer {
  let handler = fake.handler();
  TestServer::http(move |request| match request.path.as_str() {
    "/rest/interface" => (
      200,
      json!([{".id": "*1", "name": "wan", "disabled": "false", "comment": ""}]),
    ),
    "/rest/ip/address" => (
      200,
      json!([{".id": "*2", "interface": "wan", "disabled": "false",
        "address": format!("{ADDRESS}/24")}]),
    ),
    _ => handler(request),
  })
}

#[tokio::test]
async fn a_normal_cycle_sends_one_batch_and_preview_only_reads() {
  for apply in [false, true] {
    let fake = support::FakeCloudflare::new(&[("zone-example", "example.com")]);
    let server = writable_endpoint(&fake);
    let config = RawConfig {
      dns: RawDnsConfig {
        provider: Some("cloudflare".into()),
        endpoint: Some(format!("{}/client/v4", server.base())),
        credentials: Some("global:operator@example.com:provider-secret".into()),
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
        ROSAuth::new(server.base(), "fixture".into(), "router-secret".into()),
        TransportPolicy::Http,
      )
      .unwrap(),
    );
    let options = if apply {
      CycleOptions::default().applying(true)
    } else {
      CycleOptions::default()
    };
    let mut controller = DDNSController::new(
      Arc::new(SurrealStore::memory().await.unwrap()),
      router,
      provider,
      options,
      vec![declaration(
        "home.example.com",
        None,
        Some(true),
        Some("router"),
      )],
    )
    .await
    .unwrap();
    let report = controller.sync().await.unwrap();
    let home = &report.records()[0];
    assert_eq!(home.action(), RecordAction::Create);
    let writes = |requests: Vec<support::Request>| -> Vec<support::Request> {
      requests
        .into_iter()
        .filter(|request| request.method != "GET")
        .collect()
    };
    if !apply {
      // Preview: the same proposal, and only reads.
      assert_eq!(home.write_status(), Some(&WriteStatus::Proposed));
      assert!(writes(server.requests()).is_empty());
      assert!(fake.records().is_empty());
      continue;
    }
    assert_eq!(home.write_status(), Some(&WriteStatus::Applied));
    let sent = writes(server.requests());
    // The write check comes first: a TXT probe created and deleted again.
    assert_eq!(sent.len(), 3, "{sent:?}");
    assert_eq!(
      (sent[0].method.as_str(), sent[1].method.as_str()),
      ("POST", "DELETE")
    );
    assert_eq!(
      sent[0].body.as_ref().unwrap()["name"],
      "_rosddns-write-check.example.com"
    );
    let sent = &sent[2..];
    assert_eq!(sent[0].method, "POST");
    assert_eq!(
      sent[0].path,
      "/client/v4/zones/zone-example/dns_records/batch"
    );
    assert_eq!(
      sent[0].body,
      Some(json!({
        "deletes": [],
        "patches": [],
        "posts": [{"type": "A", "name": "home.example.com", "content": ADDRESS,
          "ttl": 1, "proxied": true, "comment": "router"}],
      }))
    );
    let stored = fake.records();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0]["content"], ADDRESS);
    // The next cycle finds the record as written and sends no write.
    let next = controller.sync().await.unwrap();
    assert_eq!(next.records()[0].action(), RecordAction::Unchanged);
    assert_eq!(writes(server.requests()).len(), 3);
  }
}
