use config::Config;
use parking_lot::Mutex;
use routeros_ddns::configuration::Source;
use routeros_ddns::db::{Store, SurrealStore};
use routeros_ddns::ddns::state::{CredentialMetadata, CurrentState, Declaration, RecordKey};
use routeros_ddns::ddns::{
  CycleOptions, CycleReport, DDNSController, FieldValue, RecordAction, RecordReport, Subdomain,
  SubdomainConfig,
};
use routeros_ddns::dns;
use routeros_ddns::routeros::{ROSAuth, ROSClient};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;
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

#[derive(Clone, Debug)]
struct Request {
  method: String,
  path: String,
}

/// Blocking accept is woken explicitly on drop; HTTP deadlines bound failures,
/// not successful test sequencing. No polling, subprocesses or timing sleeps.
struct Endpoint {
  address: SocketAddr,
  responses: Arc<Mutex<Responses>>,
  requests: Arc<Mutex<Vec<Request>>>,
  stop: Arc<AtomicBool>,
  thread: Option<JoinHandle<()>>,
}

impl Endpoint {
  fn new(responses: Responses) -> Self {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let responses = Arc::new(Mutex::new(responses));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let server_responses = responses.clone();
    let server_requests = requests.clone();
    let stopping = stop.clone();
    let thread = thread::spawn(move || {
      for connection in listener.incoming() {
        let mut stream = connection.unwrap();
        if stopping.load(Ordering::Acquire) {
          break;
        }
        stream
          .set_read_timeout(Some(Duration::from_secs(5)))
          .unwrap();
        stream
          .set_write_timeout(Some(Duration::from_secs(5)))
          .unwrap();
        let mut bytes = Vec::new();
        let mut chunk = [0; 1024];
        while !bytes.windows(4).any(|part| part == b"\r\n\r\n") {
          let count = stream.read(&mut chunk).unwrap();
          assert_ne!(count, 0, "request ended before HTTP headers");
          bytes.extend_from_slice(&chunk[..count]);
          assert!(bytes.len() < 65536, "unbounded HTTP headers");
        }
        let text = String::from_utf8(bytes).unwrap();
        let mut first = text.lines().next().unwrap().split_whitespace();
        let method = first.next().unwrap().to_owned();
        let path = first.next().unwrap().to_owned();
        server_requests.lock().push(Request {
          method: method.clone(),
          path: path.clone(),
        });
        let url = url::Url::parse(&format!("http://localhost{path}")).unwrap();
        let responses = server_responses.lock().clone();
        let (status, body) = if method != "GET" {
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
        };
        let body = body.to_string();
        write!(stream, "HTTP/1.1 {status} Controlled\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
      }
    });
    Self {
      address,
      responses,
      requests,
      stop,
      thread: Some(thread),
    }
  }

  fn base(&self) -> String {
    format!("http://{}", self.address)
  }

  fn config(&self, secret: &str) -> Config {
    Config::builder()
      .set_override("dns.provider", "cloudflare")
      .unwrap()
      .set_override("dns.endpoint", format!("{}/client/v4", self.base()))
      .unwrap()
      .set_override("dns.auth.type", "global_api_key")
      .unwrap()
      .set_override(
        "dns.auth.zones.global",
        format!("operator@example.com:{secret}"),
      )
      .unwrap()
      .build()
      .unwrap()
  }

  async fn controller(
    &self,
    store: Arc<SurrealStore>,
    declarations: Vec<Declaration>,
  ) -> DDNSController {
    let router = Arc::new(
      ROSClient::new(ROSAuth::new(
        self.base(),
        "fixture".into(),
        "router-secret".into(),
      ))
      .unwrap(),
    );
    let provider = dns::provider_from_config(&self.config("provider-secret"))
      .await
      .unwrap();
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
    let requests = self.requests.lock();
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

impl Drop for Endpoint {
  fn drop(&mut self) {
    self.stop.store(true, Ordering::Release);
    let _ = TcpStream::connect(self.address);
    if let Some(thread) = self.thread.take() {
      let result = thread.join();
      if !thread::panicking() {
        result.unwrap();
      }
    }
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
  Declaration::from_subdomain(&Subdomain::with_config(
    name.into(),
    "wan".into(),
    SubdomainConfig::new(ttl, proxied, comment.map(str::to_owned), Some(false)),
    Source::CLI,
  ))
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
) -> (DDNSController, DDNSController, Arc<SurrealStore>) {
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
  let credentials = CredentialMetadata::from_config(&endpoint.config("provider-secret")).unwrap();
  source.check_credentials(&credentials, false).await.unwrap();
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
  let declarations = vec![
    declaration("new.example.com", None, None, None),
    declaration("change.example.com", Some(60), Some(false), Some("")),
    declaration("keep.example.com", None, None, None),
  ];
  let (mut preview, mut normal, isolated) = pair(&endpoint, db, &before, declarations).await;
  let rotated = CredentialMetadata::from_config(&endpoint.config("rotated-secret")).unwrap();
  isolated.check_credentials(&rotated, true).await.unwrap();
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
    FieldValue::Text("".into()),
  );
  let keep = result(&first, "keep.example.com");
  assert_eq!(keep.action(), RecordAction::Unchanged);
  assert!(keep.differences().is_empty());
  let desired = keep.desired().unwrap();
  assert_eq!(
    (desired.ttl(), desired.proxied(), desired.comment()),
    (None, None, None)
  );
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
  source.check_credentials(&credentials, false).await.unwrap();
  assert!(matches!(
    source.check_credentials(&rotated, false).await,
    Err(routeros_ddns::db::Error::CredentialMismatch)
  ));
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
  endpoint.responses.lock().annotation.clear();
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
  endpoint.responses.lock().addresses.clear();
  let unavailable = preview.sync().await.unwrap();
  assert_eq!(unavailable, normal.sync().await.unwrap());
  let home = result(&unavailable, "home.example.com");
  assert_eq!(home.action(), RecordAction::Blocked);
  assert!(home.desired().unwrap().address().is_none());
  assert!(home.reason().is_some());
  assert!(home.differences().is_empty());
  assert_eq!(source.load().await.unwrap(), before);
  {
    let mut responses = endpoint.responses.lock();
    responses.addresses = Responses::new(Vec::new()).addresses;
    responses.provider_failure = true;
  }
  let failed = preview.sync().await.unwrap();
  assert_eq!(failed, normal.sync().await.unwrap());
  let home = result(&failed, "home.example.com");
  assert_eq!(home.action(), RecordAction::Blocked);
  assert_eq!(home.desired().unwrap().address(), Some(ADDRESS));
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
  assert_eq!(retained[0].address(), OLD_ADDRESS);
  assert_eq!(source.load().await.unwrap(), before);
  endpoint.assert_read_only();
}
