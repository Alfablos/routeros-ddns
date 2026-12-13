#![allow(dead_code)] // Each integration-test binary uses a different subset of this helper.

use axum::extract::Request as HttpRequest;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use axum_server::Handle;
use axum_server::tls_rustls::RustlsConfig;
use serde_json::Value;
use std::collections::BTreeMap;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct Request {
  pub method: String,
  pub path: String,
  pub query: Option<String>,
  pub authorization: Option<String>,
  pub headers: BTreeMap<String, String>,
  /// JSON request body, when the request had one.
  pub body: Option<Value>,
}

impl Request {
  pub fn url(&self) -> url::Url {
    let mut url = url::Url::parse(&format!("http://localhost{}", self.path)).unwrap();
    url.set_query(self.query.as_deref());
    url
  }

  fn from_parts(request: &axum::http::request::Parts, body: &[u8]) -> Self {
    let headers: BTreeMap<_, _> = request
      .headers
      .iter()
      .map(|(name, value)| (name.as_str().to_owned(), value.to_str().unwrap().to_owned()))
      .collect();
    Self {
      method: request.method.as_str().to_owned(),
      path: request.uri.path().to_owned(),
      query: request.uri.query().map(str::to_owned),
      authorization: headers.get("authorization").cloned(),
      headers,
      body: (!body.is_empty()).then(|| serde_json::from_slice(body).unwrap_or(Value::Null)),
    }
  }
}

#[derive(Clone, Copy, Debug)]
pub enum Certificate {
  Valid,
  HostnameMismatch,
  Expired,
  SelfSigned,
}

impl Certificate {
  fn files(self) -> (&'static str, &'static str) {
    match self {
      Self::Valid => ("localhost.pem", "localhost-key.pem"),
      Self::HostnameMismatch => ("hostname-mismatch.pem", "hostname-mismatch-key.pem"),
      Self::Expired => ("expired.pem", "expired-key.pem"),
      Self::SelfSigned => ("self-signed.pem", "self-signed-key.pem"),
    }
  }

  fn pem(self) -> (Vec<u8>, Vec<u8>) {
    let (cert, key) = self.files();
    (
      std::fs::read(asset_path(cert)).unwrap(),
      std::fs::read(asset_path(key)).unwrap(),
    )
  }

  async fn tls_config(self) -> RustlsConfig {
    routeros_ddns::transport::install_crypto_provider();
    let (cert, key) = self.pem();
    let loaded = RustlsConfig::from_pem(cert, key).await.unwrap();
    let mut config = loaded.get_inner().as_ref().clone();
    // HTTP/2 ignores Connection: close. Use HTTP/1 so rotation tests establish
    // a new TLS connection instead of reusing an already authenticated session.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    RustlsConfig::from_config(Arc::new(config))
  }
}

pub fn asset_path(name: &str) -> PathBuf {
  PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    .join("tests/assets")
    .join(name)
}

/// A real Axum server on its own current-thread Tokio runtime. Constructors wait
/// for the server's listening notification, and Drop signals shutdown and joins
/// that thread. Neither operation depends on the test's runtime being polled.
/// Handlers may capture shared state to change responses between requests.
pub struct TestServer {
  address: SocketAddr,
  requests: Arc<Mutex<Vec<Request>>>,
  handle: Handle<SocketAddr>,
  tls: Option<RustlsConfig>,
  thread: Option<JoinHandle<()>>,
}

impl TestServer {
  pub fn http(handler: impl Fn(Request) -> (u16, Value) + Send + Sync + 'static) -> Self {
    Self::start(None, move |request| {
      let (status, body) = handler(request);
      (StatusCode::from_u16(status).unwrap(), Json(body)).into_response()
    })
  }

  /// Like [`Self::http`], with a handler that builds the whole response (headers too).
  pub fn http_response(handler: impl Fn(Request) -> Response + Send + Sync + 'static) -> Self {
    Self::start(None, handler)
  }

  pub fn https(
    certificate: Certificate,
    handler: impl Fn(Request) -> (u16, Value) + Send + Sync + 'static,
  ) -> Self {
    Self::https_response(certificate, move |request| {
      let (status, body) = handler(request);
      (StatusCode::from_u16(status).unwrap(), Json(body)).into_response()
    })
  }

  pub fn https_response(
    certificate: Certificate,
    handler: impl Fn(Request) -> Response + Send + Sync + 'static,
  ) -> Self {
    Self::start(Some(certificate), handler)
  }

  fn start(
    certificate: Option<Certificate>,
    handler: impl Fn(Request) -> Response + Send + Sync + 'static,
  ) -> Self {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let collected = requests.clone();
    let handler = Arc::new(handler);
    let app = Router::new().fallback(move |request: HttpRequest| {
      let collected = collected.clone();
      let handler = handler.clone();
      async move {
        let (parts, body) = request.into_parts();
        let body = axum::body::to_bytes(body, 1 << 20)
          .await
          .unwrap_or_default();
        let request = Request::from_parts(&parts, &body);
        collected.lock().unwrap().push(request.clone());
        let mut response = handler(request);
        // Force every request through a fresh handshake, including after a
        // certificate reload. This also keeps shutdown independent of pooling.
        response
          .headers_mut()
          .insert(header::CONNECTION, "close".parse().unwrap());
        response
      }
    });
    let handle = Handle::new();
    let serving = handle.clone();
    let (ready, incoming) = mpsc::sync_channel(1);
    let thread = thread::spawn(move || {
      let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
      runtime.block_on(async move {
        let tls = match certificate {
          Some(certificate) => Some(certificate.tls_config().await),
          None => None,
        };
        let listening = serving.clone();
        let ready_tls = tls.clone();
        tokio::spawn(async move {
          let bound = listening
            .listening()
            .await
            .expect("fixture server failed to bind");
          assert_eq!(bound, address);
          ready.send(ready_tls).unwrap();
        });
        match tls {
          Some(tls) => axum_server::from_tcp_rustls(listener, tls)
            .unwrap()
            .handle(serving)
            .serve(app.into_make_service())
            .await
            .unwrap(),
          None => axum_server::from_tcp(listener)
            .unwrap()
            .handle(serving)
            .serve(app.into_make_service())
            .await
            .unwrap(),
        }
      });
    });
    // A failure deadline, not a polling sleep or a successful sequencing delay.
    let tls = incoming
      .recv_timeout(Duration::from_secs(10))
      .expect("fixture server did not become ready");
    Self {
      address,
      requests,
      handle,
      tls,
      thread: Some(thread),
    }
  }

  pub fn address(&self) -> SocketAddr {
    self.address
  }

  pub fn base(&self) -> String {
    format!(
      "{}://{}",
      if self.tls.is_some() { "https" } else { "http" },
      self.address
    )
  }

  pub fn requests(&self) -> Vec<Request> {
    self.requests.lock().unwrap().clone()
  }

  /// The next request uses the replacement certificate. Existing responses have
  /// Connection: close, so a successful earlier observation cannot reuse TLS.
  pub async fn reload_certificate(&self, certificate: Certificate) {
    let config = certificate.tls_config().await;
    self
      .tls
      .as_ref()
      .expect("cannot reload an HTTP fixture")
      .reload_from_config(config.get_inner());
  }
}

impl Drop for TestServer {
  fn drop(&mut self) {
    self.handle.shutdown();
    if let Some(thread) = self.thread.take() {
      let result = thread.join();
      if !thread::panicking() {
        result.unwrap();
      }
    }
  }
}

/// Cloudflare credentials in the `ROSDDNS_DNS_PROVIDER_CREDENTIALS` syntax, from the old
/// `method` + `zones` shape used by these fixtures: `global_api_key` with
/// `{"global": "EMAIL:KEY"}`, or `api_token` with `{"zone": "TOKEN", ...}`.
pub fn cloudflare_credentials(method: &str, zones: &Value) -> String {
  let zones = zones.as_object().expect("credential zones are an object");
  match method {
    "global_api_key" => format!("global:{}", zones["global"].as_str().unwrap()),
    "api_token" => zones
      .iter()
      .map(|(zone, token)| format!("token:{zone}:{}", token.as_str().unwrap()))
      .collect::<Vec<_>>()
      .join(","),
    other => panic!("unknown Cloudflare method {other}"),
  }
}

/// Stateful fake of the Cloudflare v4 DNS API, mounted under `/client/v4`.
///
/// It stores A records per zone and answers zone lookup by name, exact-name
/// record reads, create (`POST`), update (`PATCH`), delete (`DELETE`) and the
/// batch endpoint (an unused kind is `null` in the result, as Cloudflare sends it).
/// Batches follow Cloudflare's documented order (deletes, then
/// patches, then posts) and are all-or-nothing. A cleared comment is accepted as
/// JSON `null`; an empty string is stored as given, so tests can detect it.
#[derive(Clone)]
pub struct FakeCloudflare {
  state: Arc<Mutex<FakeState>>,
}

struct FakeState {
  zones: Vec<(String, String)>,
  records: BTreeMap<(String, String), Value>,
  next_id: u64,
  /// A comment Cloudflare refuses with 400, in a single request or in a batch.
  refused_comment: Option<String>,
  /// A status every batch request receives, for example 503.
  batch_status: Option<u16>,
  /// Every write is refused with 403.
  deny_writes: bool,
}

/// Cloudflare's error body for a value it refuses.
fn value_refused() -> (u16, Value) {
  (
    400,
    serde_json::json!({"success": false, "errors": [{"code": 9005, "message": "Content for comment is invalid."}], "result": null}),
  )
}

/// Cloudflare's error body for a record that does not exist.
fn record_missing() -> (u16, Value) {
  (
    404,
    serde_json::json!({"success": false, "errors": [{"code": 81044, "message": "Record does not exist."}], "result": null}),
  )
}

fn envelope(result: Value) -> (u16, Value) {
  let info = result
    .as_array()
    .map(|items| serde_json::json!({"page": 1, "total_pages": u32::from(!items.is_empty())}));
  let mut body =
    serde_json::json!({"success": true, "errors": [], "messages": [], "result": result});
  if let Some(info) = info {
    body["result_info"] = info;
  }
  (200, body)
}

impl FakeCloudflare {
  /// Zones as `(id, name)` pairs.
  pub fn new(zones: &[(&str, &str)]) -> Self {
    Self {
      state: Arc::new(Mutex::new(FakeState {
        zones: zones
          .iter()
          .map(|(id, name)| (id.to_string(), name.to_string()))
          .collect(),
        records: BTreeMap::new(),
        next_id: 0,
        refused_comment: None,
        batch_status: None,
        deny_writes: false,
      })),
    }
  }

  /// Refuse every create or update that sets this comment, with Cloudflare's 400.
  pub fn refuse_comment(&self, comment: &str) {
    self.state.lock().unwrap().refused_comment = Some(comment.into());
  }

  /// Store a record as if someone had created it, for example a leftover probe.
  pub fn add_record(&self, zone: &str, body: Value) {
    self.state.lock().unwrap().create(zone, &body);
  }

  /// Refuse every write (`POST`, `PATCH`, `DELETE`) with 403, as a read-only token.
  pub fn deny_writes(&self) {
    self.state.lock().unwrap().deny_writes = true;
  }

  /// Answer every batch request with this status, without applying it.
  pub fn fail_batches(&self, status: u16) {
    self.state.lock().unwrap().batch_status = Some(status);
  }

  /// Every stored record, as Cloudflare returns it.
  pub fn records(&self) -> Vec<Value> {
    self
      .state
      .lock()
      .unwrap()
      .records
      .values()
      .cloned()
      .collect()
  }

  /// A handler for [`TestServer::http`] or [`TestServer::https`].
  pub fn handler(&self) -> impl Fn(Request) -> (u16, Value) + Send + Sync + 'static {
    let state = self.state.clone();
    move |request| state.lock().unwrap().handle(&request)
  }
}

impl FakeState {
  /// Whether a create or patch body sets the refused comment.
  fn refuses(&self, body: &Value) -> bool {
    self
      .refused_comment
      .as_deref()
      .is_some_and(|refused| body["comment"] == refused)
  }

  fn create(&mut self, zone: &str, body: &Value) -> Value {
    self.next_id += 1;
    let id = format!("rec-{}", self.next_id);
    let mut record = serde_json::json!({
      "id": id,
      "type": body["type"].as_str().unwrap_or("A"),
      "name": body["name"],
      "content": body["content"],
      "ttl": body.get("ttl").cloned().unwrap_or(serde_json::json!(1)),
      "proxied": body.get("proxied").cloned().unwrap_or(Value::Bool(false)),
    });
    if let Some(comment) = body.get("comment").filter(|comment| !comment.is_null()) {
      record["comment"] = comment.clone();
    }
    self.records.insert((zone.into(), id), record.clone());
    record
  }

  fn patch(record: &mut Value, body: &Value) {
    for field in ["content", "ttl", "proxied", "name"] {
      if let Some(value) = body.get(field) {
        record[field] = value.clone();
      }
    }
    if let Some(comment) = body.get("comment") {
      if comment.is_null() {
        record.as_object_mut().unwrap().remove("comment");
      } else {
        record["comment"] = comment.clone();
      }
    }
  }

  fn handle(&mut self, request: &Request) -> (u16, Value) {
    let url = request.url();
    let query = |key: &str| {
      url
        .query_pairs()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.into_owned())
    };
    let segments: Vec<&str> = url
      .path()
      .trim_start_matches("/client/v4/")
      .split('/')
      .collect();
    let empty = Value::Null;
    let body = request.body.as_ref().unwrap_or(&empty);
    match (request.method.as_str(), segments.as_slice()) {
      ("GET", ["zones"]) => envelope(Value::Array(
        self
          .zones
          .iter()
          .filter(|(_, name)| query("name").is_none_or(|filter| &filter == name))
          .map(|(id, name)| serde_json::json!({"id": id, "name": name}))
          .collect(),
      )),
      ("GET", ["zones", zone, "dns_records"]) => envelope(Value::Array(
        self
          .records
          .iter()
          .filter(|((record_zone, _), record)| {
            record_zone == zone
              && query("name.exact").is_none_or(|name| record["name"] == name.as_str())
              && query("type").is_none_or(|kind| record["type"] == kind.as_str())
          })
          .map(|(_, record)| record.clone())
          .collect(),
      )),
      ("POST" | "PATCH" | "DELETE", ["zones", _, "dns_records", ..]) if self.deny_writes => (
        403,
        serde_json::json!({"success": false, "errors": [{"code": 10000, "message": "Authentication error"}], "result": null}),
      ),
      ("POST" | "PATCH", ["zones", _, "dns_records", ..]) if self.refuses(body) => value_refused(),
      ("POST", ["zones", _, "dns_records", "batch"]) if self.batch_status.is_some() => (
        self.batch_status.unwrap_or(500),
        serde_json::json!({"success": false, "errors": [{"code": 1000, "message": "controlled batch failure"}], "result": null}),
      ),
      ("POST", ["zones", zone, "dns_records"]) => {
        let record = self.create(zone, body);
        envelope(record)
      }
      ("PATCH", ["zones", zone, "dns_records", id]) => {
        match self.records.get_mut(&(zone.to_string(), id.to_string())) {
          Some(record) => {
            Self::patch(record, body);
            envelope(record.clone())
          }
          None => record_missing(),
        }
      }
      ("DELETE", ["zones", zone, "dns_records", id]) => {
        match self.records.remove(&(zone.to_string(), id.to_string())) {
          Some(_) => envelope(serde_json::json!({"id": id})),
          None => record_missing(),
        }
      }
      ("POST", ["zones", zone, "dns_records", "batch"]) => {
        let list = |key: &str| {
          body
            .get(key)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
        };
        let (deletes, patches, posts) = (list("deletes"), list("patches"), list("posts"));
        if patches.iter().chain(&posts).any(|item| self.refuses(item)) {
          return value_refused();
        }
        // All-or-nothing: every referenced record must exist before anything changes.
        let mut pending = self.records.clone();
        for item in &deletes {
          let key = (
            zone.to_string(),
            item["id"].as_str().unwrap_or_default().to_string(),
          );
          if pending.remove(&key).is_none() {
            return record_missing();
          }
        }
        for item in &patches {
          let key = (
            zone.to_string(),
            item["id"].as_str().unwrap_or_default().to_string(),
          );
          if !pending.contains_key(&key) {
            return record_missing();
          }
        }
        let mut result = serde_json::json!({"deletes": [], "patches": [], "posts": [], "puts": []});
        for item in &deletes {
          let key = (zone.to_string(), item["id"].as_str().unwrap().to_string());
          let record = self.records.remove(&key).unwrap();
          result["deletes"].as_array_mut().unwrap().push(record);
        }
        for item in &patches {
          let key = (zone.to_string(), item["id"].as_str().unwrap().to_string());
          let record = self.records.get_mut(&key).unwrap();
          Self::patch(record, item);
          result["patches"]
            .as_array_mut()
            .unwrap()
            .push(record.clone());
        }
        for item in &posts {
          let record = self.create(zone, item);
          result["posts"].as_array_mut().unwrap().push(record);
        }
        // Like Cloudflare: a kind the batch did not use is `null`, not `[]`.
        for kind in ["deletes", "patches", "posts", "puts"] {
          if result[kind].as_array().is_some_and(Vec::is_empty) {
            result[kind] = Value::Null;
          }
        }
        envelope(result)
      }
      _ => (
        404,
        serde_json::json!({"success": false, "errors": [{"code": 7003}]}),
      ),
    }
  }
}
