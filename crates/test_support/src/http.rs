//! Local Axum HTTP/HTTPS fixture server and reusable fake Cloudflare and
//! RouterOS endpoints.

use axum::extract::Request as HttpRequest;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use axum_server::Handle;
use axum_server::tls_rustls::RustlsConfig;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// One HTTP request recorded by [`TestServer`].
#[derive(Clone, Debug)]
pub struct Request {
  /// HTTP method in uppercase, such as `GET` or `POST`.
  pub method: String,
  /// Request path without query string.
  pub path: String,
  /// Raw query string without leading `?`, if present.
  pub query: Option<String>,
  /// Value of the `Authorization` header, if present.
  pub authorization: Option<String>,
  /// All request headers, keyed by lowercase header name.
  pub headers: BTreeMap<String, String>,
  /// Parsed JSON request body when the request body was non-empty.
  pub body: Option<Value>,
}

impl Request {
  /// Parse this request's path and query into a synthetic `http://localhost`
  /// [`url::Url`] for convenient query parameter inspection.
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

/// Test-only TLS certificate fixtures stored in `crates/rosddns/tests/assets/`.
#[derive(Clone, Copy, Debug)]
pub enum Certificate {
  /// Valid certificate matching `localhost` and `127.0.0.1`, signed by `ca.pem`.
  Valid,
  /// Valid certificate signed by `ca.pem` for a different hostname.
  HostnameMismatch,
  /// Certificate signed by `ca.pem` whose validity window is in the past.
  Expired,
  /// Self-signed certificate not issued by `ca.pem`.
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
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let (cert, key) = self.pem();
    let loaded = RustlsConfig::from_pem(cert, key).await.unwrap();
    let mut config = loaded.get_inner().as_ref().clone();
    // HTTP/2 ignores Connection: close. Use HTTP/1 so rotation tests establish
    // a new TLS connection instead of reusing an already authenticated session.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    RustlsConfig::from_config(Arc::new(config))
  }
}

/// Return the path to a test TLS or fixture asset under
/// `crates/rosddns/tests/assets/`.
pub fn asset_path(name: &str) -> PathBuf {
  PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    .join("../rosddns/tests/assets")
    .join(name)
}

/// A real Axum server running on its own current-thread Tokio runtime.
///
/// Constructors wait for the server's listening notification, and [`Drop`]
/// signals shutdown and joins that thread. Neither operation depends on the
/// test's runtime being polled. Handlers may capture shared state to change
/// responses between requests.
pub struct TestServer {
  address: SocketAddr,
  requests: Arc<Mutex<Vec<Request>>>,
  handle: Handle<SocketAddr>,
  tls: Option<RustlsConfig>,
  thread: Option<JoinHandle<()>>,
}

impl TestServer {
  /// Start a plain HTTP server whose handler returns `(status_code, json_body)`.
  pub fn http(handler: impl Fn(Request) -> (u16, Value) + Send + Sync + 'static) -> Self {
    Self::start(None, move |request| {
      let (status, body) = handler(request);
      (StatusCode::from_u16(status).unwrap(), Json(body)).into_response()
    })
  }

  /// Like [`Self::http`], with a handler that builds the full Axum [`Response`]
  /// including custom headers or non-JSON bodies.
  pub fn http_response(handler: impl Fn(Request) -> Response + Send + Sync + 'static) -> Self {
    Self::start(None, handler)
  }

  /// Start an HTTPS server using `certificate` whose handler returns
  /// `(status_code, json_body)`.
  pub fn https(
    certificate: Certificate,
    handler: impl Fn(Request) -> (u16, Value) + Send + Sync + 'static,
  ) -> Self {
    Self::https_response(certificate, move |request| {
      let (status, body) = handler(request);
      (StatusCode::from_u16(status).unwrap(), Json(body)).into_response()
    })
  }

  /// Like [`Self::https`], with a handler that builds the full Axum [`Response`].
  pub fn https_response(
    certificate: Certificate,
    handler: impl Fn(Request) -> Response + Send + Sync + 'static,
  ) -> Self {
    Self::start(Some(certificate), handler)
  }

  /// Start a plain HTTP server serving both RouterOS (`/rest/*`) from `router`
  /// and Cloudflare (`/client/v4/*`) from `cloudflare`.
  pub fn router_and_cloudflare(router: &FakeRouterOS, cloudflare: &FakeCloudflare) -> Self {
    let router = router.clone();
    let cloudflare = cloudflare.clone();
    Self::http(move |request| {
      if let Some(reply) = router.try_handle(&request) {
        reply
      } else {
        cloudflare.handle_request(&request)
      }
    })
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

  /// Bound loopback socket address.
  pub fn address(&self) -> SocketAddr {
    self.address
  }

  /// Base URL (`http://127.0.0.1:<port>` or `https://127.0.0.1:<port>`).
  pub fn base(&self) -> String {
    format!(
      "{}://{}",
      if self.tls.is_some() { "https" } else { "http" },
      self.address
    )
  }

  /// Snapshot of all HTTP requests received so far, in arrival order.
  pub fn requests(&self) -> Vec<Request> {
    self.requests.lock().unwrap().clone()
  }

  /// Replace the active TLS certificate for subsequent connections. Existing
  /// responses carry `Connection: close`, so the next request performs a fresh
  /// handshake.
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

/// Format Cloudflare credentials in the `ROSDDNS_DNS_PROVIDER_CREDENTIALS`
/// syntax from the legacy `(method, zones)` fixture shape: `global_api_key`
/// with `{"global": "EMAIL:KEY"}`, or `api_token` with `{"zone": "TOKEN", ...}`.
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

/// Wrap `result` in a standard successful Cloudflare v4 JSON envelope.
pub fn cloudflare_envelope(result: Value) -> Value {
  let info = result
    .as_array()
    .map(|items| json!({"page": 1, "total_pages": u32::from(!items.is_empty())}));
  let mut body = json!({"success": true, "errors": [], "messages": [], "result": result});
  if let Some(info) = info {
    body["result_info"] = info;
  }
  body
}

/// Stateful fake of the RouterOS REST interface and address endpoints
/// (`/rest/interface` and `/rest/ip/address`).
#[derive(Clone)]
pub struct FakeRouterOS {
  state: Arc<Mutex<RouterState>>,
}

struct RouterState {
  interface: String,
  comment: String,
  addresses: Vec<Value>,
  failure_status: Option<u16>,
  read_only: bool,
}

impl FakeRouterOS {
  /// Create a RouterOS fake with one enabled interface and one enabled IPv4
  /// address entry (for example `"192.0.2.10/24"`).
  pub fn new(interface: &str, address_cidr: &str) -> Self {
    Self {
      state: Arc::new(Mutex::new(RouterState {
        interface: interface.to_string(),
        comment: String::new(),
        addresses: vec![Self::address_entry(interface, address_cidr)],
        failure_status: None,
        read_only: false,
      })),
    }
  }

  /// Build one enabled RouterOS `/rest/ip/address` JSON item.
  pub fn address_entry(interface: &str, address_cidr: &str) -> Value {
    json!({
      ".id": "*2",
      "interface": interface,
      "disabled": "false",
      "address": address_cidr,
    })
  }

  /// Set the initial interface comment using builder chaining.
  pub fn with_comment(self, comment: impl Into<String>) -> Self {
    self.set_comment(comment);
    self
  }

  /// Reject any non-GET RouterOS request with HTTP 405 when enabled.
  pub fn set_read_only(&self, read_only: bool) {
    self.state.lock().unwrap().read_only = read_only;
  }

  /// Update the comment returned on `/rest/interface`.
  pub fn set_comment(&self, comment: impl Into<String>) {
    self.state.lock().unwrap().comment = comment.into();
  }

  /// Replace the address list returned on `/rest/ip/address`.
  pub fn set_addresses(&self, addresses: Vec<Value>) {
    self.state.lock().unwrap().addresses = addresses;
  }

  /// Remove all addresses so `/rest/ip/address` returns an empty list.
  pub fn clear_addresses(&self) {
    self.state.lock().unwrap().addresses.clear();
  }

  /// Restore a single enabled address entry on the configured interface.
  pub fn set_address(&self, address_cidr: &str) {
    let mut state = self.state.lock().unwrap();
    let entry = Self::address_entry(&state.interface, address_cidr);
    state.addresses = vec![entry];
  }

  /// Return `status` for all `/rest/interface` and `/rest/ip/address` requests,
  /// or `None` to resume normal responses.
  pub fn set_failure(&self, status: Option<u16>) {
    self.state.lock().unwrap().failure_status = status;
  }

  /// Handle `/rest/interface` and `/rest/ip/address`, returning `None` for
  /// unrelated paths so a server can chain another fake behind this one.
  pub fn try_handle(&self, request: &Request) -> Option<(u16, Value)> {
    let state = self.state.lock().unwrap();
    if !matches!(
      request.path.as_str(),
      "/rest/interface" | "/rest/ip/address"
    ) {
      return None;
    }
    if state.read_only && request.method != "GET" {
      return Some((405, json!({"error": "mutations forbidden"})));
    }
    if let Some(status) = state.failure_status {
      return Some((status, json!({"error": "controlled router failure"})));
    }
    match request.path.as_str() {
      "/rest/interface" => Some((
        200,
        json!([{
          ".id": "*1",
          "name": state.interface,
          "disabled": "false",
          "comment": state.comment,
        }]),
      )),
      "/rest/ip/address" => Some((200, json!(state.addresses))),
      _ => None,
    }
  }

  /// A standalone handler for [`TestServer::http`] or [`TestServer::https`].
  pub fn handler(&self) -> impl Fn(Request) -> (u16, Value) + Send + Sync + 'static {
    let router = self.clone();
    move |request| {
      router
        .try_handle(&request)
        .unwrap_or_else(|| (404, json!({"error": "unexpected route"})))
    }
  }
}

/// Stateful fake of the Cloudflare v4 DNS API, mounted under `/client/v4`.
///
/// It stores records per zone and answers zone lookup by name, exact-name
/// record reads, create (`POST`), update (`PATCH`), delete (`DELETE`), and the
/// batch endpoint (an unused kind is `null` in the result, as Cloudflare sends
/// it). Batches follow Cloudflare's documented order (deletes, then patches,
/// then posts) and are all-or-nothing. A cleared comment is accepted as JSON
/// `null`; an empty string is stored as given so tests can detect it.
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
  /// Every non-GET request is refused with 405.
  read_only: bool,
  /// Status returned by `GET /zones/{zone}/dns_records`, when set.
  read_failure_status: Option<u16>,
  /// Bearer token values rejected with HTTP 401 on any request.
  rejected_tokens: BTreeSet<String>,
  /// Zone names rejected with HTTP 401 on `GET /zones?name=<zone>`.
  rejected_zones: BTreeSet<String>,
}

/// Cloudflare's error body for a value it refuses.
fn value_refused() -> (u16, Value) {
  (
    400,
    json!({"success": false, "errors": [{"code": 9005, "message": "Content for comment is invalid."}], "result": null}),
  )
}

/// Cloudflare's error body for a record that does not exist.
fn record_missing() -> (u16, Value) {
  (
    404,
    json!({"success": false, "errors": [{"code": 81044, "message": "Record does not exist."}], "result": null}),
  )
}

fn envelope(result: Value) -> (u16, Value) {
  (200, cloudflare_envelope(result))
}

impl FakeCloudflare {
  /// Create a fake Cloudflare endpoint serving the given `(id, name)` zones.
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
        read_only: false,
        read_failure_status: None,
        rejected_tokens: BTreeSet::new(),
        rejected_zones: BTreeSet::new(),
      })),
    }
  }

  /// Refuse every create or update that sets `comment`, with Cloudflare's 400.
  pub fn refuse_comment(&self, comment: &str) {
    self.state.lock().unwrap().refused_comment = Some(comment.into());
  }

  /// Store a record as if someone had created it (for example a pre-existing
  /// record or a leftover probe). Uses `body["id"]` when present, otherwise
  /// allocates a sequential `rec-<n>` identifier.
  pub fn add_record(&self, zone: &str, body: Value) {
    self.state.lock().unwrap().create(zone, &body);
  }

  /// Replace all stored records for `zone` with `records`.
  pub fn set_records(&self, zone: &str, records: Vec<Value>) {
    let mut state = self.state.lock().unwrap();
    state
      .records
      .retain(|(record_zone, _), _| record_zone != zone);
    for body in records {
      state.create(zone, &body);
    }
  }

  /// Remove every stored record across all zones.
  pub fn clear_records(&self) {
    self.state.lock().unwrap().records.clear();
  }

  /// Refuse every write (`POST`, `PATCH`, `DELETE`) with 403, as a read-only
  /// token.
  pub fn deny_writes(&self) {
    self.state.lock().unwrap().deny_writes = true;
  }

  /// Refuse every non-GET request with HTTP 405.
  pub fn set_read_only(&self, read_only: bool) {
    self.state.lock().unwrap().read_only = read_only;
  }

  /// Return `status` on `GET /zones/{zone}/dns_records`, or `None` for normal
  /// reads.
  pub fn set_read_failure(&self, status: Option<u16>) {
    self.state.lock().unwrap().read_failure_status = status;
  }

  /// Reject requests carrying `Authorization: Bearer <token>` with HTTP 401.
  pub fn reject_bearer_token(&self, token: impl Into<String>) {
    self
      .state
      .lock()
      .unwrap()
      .rejected_tokens
      .insert(token.into());
  }

  /// Reject or allow `GET /zones?name=<zone_name>` with HTTP 401.
  pub fn reject_zone(&self, zone_name: impl Into<String>, rejected: bool) {
    let mut state = self.state.lock().unwrap();
    let zone_name = zone_name.into();
    if rejected {
      state.rejected_zones.insert(zone_name);
    } else {
      state.rejected_zones.remove(&zone_name);
    }
  }

  /// Answer every batch request with `status`, without applying it.
  pub fn fail_batches(&self, status: u16) {
    self.state.lock().unwrap().batch_status = Some(status);
  }

  /// Return every stored record, as Cloudflare returns it.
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

  /// Handle one request synchronously against this fake's shared state.
  pub fn handle_request(&self, request: &Request) -> (u16, Value) {
    self.state.lock().unwrap().handle(request)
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
    let id = match body.get("id").and_then(Value::as_str) {
      Some(id) => id.to_string(),
      None => {
        self.next_id += 1;
        format!("rec-{}", self.next_id)
      }
    };
    let mut record = json!({
      "id": id,
      "type": body["type"].as_str().unwrap_or("A"),
      "name": body["name"],
      "content": body["content"],
      "ttl": body.get("ttl").cloned().unwrap_or(json!(1)),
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
    if self.read_only && request.method != "GET" {
      return (405, json!({"error": "mutations forbidden"}));
    }
    if let Some(token) = request
      .authorization
      .as_deref()
      .and_then(|value| value.strip_prefix("Bearer "))
      && self.rejected_tokens.contains(token)
    {
      return (
        401,
        json!({"success": false, "errors": [{"code": 10000}], "result": null}),
      );
    }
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
      .trim_start_matches('/')
      .split('/')
      .collect();
    let empty = Value::Null;
    let body = request.body.as_ref().unwrap_or(&empty);
    match (request.method.as_str(), segments.as_slice()) {
      ("GET", ["zones"]) => {
        if let Some(name) = query("name")
          && self.rejected_zones.contains(&name)
        {
          return (
            401,
            json!({"success": false, "errors": [{"code": 10000}], "result": null}),
          );
        }
        envelope(Value::Array(
          self
            .zones
            .iter()
            .filter(|(_, name)| query("name").is_none_or(|filter| &filter == name))
            .map(|(id, name)| json!({"id": id, "name": name}))
            .collect(),
        ))
      }
      ("GET", ["zones", _, "dns_records"]) if self.read_failure_status.is_some() => (
        self.read_failure_status.unwrap_or(503),
        json!({"success": false, "errors": [{"code": 1000, "message": "controlled provider failure"}], "result": null}),
      ),
      ("GET", ["zones", zone, "dns_records"]) => {
        let name_filter = query("name.exact").or_else(|| query("name"));
        envelope(Value::Array(
          self
            .records
            .iter()
            .filter(|((record_zone, _), record)| {
              record_zone == zone
                && name_filter
                  .as_deref()
                  .is_none_or(|name| record["name"] == name)
                && query("type").is_none_or(|kind| record["type"] == kind.as_str())
            })
            .map(|(_, record)| record.clone())
            .collect(),
        ))
      }
      ("POST" | "PATCH" | "DELETE", ["zones", _, "dns_records", ..]) if self.deny_writes => (
        403,
        json!({"success": false, "errors": [{"code": 10000, "message": "Authentication error"}], "result": null}),
      ),
      ("POST" | "PATCH", ["zones", _, "dns_records", ..]) if self.refuses(body) => value_refused(),
      ("POST", ["zones", _, "dns_records", "batch"]) if self.batch_status.is_some() => (
        self.batch_status.unwrap_or(500),
        json!({"success": false, "errors": [{"code": 1000, "message": "controlled batch failure"}], "result": null}),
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
          Some(_) => envelope(json!({"id": id})),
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
        let mut result = json!({"deletes": [], "patches": [], "posts": [], "puts": []});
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
      _ => (404, json!({"success": false, "errors": [{"code": 7003}]})),
    }
  }
}
