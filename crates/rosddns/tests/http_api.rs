#![allow(clippy::disallowed_methods)] // Integration tests send raw reqwest requests directly to the local read-only HTTP API.

//! Integration tests for the optional read-only HTTP API (`rosddns_config::http_api`)
//! and its end-to-end integration into the `rosddns` executable.

use reqwest::{Client, Method, StatusCode};
use rosddns_config::configuration::HttpApiConfig;
use rosddns_config::http_api::{HttpApiError, HttpServer};
#[cfg(feature = "surrealdb")]
use routeros_ddns::db::SurrealStore;
use routeros_ddns::db::{
  AnyStore, DEFAULT_EXPORT_PATH, MemoryStore, Store, StoreExport, import_store,
};
use routeros_ddns::ddns::state::{
  CurrentState, Declaration, DesiredRecord, HistoryAction, HistoryEntry, HistoryOutcome,
  ManagedRecord, Observation, Origin, ProviderMetadata, ProviderRecord, RecordKey, RouterSnapshot,
  Source,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use test_support::TempDir;
use test_support::http::{FakeCloudflare, FakeRouterOS, TestServer};
use tokio::sync::oneshot;

/// Populate any [`Store`] with a representative provider, snapshot, and write history.
async fn seed_store<S: Store>(store: &S) -> (CurrentState, Vec<HistoryEntry>) {
  let key = RecordKey::new("home.example.com", 4);
  let addr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));

  let state = CurrentState::new(
    vec![Declaration::new(key.clone(), "wan", Source::CLI)],
    vec![DesiredRecord::new(key.clone(), "wan").with_address(Some(addr))],
    Observation::success(RouterSnapshot::new(
      BTreeMap::from([("wan".to_owned(), addr)]),
      BTreeMap::new(),
    )),
    BTreeMap::from([(
      key.clone(),
      Observation::success(vec![
        ProviderRecord::new(key.clone(), "cf-rec-1", addr)
          .with_settings(Some(300), BTreeMap::new()),
      ]),
    )]),
    Vec::new(),
  )
  .with_managed(BTreeMap::from([(
    key.clone(),
    ManagedRecord::new("cf-rec-1", Origin::Created, 1_700_000_000_000),
  )]));

  let history = vec![HistoryEntry::new(
    1_700_000_000_000,
    key,
    HistoryAction::Create,
    "created 198.51.100.42",
    HistoryOutcome::Applied,
    None,
  )];

  store
    .check_provider(&ProviderMetadata::new("cloudflare"))
    .await
    .unwrap();
  store.save(&state).await.unwrap();
  store.append_history(&history).await.unwrap();
  (state, history)
}

/// Running test HTTP server handle that cleanly shuts down when dropped or stopped.
struct RunningServer {
  base_url: String,
  shutdown: Option<oneshot::Sender<()>>,
  handle: tokio::task::JoinHandle<Result<(), HttpApiError>>,
}

impl RunningServer {
  async fn start<S: Store + 'static>(store: Arc<S>, export_dir: Option<PathBuf>) -> Self {
    let config = HttpApiConfig {
      listen: SocketAddr::from(([127, 0, 0, 1], 0)),
      export_dir,
    };
    let server = HttpServer::bind(&config, store).await.unwrap();
    let base_url = format!("http://{}", server.local_addr());
    let (tx, rx) = oneshot::channel();
    let handle = tokio::spawn(async move {
      server
        .serve(async move {
          let _ = rx.await;
        })
        .await
    });
    Self {
      base_url,
      shutdown: Some(tx),
      handle,
    }
  }

  fn url(&self, path: &str) -> String {
    format!("{}{path}", self.base_url)
  }

  async fn stop(mut self) {
    if let Some(tx) = self.shutdown.take() {
      let _ = tx.send(());
    }
    self.handle.await.unwrap().unwrap();
  }
}

/// Assert that an error response carries the expected status and JSON `{"error": "..."}`.
async fn assert_json_error(
  response: reqwest::Response,
  expected_status: StatusCode,
  expected_substrings: &[&str],
) {
  assert_eq!(response.status(), expected_status);
  let body: Value = response.json().await.unwrap();
  let message = body["error"]
    .as_str()
    .unwrap_or_else(|| panic!("expected JSON error string, got: {body}"))
    .to_lowercase();
  for expected in expected_substrings {
    assert!(
      message.contains(&expected.to_lowercase()),
      "expected {expected:?} in error message {message:?}"
    );
  }
}

#[tokio::test]
async fn read_only_endpoints_return_health_state_history_and_portable_export() {
  let store = Arc::new(MemoryStore::new());
  let (expected_state, expected_history) = seed_store(store.as_ref()).await;
  let server = RunningServer::start(Arc::clone(&store), None).await;
  let client = Client::new();

  // GET /health
  let health = client.get(server.url("/health")).send().await.unwrap();
  assert_eq!(health.status(), StatusCode::OK);
  assert!(
    health
      .headers()
      .get("content-type")
      .and_then(|v| v.to_str().ok())
      .is_some_and(|v| v.starts_with("application/json"))
  );
  let health_json: Value = health.json().await.unwrap();
  assert_eq!(health_json, serde_json::json!({"status": "ok"}));

  // GET /state
  let state_res = client.get(server.url("/state")).send().await.unwrap();
  assert_eq!(state_res.status(), StatusCode::OK);
  let state: CurrentState = state_res.json().await.unwrap();
  assert_eq!(state, expected_state);

  // GET /history
  let history_res = client.get(server.url("/history")).send().await.unwrap();
  assert_eq!(history_res.status(), StatusCode::OK);
  let history: Vec<HistoryEntry> = history_res.json().await.unwrap();
  assert_eq!(history, expected_history);

  // GET /export: pretty-printed JSON that parses and round-trips via import_store
  let export_res = client.get(server.url("/export")).send().await.unwrap();
  assert_eq!(export_res.status(), StatusCode::OK);
  assert!(
    export_res
      .headers()
      .get("content-type")
      .and_then(|v| v.to_str().ok())
      .is_some_and(|v| v.starts_with("application/json"))
  );
  let export_text = export_res.text().await.unwrap();
  assert!(
    export_text.contains('\n'),
    "GET /export should return pretty-printed JSON"
  );
  let export = StoreExport::from_json(&export_text).unwrap();
  assert_eq!(export.state, expected_state);
  assert_eq!(export.history, expected_history);
  assert_eq!(
    export.provider.as_ref().map(|p| p.provider()),
    Some("cloudflare")
  );

  let imported = MemoryStore::new();
  import_store(&imported, &export).await.unwrap();
  assert_eq!(imported.load().await.unwrap(), expected_state);
  assert_eq!(imported.history().await.unwrap(), expected_history);

  server.stop().await;
}

#[tokio::test]
async fn post_export_fails_closed_when_export_dir_is_disabled() {
  let store = Arc::new(MemoryStore::new());
  seed_store(store.as_ref()).await;
  let server = RunningServer::start(store, None).await;
  let client = Client::new();

  for endpoint in ["/export", "/export?path=backup.json"] {
    let response = client.post(server.url(endpoint)).send().await.unwrap();
    assert_json_error(
      response,
      StatusCode::FORBIDDEN,
      &["--http-export-dir", "rosddns_http_export_dir"],
    )
    .await;
  }

  server.stop().await;
}

#[tokio::test]
async fn post_export_writes_default_and_nested_relative_paths_atomically() {
  let temp = TempDir::new("rosddns-http-export");
  let export_dir = temp.join("exports");
  let nested_dir = export_dir.join("sub");
  fs::create_dir_all(&nested_dir).unwrap();

  let store = Arc::new(MemoryStore::new());
  let (expected_state, expected_history) = seed_store(store.as_ref()).await;
  let server = RunningServer::start(Arc::clone(&store), Some(export_dir.clone())).await;
  let client = Client::new();

  // 1. Default path when `?path` is omitted.
  let res = client.post(server.url("/export")).send().await.unwrap();
  assert_eq!(res.status(), StatusCode::OK);
  let body: Value = res.json().await.unwrap();
  assert_eq!(body, serde_json::json!({"path": DEFAULT_EXPORT_PATH}));
  let default_file = export_dir.join(DEFAULT_EXPORT_PATH);
  let parsed = StoreExport::read_from_file(&default_file).unwrap();
  assert_eq!(parsed.state, expected_state);
  assert_eq!(parsed.history, expected_history);

  // 2. Explicit filename and nested path inside an existing subdirectory.
  for (query, expected_rel) in [
    ("backup.json", "backup.json"),
    ("sub/backup.json", "sub/backup.json"),
    ("./sub/./normalized.json", "sub/normalized.json"),
  ] {
    let res = client
      .post(server.url(&format!("/export?path={query}")))
      .send()
      .await
      .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "query={query}");
    let body: Value = res.json().await.unwrap();
    assert_eq!(body, serde_json::json!({"path": expected_rel}));
    let written = export_dir.join(expected_rel);
    let parsed = StoreExport::read_from_file(&written).unwrap();
    assert_eq!(parsed.state, expected_state);
  }

  // 3. Overwriting an existing regular file reflects updated store contents.
  let new_entry = HistoryEntry::new(
    1_700_000_001_000,
    RecordKey::new("home.example.com", 4),
    HistoryAction::Update,
    "updated address",
    HistoryOutcome::Applied,
    None,
  );
  store.append_history(&[new_entry]).await.unwrap();
  let res = client
    .post(server.url("/export?path=backup.json"))
    .send()
    .await
    .unwrap();
  assert_eq!(res.status(), StatusCode::OK);
  let overwritten = StoreExport::read_from_file(&export_dir.join("backup.json")).unwrap();
  assert_eq!(overwritten.history.len(), 2);

  server.stop().await;
}

#[tokio::test]
async fn post_export_rejects_traversal_absolute_empty_directory_missing_parent_and_symlinks() {
  let temp = TempDir::new("rosddns-http-confinement");
  let export_dir = temp.join("exports");
  let outside_dir = temp.join("outside");
  fs::create_dir_all(export_dir.join("sub")).unwrap();
  fs::create_dir_all(&outside_dir).unwrap();

  // Plant an existing outside sentinel file, a regular file inside export_dir,
  // and symlinks pointing outside export_dir.
  let outside_sentinel = outside_dir.join("sentinel.json");
  fs::write(&outside_sentinel, "do-not-overwrite").unwrap();
  fs::write(export_dir.join("regular_file"), "not-a-directory").unwrap();
  symlink(&outside_dir, export_dir.join("link_dir")).unwrap();
  symlink(
    outside_dir.join("dangling.json"),
    export_dir.join("dangling_link.json"),
  )
  .unwrap();
  symlink(&outside_sentinel, export_dir.join("sentinel_link.json")).unwrap();

  let store = Arc::new(MemoryStore::new());
  seed_store(store.as_ref()).await;
  let server = RunningServer::start(store, Some(export_dir.clone())).await;
  let client = Client::new();

  let rejected_queries = [
    "../escape.json",
    "sub/../../escape.json",
    "/etc/passwd",
    "/tmp/escape.json",
    "",
    "%20%20",
    ".",
    "sub/.",
    "sub/",
    "sub",
    "foo%00bar.json",
    "link_dir/out.json",
    "dangling_link.json",
    "sentinel_link.json",
    "no-such-dir/backup.json",
    "regular_file/out.json",
  ];

  for query in rejected_queries {
    let response = client
      .post(server.url(&format!("/export?path={query}")))
      .send()
      .await
      .unwrap();
    assert_eq!(
      response.status(),
      StatusCode::BAD_REQUEST,
      "expected 400 Bad Request for ?path={query}"
    );
    let body: Value = response.json().await.unwrap();
    assert!(
      body["error"].as_str().is_some_and(|msg| !msg.is_empty()),
      "expected structured JSON error for ?path={query}, got {body}"
    );
  }

  // Confirm nothing escaped export_dir, no missing directories were created,
  // and the outside sentinel remained untouched.
  assert!(!temp.join("escape.json").exists());
  assert!(!outside_dir.join("out.json").exists());
  assert!(!outside_dir.join("dangling.json").exists());
  assert!(!export_dir.join("no-such-dir").exists());
  assert_eq!(
    fs::read_to_string(&outside_sentinel).unwrap(),
    "do-not-overwrite"
  );

  server.stop().await;
}

#[tokio::test]
async fn read_only_enforcement_rejects_mutating_methods_with_405() {
  let store = Arc::new(MemoryStore::new());
  let server = RunningServer::start(store, None).await;
  let client = Client::new();

  for (method, path) in [
    (Method::POST, "/state"),
    (Method::DELETE, "/state"),
    (Method::PUT, "/state"),
    (Method::PUT, "/history"),
    (Method::POST, "/history"),
    (Method::DELETE, "/history"),
    (Method::DELETE, "/export"),
    (Method::POST, "/health"),
  ] {
    let response = client
      .request(method.clone(), server.url(path))
      .send()
      .await
      .unwrap();
    assert_eq!(
      response.status(),
      StatusCode::METHOD_NOT_ALLOWED,
      "{method} {path} must return 405 Method Not Allowed"
    );
  }

  server.stop().await;
}

#[tokio::test]
async fn bind_rejects_missing_or_non_directory_export_dir_at_startup() {
  let temp = TempDir::new("rosddns-http-bind-validation");
  let missing_dir = temp.join("does-not-exist");
  let regular_file = temp.join("file.txt");
  fs::write(&regular_file, "hello").unwrap();

  let store = Arc::new(MemoryStore::new());
  for bad_dir in [missing_dir, regular_file] {
    let config = HttpApiConfig {
      listen: SocketAddr::from(([127, 0, 0, 1], 0)),
      export_dir: Some(bad_dir.clone()),
    };
    let err = HttpServer::bind(&config, Arc::clone(&store))
      .await
      .err()
      .expect("invalid export_dir must fail startup bind");
    assert!(
      matches!(err, HttpApiError::InvalidExportDir { .. }),
      "expected InvalidExportDir for {}, got {err}",
      bad_dir.display()
    );
  }
}

#[tokio::test]
async fn graceful_shutdown_stops_bound_http_server() {
  let store = Arc::new(MemoryStore::new());
  let server = RunningServer::start(store, None).await;
  let url = server.url("/health");
  let client = Client::new();

  assert_eq!(
    client.get(&url).send().await.unwrap().status(),
    StatusCode::OK
  );
  server.stop().await;

  assert!(
    client.get(&url).send().await.is_err(),
    "server should no longer accept connections after graceful shutdown"
  );
}

#[tokio::test]
async fn any_store_and_optional_surreal_store_work_through_http_api() {
  // 1. AnyStore::Memory
  let any_memory = Arc::new(AnyStore::Memory(MemoryStore::new()));
  let (expected_state, expected_history) = seed_store(any_memory.as_ref()).await;
  let server = RunningServer::start(any_memory, None).await;
  let client = Client::new();
  let export_text = client
    .get(server.url("/export"))
    .send()
    .await
    .unwrap()
    .text()
    .await
    .unwrap();
  let export = StoreExport::from_json(&export_text).unwrap();
  assert_eq!(export.state, expected_state);
  assert_eq!(export.history, expected_history);
  server.stop().await;

  // 2. SurrealStore (when compiled with the `surrealdb` feature)
  #[cfg(feature = "surrealdb")]
  {
    let surreal = Arc::new(AnyStore::Surreal(SurrealStore::memory().await.unwrap()));
    let (expected_state, expected_history) = seed_store(surreal.as_ref()).await;
    let server = RunningServer::start(surreal, None).await;
    let export_text = client
      .get(server.url("/export"))
      .send()
      .await
      .unwrap()
      .text()
      .await
      .unwrap();
    let export = StoreExport::from_json(&export_text).unwrap();
    assert_eq!(export.state, expected_state);
    assert_eq!(export.history, expected_history);
    server.stop().await;
  }
}

/// Extract the bound `http://127.0.0.1:<port>` base URL from the binary's
/// startup log line (`HTTP API listening on http://...`).
fn wait_for_http_listen_url(
  stdout: std::process::ChildStdout,
) -> (String, std::thread::JoinHandle<String>) {
  let (tx, rx) = std::sync::mpsc::channel();
  let reader_handle = std::thread::spawn(move || {
    let mut reader = BufReader::new(stdout);
    let mut captured = String::new();
    let mut sent = false;
    let mut line = String::new();
    while reader.read_line(&mut line).unwrap_or(0) > 0 {
      if !sent && let Some(pos) = line.find("HTTP API listening on http://") {
        let url = line[pos + "HTTP API listening on ".len()..]
          .trim()
          .to_owned();
        let _ = tx.send(url);
        sent = true;
      }
      captured.push_str(&line);
      line.clear();
    }
    captured
  });

  let url = rx
    .recv_timeout(Duration::from_secs(15))
    .expect("rosddns did not log HTTP API listening address in time");
  (url, reader_handle)
}

/// Send `SIGTERM` to a child process on Unix without adding a `libc` dependency.
fn send_sigterm(pid: u32) {
  let status = Command::new("kill")
    .args(["-TERM", &pid.to_string()])
    .status()
    .expect("invoke kill -TERM");
  assert!(status.success(), "kill -TERM {pid} failed: {status}");
}

#[tokio::test]
async fn rosddns_binary_serves_http_api_and_exits_cleanly_on_sigterm() {
  let router = FakeRouterOS::new("wan", "198.51.100.77/24");
  let cloudflare = FakeCloudflare::new(&[("zone-example", "example.com")]);
  let fixture = TestServer::router_and_cloudflare(&router, &cloudflare);
  let temp = TempDir::new("rosddns-bin-http-api");
  let export_dir = temp.join("exports");
  fs::create_dir_all(&export_dir).unwrap();

  let mut child = Command::new(env!("CARGO_BIN_EXE_rosddns"))
    .env_clear()
    .env("ROSDDNS_ROUTEROS_PASSWORD", "test-router-secret")
    .env(
      "ROSDDNS_DNS_PROVIDER_CREDENTIALS",
      "global:operator@example.com:test-provider-secret",
    )
    .env("ROSDDNS_TEST_POLL_INTERVAL_MS", "50")
    .args([
      "--routeros-endpoint",
      &fixture.base(),
      "--allow-ros-http",
      "--routeros-user",
      "fixture",
      "--provider",
      "cloudflare",
      "--dns-endpoint",
      &format!("{}/client/v4", fixture.base()),
      "--allow-provider-http",
      "--skip-write-check",
      "--interface-mapping",
      "wan:home.example.com",
      "--http-listen",
      "127.0.0.1:0",
      "--http-export-dir",
      export_dir.to_str().unwrap(),
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .expect("spawn rosddns binary");

  let stdout = child.stdout.take().unwrap();
  let (base_url, stdout_handle) = wait_for_http_listen_url(stdout);
  let client = Client::new();

  // Wait until at least one reconciliation cycle has persisted the created record.
  let deadline = Instant::now() + Duration::from_secs(15);
  let state = loop {
    let res = client
      .get(format!("{base_url}/state"))
      .send()
      .await
      .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let state: CurrentState = res.json().await.unwrap();
    if state
      .managed()
      .contains_key(&RecordKey::new("home.example.com", 4))
    {
      break state;
    }
    assert!(
      Instant::now() < deadline,
      "timed out waiting for first cycle to populate /state; last state: {state:?}"
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
  };
  assert!(
    state
      .desired()
      .iter()
      .any(|record| record.key() == &RecordKey::new("home.example.com", 4))
  );

  // Check /health, /history, GET /export, and POST /export against the live binary.
  let health: Value = client
    .get(format!("{base_url}/health"))
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!(health, serde_json::json!({"status": "ok"}));

  let history: Vec<HistoryEntry> = client
    .get(format!("{base_url}/history"))
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert!(
    !history.is_empty(),
    "expected at least one write history entry after creating home.example.com"
  );

  let export_text = client
    .get(format!("{base_url}/export"))
    .send()
    .await
    .unwrap()
    .text()
    .await
    .unwrap();
  let parsed_get = StoreExport::from_json(&export_text).unwrap();
  assert_eq!(
    parsed_get.provider.as_ref().map(|p| p.provider()),
    Some("cloudflare")
  );
  assert!(
    parsed_get
      .state
      .managed()
      .contains_key(&RecordKey::new("home.example.com", 4))
  );

  let post_res = client
    .post(format!("{base_url}/export?path=live-backup.json"))
    .send()
    .await
    .unwrap();
  assert_eq!(post_res.status(), StatusCode::OK);
  let post_body: Value = post_res.json().await.unwrap();
  assert_eq!(post_body, serde_json::json!({"path": "live-backup.json"}));
  let disk_export = StoreExport::read_from_file(&export_dir.join("live-backup.json")).unwrap();
  assert!(
    disk_export
      .state
      .managed()
      .contains_key(&RecordKey::new("home.example.com", 4))
  );

  // Send SIGTERM and verify clean exit (`status.success()`).
  send_sigterm(child.id());
  let exit_deadline = Instant::now() + Duration::from_secs(10);
  let status = loop {
    if let Some(status) = child.try_wait().unwrap() {
      break status;
    }
    if Instant::now() >= exit_deadline {
      let _ = child.kill();
      let _ = child.wait();
      panic!("rosddns did not exit cleanly after SIGTERM");
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
  };
  let captured_stdout = stdout_handle.join().unwrap();
  assert!(
    status.success(),
    "rosddns exited with {status} after SIGTERM; stdout:\n{captured_stdout}"
  );
  assert!(
    captured_stdout.contains("HTTP API disk export enabled"),
    "expected disk export log line in stdout:\n{captured_stdout}"
  );
  assert!(
    !captured_stdout.contains("without authentication or TLS"),
    "loopback bind should not log non-loopback warning:\n{captured_stdout}"
  );
  // Ensure no secrets leaked into stdout or the exported file.
  let exported_raw = fs::read_to_string(Path::new(&export_dir).join("live-backup.json")).unwrap();
  for secret in ["test-router-secret", "test-provider-secret"] {
    assert!(!captured_stdout.contains(secret));
    assert!(!exported_raw.contains(secret));
  }
}

/// Minimal [`Store`] implementation whose read methods always fail, used to
/// verify that HTTP endpoints return structured `500 Internal Server Error`
/// JSON without leaking internal error details.
struct FailingStore;

impl Store for FailingStore {
  async fn load(&self) -> routeros_ddns::db::Result<CurrentState> {
    Err(routeros_ddns::db::Error::backend(std::io::Error::other(
      "internal-backend-detail-secret",
    )))
  }

  async fn save(&self, _state: &CurrentState) -> routeros_ddns::db::Result<()> {
    Ok(())
  }

  async fn provider(&self) -> routeros_ddns::db::Result<Option<ProviderMetadata>> {
    Err(routeros_ddns::db::Error::backend(std::io::Error::other(
      "internal-backend-detail-secret",
    )))
  }

  async fn check_provider(&self, _provider: &ProviderMetadata) -> routeros_ddns::db::Result<()> {
    Ok(())
  }

  async fn append_history(&self, _entries: &[HistoryEntry]) -> routeros_ddns::db::Result<()> {
    Ok(())
  }

  async fn history(&self) -> routeros_ddns::db::Result<Vec<HistoryEntry>> {
    Err(routeros_ddns::db::Error::backend(std::io::Error::other(
      "internal-backend-detail-secret",
    )))
  }

  async fn prune_history(&self, _before: u64) -> routeros_ddns::db::Result<()> {
    Ok(())
  }

  async fn check_writes(&self) -> routeros_ddns::db::Result<()> {
    Ok(())
  }
}

#[tokio::test]
async fn store_read_failures_return_safe_500_json_responses() {
  let temp = TempDir::new("rosddns-http-500");
  let export_dir = temp.join("exports");
  fs::create_dir_all(&export_dir).unwrap();

  let server = RunningServer::start(Arc::new(FailingStore), Some(export_dir)).await;
  let client = Client::new();

  for (method, path) in [
    (Method::GET, "/state"),
    (Method::GET, "/history"),
    (Method::GET, "/export"),
    (Method::POST, "/export"),
  ] {
    let response = client
      .request(method.clone(), server.url(path))
      .send()
      .await
      .unwrap();
    assert_eq!(
      response.status(),
      StatusCode::INTERNAL_SERVER_ERROR,
      "{method} {path} should return 500"
    );
    let body: Value = response.json().await.unwrap();
    let msg = body["error"].as_str().unwrap();
    assert!(!msg.is_empty());
    assert!(
      !msg.contains("internal-backend-detail-secret"),
      "500 response leaked internal store error: {msg}"
    );
  }

  server.stop().await;
}

#[test]
fn dump_config_reports_http_options_without_binding_or_requiring_export_dir() {
  let output = Command::new(env!("CARGO_BIN_EXE_rosddns"))
    .env_clear()
    .env("ROSDDNS_DNS_PROVIDER", "cloudflare")
    .env("ROSDDNS_ROUTEROS_ENDPOINT", "https://router.example")
    .env(
      "ROSDDNS_DNS_PROVIDER_CREDENTIALS",
      "token:example.com:dump-secret",
    )
    .args([
      "--http-listen",
      "127.0.0.1:1",
      "--http-export-dir",
      "/nonexistent/rosddns/export/dir",
      "dump-config",
    ])
    .output()
    .expect("run rosddns dump-config");
  assert!(
    output.status.success(),
    "dump-config should succeed without binding or checking export_dir; stderr: {}",
    String::from_utf8_lossy(&output.stderr)
  );
  let dump: Value = serde_json::from_slice(&output.stdout).unwrap();
  assert_eq!(dump["http"]["listen"], "127.0.0.1:1");
  assert_eq!(
    dump["http"]["export_dir"],
    "/nonexistent/rosddns/export/dir"
  );
}

#[test]
fn rosddns_binary_fails_startup_when_http_export_dir_does_not_exist() {
  let router = FakeRouterOS::new("wan", "198.51.100.77/24");
  let cloudflare = FakeCloudflare::new(&[("zone-example", "example.com")]);
  let fixture = TestServer::router_and_cloudflare(&router, &cloudflare);
  let temp = TempDir::new("rosddns-bin-missing-export-dir");
  let missing = temp.join("does-not-exist");

  let output = Command::new(env!("CARGO_BIN_EXE_rosddns"))
    .env_clear()
    .env("ROSDDNS_ROUTEROS_PASSWORD", "test-router-secret")
    .env(
      "ROSDDNS_DNS_PROVIDER_CREDENTIALS",
      "global:operator@example.com:test-provider-secret",
    )
    .args([
      "--routeros-endpoint",
      &fixture.base(),
      "--allow-ros-http",
      "--routeros-user",
      "fixture",
      "--provider",
      "cloudflare",
      "--dns-endpoint",
      &format!("{}/client/v4", fixture.base()),
      "--allow-provider-http",
      "--skip-write-check",
      "--loop",
      "false",
      "--interface-mapping",
      "wan:home.example.com",
      "--http-listen",
      "127.0.0.1:0",
      "--http-export-dir",
      missing.to_str().unwrap(),
    ])
    .output()
    .expect("run rosddns with missing export dir");
  assert_eq!(output.status.code(), Some(1));
  let stderr = String::from_utf8_lossy(&output.stderr);
  assert!(
    stderr.starts_with("Error: ") && stderr.contains("--http-export-dir"),
    "unexpected stderr: {stderr}"
  );
  assert!(
    fixture.requests().is_empty(),
    "startup should fail before contacting RouterOS or Cloudflare"
  );
}
