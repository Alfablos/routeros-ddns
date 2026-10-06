use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const ROUTER_PASSWORD: &str = "cli-router-secret-never-log";
const GLOBAL_KEY: &str = "cli-global-secret-never-log";
const ZONE_TOKEN: &str = "cli-zone-secret-never-log";
const TARGET: &str = "198.51.100.10";

#[derive(Clone, Debug)]
struct Request {
  method: String,
  path: String,
  headers: BTreeMap<String, String>,
}

struct Endpoint {
  address: SocketAddr,
  requests: RefCell<Vec<Request>>,
  incoming: mpsc::Receiver<Request>,
  stop: Arc<AtomicBool>,
  thread: Option<JoinHandle<()>>,
}

impl Endpoint {
  fn new(annotation: &str, records: Vec<Value>, provider_failure: bool) -> Self {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (collected, incoming) = mpsc::channel();
    let stop = Arc::new(AtomicBool::new(false));
    let stopping = Arc::clone(&stop);
    let annotation = annotation.to_owned();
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
          if count == 0 {
            break;
          }
          bytes.extend_from_slice(&chunk[..count]);
          assert!(bytes.len() < 65536, "unbounded HTTP request headers");
        }
        let text = String::from_utf8(bytes).unwrap();
        let mut lines = text.lines();
        let mut first = lines.next().unwrap().split_whitespace();
        let method = first.next().unwrap().to_owned();
        let path = first.next().unwrap().to_owned();
        let headers = lines
          .take_while(|line| !line.is_empty())
          .filter_map(|line| line.split_once(':'))
          .map(|(key, value)| (key.to_ascii_lowercase(), value.trim().to_owned()))
          .collect();
        collected
          .send(Request {
            method: method.clone(),
            path: path.clone(),
            headers,
          })
          .unwrap();
        let url = url::Url::parse(&format!("http://localhost{path}")).unwrap();
        let (status, body) = if method != "GET" {
          (405, json!({"error": "only read requests are allowed"}))
        } else if url.path() == "/rest/interface" {
          (
            200,
            json!([{ ".id": "*1", "name": "wan", "disabled": "false", "comment": annotation }]),
          )
        } else if url.path() == "/rest/ip/address" {
          (
            200,
            json!([{ ".id": "*2", "interface": "wan", "disabled": "false", "address": format!("{TARGET}/24") }]),
          )
        } else if url.path() == "/client/v4/zones" {
          let names: Vec<_> = url
            .query_pairs()
            .filter(|(key, _)| key == "name" || key == "name.equal")
            .map(|(_, value)| value.into_owned())
            .collect();
          let zones = [
            json!({ "id": "zone-example", "name": "example.com" }),
            json!({ "id": "zone-unrelated", "name": "example.technology" }),
          ];
          (
            200,
            cloudflare(json!(
              zones
                .into_iter()
                .filter(|zone| {
                  names.is_empty() || names.iter().any(|name| zone["name"] == name.as_str())
                })
                .collect::<Vec<_>>()
            )),
          )
        } else if url.path() == "/client/v4/zones/zone-example/dns_records" {
          if provider_failure {
            (
              503,
              json!({"success": false, "errors": [{"code": 1000, "message": "controlled read failure"}], "result": null}),
            )
          } else {
            let names: Vec<_> = url
              .query_pairs()
              .filter(|(key, _)| key == "name" || key == "name.exact")
              .map(|(_, value)| value.into_owned())
              .collect();
            let selected: Vec<_> = records
              .iter()
              .filter(|record| {
                names.is_empty() || names.iter().any(|name| record["name"] == name.as_str())
              })
              .cloned()
              .collect();
            (200, cloudflare(json!(selected)))
          }
        } else {
          (404, json!({"error": "unexpected controlled endpoint path"}))
        };
        let body = body.to_string();
        write!(stream, "HTTP/1.1 {status} Controlled\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
      }
    });
    Self {
      address,
      requests: RefCell::new(Vec::new()),
      incoming,
      stop,
      thread: Some(thread),
    }
  }

  fn base(&self) -> String {
    format!("http://{}", self.address)
  }

  fn provider_requests(&self) -> Vec<Request> {
    self.requests.borrow_mut().extend(self.incoming.try_iter());
    self
      .requests
      .borrow()
      .iter()
      .filter(|request| request.path.starts_with("/client/v4/"))
      .cloned()
      .collect()
  }

  fn assert_read_only(&self) {
    let requests = self.provider_requests();
    assert!(
      requests
        .iter()
        .any(|request| request.path.contains("/dns_records")),
      "the real provider records endpoint was not exercised: {requests:?}"
    );
    assert!(
      requests.iter().all(|request| request.method == "GET"),
      "provider mutation attempted: {requests:?}"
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
  json!({"success": true, "errors": [], "messages": [], "result": records,
    "result_info": {"page": 1, "total_pages": 1, "per_page": 100, "count": 1, "total_count": 1}})
}

fn record(name: &str, address: &str, ttl: u32, proxied: bool, comment: &str) -> Value {
  json!({"id": format!("record-{name}"), "name": name, "type": "A", "content": address,
    "ttl": ttl, "proxied": proxied, "comment": comment, "tags": []})
}

struct Invocation {
  status: ExitStatus,
  output: String,
}

fn invoke(
  endpoint: &Endpoint,
  token: bool,
  arguments: &[&str],
  environment: &[(&str, &str)],
) -> Invocation {
  let mut command = Command::new(env!("CARGO_BIN_EXE_rosddns"));
  command
    .env_clear()
    .env("NO_COLOR", "1")
    .envs(environment.iter().copied())
    .args([
      "--provider",
      "cloudflare",
      "--routeros-endpoint",
      &endpoint.base(),
      "--routeros-user",
      "smoke",
      "--routeros-password",
      ROUTER_PASSWORD,
      "--dns-endpoint",
      &format!("{}/client/v4", endpoint.base()),
      "--loop=false",
    ]);
  if token {
    command.args([
      "--api-token-credentials",
      &format!("example.com:{ZONE_TOKEN}"),
    ]);
  } else {
    command.args([
      "--global-api-key-credentials",
      &format!("operator@example.com:{GLOBAL_KEY}"),
    ]);
  }
  let mut child = command
    .args(arguments)
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .unwrap();
  let (sender, receiver) = mpsc::channel();
  let readers: Vec<Box<dyn Read + Send>> = vec![
    Box::new(child.stdout.take().unwrap()),
    Box::new(child.stderr.take().unwrap()),
  ];
  let threads: Vec<_> = readers
    .into_iter()
    .map(|mut reader| {
      let sender = sender.clone();
      thread::spawn(move || {
        let mut bytes = Vec::new();
        let result = reader.read_to_end(&mut bytes).map(|_| bytes);
        let _ = sender.send(result);
      })
    })
    .collect();
  drop(sender);
  let deadline = Instant::now() + Duration::from_secs(30);
  let mut output = String::new();
  for _ in 0..2 {
    // This is a failure deadline, not a polling/timer test. Successful invocations return immediately.
    match receiver.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
      Ok(bytes) => output.push_str(&String::from_utf8_lossy(&bytes.unwrap())),
      Err(error) => {
        let _ = child.kill();
        let _ = child.wait();
        for thread in threads {
          let _ = thread.join();
        }
        panic!("one-shot CLI did not finish: {error}; output: {output}");
      }
    }
  }
  let status = child.wait().unwrap();
  for thread in threads {
    thread.join().unwrap();
  }
  for secret in [ROUTER_PASSWORD, GLOBAL_KEY, ZONE_TOKEN] {
    assert!(!output.contains(secret), "CLI exposed a credential secret");
  }
  Invocation { status, output }
}

fn assert_action(output: &str, name: &str, action: &str) {
  assert!(
    output.lines().any(|line| {
      let line = line.to_ascii_lowercase();
      line.contains(name)
        && line
          .split(|c: char| !c.is_ascii_alphabetic())
          .any(|word| word == action)
    }),
    "missing {action} result for {name}:\n{output}"
  );
}

fn assert_tokens(output: &str, tokens: &[&str]) {
  let normalized = output.to_ascii_lowercase();
  for token in tokens {
    assert!(
      normalized.contains(&token.to_ascii_lowercase()),
      "missing semantic value {token:?}:\n{output}"
    );
  }
}

fn assert_difference(output: &str, name: &str, field: &str, observed: &str, requested: &str) {
  let header = format!("{name} IPv4:");
  let mut lines = output.lines().skip_while(|line| !line.starts_with(&header));
  assert!(lines.next().is_some(), "missing record {name}:\n{output}");
  let prefix = format!("{field}:");
  let line = lines
    .take_while(|line| !line.contains(" IPv4:"))
    .find(|line| line.trim_start().starts_with(&prefix))
    .unwrap_or_else(|| panic!("missing {field} difference for {name}:\n{output}"));
  let (old, new) = line
    .split_once("->")
    .expect("difference has observed/requested sides");
  assert!(
    old.contains(observed) && new.contains(requested),
    "incorrect {field} difference for {name}: {line}"
  );
}

#[test]
fn global_key_reports_preserved_settings_explicit_differences_and_missing_records_without_writes() {
  let endpoint = Endpoint::new(
    "",
    vec![
      record("keep.example.com", TARGET, 300, true, "provider-owned"),
      record(
        "change.example.com",
        "198.51.100.9",
        300,
        true,
        "old-comment",
      ),
    ],
    false,
  );
  let result = invoke(
    &endpoint,
    false,
    &[
      "--ignore-annotations=true",
      "--mapping",
      "wan:keep.example.com<NoDelete=false>",
      "--mapping",
      "wan:change.example.com<ttl=60;proxied=false;comment=;NoDelete=false>",
      "--mapping",
      "wan:new.example.com",
    ],
    &[],
  );
  assert!(result.status.success(), "{}", result.output);
  assert_action(&result.output, "keep.example.com", "unchanged");
  assert_action(&result.output, "change.example.com", "update");
  assert_action(&result.output, "new.example.com", "create");
  assert_tokens(
    &result.output,
    &[
      "read-only",
      "ttl",
      "300",
      "60",
      "proxied",
      "true",
      "false",
      "comment",
      "old-comment",
      "198.51.100.9",
      TARGET,
    ],
  );
  assert_difference(
    &result.output,
    "change.example.com",
    "address",
    "198.51.100.9",
    TARGET,
  );
  assert_difference(&result.output, "change.example.com", "ttl", "300", "60");
  assert_difference(
    &result.output,
    "change.example.com",
    "proxied",
    "true",
    "false",
  );
  assert_difference(
    &result.output,
    "change.example.com",
    "comment",
    "\"old-comment\"",
    "\"\"",
  );
  endpoint.assert_read_only();
  for request in endpoint.provider_requests() {
    assert_eq!(
      request.headers.get("x-auth-key").map(String::as_str),
      Some(GLOBAL_KEY)
    );
    assert_eq!(
      request.headers.get("x-auth-email").map(String::as_str),
      Some("operator@example.com")
    );
  }
}

#[test]
fn zone_token_cli_reads_are_authenticated_and_explicit_matching_settings_remain_unchanged() {
  let endpoint = Endpoint::new(
    "",
    vec![record("home.example.com", TARGET, 60, false, "")],
    false,
  );
  let result = invoke(
    &endpoint,
    true,
    &[
      "--log-level",
      "trace",
      "--ignore-annotations=true",
      "--mapping",
      "wan:home.example.com<ttl=60;proxied=false;comment=>",
    ],
    &[],
  );
  assert!(result.status.success(), "{}", result.output);
  assert_action(&result.output, "home.example.com", "unchanged");
  endpoint.assert_read_only();
  let expected = format!("Bearer {ZONE_TOKEN}");
  for request in endpoint.provider_requests() {
    assert_eq!(request.headers.get("authorization"), Some(&expected));
    assert!(!request.headers.contains_key("x-auth-key"));
  }
}

#[test]
fn field_priority_merges_annotation_cli_and_environment_without_discarding_other_domains() {
  let endpoint = Endpoint::new(
    "@ddns(home.example.com<proxied=true>,annotation.example.com)",
    vec![
      record("home.example.com", TARGET, 300, false, "old-comment"),
      record(
        "environment.example.com",
        TARGET,
        300,
        false,
        "environment-only",
      ),
    ],
    false,
  );
  let result = invoke(
    &endpoint,
    true,
    &[
      "--strict=false",
      "--mapping",
      "wan:home.example.com<ttl=60;comment=home>",
      "--mapping",
      "wan:cli.example.com",
    ],
    &[(
      "INTERFACE_MAPPING",
      "wan:home.example.com<ttl=900;proxied=false;comment=environment>,wan:environment.example.com",
    )],
  );
  assert!(result.status.success(), "{}", result.output);
  assert_action(&result.output, "home.example.com", "update");
  assert_action(&result.output, "environment.example.com", "unchanged");
  assert_action(&result.output, "annotation.example.com", "create");
  assert_action(&result.output, "cli.example.com", "create");
  assert_tokens(
    &result.output,
    &[
      "ttl",
      "60",
      "proxied",
      "true",
      "comment",
      "home",
      "annotation",
      "cli",
    ],
  );
  assert_difference(&result.output, "home.example.com", "ttl", "300", "60");
  assert_difference(
    &result.output,
    "home.example.com",
    "proxied",
    "false",
    "true",
  );
  assert_difference(
    &result.output,
    "home.example.com",
    "comment",
    "\"old-comment\"",
    "\"home\"",
  );
  endpoint.assert_read_only();
}

#[test]
fn strict_and_disabled_fallback_reject_identical_source_overlap() {
  for arguments in [vec![], vec!["--strict=false", "--priority-fallback=false"]] {
    let endpoint = Endpoint::new("@ddns(home.example.com)", vec![], false);
    let mut arguments = arguments;
    arguments.extend(["--mapping", "wan:home.example.com"]);
    let result = invoke(&endpoint, false, &arguments, &[]);
    assert!(
      !result.status.success(),
      "overlap was accepted: {}",
      result.output
    );
    assert_tokens(&result.output, &["home.example.com", "cli", "annotation"]);
    assert!(
      endpoint.provider_requests().is_empty(),
      "invalid input reached the provider"
    );
  }
}

#[test]
fn invalid_explicit_fields_duplicates_and_competing_interfaces_fail_without_provider_requests() {
  for (arguments, tokens) in [
    (
      vec!["--mapping", "wan:home.example.com<unsupported=false>"],
      vec!["unsupported", "home.example.com"],
    ),
    (
      vec![
        "--mapping",
        "wan:home.example.com",
        "--mapping",
        "wan:HOME.EXAMPLE.COM.",
      ],
      vec!["duplicate", "home.example.com"],
    ),
    (
      vec!["--strict=false", "--mapping", "other:home.example.com"],
      vec!["wan", "other", "home.example.com"],
    ),
  ] {
    let endpoint = Endpoint::new("@ddns(home.example.com)", vec![], false);
    let result = invoke(&endpoint, true, &arguments, &[]);
    assert!(
      !result.status.success(),
      "invalid input was accepted: {}",
      result.output
    );
    assert_tokens(&result.output, &tokens);
    assert!(
      endpoint.provider_requests().is_empty(),
      "invalid input reached the provider"
    );
  }
}

#[test]
fn failed_provider_read_is_blocked_not_a_proposed_create() {
  let endpoint = Endpoint::new("", vec![], true);
  let result = invoke(
    &endpoint,
    false,
    &[
      "--ignore-annotations=true",
      "--mapping",
      "wan:home.example.com",
    ],
    &[],
  );
  assert!(
    result.status.success(),
    "recoverable read failure exited: {}",
    result.output
  );
  assert_action(&result.output, "home.example.com", "blocked");
  assert!(
    !result
      .output
      .lines()
      .any(|line| line.contains("home.example.com") && line.contains("create")),
    "{}",
    result.output
  );
  endpoint.assert_read_only();
}

#[test]
fn configuration_dump_redacts_both_auth_modes_and_database_password_without_http_reads() {
  for token in [false, true] {
    let endpoint = Endpoint::new("", vec![], false);
    let result = invoke(
      &endpoint,
      token,
      &["dump-config"],
      &[
        ("DATABASE_TYPE", "external"),
        ("DATABASE_AUTH_TYPE", "root"),
        ("DATABASE_ENDPOINT", "ws://127.0.0.1:1"),
        ("DATABASE_USER", "dump-user"),
        ("DATABASE_PASSWORD", "dump-db-secret-never-log"),
      ],
    );
    assert!(result.status.success(), "{}", result.output);
    assert!(
      !result.output.contains("dump-db-secret-never-log"),
      "database password exposed"
    );
    let configuration: Value = serde_json::from_str(&result.output).unwrap();
    assert_eq!(configuration["dns"]["provider"], "cloudflare");
    assert!(
      endpoint.provider_requests().is_empty(),
      "configuration dump performed provider reads"
    );
  }
}

#[test]
fn database_scope_hints_cannot_silently_select_memory_storage() {
  for (arguments, environment) in [
    (vec!["--db-auth-type", "namespace"], vec![]),
    (vec![], vec![("DATABASE_AUTH_TYPE", "database")]),
    (
      vec!["--db-type", "internal", "--db-auth-type", "root"],
      vec![],
    ),
  ] {
    let endpoint = Endpoint::new("", vec![], false);
    let result = invoke(&endpoint, false, &arguments, &environment);
    assert!(
      !result.status.success(),
      "database authentication options were ignored: {}",
      result.output
    );
    assert!(
      endpoint.incoming.try_iter().next().is_none(),
      "invalid database configuration reached RouterOS or the provider"
    );
  }
}
