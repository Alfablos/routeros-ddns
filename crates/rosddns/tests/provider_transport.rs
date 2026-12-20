//! Provider plain-HTTP permission, exercised through the `rosddns` executable.
//!
//! These tests start the real binary because the checks under test live in its
//! startup sequence and polling loop: the refusal before any request, and the
//! warning that startup prints once and polling never repeats.

mod support;

use serde_json::{Value, json};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};
use support::{Certificate, Request, TestServer};

const PROVIDER_WARNING: &str = "The DNS provider API uses plain HTTP";
const PROVIDER_SECRET: &str = "provider-secret-key";
const ROUTER_SECRET: &str = "router-secret";
const DEADLINE: Duration = Duration::from_secs(30);

/// Serve RouterOS and Cloudflare paths so one HTTP server records every request.
fn fixture(request: Request) -> (u16, Value) {
  let result = match request.path.as_str() {
    "/rest/interface" => {
      return (
        200,
        json!([{".id": "*1", "name": "wan", "disabled": "false", "comment": ""}]),
      );
    }
    "/rest/ip/address" => {
      return (
        200,
        json!([{".id": "*2", "interface": "wan", "disabled": "false", "address": "192.0.2.10/24"}]),
      );
    }
    "/client/v4/zones" => json!([{"id": "example", "name": "example.com"}]),
    "/client/v4/zones/example/dns_records" => json!([]),
    _ => return (404, json!({"error": "unexpected fixture path"})),
  };
  (
    200,
    json!({"success": true, "errors": [], "messages": [], "result": result,
      "result_info": {"page": 1, "total_pages": 1}}),
  )
}

/// Build a hermetic invocation: the inherited environment cannot add options.
fn rosddns(router: &TestServer, provider: &str, args: &[&str], env: &[(&str, &str)]) -> Child {
  let mut command = Command::new(env!("CARGO_BIN_EXE_rosddns"));
  command.env_clear();
  // Secrets are accepted only from the environment.
  command
    .env("ROSDDNS_ROUTEROS_PASSWORD", ROUTER_SECRET)
    .env(
      "ROSDDNS_DNS_PROVIDER_CREDENTIALS",
      format!("global:operator@example.com:{PROVIDER_SECRET}"),
    )
    .envs(env.iter().copied())
    .args([
      "--routeros-endpoint",
      &router.base(),
      "--allow-ros-http",
      "--routeros-user",
      "fixture",
      "--provider",
      "cloudflare",
      "--dns-endpoint",
      &format!("{provider}/client/v4"),
      "--interface-mapping",
      "wan:home.example.com",
    ])
    .args(args)
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .unwrap()
}

fn assert_no_secrets(output: &Output) {
  for stream in [&output.stdout, &output.stderr] {
    let text = String::from_utf8_lossy(stream);
    for secret in [PROVIDER_SECRET, ROUTER_SECRET, "operator@example.com"] {
      assert!(!text.contains(secret), "output exposed {secret}: {text}");
    }
  }
}

/// Wait until the process exits, or fail as soon as any request reaches the fixture.
fn assert_refused_before_any_request(server: &TestServer, mut child: Child) {
  let start = Instant::now();
  while child.try_wait().unwrap().is_none() {
    if !server.requests().is_empty() || start.elapsed() > DEADLINE {
      child.kill().unwrap();
      let output = child.wait_with_output().unwrap();
      panic!(
        "startup was accepted; requests: {:?}; stderr: {}",
        server
          .requests()
          .iter()
          .map(|request| &request.path)
          .collect::<Vec<_>>(),
        String::from_utf8_lossy(&output.stderr),
      );
    }
    std::thread::sleep(Duration::from_millis(20));
  }
  let output = child.wait_with_output().unwrap();
  let stderr = String::from_utf8_lossy(&output.stderr);
  // A startup error exits with status 1 and prints its message, not its Debug form.
  assert_eq!(output.status.code(), Some(1));
  assert!(stderr.starts_with("Error: "), "unexpected stderr: {stderr}");
  assert!(
    stderr.contains("http://") && stderr.contains("--allow-provider-http"),
    "unexpected stderr: {stderr}"
  );
  assert!(!stderr.contains(PROVIDER_WARNING));
  assert_no_secrets(&output);
  assert!(server.requests().is_empty());
}

/// Keep the process running until `cycles` polling cycles are complete, then stop it.
///
/// Each cycle reads RouterOS addresses exactly once, before its provider read; interfaces
/// are also read for annotations. The address read of cycle `cycles + 1` therefore proves
/// that every earlier cycle finished, including its provider read and its output.
fn run_cycles(server: &TestServer, mut child: Child, cycles: usize) -> Output {
  let start = Instant::now();
  let polls = || {
    server
      .requests()
      .iter()
      .filter(|request| request.path == "/rest/ip/address")
      .count()
  };
  while polls() <= cycles {
    if let Some(status) = child.try_wait().unwrap() {
      let output = child.wait_with_output().unwrap();
      panic!(
        "startup failed with {status}; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
      );
    }
    assert!(
      start.elapsed() < DEADLINE,
      "polling did not reach {cycles} cycles"
    );
    std::thread::sleep(Duration::from_millis(20));
  }
  // Every poll so far started after its startup output; the process is still polling.
  assert!(child.try_wait().unwrap().is_none());
  child.kill().unwrap();
  child.wait_with_output().unwrap()
}

#[test]
fn provider_http_without_permission_stops_startup_before_any_request() {
  let server = TestServer::http(fixture);
  let child = rosddns(&server, &server.base(), &[], &[]);
  assert_refused_before_any_request(&server, child);
}

#[test]
fn explicit_cli_false_overrides_environment_permission() {
  let server = TestServer::http(fixture);
  let child = rosddns(
    &server,
    &server.base(),
    &["--allow-provider-http=false"],
    &[("ROSDDNS_ALLOW_PROVIDER_HTTP", "true")],
  );
  assert_refused_before_any_request(&server, child);
}

/// Start with the given permission and require one warning across two polling cycles.
fn assert_permitted_http_warns_once(args: &[&str], env: &[(&str, &str)]) {
  let server = TestServer::http(fixture);
  // Read the provider at every 5-second poll, so two cycles mean two reads.
  let env: Vec<(&str, &str)> = env
    .iter()
    .copied()
    .chain([("ROSDDNS_PROVIDER_READ_INTERVAL", "1s")])
    .collect();
  let child = rosddns(&server, &server.base(), args, &env);
  let output = run_cycles(&server, child, 2);
  let stdout = String::from_utf8_lossy(&output.stdout);
  let provider_reads = server
    .requests()
    .iter()
    .filter(|request| request.path == "/client/v4/zones/example/dns_records")
    .count();
  assert!(provider_reads >= 2, "only {provider_reads} provider reads");
  assert_eq!(
    stdout.matches(PROVIDER_WARNING).count(),
    1,
    "stdout: {stdout}"
  );
  assert!(
    server
      .requests()
      .iter()
      .any(|request| request.path == "/client/v4/zones"),
    "the permitted provider endpoint was not read"
  );
  assert_no_secrets(&output);
}

#[test]
fn cli_provider_http_permission_warns_once_while_polling_continues() {
  assert_permitted_http_warns_once(&["--allow-provider-http"], &[]);
}

#[test]
fn environment_provider_http_permission_warns_once_while_polling_continues() {
  assert_permitted_http_warns_once(&[], &[("ROSDDNS_ALLOW_PROVIDER_HTTP", "true")]);
}

/// Plain HTTP uses no root bundle: an unreadable `SSL_CERT_FILE` stops neither
/// startup nor the HTTP clients. The Nix build sandbox sets one, for example.
#[test]
fn plain_http_ignores_an_unreadable_root_bundle() {
  let server = TestServer::http(fixture);
  let child = rosddns(
    &server,
    &server.base(),
    &["--allow-provider-http"],
    &[("SSL_CERT_FILE", "/does-not-exist/bundle.pem")],
  );
  let output = run_cycles(&server, child, 1);
  assert!(
    server
      .requests()
      .iter()
      .any(|request| request.path == "/client/v4/zones"),
    "the provider was not read"
  );
  assert_no_secrets(&output);
}

#[tokio::test]
async fn library_provider_construction_refuses_http_without_permission() {
  let server = TestServer::http(fixture);
  let config = |permission: Option<bool>| {
    let mut builder = config::Config::builder()
      .set_override("dns.provider", "cloudflare")
      .unwrap()
      .set_override("dns.endpoint", format!("{}/client/v4", server.base()))
      .unwrap()
      .set_override(
        "dns.credentials",
        format!("global:operator@example.com:{PROVIDER_SECRET}"),
      )
      .unwrap();
    if let Some(permission) = permission {
      builder = builder
        .set_override("provider_transport.allow_http", permission)
        .unwrap();
    }
    builder.build().unwrap()
  };
  for permission in [None, Some(false)] {
    let error = match rosddns_config::configuration::provider_from_config(&config(permission)).await
    {
      Ok(_) => panic!("provider construction accepted http:// with {permission:?}"),
      Err(error) => error.to_string(),
    };
    assert!(
      error.contains("http://") && error.contains("--allow-provider-http"),
      "unexpected error: {error}"
    );
    for secret in [PROVIDER_SECRET, "operator@example.com", "127.0.0.1"] {
      assert!(!error.contains(secret), "error exposed {secret}: {error}");
    }
  }
  assert!(
    rosddns_config::configuration::provider_from_config(&config(Some(true)))
      .await
      .is_ok()
  );
  assert!(server.requests().is_empty());
}

#[test]
fn https_provider_endpoint_needs_no_permission_and_prints_no_warning() {
  let router = TestServer::http(fixture);
  // The test CA is not trusted for the provider, so the cycle's provider read fails
  // during the TLS handshake and the fixture records no request. Startup must not fail.
  let provider = TestServer::https(Certificate::Valid, fixture);
  let child = rosddns(&router, &provider.base(), &[], &[]);
  let output = run_cycles(&router, child, 1);
  let stdout = String::from_utf8_lossy(&output.stdout);
  let stderr = String::from_utf8_lossy(&output.stderr);
  assert!(!stdout.contains(PROVIDER_WARNING), "stdout: {stdout}");
  assert!(!stderr.contains(PROVIDER_WARNING), "stderr: {stderr}");
  assert!(
    !stderr.contains("--allow-provider-http"),
    "stderr: {stderr}"
  );
  assert_no_secrets(&output);
}

const UNVERIFIED_WARNING: &str = "The DNS provider API TLS certificate verification is disabled";

/// Skipped provider verification works over HTTPS and warns once, not every cycle.
#[test]
fn skipped_provider_tls_verification_warns_once_while_polling_continues() {
  let router = TestServer::http(fixture);
  let provider = TestServer::https(Certificate::SelfSigned, fixture);
  let child = rosddns(
    &router,
    &provider.base(),
    &[],
    &[("ROSDDNS_PROVIDER_SKIP_TLS_VERIFY", "true")],
  );
  let output = run_cycles(&router, child, 2);
  let stdout = String::from_utf8_lossy(&output.stdout);
  assert_eq!(
    stdout.matches(UNVERIFIED_WARNING).count(),
    1,
    "stdout: {stdout}"
  );
  assert!(!stdout.contains(PROVIDER_WARNING));
  assert!(
    provider
      .requests()
      .iter()
      .any(|request| request.path == "/client/v4/zones"),
    "the provider was not read over unverified HTTPS"
  );
  assert_no_secrets(&output);
}
