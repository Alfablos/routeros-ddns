//! Live checks against a real Cloudflare zone dedicated to tests (RD-25, RD-42
//! layer 4). Every test writes to the zone, so this file is built only with the
//! `live-cloudflare` feature: a normal `cargo test` or `cargo nextest run` skips it.
//!
//! Run them on purpose, with a token limited to the test zone (Zone Read and
//! DNS Edit):
//!
//! ```text
//! export RD_LIVE_ZONE='test-zone.example'
//! export RD_LIVE_CREDENTIALS='token:test-zone.example:TOKEN'
//! cargo nextest run -p rosddns --features live-cloudflare --test cloudflare_live --no-capture
//! ```
//!
//! The tests touch only the names `rd-live-*.<zone>`. They refuse to start when
//! one of those names already has a record, so they never change a record they
//! did not create, and they delete what they created, also after a failure.

use routeros_ddns::conformance::{ConformanceConfig, check};
use routeros_ddns::ddns::state::RecordKey;
use routeros_ddns::provider::{Change, NewRecord, Provider, ProviderRecord};
use routeros_ddns::transport::TransportPolicy;
use routeros_ddns_providers::cloudflare::{CloudFlareClient, CloudflareAuth};
use serde_json::{Value, json};
use std::collections::BTreeMap;

const API: &str = "https://api.cloudflare.com/client/v4";

/// The test zone and the credentials, from `RD_LIVE_ZONE` and `RD_LIVE_CREDENTIALS`.
struct Live {
  zone: String,
  credentials: String,
}

impl Live {
  fn from_env() -> Self {
    let read = |name: &str| {
      std::env::var(name).unwrap_or_else(|_| panic!("set {name} to run the live Cloudflare tests"))
    };
    Self {
      zone: read("RD_LIVE_ZONE").trim().to_lowercase(),
      credentials: read("RD_LIVE_CREDENTIALS"),
    }
  }

  fn client(&self) -> CloudFlareClient {
    let auth: CloudflareAuth = self
      .credentials
      .parse()
      .expect("RD_LIVE_CREDENTIALS must be token:ZONE:TOKEN or global:EMAIL:KEY");
    CloudFlareClient::new(auth, None, TransportPolicy::default()).unwrap()
  }

  fn key(&self, label: &str) -> RecordKey {
    RecordKey::new(format!("rd-live-{label}.{}", self.zone), 4)
  }

  /// The secret part of the credentials, which no output may contain.
  fn secret(&self) -> String {
    self
      .credentials
      .rsplit(':')
      .next()
      .unwrap_or_default()
      .to_owned()
  }

  /// Authentication headers for the raw requests of the cost measurement.
  fn headers(&self) -> Vec<(&'static str, String)> {
    let parts: Vec<&str> = self.credentials.splitn(3, ':').collect();
    match parts.as_slice() {
      ["token", _, token] => vec![("Authorization", format!("Bearer {token}"))],
      ["global", email, key] => vec![
        ("X-Auth-Email", (*email).to_owned()),
        ("X-Auth-Key", (*key).to_owned()),
      ],
      _ => panic!("RD_LIVE_CREDENTIALS must hold one token: or global: entry"),
    }
  }
}

/// Stop before writing when a test name already has a record: the tests change
/// only records they create.
async fn require_absent(client: &CloudFlareClient, keys: &[RecordKey]) {
  let read = client.read(keys).await.expect("cannot read the test names");
  assert!(
    read.failures.is_empty(),
    "cannot read the test names: {:?}",
    read.failures
  );
  let present: Vec<&str> = read
    .records
    .iter()
    .map(|record| record.key.name())
    .collect();
  assert!(
    present.is_empty(),
    "these test names already have records; delete them by hand first: {present:?}"
  );
}

async fn delete_all(client: &CloudFlareClient, records: &[ProviderRecord]) {
  for record in records {
    let _ = client.delete(&record.id).await;
  }
}

fn new_record(key: &RecordKey, address: &str, ttl: u32) -> NewRecord {
  NewRecord {
    key: key.clone(),
    address: address.parse().unwrap(),
    ttl: Some(ttl),
    settings: BTreeMap::new(),
  }
}

#[tokio::test]
async fn cloudflare_keeps_the_provider_contract_on_a_real_zone() {
  let live = Live::from_env();
  let client = live.client();
  let names = [live.key("a"), live.key("b"), live.key("c")];
  require_absent(&client, &names).await;
  let mut config = ConformanceConfig::new(
    names,
    "192.0.2.10".parse().unwrap(),
    "192.0.2.20".parse().unwrap(),
  );
  config.forbidden_strings = vec![live.secret()];
  check(&client, &config).await.unwrap();
}

#[tokio::test]
async fn a_batch_with_one_invalid_change_applies_nothing() {
  let live = Live::from_env();
  let client = live.client();
  let valid = live.key("batch-valid");
  let invalid = live.key("batch-invalid");
  let keys = [valid.clone(), invalid.clone()];
  require_absent(&client, &keys).await;

  // TTL 2 is refused by Cloudflare (1 means automatic, otherwise 30 to 86400).
  let outcome = client
    .apply(&[
      Change::Create(new_record(&valid, "192.0.2.30", 300)),
      Change::Create(new_record(&invalid, "192.0.2.31", 2)),
    ])
    .await;
  let left = client.read(&keys).await.unwrap().records;
  delete_all(&client, &left).await;

  println!("apply outcome: {outcome:?}");
  match &outcome {
    Ok(outcomes) => assert!(
      outcomes.iter().all(Result::is_err),
      "a change reported success in a batch that also failed: {outcomes:?}"
    ),
    Err(error) => assert!(!error.to_string().contains(&live.secret())),
  }
  assert!(
    left.is_empty(),
    "the batch is not atomic: these records were created although another change failed: {:?}",
    left
      .iter()
      .map(|record| record.key.name())
      .collect::<Vec<_>>()
  );
}

/// One measured response: what was sent, its policy and its `Ratelimit-Policy`.
type Logged = (String, Option<(String, u64)>, Option<String>);

/// The named limit a response reports in its `Ratelimit` header: the policy
/// name and the remaining quota (`r=`), for example `"list_zones";r=1200;t=30`.
/// Cloudflare reports one policy per endpoint, so only responses of the same
/// policy can be compared.
fn policy(response: &reqwest::Response) -> Option<(String, u64)> {
  let header = response.headers().get("ratelimit")?.to_str().ok()?;
  let mut parts = header.split(';').map(str::trim);
  let name = parts.next()?.trim_matches('"').to_owned();
  let remaining = parts
    .find_map(|part| part.strip_prefix("r="))?
    .parse()
    .ok()?;
  Some((name, remaining))
}

/// Diagnostic, not a check: prints the `Ratelimit` header of each response.
///
/// On 2026-10-26 the `default` policy (DNS reads and batches) stayed at
/// `r=1199` for seven consecutive requests, so the header is not an exact
/// counter and cannot show what one batch costs. Read the output as a record
/// of what Cloudflare reports, not as a measurement.
#[tokio::test]
async fn report_the_rate_limit_headers_of_reads_and_batches() {
  let live = Live::from_env();
  let client = live.client();
  let keys = [live.key("cost-1"), live.key("cost-2"), live.key("cost-3")];
  require_absent(&client, &keys).await;

  let http = reqwest::Client::new();
  let send = |request: reqwest::RequestBuilder| {
    let request = live
      .headers()
      .into_iter()
      .fold(request, |request, (name, value)| {
        request.header(name, value)
      });
    async move { request.send().await.unwrap() }
  };
  // Every response, in order: what was sent and the policy it reported.
  let mut log: Vec<Logged> = Vec::new();
  let mut note = |label: &str, response: &reqwest::Response| {
    let policy_header = response
      .headers()
      .get("ratelimit-policy")
      .and_then(|value| value.to_str().ok())
      .map(str::to_owned);
    log.push((label.to_owned(), policy(response), policy_header));
  };

  let zone_url = format!("{API}/zones?name={}", live.zone);
  let zone = send(http.get(&zone_url)).await;
  note("GET zones?name (1)", &zone);
  let zone: Value = zone.json().await.unwrap();
  let zone_id = zone["result"][0]["id"]
    .as_str()
    .expect("the token cannot see the test zone")
    .to_owned();
  let zone_again = send(http.get(&zone_url)).await;
  note("GET zones?name (2)", &zone_again);
  let records_url = format!(
    "{API}/zones/{zone_id}/dns_records?type=A&name={}",
    keys[0].name()
  );
  for round in 1..=2 {
    let read = send(http.get(&records_url)).await;
    note(&format!("GET dns_records?name ({round})"), &read);
  }
  let batch_url = format!("{API}/zones/{zone_id}/dns_records/batch");
  let posts: Vec<Value> = keys
    .iter()
    .map(|key| json!({"name": key.name(), "type": "A", "content": "192.0.2.40", "ttl": 300}))
    .collect();
  let create = send(http.post(&batch_url).json(&json!({ "posts": posts }))).await;
  note("POST batch: 3 creates", &create);
  let create_status = create.status();
  let created: Value = create.json().await.unwrap_or(Value::Null);
  let deletes: Vec<Value> = created["result"]["posts"]
    .as_array()
    .into_iter()
    .flatten()
    .map(|record| json!({ "id": record["id"] }))
    .collect();
  if !deletes.is_empty() {
    let delete = send(http.post(&batch_url).json(&json!({ "deletes": deletes }))).await;
    note("POST batch: 3 deletes", &delete);
  }
  let single = send(
    http
      .post(&batch_url)
      .json(&json!({ "posts": [posts[0].clone()] })),
  )
  .await;
  note("POST batch: 1 create", &single);

  // Clean up with our client, whatever the measurement shows.
  let left = client.read(&keys).await.unwrap().records;
  delete_all(&client, &left).await;

  for (label, policy, policy_header) in &log {
    println!("{label}: Ratelimit {policy:?}; Ratelimit-Policy {policy_header:?}");
  }
  assert!(
    create_status.is_success(),
    "the batch failed with {create_status}: {}",
    created["errors"]
  );
  // Consecutive responses of the same policy: the drop in `r` is what the
  // earlier of the two requests cost.
  for pair in log.windows(2) {
    if let ((label, Some((name, before)), _), (next, Some((next_name, after)), _)) =
      (&pair[0], &pair[1])
      && name == next_name
    {
      println!(
        "policy {name}: \"{next}\" left {after}, {} fewer than after \"{label}\"",
        before.saturating_sub(*after)
      );
    }
  }
}
