#![allow(clippy::disallowed_methods)] // Live test makes raw reqwest calls to inspect API headers.

//! Live checks against a real Cloudflare zone dedicated to tests. Every test
//! writes to the zone, so this file is built only with the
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
//! The tests touch only the names `rd-live-*.<zone>` and the write-check probe
//! `_rosddns-write-check.<zone>`. They refuse to start when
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
#[derive(Clone)]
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

/// Add the authentication headers to a raw request.
fn with_auth(live: &Live, request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
  live
    .headers()
    .into_iter()
    .fold(request, |request, (name, value)| {
      request.header(name, value)
    })
}

/// The identifier of the test zone, with a raw request.
async fn zone_id(live: &Live, http: &reqwest::Client) -> String {
  let zone: Value = with_auth(live, http.get(format!("{API}/zones?name={}", live.zone)))
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  zone["result"][0]["id"]
    .as_str()
    .expect("the token cannot see the test zone")
    .to_owned()
}

/// The identifiers of the write-check TXT probes in the test zone.
async fn probes(live: &Live, http: &reqwest::Client, zone_id: &str) -> Vec<String> {
  let name = format!("_rosddns-write-check.{}", live.zone);
  let found: Value = with_auth(
    live,
    http.get(format!(
      "{API}/zones/{zone_id}/dns_records?type=TXT&name.exact={name}"
    )),
  )
  .send()
  .await
  .unwrap()
  .json()
  .await
  .unwrap();
  found["result"]
    .as_array()
    .into_iter()
    .flatten()
    .filter_map(|record| record["id"].as_str().map(str::to_owned))
    .collect()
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
async fn a_refused_batch_applies_nothing_and_the_client_then_sends_each_change() {
  let live = Live::from_env();
  let client = live.client();
  let valid = live.key("batch-valid");
  let invalid = live.key("batch-invalid");
  let keys = [valid.clone(), invalid.clone()];
  require_absent(&client, &keys).await;

  // 1. The raw batch: Cloudflare refuses it as a whole. TTL 2 is refused
  // (1 means automatic, otherwise 60 to 86400).
  let http = reqwest::Client::new();
  let zone_id = zone_id(&live, &http).await;
  let posts = [
    json!({"name": valid.name(), "type": "A", "content": "192.0.2.30", "ttl": 300}),
    json!({"name": invalid.name(), "type": "A", "content": "192.0.2.31", "ttl": 2}),
  ];
  let batch = with_auth(
    &live,
    http
      .post(format!("{API}/zones/{zone_id}/dns_records/batch"))
      .json(&json!({ "posts": posts })),
  )
  .send()
  .await
  .unwrap();
  let status = batch.status();
  let body: Value = batch.json().await.unwrap_or(Value::Null);
  let after_batch = client.read(&keys).await.unwrap().records;
  println!("raw batch: {status}; errors: {}", body["errors"]);

  // 2. The client: the refused batch is sent again one change per request.
  let outcome = client
    .apply(&[
      Change::Create(new_record(&valid, "192.0.2.30", 300)),
      Change::Create(new_record(&invalid, "192.0.2.31", 2)),
    ])
    .await;
  let left = client.read(&keys).await.unwrap().records;
  delete_all(&client, &left).await;
  delete_all(&client, &after_batch).await;

  println!("apply outcome: {outcome:?}");
  assert!(
    !status.is_success(),
    "Cloudflare accepted a batch with TTL 2"
  );
  assert!(
    after_batch.is_empty(),
    "the batch is not atomic: these records were created although another change failed: {:?}",
    after_batch
      .iter()
      .map(|record| record.key.name())
      .collect::<Vec<_>>()
  );
  let outcomes = outcome.expect("apply reports per-change outcomes");
  assert!(outcomes[0].is_ok(), "the valid change: {:?}", outcomes[0]);
  let error = outcomes[1].as_ref().expect_err("the change with TTL 2");
  // Cloudflare's own message follows the status line.
  assert!(
    error.to_string().contains("(400 Bad Request): "),
    "no Cloudflare message in: {error}"
  );
  assert!(!error.to_string().contains(&live.secret()));
  assert_eq!(
    left
      .iter()
      .map(|record| record.key.name())
      .collect::<Vec<_>>(),
    [valid.name()]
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

#[tokio::test]
async fn the_write_check_creates_its_probe_and_removes_a_leftover() {
  use routeros_ddns::provider::WriteCheck;
  let live = Live::from_env();
  let client = live.client();
  let http = reqwest::Client::new();
  let zone_id = zone_id(&live, &http).await;
  assert!(
    probes(&live, &http, &zone_id).await.is_empty(),
    "a write-check probe already exists; delete _rosddns-write-check.{} by hand first",
    live.zone
  );
  let names = [live.key("write-check")];

  // A clean zone: the probe is created (underscore name, quoted text) and deleted.
  let result = client.check_writes(&names).await;
  println!("write check: {result:?}");
  assert!(matches!(&result, Ok(WriteCheck::Checked(failures)) if failures.is_empty()));
  assert!(probes(&live, &http, &zone_id).await.is_empty());

  // A leftover of an interrupted run is only deleted.
  let leftover = with_auth(
    &live,
    http
      .post(format!("{API}/zones/{zone_id}/dns_records"))
      .json(
        &json!({"type": "TXT", "name": format!("_rosddns-write-check.{}", live.zone),
        "content": "\"rosddns write check; safe to delete\""}),
      ),
  )
  .send()
  .await
  .unwrap();
  assert!(
    leftover.status().is_success(),
    "cannot create the leftover probe"
  );
  assert_eq!(probes(&live, &http, &zone_id).await.len(), 1);
  let result = client.check_writes(&names).await;
  println!("write check with a leftover: {result:?}");
  let left = probes(&live, &http, &zone_id).await;
  for id in &left {
    let _ = with_auth(
      &live,
      http.delete(format!("{API}/zones/{zone_id}/dns_records/{id}")),
    )
    .send()
    .await;
  }
  assert!(matches!(&result, Ok(WriteCheck::Checked(failures)) if failures.is_empty()));
  assert!(left.is_empty(), "the leftover probe is still there");
}

/// A RouterOS reader that returns what the test scripts: annotations on `wan`
/// and its address.
struct ScriptedRouter {
  annotations: std::sync::Mutex<Vec<(String, Option<bool>)>>,
  address: std::sync::Mutex<String>,
}

impl routeros_ddns::ddns::RouterReader for ScriptedRouter {
  async fn annotations(
    &self,
  ) -> Result<Vec<routeros_ddns::ddns::Subdomain>, routeros_ddns::ddns::RouterReadError> {
    use routeros_ddns::ddns::state::Source;
    use routeros_ddns::ddns::{Subdomain, SubdomainConfig};
    Ok(
      self
        .annotations
        .lock()
        .unwrap()
        .iter()
        .map(|(name, no_delete)| {
          Subdomain::with_config(
            name.clone(),
            "wan".into(),
            SubdomainConfig::new(None, *no_delete),
            Source::Annotation,
          )
        })
        .collect(),
    )
  }

  async fn addresses(
    &self,
  ) -> Result<routeros_ddns::ddns::state::RouterSnapshot, routeros_ddns::ddns::RouterReadError> {
    Ok(routeros_ddns::ddns::state::RouterSnapshot::new(
      BTreeMap::from([(
        "wan".to_string(),
        self.address.lock().unwrap().parse().unwrap(),
      )]),
      BTreeMap::new(),
    ))
  }
}

#[tokio::test]
async fn a_full_write_cycle_through_the_controller() {
  let live = Live::from_env();
  let client = std::sync::Arc::new(live.client());
  let cycle_key = live.key("cycle");
  let adopt_key = live.key("adopt");
  let keys = [cycle_key.clone(), adopt_key.clone()];
  require_absent(&client, &keys).await;

  // Run the steps in a task, so that the cleanup below runs after a failure too.
  let steps = tokio::spawn(full_write_cycle(
    live.clone(),
    client.clone(),
    cycle_key,
    adopt_key,
  ))
  .await;
  let left = client.read(&keys).await.unwrap().records;
  delete_all(&client, &left).await;
  if let Err(failure) = steps {
    std::panic::resume_unwind(failure.into_panic());
  }
}

async fn full_write_cycle(
  live: Live,
  client: std::sync::Arc<CloudFlareClient>,
  cycle_key: RecordKey,
  adopt_key: RecordKey,
) {
  use routeros_ddns::db::{Store, SurrealStore};
  use routeros_ddns::ddns::{CycleOptions, CycleReport, DDNSController, RecordAction, WriteStatus};
  let address = |key: &RecordKey, records: &[ProviderRecord]| -> Vec<String> {
    records
      .iter()
      .filter(|record| &record.key == key)
      .map(|record| record.address.to_string())
      .collect()
  };
  let keys = [cycle_key.clone(), adopt_key.clone()];
  let store = std::sync::Arc::new(SurrealStore::memory().await.unwrap());
  let router = std::sync::Arc::new(ScriptedRouter {
    annotations: std::sync::Mutex::new(vec![(cycle_key.name().to_string(), Some(false))]),
    address: std::sync::Mutex::new("192.0.2.60".into()),
  });
  let options = CycleOptions::default().applying(true);
  let mut controller = DDNSController::new(
    store.clone(),
    router.clone(),
    client.clone(),
    options,
    Vec::new(),
  )
  .await
  .unwrap();
  let mut previous: Option<CycleReport> = None;
  let mut cycle = async |label: &str| -> CycleReport {
    let report = controller.sync().await.unwrap();
    println!("--- {label}\n{}", report.render(previous.as_ref(), true));
    for change in report.external_changes() {
      println!("{change}");
    }
    let output = format!("{report:?}");
    assert!(
      !output.contains(&live.secret()),
      "the report shows the secret"
    );
    previous = Some(report.clone());
    report
  };
  let find = |report: &CycleReport, key: &RecordKey| {
    report
      .records()
      .iter()
      .find(|record| record.key() == key)
      .cloned()
      .unwrap()
  };

  // 1. An annotation with NoDelete=false: the write check runs, then the record
  // is created and managed.
  let report = cycle("1. create").await;
  assert!(
    !report
      .warnings()
      .iter()
      .any(|warning| warning.contains("write check")),
    "{:?}",
    report.warnings()
  );
  assert_eq!(
    find(&report, &cycle_key).write_status(),
    Some(&WriteStatus::Applied)
  );
  let read = client.read(&keys).await.unwrap().records;
  assert_eq!(address(&cycle_key, &read), ["192.0.2.60"]);
  let http = reqwest::Client::new();
  let zone_id = zone_id(&live, &http).await;
  assert!(
    probes(&live, &http, &zone_id).await.is_empty(),
    "the write-check probe stayed in the zone"
  );

  // 2. The router address changes: the record is updated.
  *router.address.lock().unwrap() = "192.0.2.61".into();
  let report = cycle("2. update").await;
  assert_eq!(find(&report, &cycle_key).action(), RecordAction::Update);
  let read = client.read(&keys).await.unwrap().records;
  assert_eq!(address(&cycle_key, &read), ["192.0.2.61"]);

  // 3. A record created outside the controller is declared: adopted and updated.
  let outside = client
    .create(&new_record(&adopt_key, "192.0.2.50", 300))
    .await
    .unwrap();
  router
    .annotations
    .lock()
    .unwrap()
    .push((adopt_key.name().to_string(), None));
  let report = cycle("3. adopt").await;
  let adopted = find(&report, &adopt_key);
  assert_eq!(adopted.adopted(), Some(outside.id.as_str()));
  assert_eq!(adopted.write_status(), Some(&WriteStatus::Applied));
  let read = client.read(&keys).await.unwrap().records;
  assert_eq!(address(&adopt_key, &read), ["192.0.2.61"]);

  // 4. Someone changes the adopted record: warned, and set back.
  let changed = routeros_ddns::provider::RecordChange {
    address: Some("192.0.2.70".parse().unwrap()),
    ..Default::default()
  };
  client.update(&outside.id, &changed).await.unwrap();
  let report = cycle("4. external change").await;
  assert!(
    report
      .external_changes()
      .iter()
      .any(|change| change.contains(adopt_key.name())),
    "{:?}",
    report.external_changes()
  );
  let read = client.read(&keys).await.unwrap().records;
  assert_eq!(address(&adopt_key, &read), ["192.0.2.61"]);

  // 5. Both annotations are removed: the NoDelete=false record is deleted, the
  // adopted one (default NoDelete) is released and stays.
  router.annotations.lock().unwrap().clear();
  let report = cycle("5. removal").await;
  assert_eq!(
    find(&report, &cycle_key).write_status(),
    Some(&WriteStatus::Applied)
  );
  assert_eq!(find(&report, &cycle_key).action(), RecordAction::Delete);
  assert_eq!(
    find(&report, &adopt_key).action(),
    RecordAction::LeftUnmanaged
  );
  let read = client.read(&keys).await.unwrap().records;
  assert!(address(&cycle_key, &read).is_empty());
  assert_eq!(address(&adopt_key, &read), ["192.0.2.61"]);

  for entry in store.history().await.unwrap() {
    println!(
      "history: {} {:?} {:?} {}",
      entry.key().name(),
      entry.action(),
      entry.outcome(),
      entry.change()
    );
  }
}

/// Save the raw JSON of every kind of response the client decodes, to compare
/// it with what the client expects. The files are written to
/// `<target>/tmp/cloudflare-responses/`; the responses carry no credentials.
#[tokio::test]
async fn save_the_raw_responses_of_every_request_kind() {
  let live = Live::from_env();
  let client = live.client();
  let key = live.key("raw");
  require_absent(&client, std::slice::from_ref(&key)).await;
  let http = reqwest::Client::new();
  let zone_id = zone_id(&live, &http).await;
  let directory = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("cloudflare-responses");
  std::fs::create_dir_all(&directory).unwrap();
  let records = format!("{API}/zones/{zone_id}/dns_records");
  let mut step = 0;
  let mut save = async |label: &str, request: reqwest::RequestBuilder| -> Value {
    step += 1;
    let response = with_auth(&live, request).send().await.unwrap();
    let status = response.status();
    let text = response.text().await.unwrap();
    assert!(
      !text.contains(&live.secret()),
      "a response contains the secret"
    );
    let path = directory.join(format!("{step:02}-{label}.json"));
    std::fs::write(&path, &text).unwrap();
    println!("{status} {label}: {}", path.display());
    serde_json::from_str(&text).unwrap_or(Value::Null)
  };

  save(
    "zone-lookup",
    http.get(format!("{API}/zones?name={}", live.zone)),
  )
  .await;
  let probe = save(
    "txt-create",
    http.post(&records).json(&json!({"type": "TXT",
      "name": format!("_rosddns-write-check.{}", live.zone),
      "content": "\"rosddns write check; safe to delete\""})),
  )
  .await;
  if let Some(id) = probe["result"]["id"].as_str() {
    save("txt-delete", http.delete(format!("{records}/{id}"))).await;
  }
  let created = save(
    "a-create",
    http
      .post(&records)
      .json(&json!({"type": "A", "name": key.name(),
      "content": "192.0.2.80", "ttl": 300, "proxied": false, "comment": "rd live"})),
  )
  .await;
  save(
    "a-read",
    http.get(format!("{records}?type=A&name.exact={}", key.name())),
  )
  .await;
  if let Some(id) = created["result"]["id"].as_str() {
    save(
      "a-patch",
      http
        .patch(format!("{records}/{id}"))
        .json(&json!({"content": "192.0.2.81", "comment": null})),
    )
    .await;
    save(
      "batch-patch",
      http
        .post(format!("{records}/batch"))
        .json(&json!({"patches": [
        {"id": id, "content": "192.0.2.82"}]})),
    )
    .await;
    save(
      "batch-delete",
      http
        .post(format!("{records}/batch"))
        .json(&json!({"deletes": [{"id": id}]})),
    )
    .await;
  }
  let batch = save(
    "batch-create",
    http
      .post(format!("{records}/batch"))
      .json(&json!({"posts": [
      {"type": "A", "name": key.name(), "content": "192.0.2.83", "ttl": 300}]})),
  )
  .await;
  if let Some(id) = batch["result"]["posts"][0]["id"].as_str() {
    save("a-delete", http.delete(format!("{records}/{id}"))).await;
  }
  // Whatever happened above, leave nothing behind.
  let left = client
    .read(std::slice::from_ref(&key))
    .await
    .unwrap()
    .records;
  delete_all(&client, &left).await;
  for id in probes(&live, &http, &zone_id).await {
    let _ = with_auth(&live, http.delete(format!("{records}/{id}")))
      .send()
      .await;
  }
}
