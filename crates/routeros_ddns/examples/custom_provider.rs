//! HomeDns: a provider written outside the library, with the public API only.
//!
//! HomeDns stands in for a home DNS server with a REST API at
//! `https://dns.home.lan`. It is the worked example of `docs/provider-guide.adoc`,
//! which includes the tagged parts of this file, so the guide shows code that
//! compiles. Records live in memory, so the example runs without a server;
//! `classify` shows how the HTTP version would map status codes to categories.
//!
//! The provider implements the five required methods of `Provider` and one
//! optional method, `settings`, for its `note` setting. Every other optional
//! method keeps its default. `cargo test` runs the conformance suite against it
//! (the test at the end of this file). Run the walk-through with
//! `cargo run -p routeros_ddns --example custom_provider`.

use routeros_ddns::ddns::declarations_for;
use routeros_ddns::ddns::state::RecordKey;
use routeros_ddns::parser::parse_comment;
use routeros_ddns::provider::{
  NewRecord, Provider, ProviderError, ProviderRecord, ReadResult, RecordChange, RecordId,
  SettingChange, SettingKind, SettingSpec, SettingValue,
};
use routeros_ddns::transport::TransportPolicy;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use url::Url;

// tag::settings[]
/// HomeDns records accept one optional free-text note, which a user may clear.
const SETTINGS: &[SettingSpec] = &[SettingSpec {
  key: "note",
  kind: SettingKind::Text { clearable: true },
  create_default: None,
}];
// end::settings[]

// tag::classify[]
/// Map a failed HomeDns API call to a category, chosen by who can fix it.
///
/// `field` is the request field that the server blamed in a 400 or 422 answer.
fn classify(
  status: u16,
  id: Option<&RecordId>,
  field: Option<&str>,
  detail: String,
) -> ProviderError {
  match (status, id, field) {
    (401, _, _) => ProviderError::CredentialsRejected { detail },
    (403, _, _) => ProviderError::AccessDenied { zone: None, detail },
    (404, Some(id), _) => ProviderError::NotFound { id: id.clone() },
    // The user wrote this value, so the user can fix it: strict mode must see it.
    (400 | 422, _, Some(key @ ("note" | "ttl"))) => ProviderError::InvalidSetting {
      key: key.to_string(),
      detail,
    },
    // The request was wrong without the user's help: a bug or an API change.
    (400 | 422, _, _) => ProviderError::InvalidRequest { detail },
    (429 | 500..=599, _, _) => ProviderError::Temporary {
      detail,
      retry_after: None,
    },
    _ => ProviderError::Other(detail.into()),
  }
}
// end::classify[]

// tag::construction[]
/// A HomeDns client. Construction is not part of the trait: the user's own
/// `main` calls this constructor, then passes the provider to the library.
struct HomeDns {
  endpoint: Url,
  records: Mutex<BTreeMap<RecordId, ProviderRecord>>,
  next_id: AtomicU64,
}

impl HomeDns {
  fn new(endpoint: &str, transport: &TransportPolicy) -> Result<Self, String> {
    let endpoint = Url::parse(endpoint).map_err(|error| format!("HomeDns endpoint: {error}"))?;
    // Refuse http:// without explicit permission, before any request.
    transport
      .validate_endpoint(&endpoint)
      .map_err(|error| format!("HomeDns endpoint: {error}"))?;
    // A real client also builds its TLS from `transport.rustls_config()`, so it
    // trusts the same roots as every other connection, and prints
    // `transport.warning("HomeDns")` once.
    Ok(Self {
      endpoint,
      records: Mutex::new(BTreeMap::new()),
      next_id: AtomicU64::new(1),
    })
  }

  fn lock_records(&self) -> MutexGuard<'_, BTreeMap<RecordId, ProviderRecord>> {
    self.records.lock().unwrap_or_else(PoisonError::into_inner)
  }
}
// end::construction[]

impl Provider for HomeDns {
  fn name(&self) -> &str {
    "homedns"
  }

  // tag::read[]
  async fn read(&self, names: &[RecordKey]) -> Result<ReadResult, ProviderError> {
    let records = self.lock_records();
    Ok(ReadResult {
      // Only the requested names, never the whole store (privacy rule).
      records: records
        .values()
        .filter(|record| names.contains(&record.key))
        .cloned()
        .collect(),
      // A requested name without a record is simply absent: no failure.
      failures: BTreeMap::new(),
    })
  }
  // end::read[]

  async fn create(&self, record: &NewRecord) -> Result<ProviderRecord, ProviderError> {
    let next_id = self.next_id.fetch_add(1, Ordering::Relaxed);
    // Stable, and free of secrets: the database stores it and reports print it.
    let created = ProviderRecord {
      id: RecordId::new(format!("r-{next_id}")),
      key: record.key.clone(),
      address: record.address,
      ttl: record.ttl,
      settings: record.settings.clone(),
    };
    self
      .lock_records()
      .insert(created.id.clone(), created.clone());
    Ok(created)
  }

  // tag::update[]
  async fn update(
    &self,
    id: &RecordId,
    change: &RecordChange,
  ) -> Result<ProviderRecord, ProviderError> {
    let mut records = self.lock_records();
    // The HTTP version gets 404 here, and `classify` returns the same error.
    let record = records
      .get_mut(id)
      .ok_or_else(|| ProviderError::NotFound { id: id.clone() })?;
    // Change only what the library asked for; every other field stays.
    if let Some(address) = change.address {
      record.address = address;
    }
    if let Some(ttl) = change.ttl {
      record.ttl = Some(ttl);
    }
    for (key, setting) in &change.settings {
      match setting {
        SettingChange::Set(value) => {
          record.settings.insert(key.clone(), value.clone());
        }
        // The user wrote `note=`: remove the note, never store an empty one.
        SettingChange::Remove => {
          record.settings.remove(key);
        }
      }
    }
    Ok(record.clone())
  }
  // end::update[]

  async fn delete(&self, id: &RecordId) -> Result<(), ProviderError> {
    let removed = self.lock_records().remove(id);
    match removed {
      Some(_) => Ok(()),
      None => Err(ProviderError::NotFound { id: id.clone() }),
    }
  }

  fn settings(&self) -> &[SettingSpec] {
    SETTINGS
  }
}

/// The steps of the guide's worked example, as assertions.
#[tokio::main(flavor = "current_thread")]
async fn main() {
  // Construction: verified HTTPS by default; http:// needs explicit permission.
  let provider = HomeDns::new("https://dns.home.lan", &TransportPolicy::default()).unwrap();
  assert!(HomeDns::new("http://dns.home.lan", &TransportPolicy::default()).is_err());

  // Startup: the defaults apply. No credential pre-check, no request limits.
  assert!(provider.check_credentials(&[]).await.unwrap().is_empty());
  assert!(provider.request_budget().is_empty());

  // Declarations: `note` is declared, so the default `parse_setting` accepts it;
  // `proxied` is not, so that declaration is refused and names the provider.
  let comment = "Uplink @ddns(home.example.com<ttl=300;note=router>,lab.example.com<proxied>)";
  let subdomains = parse_comment(comment, "pppoe1").unwrap();
  let (accepted, refused) = declarations_for(&subdomains, &provider);
  assert_eq!(accepted.len(), 1);
  assert_eq!(accepted[0].ttl(), Some(300));
  assert_eq!(
    accepted[0].settings().get("note"),
    Some(&SettingChange::Set(SettingValue::Text("router".into())))
  );
  assert_eq!(refused.len(), 1);
  assert!(refused[0].message.contains("homedns"));

  // Read: no record yet, and no failure, so the library would propose a creation.
  let key = RecordKey::new("home.example.com", 4);
  let read = provider.read(std::slice::from_ref(&key)).await.unwrap();
  assert!(read.records.is_empty() && read.failures.is_empty());

  // Classification: a 400 about the user's note is the user's to fix.
  let blamed_note = classify(400, None, Some("note"), "note is too long".into());
  assert!(matches!(blamed_note, ProviderError::InvalidSetting { .. }));
  let blamed_address = classify(400, None, Some("address"), "bad address".into());
  assert!(matches!(
    blamed_address,
    ProviderError::InvalidRequest { .. }
  ));

  println!(
    "{} at {} keeps the steps of the provider guide",
    provider.name(),
    provider.endpoint
  );
}

#[cfg(test)]
mod tests {
  use super::*;
  use routeros_ddns::conformance::{ConformanceConfig, check};

  // tag::conformance[]
  #[tokio::test]
  async fn home_dns_keeps_the_provider_contract() {
    let provider = HomeDns::new("https://dns.home.lan", &TransportPolicy::default()).unwrap();
    let config = ConformanceConfig::new(
      [
        RecordKey::new("conformance-a.test.example", 4),
        RecordKey::new("conformance-b.test.example", 4),
        RecordKey::new("conformance-c.test.example", 4),
      ],
      "192.0.2.10".parse().unwrap(),
      "192.0.2.20".parse().unwrap(),
    );
    check(&provider, &config).await.unwrap();
  }
  // end::conformance[]
}
