//! A minimal provider written outside the library: it implements only the five
//! required methods of `Provider` and uses only the public API.
//!
//! The provider keeps records in memory, as a stand-in for a home DNS server with
//! a REST API. `cargo test` compiles this example, which proves that a user can
//! implement the trait from another crate. Run it with
//! `cargo run -p routeros_ddns --example custom_provider`.

use routeros_ddns::ddns::state::RecordKey;
use routeros_ddns::provider::{
  NewRecord, Provider, ProviderError, ProviderRecord, ReadResult, RecordChange, RecordId,
};
use std::collections::BTreeMap;
use std::sync::Mutex;

/// Records by identifier; the identifier is the record name.
#[derive(Default)]
struct HomeDns {
  records: Mutex<BTreeMap<RecordId, ProviderRecord>>,
}

impl Provider for HomeDns {
  fn name(&self) -> &str {
    "homedns"
  }

  async fn read(&self, names: &[RecordKey]) -> Result<ReadResult, ProviderError> {
    let records = self.records.lock().unwrap();
    Ok(ReadResult {
      // Only the requested names, never the whole store (privacy rule).
      records: records
        .values()
        .filter(|record| names.contains(&record.key))
        .cloned()
        .collect(),
      failures: BTreeMap::new(),
    })
  }

  async fn create(&self, record: &NewRecord) -> Result<ProviderRecord, ProviderError> {
    let created = ProviderRecord {
      id: RecordId::new(record.key.name()),
      key: record.key.clone(),
      address: record.address,
      ttl: record.ttl,
      settings: record.settings.clone(),
    };
    self
      .records
      .lock()
      .unwrap()
      .insert(created.id.clone(), created.clone());
    Ok(created)
  }

  async fn update(
    &self,
    id: &RecordId,
    change: &RecordChange,
  ) -> Result<ProviderRecord, ProviderError> {
    let mut records = self.records.lock().unwrap();
    let record = records
      .get_mut(id)
      .ok_or_else(|| ProviderError::NotFound { id: id.clone() })?;
    if let Some(address) = change.address {
      record.address = address;
    }
    if let Some(ttl) = change.ttl {
      record.ttl = Some(ttl);
    }
    Ok(record.clone())
  }

  async fn delete(&self, id: &RecordId) -> Result<(), ProviderError> {
    match self.records.lock().unwrap().remove(id) {
      Some(_) => Ok(()),
      None => Err(ProviderError::NotFound { id: id.clone() }),
    }
  }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
  let provider = HomeDns::default();
  let key = RecordKey::new("home.example.com", 4);
  let read = provider.read(std::slice::from_ref(&key)).await.unwrap();
  assert!(read.records.is_empty() && read.failures.is_empty());
  // The defaults of the optional methods apply: no settings, every TTL accepted.
  assert!(provider.settings().is_empty());
  assert!(provider.validate_ttl(300).is_ok());
  println!("{} implements the provider contract", provider.name());
}
