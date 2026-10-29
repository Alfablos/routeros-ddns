//! Delete the Cloudflare A records that the end-to-end recipes wrote.
//!
//! `just e2e-cleanup` runs it with the record names of every case. It reads the
//! names through the application's own Cloudflare client and deletes only the
//! records it finds for exactly those names, so nothing else in the zone is
//! touched. The credentials come from `ROSDDNS_DNS_PROVIDER_CREDENTIALS`, never
//! from the command line; `ROSDDNS_DNS_ENDPOINT` overrides the API URL.
//!
//! Usage: `cargo run --example e2e_cleanup -- NAME...`

use routeros_ddns::ddns::state::RecordKey;
use routeros_ddns::provider::Provider;
use routeros_ddns::transport::TransportPolicy;
use routeros_ddns_providers::cloudflare::{CloudFlareClient, CloudflareAuth};
use std::process::ExitCode;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
  match run().await {
    Ok(true) => ExitCode::SUCCESS,
    Ok(false) => ExitCode::FAILURE,
    Err(error) => {
      eprintln!("error: {error}");
      ExitCode::FAILURE
    }
  }
}

/// Delete every record found for the names; `false` when a name could not be
/// read or a deletion failed, so the caller sees that something is left.
async fn run() -> anyhow::Result<bool> {
  let names: Vec<String> = std::env::args().skip(1).collect();
  anyhow::ensure!(!names.is_empty(), "give the record names to delete");
  let credentials = std::env::var("ROSDDNS_DNS_PROVIDER_CREDENTIALS")
    .map_err(|_| anyhow::anyhow!("ROSDDNS_DNS_PROVIDER_CREDENTIALS is not set"))?;
  let auth: CloudflareAuth = credentials.parse()?;
  let endpoint = std::env::var("ROSDDNS_DNS_ENDPOINT").ok();
  let client = CloudFlareClient::new(auth, endpoint.as_deref(), TransportPolicy::default())?;

  let keys: Vec<RecordKey> = names
    .iter()
    .map(|name| RecordKey::new(name.as_str(), 4))
    .collect();
  let result = client.read(&keys).await?;
  let mut complete = true;
  for (key, error) in &result.failures {
    eprintln!("{}: not read: {error}", key.name());
    complete = false;
  }
  for record in &result.records {
    match client.delete(&record.id).await {
      Ok(()) => println!("{}: deleted ({})", record.key.name(), record.address),
      Err(error) => {
        eprintln!("{}: not deleted: {error}", record.key.name());
        complete = false;
      }
    }
  }
  for key in &keys {
    let found = result.records.iter().any(|record| &record.key == key);
    if !found && !result.failures.contains_key(key) {
      println!("{}: no record", key.name());
    }
  }
  Ok(complete)
}
