//! Prepare and remove the Cloudflare A records of the end-to-end recipes.
//!
//! The recipes use it where a case needs a record that rosddns did not write,
//! for example a record "created by hand" or changed by someone else, and
//! `just e2e-cleanup` uses it to delete what the cases wrote. It works through
//! the application's own Cloudflare client and touches only the names it is
//! given, never anything else in the zone. The credentials come from
//! `ROSDDNS_DNS_PROVIDER_CREDENTIALS`, never from the command line;
//! `ROSDDNS_DNS_ENDPOINT` overrides the API URL.
//!
//! Usage:
//!
//! - `delete NAME...`: delete every A record of each name.
//! - `create NAME ADDRESS`: add one A record, even if the name already has one.
//! - `set-address NAME ADDRESS`: change the address of the name's only A record.

use routeros_ddns::ddns::state::RecordKey;
use routeros_ddns::provider::{NewRecord, Provider, RecordChange};
use routeros_ddns::transport::TransportPolicy;
use routeros_ddns_providers::cloudflare::{CloudFlareClient, CloudflareAuth};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::process::ExitCode;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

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

/// `false` when something could not be done, so the caller sees it.
async fn run() -> Result<bool> {
  let args: Vec<String> = std::env::args().skip(1).collect();
  let client = client()?;
  match args
    .iter()
    .map(String::as_str)
    .collect::<Vec<_>>()
    .as_slice()
  {
    ["delete", names @ ..] if !names.is_empty() => delete(&client, names).await,
    ["create", name, address] => {
      let record = NewRecord {
        key: RecordKey::new(*name, 4),
        address: address.parse::<IpAddr>()?,
        ttl: None,
        settings: BTreeMap::new(),
      };
      let stored = client.create(&record).await?;
      println!("{name}: created ({})", stored.address);
      Ok(true)
    }
    ["set-address", name, address] => {
      let result = client.read(&[RecordKey::new(*name, 4)]).await?;
      if let Some(error) = result.failures.values().next() {
        return Err(format!("{name}: not read: {error}").into());
      }
      let [record] = result.records.as_slice() else {
        return Err(
          format!(
            "{name}: expected one A record, found {}",
            result.records.len()
          )
          .into(),
        );
      };
      let change = RecordChange {
        address: Some(address.parse::<IpAddr>()?),
        ..RecordChange::default()
      };
      let stored = client.update(&record.id, &change).await?;
      println!("{name}: address {} -> {}", record.address, stored.address);
      Ok(true)
    }
    _ => Err("usage: delete NAME... | create NAME ADDRESS | set-address NAME ADDRESS".into()),
  }
}

fn client() -> Result<CloudFlareClient> {
  let credentials = std::env::var("ROSDDNS_DNS_PROVIDER_CREDENTIALS")
    .map_err(|_| "ROSDDNS_DNS_PROVIDER_CREDENTIALS is not set")?;
  let auth: CloudflareAuth = credentials.parse()?;
  let endpoint = std::env::var("ROSDDNS_DNS_ENDPOINT").ok();
  Ok(CloudFlareClient::new(
    auth,
    endpoint.as_deref(),
    TransportPolicy::default(),
  )?)
}

/// Delete every record found for the names; `false` when a name could not be
/// read or a deletion failed, so the caller sees that something is left.
async fn delete(client: &CloudFlareClient, names: &[&str]) -> Result<bool> {
  let keys: Vec<RecordKey> = names.iter().map(|name| RecordKey::new(*name, 4)).collect();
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
