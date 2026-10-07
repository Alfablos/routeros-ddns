//! Executable lifecycle and presentation ownership for read-only reconciliation.
//!
//! Startup parses ordinary configuration/current declarations, optionally dumps
//! redacted configuration, then sets up logging/storage/read clients and checks
//! credential continuity before constructing the controller. Zone and record reads
//! belong to polling, not client construction. All proposals remain unapplied.
//!
//! `preview` (`dry-run`/`diff`) uses the same controller with an isolated copy of
//! stored state and credential fingerprints. It leaves the persistent source
//! unchanged and defaults to one cycle; an explicit loop setting still wins.
//!
//! RouterOS transport conflicts fail during configuration parsing in either strict
//! mode. Client construction loads additional CA roots before opening storage;
//! HTTP/unverified-TLS warnings go to stderr once, regardless of the log filter.
//!
//! See [startup](../../architecture.html#startup),
//! [dump-config limitations](../../operator-guide.html#dump-config) and
//! [polling/recovery](../../operator-guide.html#polling-recovery).

use clap::Parser;
use config::Config;
use log::LevelFilter;
use routeros_ddns::db::Store;
use routeros_ddns::ddns::state::{CredentialMetadata, Declaration};
use routeros_ddns::ddns::{CycleOptions, CycleReport, DDNSController, DDNSControllerError};
use routeros_ddns::routeros::{ROSAuth, ROSClient, ROSTransport};
use routeros_ddns::{CLIConfig, configuration, db, dns};
use simple_logger::SimpleLogger;
use std::collections::HashMap;
use std::io::Write;
use std::str::FromStr;
use std::sync::Arc;
use tokio::time::{Duration, Instant};

/// Delay after each completed loop attempt, not an exact wall-clock sampling period.
const ROUTER_POLL_INTERVAL: Duration = Duration::from_secs(5);
/// Independently requests provider checks; controller input changes can force extra reads.
const PROVIDER_CHECK_INTERVAL: Duration = Duration::from_secs(5);

/// Owns startup failures, loop scheduling and report/error suppression.
///
/// Dump checks the RouterOS transport matrix but exits before CA loading, database
/// inference/validation, client creation, credential gate and annotation reads.
/// A successful dump therefore does not prove normal startup succeeds.
/// Startup errors are fatal. In loop mode only poll-time declaration validation is
/// retried: repeated identical errors are suppressed except at debug level, and the
/// previous-report baseline is cleared to guarantee visible recovery. One-shot
/// validation, storage failures and output failures propagate to process exit.
/// Router/provider read failures are represented by controller reports instead.
///
/// Both intervals are five seconds. Provider deadlines are set before a cycle and
/// loop sleep happens after it, so network/storage time extends the router cadence.
/// Debug prints complete reports every successful cycle; normal output is semantic
/// change-only after the first report. There is no configurable interval here.
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
  let cli = CLIConfig::parse();
  let (config, source_mapping) = configuration::parse(&cli).await?;
  if let Some(configuration::cli::Cmd::DumpConfig { path }) = &cli.command {
    let text = dump_config(config)?;
    match path {
      None => println!("{text}"),
      Some(path) => tokio::fs::write(path, text).await?,
    }
    return Ok(());
  }

  let log_level = LevelFilter::from_str(&config.get_string("log_level")?)?;
  SimpleLogger::new()
    .with_colors(true)
    .with_level(log_level)
    .with_utc_timestamps()
    .init()?;
  let transport = ROSTransport::from_config(&config)?;
  let warning = match &transport {
    ROSTransport::Verified { .. } => None,
    ROSTransport::Unverified => Some(
      "RouterOS TLS certificate verification is disabled. An attacker could impersonate the router.",
    ),
    ROSTransport::Http => Some(
      "RouterOS uses plain HTTP. Credentials and responses are sent without TLS encryption.",
    ),
  };
  let router = Arc::new(ROSClient::new(ROSAuth::try_from(&config)?, transport)?);
  if let Some(warning) = warning {
    eprintln!("WARNING: {warning}");
  }
  let db_config: HashMap<String, String> = config
    .get_table("database")?
    .into_iter()
    .map(|(key, value)| (key, value.to_string()))
    .collect();
  let preview = matches!(cli.command, Some(configuration::cli::Cmd::Preview));
  let db_config = configuration::parse_db_config(&db_config)?;
  let store = Arc::new(if preview {
    db::preview_from_config(db_config).await?
  } else {
    db::from_config(db_config).await?
  });
  let provider = dns::provider_from_config(&config).await?;
  let options = CycleOptions::from_config(&config)?;
  // Client construction and validation precede the credentials gate; no provider observations yet.
  let credentials = CredentialMetadata::from_config(&config)?;
  store
    .check_credentials(&credentials, config.get_bool("force_credentials")?)
    .await?;
  let declarations = source_mapping
    .into_values()
    .flat_map(HashMap::into_values)
    .flatten()
    .map(|subdomain| Declaration::from_subdomain(&subdomain))
    .collect();
  let mut controller = DDNSController::new(store, router, provider, options, declarations).await?;
  if preview {
    println!(
      "Preview: no DNS changes are applied; the persistent database is unchanged. Results describe current observations, not a saved execution plan."
    );
  }
  let with_loop = config.get_bool("loop")?;
  let debug = log_level >= LevelFilter::Debug;
  let mut previous: Option<CycleReport> = None;
  let mut previous_error: Option<String> = None;
  let mut next_provider_check = Instant::now();
  loop {
    let now = Instant::now();
    let refresh_provider = now >= next_provider_check;
    if refresh_provider {
      next_provider_check = now + PROVIDER_CHECK_INTERVAL;
    }
    match controller.poll(refresh_provider).await {
      Ok(report) => {
        let output = report.render(previous.as_ref(), debug);
        if !output.is_empty() {
          let mut stdout = std::io::stdout().lock();
          stdout.write_all(output.as_bytes())?;
          stdout.flush()?;
        }
        previous = Some(report);
        previous_error = None;
      }
      Err(error @ DDNSControllerError::Validation(_)) if with_loop => {
        let message = error.to_string();
        if debug || previous_error.as_ref() != Some(&message) {
          eprintln!(
            "Read-only reconciliation blocked by invalid configuration: {message}. No partial desired state was accepted; polling continues."
          );
        }
        previous_error = Some(message);
        // A recovery must be visible, even when the last valid report is identical.
        previous = None;
      }
      Err(error) => return Err(error.into()),
    }
    if !with_loop {
      return Ok(());
    }
    tokio::time::sleep(ROUTER_POLL_INTERVAL).await;
  }
}

/// Serializes ordinary effective configuration, not desired state or annotations,
/// after best-effort structural redaction; this path deliberately avoids live reads.
fn dump_config(config: Config) -> anyhow::Result<String> {
  let mut value = config.try_deserialize::<serde_json::Value>()?;
  redact_config(&mut value);
  Ok(serde_json::to_string_pretty(&value)?)
}

/// Redact known credential-key patterns recursively, including the complete auth
/// zones mapping. Parseable endpoint URLs lose userinfo, query and fragment so
/// embedded credentials cannot appear in the dump. This is not schema validation.
fn redact_config(value: &mut serde_json::Value) {
  match value {
    serde_json::Value::Object(fields) => {
      for (key, value) in fields {
        let key = key.to_ascii_lowercase();
        if key.contains("password")
          || key.contains("token")
          || key.contains("secret")
          || key == "key"
          || key == "zones"
        {
          *value = serde_json::Value::String("[REDACTED]".into());
        } else if key.contains("endpoint") {
          if let Some(endpoint) = value.as_str()
            && let Ok(mut endpoint) = url::Url::parse(endpoint)
          {
            let _ = endpoint.set_username("");
            let _ = endpoint.set_password(None);
            endpoint.set_query(None);
            endpoint.set_fragment(None);
            *value = serde_json::Value::String(endpoint.into());
          }
        } else {
          redact_config(value);
        }
      }
    }
    serde_json::Value::Array(values) => values.iter_mut().for_each(redact_config),
    _ => {}
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use serde_json::{Value, json};

  #[test]
  fn configuration_dump_removes_credentials_without_erasing_ordinary_settings() {
    for (method, credentials) in [
      ("global_api_key", json!({"global": "operator@example.com:global-key-secret"})),
      ("api_token", json!({"example.com": "zone-token-secret"})),
    ] {
      let config = Config::builder()
        .add_source(config::File::from_str(
          &json!({
            "dns": {
              "provider": "cloudflare",
              "endpoint": "https://api.example.com/client/v4",
              "auth": {"type": method, "zones": credentials}
            },
            "routeros_authentication": {
              "routeros_user": "operator",
              "routeros_password": "router-password-secret",
              "routeros_endpoint": "https://url-user:url-password@router.example.com/rest?token=url-token#url-secret"
            },
            "database": {
              "type": "external",
              "auth_type": "root",
              "user": "database-user",
              "password": "database-password-secret",
              "endpoint": "ws://db-user:db-password@db.example.com:8000?token=db-token#db-secret"
            },
            "strict": false,
            "loop": true
          }).to_string(),
          config::FileFormat::Json,
        ))
        .build()
        .unwrap();
      let output = dump_config(config).unwrap();
      for secret in [
        "global-key-secret", "zone-token-secret", "operator@example.com",
        "router-password-secret", "database-password-secret",
        "url-user", "url-password", "url-token", "url-secret",
        "db-user", "db-password", "db-token", "db-secret",
      ] {
        assert!(!output.contains(secret), "configuration dump exposed {secret}");
      }
      let redacted: Value = serde_json::from_str(&output).unwrap();
      assert_eq!(redacted["dns"]["provider"], "cloudflare");
      assert_eq!(redacted["dns"]["auth"]["type"], method);
      assert_eq!(redacted["dns"]["endpoint"], "https://api.example.com/client/v4");
      assert_eq!(redacted["routeros_authentication"]["routeros_user"], "operator");
      assert_eq!(redacted["routeros_authentication"]["routeros_endpoint"], "https://router.example.com/rest");
      let database_endpoint = url::Url::parse(redacted["database"]["endpoint"].as_str().unwrap()).unwrap();
      assert_eq!(database_endpoint.host_str(), Some("db.example.com"));
      assert_eq!(database_endpoint.port(), Some(8000));
      assert_eq!(redacted["database"]["user"], "database-user");
      assert_eq!(redacted["strict"], false);
      assert_eq!(redacted["loop"], true);
    }
  }
}
