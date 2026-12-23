//! Entry point for the `rosddns` executable: startup, polling loop, and report
//! output.
//!
//! At startup, the program parses configuration settings and CLI or environment
//! record declarations. If the operator asked for `dump-config`, it prints or
//! writes the redacted configuration and exits. Otherwise, it initializes
//! logging, telemetry, storage, and the RouterOS and DNS provider clients,
//! verifies that the stored provider name matches the configured provider, and
//! builds the reconciliation controller. Zone discovery and DNS record reads
//! happen during polling rather than during client construction. A normal run
//! creates and updates records at the provider and deletes records under the
//! deletion rules.
//!
//! The `preview` subcommand (also aliased as `dry-run` and `diff`) runs the
//! same controller against an isolated in-memory copy of stored state and
//! provider metadata. It only reads and never modifies DNS records or the
//! persistent database. It defaults to a single cycle, unless `--loop` is set
//! explicitly.
//!
//! RouterOS transport conflicts, DNS provider transport conflicts (including an
//! `http://` endpoint without `--allow-provider-http`), and invalid provider
//! request limits fail during configuration parsing in both strict and
//! non-strict mode. Client construction loads any custom CA roots before
//! opening storage, and warnings about plain HTTP or disabled TLS verification
//! are logged once at startup through `tracing`.
//!
//! See [startup](../../architecture.html#startup),
//! [dump-config limitations](../../operator-guide.html#dump-config) and
//! [polling and recovery](../../operator-guide.html#polling-recovery).

use clap::Parser;
use log::LevelFilter;
use rosddns_config::configuration;
use rosddns_config::configuration::cli::CLIConfig;
use rosddns_config::configuration::{AppConfig, RawConfig};
use routeros_ddns::db;
use routeros_ddns::db::Store;
use routeros_ddns::ddns::state::Source;
use routeros_ddns::ddns::{CycleReport, DDNSController, DDNSControllerError, declarations_for};
use routeros_ddns::ddns::{Interface, Subdomain};
use routeros_ddns::provider::Provider;
use routeros_ddns::routeros::ROSClient;
use routeros_ddns::telemetry::metrics::{StoreOperation, record_store_operation};
use routeros_ddns_providers::cloudflare::CloudFlareClient;
use std::collections::HashMap;
use std::process::ExitCode;
use std::sync::Arc;
use tokio::time::{Duration, Instant};
use tracing::Instrument;
use tracing::field::Empty;

mod logging;
mod report;
mod stop;
mod telemetry;

/// Delay after each completed cycle before polling RouterOS again. Because the
/// sleep happens after a cycle finishes, network and storage work extend the
/// time between polls.
const ROUTER_POLL_INTERVAL: Duration = Duration::from_secs(5);
/// How often history entries older than the configured retention period are removed.
const HISTORY_PRUNE_INTERVAL: Duration = Duration::from_secs(3600);

/// Run startup, the polling loop, and graceful shutdown.
///
/// `dump-config` runs after configuration parsing (which checks the TOML file,
/// provider credentials, RouterOS and provider transport rules, and provider
/// request limits), then exits before loading CA certificate files, validating
/// database options, creating clients, checking the stored provider name, or
/// reading RouterOS annotations. A successful dump therefore does not prove
/// that normal startup will succeed.
///
/// Startup errors exit the process with a non-zero status. In loop mode,
/// declaration validation errors during polling are retried on later cycles:
/// repeated identical errors are logged once unless debug logging is enabled,
/// and the previous cycle report is cleared so recovery is always logged.
/// One-shot validation errors, storage failures, and output failures exit the
/// process. RouterOS and DNS provider read failures are reported inside normal
/// cycle reports instead of crashing the loop.
///
/// RouterOS is polled every [`ROUTER_POLL_INTERVAL`] (5 seconds) after each
/// cycle finishes. Periodic DNS provider reads default to the provider's own
/// [`Provider::read_interval`] (20 seconds for Cloudflare) and can be changed
/// with `--provider-read-interval`, `ROSDDNS_PROVIDER_READ_INTERVAL`, or
/// `[provider] read_interval` in the configuration file. When desired state
/// changes (for example, an interface gets a new IP address), the controller
/// reads and writes the provider immediately during that cycle instead of
/// waiting for the next periodic read.
///
/// At normal log levels (`info`), the first cycle prints all records and later
/// cycles log only records, warnings, or errors whose state or outcome changed
/// since the previous cycle (external-change warnings always repeat). At
/// `debug` level or higher, every successful cycle prints the complete report.
#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
  let mut telemetry = None;
  let mut logging_ready = false;
  let outcome = run(&mut telemetry, &mut logging_ready).await;
  // Report before shutting down telemetry: stderr stays immediate even if
  // flushing takes seconds, and the tracing error reaches OTLP logs before
  // shutdown drains the log provider.
  if let Err(error) = &outcome {
    let report = report_fatal_error(error.as_ref(), logging_ready);
    eprintln!("{report}");
  }
  if let Some(telemetry) = telemetry {
    telemetry.shutdown().await;
  }
  match outcome {
    Ok(()) => ExitCode::SUCCESS,
    Err(_) => ExitCode::FAILURE,
  }
}

/// Format a fatal error for stderr and, once logging is initialized, emit it
/// through `tracing::error!` so OTLP log backends record the exit reason before
/// telemetry shuts down.
fn report_fatal_error(
  error: &(dyn std::error::Error + 'static),
  logging_initialized: bool,
) -> String {
  let report = error_report(error);
  if logging_initialized {
    tracing::error!("{report}");
  }
  report
}

/// A fatal error for the operator: `Error: <message>`, then one
/// `caused by: <message>` line for each error in its `source()` chain.
///
/// A cause whose text the previous line already contains is skipped, because
/// many errors repeat their source in their own message.
fn error_report(error: &(dyn std::error::Error + 'static)) -> String {
  let mut report = format!("Error: {error}");
  let mut shown = error.to_string();
  let mut source = error.source();
  while let Some(cause) = source {
    let text = cause.to_string();
    if !shown.contains(&text) {
      report.push_str(&format!("\ncaused by: {text}"));
    }
    shown = text;
    source = cause.source();
  }
  report
}

/// The application: startup, then the polling loop (see [`main`]).
///
/// Puts the running exports in `telemetry` and records in `logging_ready` once
/// `logging::init` succeeds, so that the caller can log fatal errors and send
/// the last telemetry after an error too.
async fn run(
  telemetry: &mut Option<telemetry::Telemetry>,
  logging_ready: &mut bool,
) -> Result<(), Box<dyn std::error::Error>> {
  let cli = CLIConfig::parse();
  let (config, source_mapping) = configuration::parse(&cli)?;
  let environment = telemetry::Environment::read()?;
  if let Some(configuration::cli::Cmd::DumpConfig { path }) = &cli.command {
    let text = dump_config(
      config.raw(),
      source_mapping
        .values()
        .flat_map(|interfaces| interfaces.values().flatten()),
      &environment,
    )?;
    match path {
      None => println!("{text}"),
      Some(path) => tokio::fs::write(path, text).await?,
    }
    return Ok(());
  }

  let log_level = config.log_level;
  let extra_targets = match &config.extra_log_targets {
    Some(raw) => logging::parse_extra_targets(raw, logging::level(log_level))?,
    None => Vec::new(),
  };
  let telemetry = telemetry.insert(telemetry::start(&environment, config.root_bundle.clone())?);
  logging::init(logging::level(log_level), &extra_targets, telemetry)?;
  *logging_ready = true;
  for warning in &telemetry.warnings {
    tracing::warn!("{warning}");
  }
  tracing::info!("rosddns {}", *configuration::cli::VERSION);
  let preview = matches!(cli.command, Some(configuration::cli::Cmd::Preview));
  let stop = stop::StopSignal::listen()?;
  let started = tokio::select! {
    started = start(&config, source_mapping, preview) => started?,
    () = stop.received() => return Ok(()),
  };
  tokio::select! {
    outcome = cycles(&config, started, preview, log_level >= LevelFilter::Debug, &stop) => outcome,
    () = stop.overdue() => {
      tracing::warn!(
        "The cycle in progress did not end within {} seconds and was interrupted.",
        stop::CYCLE_LIMIT.as_secs()
      );
      Ok(())
    }
  }
}

/// One cycle, or with `loop` cycles until `stop`. A cycle in progress ends before
/// the function returns.
async fn cycles(
  config: &AppConfig,
  (mut controller, history, retention): Started,
  preview: bool,
  debug: bool,
  stop: &stop::StopSignal,
) -> Result<(), Box<dyn std::error::Error>> {
  let with_loop = config.with_loop;
  let strict = config.cycle_options.strict;
  let mut started = false;
  let mut previous: Option<CycleReport> = None;
  let mut previous_error: Option<String> = None;
  // The history is pruned at startup and then hourly; preview keeps no history.
  let mut pruning = Schedule::new(HISTORY_PRUNE_INTERVAL);
  let mut provider_reads = Schedule::new(
    controller
      .options()
      .provider_reads_every
      .expect("prepare_controller sets the provider read interval"),
  );
  loop {
    let now = Instant::now();
    let refresh_provider = provider_reads.due(now);
    if !preview && pruning.due(now) {
      prune_history(history.as_ref(), retention).await;
    }
    let outcome = controller
      .poll_with(refresh_provider, |result| match result {
        Ok(report) => report::emit(report, previous.as_ref(), debug, refresh_provider),
        Err(error @ DDNSControllerError::Validation(_)) if with_loop => {
          let message = error.to_string();
          if debug || previous_error.as_ref() != Some(&message) {
            tracing::error!(
              "Reconciliation blocked by invalid configuration: {message}. No partial desired state was accepted; polling continues."
            );
          }
        }
        Err(_) => {}
      })
      .await;
    match outcome {
      Ok(report) => {
        // Strict mode is a startup check: the first complete cycle must have no
        // problem the user can fix. Later problems only block their records.
        if !started && strict && !report.errors().is_empty() {
          return Err(strict_start_error(&report).into());
        }
        started = true;
        previous = Some(report);
        previous_error = None;
      }
      Err(error @ DDNSControllerError::Validation(_)) if with_loop => {
        previous_error = Some(error.to_string());
        // A recovery must be visible, even when the last valid report is identical.
        previous = None;
      }
      Err(error) => return Err(error.into()),
    }
    if !with_loop {
      return Ok(());
    }
    tokio::select! {
      () = tokio::time::sleep(ROUTER_POLL_INTERVAL) => {}
      () = stop.received() => return Ok(()),
    }
  }
}

/// What startup returns: the controller, the store that keeps the history, and
/// the history retention.
type Started = (
  DDNSController<db::SurrealStore, ROSClient, CloudFlareClient>,
  Arc<db::SurrealStore>,
  Duration,
);

/// Startup in a root span, `rosddns.startup`, with `rosddns.mode` set to `run` or
/// `preview`. A failed startup marks the span as failed; the error text stays
/// out of the span.
async fn start(
  config: &AppConfig,
  source_mapping: HashMap<Source, HashMap<Interface, Vec<Subdomain>>>,
  preview: bool,
) -> Result<Started, Box<dyn std::error::Error>> {
  let span = tracing::info_span!(
    "rosddns.startup",
    rosddns.mode = if preview { "preview" } else { "run" },
    error.type = Empty,
    otel.status_code = Empty,
  );
  let outcome = start_steps(config, source_mapping, preview)
    .instrument(span.clone())
    .await;
  if outcome.is_err() {
    routeros_ddns::telemetry::record_error(&span, "startup");
  }
  outcome
}

/// The steps of [`start`]: clients, storage, the database write check and the
/// controller. No RouterOS or provider observation is made.
async fn start_steps(
  config: &AppConfig,
  source_mapping: HashMap<Source, HashMap<Interface, Vec<Subdomain>>>,
  preview: bool,
) -> Result<Started, Box<dyn std::error::Error>> {
  let transport = config.ros_transport.clone();
  let warning = transport.warning("RouterOS");
  let router = Arc::new(ROSClient::new(config.ros_auth(), transport)?);
  if let Some(warning) = warning {
    tracing::warn!("{warning}");
  }
  if let Some(warning) = config.provider_transport.warning("The DNS provider API") {
    tracing::warn!("{warning}");
  }
  let mut db_options =
    configuration::database_options(&configuration::parse_db_config(&config.database)?)?;
  if let db::DatabaseOptions::External(external) = &mut db_options {
    external.transport = external
      .transport
      .clone()
      .with_root_bundle(config.root_bundle.clone());
  }
  tracing::info!("{}", database_text(&db_options));
  if let Some(warning) = configuration::database_warning(&db_options) {
    tracing::warn!("{warning}");
  }
  let policy = config.migration_policy;
  let store = Arc::new(if preview {
    db::open_preview(&db_options).await?
  } else {
    db::open(&db_options, policy)
      .await
      .map_err(database_error)?
  });
  if let Some(migration) = store.migration() {
    if preview {
      tracing::info!(
        "Preview: the copy of the database was migrated from schema version {} to {}; the persistent database is unchanged.",
        migration.from,
        migration.to
      );
    } else {
      tracing::info!(
        "Migrated the database from schema version {} to {}.",
        migration.from,
        migration.to
      );
    }
  }
  // A run that writes proves first that the database accepts a committed write.
  if !preview {
    store.check_writes().await.map_err(|error| {
      format!(
        "The database refused a test write, so this run could not save its state: {error}. Check that the database user may write."
      )
    })?;
  }
  let subdomains = source_mapping
    .into_values()
    .flat_map(HashMap::into_values)
    .flatten()
    .collect();
  let history = Arc::clone(&store);
  let retention = config.history_retention;
  let controller = prepare_controller(config, store, router, subdomains, !preview).await?;
  if preview {
    tracing::info!(
      "Preview: no DNS changes are applied; the persistent database is unchanged. Results describe current observations, not a saved execution plan."
    );
  }
  Ok((controller, history, retention))
}

/// Where this run keeps its state, for the log.
fn database_text(options: &db::DatabaseOptions) -> String {
  match options {
    db::DatabaseOptions::Memory => {
      "Database: embedded, in memory; the state is lost when the program ends".to_string()
    }
    db::DatabaseOptions::External(external) => format!(
      "Database: external SurrealDB at {}, namespace {}, database {}",
      telemetry::redacted_endpoint(&external.endpoint),
      external.namespace,
      external.database
    ),
  }
}

/// Remove the history entries older than `retention`. A failure is logged and
/// the run goes on: the next pruning tries again.
/// The pruning is a root span, `rosddns.store.history.prune`, outside the cycles.
async fn prune_history(store: &db::SurrealStore, retention: Duration) {
  let before = std::time::SystemTime::now()
    .checked_sub(retention)
    .map_or(0, routeros_ddns::ddns::state::unix_millis);
  let span = tracing::info_span!(
    "rosddns.store.history.prune",
    error.type = Empty,
    otel.status_code = Empty,
  );
  let started = Instant::now();
  let pruned = store.prune_history(before).instrument(span.clone()).await;
  record_store_operation(
    StoreOperation::PruneHistory,
    pruned.is_ok(),
    started.elapsed(),
  );
  if let Err(error) = pruned {
    routeros_ddns::telemetry::record_error(&span, "storage");
    tracing::warn!("Could not remove the history older than the retention: {error}");
  }
}

/// When a periodic task is due: the provider read and the history pruning.
///
/// The loop runs every [`ROUTER_POLL_INTERVAL`]; a task runs only when its
/// `interval` has passed since it last ran. For the provider read, a change of
/// the desired state (for example a new address) still makes the controller read
/// and write the provider in that same cycle, so the interval does not delay
/// updates.
struct Schedule {
  interval: Duration,
  next: Option<Instant>,
}

impl Schedule {
  fn new(interval: Duration) -> Self {
    Self {
      interval,
      next: None,
    }
  }

  /// Whether the scheduled task is due at `now`; when it is, the next run is
  /// scheduled `interval` later. The first call is always due.
  fn due(&mut self, now: Instant) -> bool {
    if self.next.is_some_and(|next| now < next) {
      return false;
    }
    self.next = Some(now + self.interval);
    true
  }
}

/// Every problem of the first cycle, one per line, for a refused strict start.
fn strict_start_error(report: &CycleReport) -> String {
  let problems: Vec<String> = report
    .errors()
    .iter()
    .map(|error| format!("- {}", error.message().trim_end_matches('.')))
    .collect();
  format!(
    "Strict mode refuses to start: the first cycle found {} problem(s) the configuration must fix:\n{}\nFix them, or start without --strict to block only the affected records.",
    problems.len(),
    problems.join("\n")
  )
}

/// Add the option that gives migration consent to a refused older database.
///
/// The library does not know the option names, so the executable adds them.
fn database_error(error: db::Error) -> Box<dyn std::error::Error> {
  match error {
    db::Error::MigrationRequired { application, .. } => format!(
      "{error}. To migrate, back up an external database, then restart with \
       --migrate-db={application} or ROSDDNS_MIGRATE_DB={application}. Run `rosddns preview` \
       first to see the migrated state without changing the database."
    )
    .into(),
    error => error.into(),
  }
}

/// Build and validate the provider before checking the stored provider name.
///
/// No RouterOS or provider observations are made until the returned controller is polled.
/// `apply_changes` is true for the normal run and false for `preview`.
async fn prepare_controller(
  config: &AppConfig,
  store: Arc<db::SurrealStore>,
  router: Arc<ROSClient>,
  subdomains: Vec<Subdomain>,
  apply_changes: bool,
) -> Result<DDNSController<db::SurrealStore, ROSClient, CloudFlareClient>, Box<dyn std::error::Error>>
{
  let provider = Arc::new(config.build_provider()?);
  // The provider declares its settings, so CLI and environment declarations are
  // checked here, before the stored provider name is touched.
  let (declarations, invalid) = declarations_for(&subdomains, provider.as_ref());
  let mut options = config.cycle_options;
  // The periodic provider reads must fit the provider's request limits.
  options.provider_reads_every = Some(
    config
      .provider_read_interval
      .unwrap_or_else(|| provider.read_interval()),
  );
  options.apply_changes = apply_changes;
  let metadata = config.provider_metadata();
  store.check_provider(&metadata).await?;
  Ok(
    DDNSController::new(store, router, provider, options, declarations)
      .await?
      .with_invalid_inputs(invalid),
  )
}

#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod support;

/// Serialize the merged configuration with secrets redacted, along with the
/// command-line and environment record declarations as written and redacted
/// `OTEL_*` variables.
///
/// RouterOS annotations and merged desired records are not included because
/// `dump-config` never connects to RouterOS, the DNS provider, or the database.
fn dump_config<'a>(
  config: &RawConfig,
  declarations: impl IntoIterator<Item = &'a Subdomain>,
  environment: &telemetry::Environment,
) -> anyhow::Result<String> {
  let mut value = serde_json::to_value(config)?;
  redact_config(&mut value);
  let mut by_source: [(&str, Vec<String>); 2] = [("cli", Vec::new()), ("environment", Vec::new())];
  for subdomain in declarations {
    let index = match subdomain.source() {
      configuration::Source::CLI => 0,
      configuration::Source::Env => 1,
      _ => continue,
    };
    by_source[index].1.push(declaration_text(subdomain));
  }
  if let serde_json::Value::Object(fields) = &mut value {
    let mut sources = serde_json::Map::new();
    for (name, mut texts) in by_source {
      texts.sort();
      sources.insert(name.into(), texts.into());
    }
    fields.insert("declarations".into(), sources.into());
    fields.insert("opentelemetry".into(), environment.redacted().into());
  }
  Ok(serde_json::to_string_pretty(&value)?)
}

/// Format one record declaration in the mapping syntax, for example
/// `wan:home.example.com<ttl=300;NoDelete=false;comment=>`. A bare key stays
/// bare and `key=` keeps its empty value, so the dump distinguishes clearing a
/// setting from omitting it. `ttl` and `NoDelete` appear first, followed by
/// provider-specific settings in key order.
fn declaration_text(subdomain: &Subdomain) -> String {
  let mut text = format!("{}:{}", subdomain.interface(), subdomain.name());
  if let Some(config) = subdomain.config() {
    let mut fields = Vec::new();
    if let Some(ttl) = config.ttl() {
      fields.push(format!("ttl={ttl}"));
    }
    if let Some(no_delete) = config.no_delete() {
      fields.push(format!("NoDelete={no_delete}"));
    }
    for (key, value) in config.settings() {
      fields.push(match value {
        Some(value) => format!("{key}={value}"),
        None => key.clone(),
      });
    }
    text.push_str(&format!("<{}>", fields.join(";")));
  }
  text
}

/// Redact known credential-key patterns recursively, including the complete auth
/// zones mapping. Endpoint values lose userinfo, query, and fragment when they
/// parse as URLs with a host, and fail closed to `[REDACTED]` when they do not.
/// This is not schema validation.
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
          || key.contains("credential")
        {
          *value = serde_json::Value::String("[REDACTED]".into());
        } else if key.contains("endpoint") {
          if let Some(endpoint) = value.as_str() {
            *value = serde_json::Value::String(telemetry::redacted_endpoint(endpoint));
          } else if !value.is_null() {
            *value = serde_json::Value::String("[REDACTED]".into());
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

  #[tokio::test]
  async fn the_history_is_pruned_at_startup_and_then_hourly() {
    let start = Instant::now();
    let mut schedule = Schedule::new(HISTORY_PRUNE_INTERVAL);
    let due: Vec<u64> = (0..=1440)
      .map(|poll| poll * ROUTER_POLL_INTERVAL.as_secs())
      .filter(|&seconds| schedule.due(start + Duration::from_secs(seconds)))
      .collect();
    assert_eq!(due, [0, 3600, 7200]);
  }

  #[tokio::test]
  async fn pruning_removes_only_the_entries_older_than_the_retention() {
    use routeros_ddns::ddns::state::{
      HistoryAction, HistoryEntry, HistoryOutcome, RecordKey, unix_millis,
    };
    let store = db::SurrealStore::memory().await.unwrap();
    let day = 86_400_000;
    let now = unix_millis(std::time::SystemTime::now());
    let entry = |at: u64, name: &str| {
      HistoryEntry::new(
        at,
        RecordKey::new(name, 4),
        HistoryAction::Create,
        "create",
        HistoryOutcome::Applied,
        None,
      )
    };
    store
      .append_history(&[
        entry(now - 31 * day, "old.example.com"),
        entry(now - day, "new.example.com"),
      ])
      .await
      .unwrap();
    prune_history(&store, Duration::from_secs(30 * 86_400)).await;
    let kept: Vec<String> = store
      .history()
      .await
      .unwrap()
      .iter()
      .map(|entry| entry.key().name().to_string())
      .collect();
    assert_eq!(kept, ["new.example.com"]);
  }

  #[tokio::test]
  async fn the_provider_is_read_when_its_interval_has_passed_not_at_every_router_poll() {
    let start = Instant::now();
    let mut schedule = Schedule::new(Duration::from_secs(20));
    let due: Vec<u64> = (0..=8)
      .map(|poll| poll * ROUTER_POLL_INTERVAL.as_secs())
      .filter(|&seconds| schedule.due(start + Duration::from_secs(seconds)))
      .collect();
    assert_eq!(due, [0, 20, 40]);
  }
  use routeros_ddns::ddns::state::Declaration;
  use routeros_ddns::ddns::state::ProviderMetadata;
  use routeros_ddns::routeros::ROSAuth;
  use routeros_ddns::routeros::TransportPolicy;
  use serde_json::{Value, json};

  /// An error with a message and an optional cause, for `error_report`.
  #[derive(Debug)]
  struct Layer(&'static str, Option<Box<Layer>>);

  impl std::fmt::Display for Layer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
      f.write_str(self.0)
    }
  }

  impl std::error::Error for Layer {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
      self.1.as_deref().map(|cause| cause as _)
    }
  }

  #[test]
  fn a_startup_error_prints_its_message_and_each_cause_once() {
    let error = Layer(
      "cannot open the database",
      Some(Box::new(Layer(
        "WebSocket error: connection refused",
        Some(Box::new(Layer("connection refused", None))),
      ))),
    );
    assert_eq!(
      error_report(&error),
      "Error: cannot open the database\ncaused by: WebSocket error: connection refused"
    );
    // The innermost cause is skipped: the line above already says it.
    let plain = Layer("--db-endpoint must be a ws:// or wss:// URL", None);
    assert_eq!(
      error_report(&plain),
      "Error: --db-endpoint must be a ws:// or wss:// URL"
    );
    // Debug formatting, which hid the message before, is not used.
    let debug = db::Error::Transport(routeros_ddns::transport::TransportError::CaInvalid);
    assert!(!error_report(&debug).contains("Transport("));
  }

  #[test]
  fn a_refused_older_database_names_both_versions_and_the_option_that_migrates_it() {
    for consent in [None, Some(3)] {
      let message = database_error(db::Error::MigrationRequired {
        database: 1,
        application: 2,
        consent,
      })
      .to_string();
      assert!(
        message.contains("the database uses schema version 1 and this application uses version 2")
      );
      assert!(
        message.contains("--migrate-db=2 or ROSDDNS_MIGRATE_DB=2"),
        "{message}"
      );
      assert!(message.contains("not modified"));
      assert_eq!(
        message.contains("names version 3, not 2"),
        consent.is_some()
      );
    }
    let newer = database_error(db::Error::NewerSchema {
      database: 3,
      application: 2,
    })
    .to_string();
    assert!(!newer.contains("--migrate-db"), "{newer}");
  }

  /// The dump lists the command-line and environment declarations as written, so
  /// an operator can check them; a clear (`comment=`) stays apart from a bare key.
  #[test]
  fn configuration_dump_lists_command_line_and_environment_declarations() {
    let cli = CLIConfig::parse_from([
      "rosddns",
      "-m",
      "wan:b.example.com<ttl=300;comment=>,a.example.com",
      "-m",
      "lan:c.example.com<proxied;NoDelete=false>",
      "dump-config",
    ]);
    let env = |key: &str| match key {
      "ROSDDNS_DNS_PROVIDER" => Ok("cloudflare".to_owned()),
      "ROSDDNS_ROUTEROS_ENDPOINT" => Ok("https://router.example".to_owned()),
      "ROSDDNS_DNS_PROVIDER_CREDENTIALS" => Ok("token:example.com:dump-token-secret".to_owned()),
      "ROSDDNS_INTERFACE_MAPPING" => Ok("wan:env.example.com<comment=from env>".to_owned()),
      _ => Err(std::env::VarError::NotPresent),
    };
    let (config, mapping) = configuration::parse_with_env(&cli, &env).unwrap();
    let output = dump_config(
      config.raw(),
      mapping
        .values()
        .flat_map(|interfaces| interfaces.values().flatten()),
      &Default::default(),
    )
    .unwrap();
    assert!(!output.contains("dump-token-secret"), "{output}");
    let dump: Value = serde_json::from_str(&output).unwrap();
    assert_eq!(
      dump["declarations"],
      json!({
        "cli": [
          "lan:c.example.com<NoDelete=false;proxied>",
          "wan:a.example.com",
          "wan:b.example.com<ttl=300;comment=>",
        ],
        "environment": ["wan:env.example.com<comment=from env>"],
      })
    );
  }

  #[test]
  fn configuration_dump_hides_secrets_from_the_configuration_file_and_its_secret_files() {
    let dir = std::env::temp_dir().join(format!("rosddns-dump-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("router-password"), "router-file-secret\n").unwrap();
    std::fs::write(
      dir.join("credentials"),
      "global:dump@example.com:provider-file-secret\n",
    )
    .unwrap();
    let path = dir.join("rosddns.toml");
    std::fs::write(
      &path,
      r#"
[routeros]
endpoint = "https://router.example"
user = "operator"
password_file = "router-password"
[provider]
name = "cloudflare"
credentials_file = "credentials"
[database]
endpoint = "ws://127.0.0.1:8000"
user = "root"
password = "database-inline-secret"
"#,
    )
    .unwrap();
    let cli = CLIConfig::parse_from(["rosddns", "--config", path.to_str().unwrap(), "dump-config"]);
    let (config, _) =
      configuration::parse_with_env(&cli, &|_| Err(std::env::VarError::NotPresent)).unwrap();
    let output = dump_config(config.raw(), [], &Default::default()).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    for secret in [
      "router-file-secret",
      "provider-file-secret",
      "dump@example.com",
      "database-inline-secret",
    ] {
      assert!(
        !output.contains(secret),
        "configuration dump exposed {secret}"
      );
    }
    let redacted: Value = serde_json::from_str(&output).unwrap();
    assert_eq!(
      redacted["routeros_authentication"]["routeros_user"],
      "operator"
    );
    assert_eq!(redacted["dns"]["credentials"], "[REDACTED]");
  }

  #[test]
  fn configuration_dump_removes_credentials_without_erasing_ordinary_settings() {
    for (method, credentials) in [
      (
        "global_api_key",
        json!({"global": "operator@example.com:global-key-secret"}),
      ),
      ("api_token", json!({"example.com": "zone-token-secret"})),
    ] {
      let config = RawConfig {
        dns: configuration::RawDnsConfig {
          provider: Some("cloudflare".into()),
          endpoint: Some("https://api.example.com/client/v4".into()),
          credentials: Some(support::cloudflare_credentials(method, &credentials)),
        },
        routeros_authentication: configuration::RawRouterOsAuth {
          routeros_user: Some("operator".into()),
          routeros_password: Some("router-password-secret".into()),
          routeros_endpoint: Some(
            "https://url-user:url-password@router.example.com/rest?token=url-token#url-secret"
              .into(),
          ),
        },
        database: configuration::RawDatabaseConfig {
          kind: Some("external".into()),
          auth_type: Some("root".into()),
          user: Some("database-user".into()),
          password: Some("database-password-secret".into()),
          endpoint: Some(
            "ws://db-user:db-password@db.example.com:8000?token=db-token#db-secret".into(),
          ),
          ..Default::default()
        },
        strict: Some(false),
        r#loop: Some(true),
        ..Default::default()
      };
      let output = dump_config(&config, [], &Default::default()).unwrap();
      for secret in [
        "global-key-secret",
        "zone-token-secret",
        "operator@example.com",
        "router-password-secret",
        "database-password-secret",
        "url-user",
        "url-password",
        "url-token",
        "url-secret",
        "db-user",
        "db-password",
        "db-token",
        "db-secret",
      ] {
        assert!(
          !output.contains(secret),
          "configuration dump exposed {secret}"
        );
      }
      let redacted: Value = serde_json::from_str(&output).unwrap();
      assert_eq!(redacted["dns"]["provider"], "cloudflare");
      assert_eq!(redacted["dns"]["credentials"], "[REDACTED]");
      assert_eq!(
        redacted["dns"]["endpoint"],
        "https://api.example.com/client/v4"
      );
      assert_eq!(
        redacted["routeros_authentication"]["routeros_user"],
        "operator"
      );
      assert_eq!(
        redacted["routeros_authentication"]["routeros_endpoint"],
        "https://router.example.com/rest"
      );
      let database_endpoint =
        url::Url::parse(redacted["database"]["endpoint"].as_str().unwrap()).unwrap();
      assert_eq!(database_endpoint.host_str(), Some("db.example.com"));
      assert_eq!(database_endpoint.port(), Some(8000));
      assert_eq!(redacted["database"]["user"], "database-user");
      assert_eq!(redacted["strict"], false);
      assert_eq!(redacted["loop"], true);
    }
  }

  #[test]
  fn configuration_dump_redacts_schemeless_and_malformed_endpoints() {
    let config = RawConfig {
      database: configuration::RawDatabaseConfig {
        endpoint: Some("root:secret@db.example:8000".into()),
        ..Default::default()
      },
      routeros_authentication: configuration::RawRouterOsAuth {
        routeros_endpoint: Some("not a url secret".into()),
        ..Default::default()
      },
      dns: configuration::RawDnsConfig {
        endpoint: Some("api-user:secret@api.example.com/v4".into()),
        ..Default::default()
      },
      ..Default::default()
    };
    let output = dump_config(&config, [], &Default::default()).unwrap();
    assert!(!output.contains("secret"), "{output}");
    let redacted: Value = serde_json::from_str(&output).unwrap();
    assert_eq!(redacted["database"]["endpoint"], "[REDACTED]");
    assert_eq!(
      redacted["routeros_authentication"]["routeros_endpoint"],
      "[REDACTED]"
    );
    assert_eq!(redacted["dns"]["endpoint"], "[REDACTED]");
  }

  fn startup_raw(endpoint: &str, method: &str, zones: Value) -> RawConfig {
    RawConfig {
      routeros_authentication: configuration::RawRouterOsAuth {
        routeros_endpoint: Some("https://router.example".into()),
        ..Default::default()
      },
      dns: configuration::RawDnsConfig {
        provider: Some("cloudflare".into()),
        endpoint: Some(format!("{endpoint}/client/v4")),
        credentials: Some(support::cloudflare_credentials(method, &zones)),
      },
      provider_transport: configuration::RawTransport {
        allow_http: Some(true),
        ..Default::default()
      },
      strict: Some(true),
      priority_fallback: Some(true),
      annotations_support: Some(false),
      ..Default::default()
    }
    .or(RawConfig::defaults(true))
  }

  fn startup_config(endpoint: &str, method: &str, zones: Value) -> AppConfig {
    AppConfig::from_raw(startup_raw(endpoint, method, zones)).unwrap()
  }

  /// A failed startup is one root span, `rosddns.startup`, marked as failed,
  /// without the error text or the credentials of the configuration.
  #[tokio::test]
  async fn a_failed_startup_is_one_failed_root_span() {
    use opentelemetry::trace::{SpanId, Status, TracerProvider as _};
    use opentelemetry::{Key, Value};
    use tracing_subscriber::layer::SubscriberExt;

    let exporter = opentelemetry_sdk::trace::InMemorySpanExporter::default();
    let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder()
      .with_simple_exporter(exporter.clone())
      .build();
    let subscriber = tracing_subscriber::registry()
      .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("test")));
    let _guard = tracing::subscriber::set_default(subscriber);
    // Unreadable RouterOS CA certificate: startup stops at its first step.
    let mut config = startup_config(
      "http://127.0.0.1:9",
      "api_token",
      json!({"example.com": "startup-span-token-never-export"}),
    );
    config.ros_transport = TransportPolicy::Verified {
      ca_cert: Some("/does-not-exist/router-ca.pem".into()),
      root_bundle: None,
    };
    let error = start(&config, HashMap::new(), true)
      .await
      .err()
      .expect("startup fails when the RouterOS CA file cannot be read");

    let spans = exporter.get_finished_spans().unwrap();
    let [span] = &spans[..] else {
      panic!("one span: {spans:?}");
    };
    assert_eq!(span.name, "rosddns.startup");
    assert_eq!(span.parent_span_id, SpanId::INVALID);
    let attribute = |key: &str| {
      span
        .attributes
        .iter()
        .find(|attribute| attribute.key == Key::new(key.to_string()))
        .map(|attribute| attribute.value.clone())
    };
    assert_eq!(attribute("rosddns.mode"), Some(Value::from("preview")));
    assert_eq!(attribute("error.type"), Some(Value::from("startup")));
    assert!(matches!(span.status, Status::Error { .. }));
    let text = format!("{:?} {:?}", span.attributes, span.status);
    assert!(!text.contains("startup-span-token-never-export"), "{text}");
    assert!(!text.contains(&error.to_string()), "{text}");
  }

  #[tokio::test]
  async fn refused_startup_preserves_retained_state_and_credentials_without_network_reads() {
    use routeros_ddns::ddns::Subdomain;
    use routeros_ddns::ddns::state::Source;
    use routeros_ddns::ddns::state::{
      CurrentState, DesiredRecord, Observation, ProviderRecord, RecordKey,
    };

    let endpoint = support::TestServer::http(|_| (500, json!({"unexpected": "request"})));
    let key = RecordKey::new("home.example.com", 4);
    let declaration = Declaration::new(RecordKey::new("home.example.com", 4), "wan", Source::CLI);
    let retained = CurrentState::new(
      vec![declaration.clone()],
      vec![DesiredRecord::new(key.clone(), "wan").with_address(Some("192.0.2.10".into()))],
      Observation::default(),
      std::collections::BTreeMap::from([(
        key.clone(),
        Observation::failed(
          Some(vec![ProviderRecord::new(key, "record-home", "192.0.2.20")]),
          "provider unavailable",
        ),
      )]),
      Vec::new(),
    );

    // Test the production preparation function, not a test copy of startup order.
    // Only an invalid secret (refused by provider construction) and a provider change are refused.
    for (zones, saved_provider, expected) in [
      (
        json!({"global": "operator@example.com:invalid\u{7f}secret"}),
        "cloudflare",
        "Credentials contain invalid HTTP header characters",
      ),
      (
        json!({"global": "operator@example.com:original-secret"}),
        "other-provider",
        "stored DNS provider differs",
      ),
    ] {
      let connection = Arc::new(surrealdb::engine::any::connect("memory").await.unwrap());
      connection
        .use_ns("startup_test")
        .use_db("startup_test")
        .await
        .unwrap();
      let store = Arc::new(
        db::SurrealStore::open(Arc::clone(&connection))
          .await
          .unwrap(),
      );
      store.save(&retained).await.unwrap();
      store
        .check_provider(&ProviderMetadata::new(saved_provider))
        .await
        .unwrap();
      drop(store);
      let store = Arc::new(
        db::SurrealStore::open(Arc::clone(&connection))
          .await
          .unwrap(),
      );
      let before: surrealdb::types::Value = connection
        .query("SELECT * FROM credentials;")
        .await
        .unwrap()
        .take(0)
        .unwrap();
      let router = Arc::new(
        ROSClient::new(
          ROSAuth::new(endpoint.base(), "fixture".into(), "router-secret".into()),
          TransportPolicy::Http,
        )
        .unwrap(),
      );
      let raw = startup_raw(&endpoint.base(), "global_api_key", zones);
      let error = match AppConfig::from_raw(raw) {
        Err(error) => error.to_string(),
        Ok(config) => match prepare_controller(
          &config,
          Arc::clone(&store),
          router,
          vec![Subdomain::new(
            "home.example.com".into(),
            "wan".into(),
            Source::CLI,
          )],
          false,
        )
        .await
        {
          Ok(_) => panic!("startup accepted an invalid secret or a different provider"),
          Err(error) => error.to_string(),
        },
      };
      assert!(error.contains(expected), "unexpected error: {error}");
      assert_eq!(store.load().await.unwrap(), retained);
      let after: surrealdb::types::Value = connection
        .query("SELECT * FROM credentials;")
        .await
        .unwrap()
        .take(0)
        .unwrap();
      assert_eq!(after, before);
      assert!(endpoint.requests().is_empty());
      for secret in [
        "original-secret",
        "invalid\u{7f}secret",
        "operator@example.com",
        "router-secret",
      ] {
        assert!(!error.contains(secret));
        assert!(!surrealdb::types::ToSql::to_sql(&after).contains(secret));
      }
    }
  }

  #[tokio::test]
  async fn provider_client_refuses_http_without_permission_before_any_request() {
    let endpoint = support::TestServer::http(|_| (500, json!({"unexpected": "request"})));
    // Direct library construction must not bypass the check in configuration parsing.
    for permission in [None, Some(false)] {
      let raw = RawConfig {
        routeros_authentication: configuration::RawRouterOsAuth {
          routeros_endpoint: Some("https://router.example".into()),
          ..Default::default()
        },
        dns: configuration::RawDnsConfig {
          provider: Some("cloudflare".into()),
          endpoint: Some(format!("{}/client/v4", endpoint.base())),
          credentials: Some("global:operator@example.com:provider-secret".into()),
        },
        provider_transport: configuration::RawTransport {
          allow_http: permission,
          ..Default::default()
        },
        ..Default::default()
      }
      .or(RawConfig::defaults(true));
      for error in [
        configuration::provider_from_config(&raw)
          .err()
          .expect("provider_from_config accepted http:// without permission")
          .to_string(),
        AppConfig::from_raw(raw)
          .expect_err("AppConfig::from_raw accepted http:// without permission")
          .to_string(),
      ] {
        assert!(
          error.contains("http://") && error.contains("--allow-provider-http"),
          "unexpected error: {error}"
        );
        for secret in ["provider-secret", "operator@example.com", "127.0.0.1"] {
          assert!(!error.contains(secret), "error exposed {secret}: {error}");
        }
      }
    }
    assert!(endpoint.requests().is_empty());
  }

  #[tokio::test]
  async fn rotated_credential_restart_keeps_retained_values_when_first_provider_read_fails() {
    use routeros_ddns::ddns::state::RecordKey;
    use routeros_ddns::ddns::state::Source;
    use routeros_ddns::ddns::{RecordAction, Subdomain};
    use std::sync::atomic::{AtomicBool, Ordering};

    let provider_failed = Arc::new(AtomicBool::new(false));
    let failed = Arc::clone(&provider_failed);
    let endpoint = support::TestServer::http(move |request| {
      if request.method != "GET" {
        return (405, json!({"error": "mutations forbidden"}));
      }
      let result = match request.path.as_str() {
        "/rest/interface" => {
          return (
            200,
            json!([{
              ".id": "*1", "name": "wan", "disabled": "false", "comment": ""
            }]),
          );
        }
        "/rest/ip/address" => {
          return (
            200,
            json!([{
              ".id": "*2", "interface": "wan", "disabled": "false", "address": "192.0.2.10/24"
            }]),
          );
        }
        "/client/v4/zones" => json!([{"id": "example", "name": "example.com"}]),
        "/client/v4/zones/example/dns_records" if failed.load(Ordering::Relaxed) => {
          return (503, json!({"success": false, "errors": [], "result": null}));
        }
        "/client/v4/zones/example/dns_records" => json!([{
          "id": "home-record", "name": "home.example.com", "type": "A",
          "content": "192.0.2.20", "ttl": 300, "proxied": false, "tags": []
        }]),
        _ => return (404, json!({"error": "unexpected fixture path"})),
      };
      (
        200,
        json!({
          "success": true, "errors": [], "messages": [], "result": result,
          "result_info": {"page": 1, "total_pages": 1, "per_page": 100, "count": 1, "total_count": 1}
        }),
      )
    });
    let config = startup_config(
      &endpoint.base(),
      "global_api_key",
      json!({"global": "operator@example.com:original-secret"}),
    );
    let rotated = startup_config(
      &endpoint.base(),
      "global_api_key",
      json!({"global": "operator@example.com:replacement-secret"}),
    );
    let router = || {
      Arc::new(
        ROSClient::new(
          ROSAuth::new(endpoint.base(), "fixture".into(), "router-secret".into()),
          TransportPolicy::Http,
        )
        .unwrap(),
      )
    };
    let connection = Arc::new(surrealdb::engine::any::connect("memory").await.unwrap());
    connection
      .use_ns("restart_test")
      .use_db("restart_test")
      .await
      .unwrap();
    let store = Arc::new(
      db::SurrealStore::open(Arc::clone(&connection))
        .await
        .unwrap(),
    );
    let mut original = prepare_controller(
      &config,
      Arc::clone(&store),
      router(),
      vec![Subdomain::new(
        "home.example.com".into(),
        "wan".into(),
        Source::CLI,
      )],
      false,
    )
    .await
    .unwrap();
    let report = original.sync().await.unwrap();
    assert_eq!(report.records()[0].action(), RecordAction::Update);
    let retained = store.load().await.unwrap();
    drop(original);
    drop(store);

    provider_failed.store(true, Ordering::Relaxed);
    let start = endpoint.requests().len();
    let store = Arc::new(
      db::SurrealStore::open(Arc::clone(&connection))
        .await
        .unwrap(),
    );
    let mut restarted = prepare_controller(
      &rotated,
      Arc::clone(&store),
      router(),
      vec![Subdomain::new(
        "home.example.com".into(),
        "wan".into(),
        Source::CLI,
      )],
      false,
    )
    .await
    .unwrap();
    let report = restarted.sync().await.unwrap();
    let record = &report.records()[0];
    assert_eq!(record.action(), RecordAction::Blocked);
    assert!(record.differences().is_empty());
    let key = RecordKey::new("home.example.com", 4);
    assert_eq!(record.observed().value(), retained.provider()[&key].value());
    assert_eq!(
      record.observed().value().unwrap()[0].address(),
      "192.0.2.20"
    );
    assert!(record.observed().error().is_some());
    let saved = store.load().await.unwrap();
    assert_eq!(saved.declarations(), retained.declarations());
    assert_eq!(saved.desired(), retained.desired());
    assert_eq!(saved.provider()[&key], *record.observed());
    let row: Value = connection
      .query("SELECT * OMIT id FROM ONLY credentials:current;")
      .await
      .unwrap()
      .take::<Option<Value>>(0)
      .unwrap()
      .unwrap();
    assert_eq!(row, json!({"provider": "cloudflare"}));
    let requests = endpoint.requests();
    assert!(requests.iter().all(|request| request.method == "GET"));
    assert!(requests[start..].iter().any(|request| {
      request.path.ends_with("/dns_records")
        && request.headers.get("x-auth-key").map(String::as_str) == Some("replacement-secret")
    }));
    for output in [
      report.render(None, false),
      serde_json::to_string(&saved).unwrap(),
      row.to_string(),
    ] {
      for secret in ["original-secret", "replacement-secret", "router-secret"] {
        assert!(!output.contains(secret));
      }
    }
  }

  #[tokio::test]
  async fn credential_changes_restart_without_confirmation_and_keep_retained_state() {
    use routeros_ddns::ddns::Subdomain;
    use routeros_ddns::ddns::state::Source;
    use routeros_ddns::ddns::state::{
      CurrentState, DesiredRecord, Observation, ProviderRecord, RecordKey,
    };

    let endpoint = support::TestServer::http(|_| (500, json!({"unexpected": "request"})));
    let key = RecordKey::new("home.example.com", 4);
    let declaration = Declaration::new(RecordKey::new("home.example.com", 4), "wan", Source::CLI);
    let retained = CurrentState::new(
      vec![declaration.clone()],
      vec![DesiredRecord::new(key.clone(), "wan").with_address(Some("192.0.2.10".into()))],
      Observation::default(),
      std::collections::BTreeMap::from([(
        key.clone(),
        Observation::success(vec![ProviderRecord::new(key, "record-home", "192.0.2.20")]),
      )]),
      Vec::new(),
    );
    let token_a = ("api_token", json!({"example.com": "token-a-secret"}));
    let token_b = ("api_token", json!({"example.com": "token-b-secret"}));
    let global = (
      "global_api_key",
      json!({"global": "operator@example.com:global-secret"}),
    );
    let router = || {
      Arc::new(
        ROSClient::new(
          ROSAuth::new(endpoint.base(), "fixture".into(), "router-secret".into()),
          TransportPolicy::Http,
        )
        .unwrap(),
      )
    };

    for (first, second) in [
      (token_a.clone(), token_b.clone()),
      (global.clone(), token_a.clone()),
      (token_a.clone(), global.clone()),
    ] {
      let connection = Arc::new(surrealdb::engine::any::connect("memory").await.unwrap());
      connection
        .use_ns("rotation_test")
        .use_db("rotation_test")
        .await
        .unwrap();
      let store = Arc::new(
        db::SurrealStore::open(Arc::clone(&connection))
          .await
          .unwrap(),
      );
      store.save(&retained).await.unwrap();
      let config = startup_config(&endpoint.base(), first.0, first.1.clone());
      drop(
        prepare_controller(
          &config,
          Arc::clone(&store),
          router(),
          vec![Subdomain::new(
            "home.example.com".into(),
            "wan".into(),
            Source::CLI,
          )],
          false,
        )
        .await
        .unwrap(),
      );
      drop(store);

      let store = Arc::new(
        db::SurrealStore::open(Arc::clone(&connection))
          .await
          .unwrap(),
      );
      let config = startup_config(&endpoint.base(), second.0, second.1.clone());
      drop(
        prepare_controller(
          &config,
          Arc::clone(&store),
          router(),
          vec![Subdomain::new(
            "home.example.com".into(),
            "wan".into(),
            Source::CLI,
          )],
          false,
        )
        .await
        .unwrap(),
      );
      assert_eq!(store.load().await.unwrap(), retained);
      assert!(endpoint.requests().is_empty());
      let row: Value = connection
        .query("SELECT * OMIT id FROM ONLY credentials:current;")
        .await
        .unwrap()
        .take::<Option<Value>>(0)
        .unwrap()
        .unwrap();
      assert_eq!(row, json!({"provider": "cloudflare"}));
      for secret in [
        "token-a-secret",
        "token-b-secret",
        "global-secret",
        "operator@example.com",
      ] {
        assert!(!row.to_string().contains(secret));
      }
    }
  }

  /// RouterOS plus Cloudflare with two token zones (example.com, example.net).
  /// The interface comment can change, and zone example.net's token can be
  /// rejected (HTTP 401) while `rejected` is set.
  struct Rd26 {
    server: support::TestServer,
    comment: Arc<std::sync::Mutex<String>>,
    rejected: Arc<std::sync::atomic::AtomicBool>,
  }

  impl Rd26 {
    fn new(comment: &str) -> Self {
      use std::sync::atomic::Ordering;
      let comment = Arc::new(std::sync::Mutex::new(comment.to_string()));
      let rejected = Arc::new(std::sync::atomic::AtomicBool::new(false));
      let (shown, refused) = (Arc::clone(&comment), Arc::clone(&rejected));
      let server = support::TestServer::http(move |request| {
        let ok = |result: Value| {
          (
            200,
            json!({"success": true, "errors": [], "messages": [], "result": result,
              "result_info": {"page": 1, "total_pages": 1, "per_page": 50, "count": 0, "total_count": 0}}),
          )
        };
        let url = request.url();
        let zone_name = url
          .query_pairs()
          .find(|(key, _)| key == "name")
          .map(|(_, value)| value.into_owned());
        match url.path() {
          "/rest/interface" => (
            200,
            json!([{".id": "*1", "name": "wan", "disabled": "false", "comment": *shown.lock().unwrap()}]),
          ),
          "/rest/ip/address" => (
            200,
            json!([{".id": "*2", "interface": "wan", "disabled": "false", "address": "192.0.2.10/24"}]),
          ),
          "/client/v4/zones"
            if zone_name.as_deref() == Some("example.net") && refused.load(Ordering::SeqCst) =>
          {
            (
              401,
              json!({"success": false, "errors": [{"code": 10000}], "result": null}),
            )
          }
          "/client/v4/zones" => match zone_name.as_deref() {
            Some("example.com") => ok(json!([{"id": "zone-com", "name": "example.com"}])),
            Some("example.net") => ok(json!([{"id": "zone-net", "name": "example.net"}])),
            _ => ok(json!([])),
          },
          "/client/v4/zones/zone-com/dns_records" | "/client/v4/zones/zone-net/dns_records" => {
            ok(json!([]))
          }
          _ => (404, json!({"error": "unexpected fixture path"})),
        }
      });
      Self {
        server,
        comment,
        rejected,
      }
    }

    fn config(&self, strict: bool) -> AppConfig {
      let raw = RawConfig {
        routeros_authentication: configuration::RawRouterOsAuth {
          routeros_endpoint: Some("https://router.example".into()),
          ..Default::default()
        },
        dns: configuration::RawDnsConfig {
          provider: Some("cloudflare".into()),
          endpoint: Some(format!("{}/client/v4", self.server.base())),
          credentials: Some("token:example.com:com-token,token:example.net:net-token".into()),
        },
        provider_transport: configuration::RawTransport {
          allow_http: Some(true),
          ..Default::default()
        },
        strict: Some(strict),
        priority_fallback: Some(true),
        annotations_support: Some(true),
        ..Default::default()
      }
      .or(RawConfig::defaults(true));
      AppConfig::from_raw(raw).unwrap()
    }

    async fn controller(
      &self,
      strict: bool,
      cli: &[&str],
    ) -> DDNSController<db::SurrealStore, ROSClient, CloudFlareClient> {
      use routeros_ddns::ddns::state::Source;
      let router = Arc::new(
        ROSClient::new(
          ROSAuth::new(self.server.base(), "fixture".into(), "router-secret".into()),
          TransportPolicy::Http,
        )
        .unwrap(),
      );
      let store = Arc::new(db::SurrealStore::memory().await.unwrap());
      let subdomains = cli
        .iter()
        .map(|name| Subdomain::new(name.to_string(), "wan".into(), Source::CLI))
        .collect();
      prepare_controller(&self.config(strict), store, router, subdomains, false)
        .await
        .unwrap()
    }
  }

  fn action(report: &CycleReport, name: &str) -> routeros_ddns::ddns::RecordAction {
    report
      .records()
      .iter()
      .find(|record| record.key().name() == name)
      .unwrap_or_else(|| panic!("no record for {name}"))
      .action()
  }

  #[tokio::test]
  async fn a_strict_start_lists_every_problem_of_the_first_cycle() {
    // An unknown setting in the interface comment and a name outside every token zone.
    let fixture = Rd26::new("uplink @ddns(a.example.com<colour=red>)");
    let mut controller = fixture
      .controller(true, &["b.example.org", "c.example.com"])
      .await;
    let report = controller.sync().await.unwrap();
    assert_eq!(report.errors().len(), 2, "{:?}", report.errors());
    let message = strict_start_error(&report);
    assert!(
      message.contains("Strict mode refuses to start"),
      "{message}"
    );
    assert!(message.contains("2 problem(s)"), "{message}");
    assert!(
      message.contains("Field colour is unsupported by provider cloudflare"),
      "{message}"
    );
    assert!(message.contains("a.example.com"), "{message}");
    assert!(
      message
        .contains("no Cloudflare credentials are configured for a zone containing b.example.org"),
      "{message}"
    );
    // The valid record was still reconciled in that first cycle.
    assert_eq!(
      action(&report, "c.example.com"),
      routeros_ddns::ddns::RecordAction::Create
    );
  }

  #[tokio::test]
  async fn an_error_after_a_strict_start_is_confined_and_printed_every_cycle_with_the_notice() {
    let fixture = Rd26::new("uplink @ddns(a.example.com)");
    let mut controller = fixture.controller(true, &["c.example.com"]).await;
    let first = controller.sync().await.unwrap();
    assert!(first.errors().is_empty());
    *fixture.comment.lock().unwrap() = "uplink @ddns(a.example.com<colour=red>)".into();
    let mut previous = first;
    for _ in 0..2 {
      let report = controller.sync().await.unwrap();
      assert_eq!(report.errors().len(), 1);
      assert_eq!(
        action(&report, "a.example.com"),
        routeros_ddns::ddns::RecordAction::Blocked
      );
      assert_eq!(
        action(&report, "c.example.com"),
        routeros_ddns::ddns::RecordAction::Create
      );
      // Printed every cycle, also when nothing else changed.
      let text = report.render(Some(&previous), false);
      assert!(
        text.contains("Field colour is unsupported by provider cloudflare")
          && text.contains("In strict mode, this error will prevent the next start."),
        "{text}"
      );
      previous = report;
    }
  }

  #[tokio::test]
  async fn a_rejected_token_blocks_only_its_zone_and_recovers_without_restart() {
    use std::sync::atomic::Ordering;
    let fixture = Rd26::new("");
    fixture.rejected.store(true, Ordering::SeqCst);
    let mut controller = fixture
      .controller(false, &["a.example.com", "d.example.net"])
      .await;
    for _ in 0..2 {
      let report = controller.sync().await.unwrap();
      assert_eq!(
        action(&report, "d.example.net"),
        routeros_ddns::ddns::RecordAction::Blocked
      );
      assert_eq!(
        action(&report, "a.example.com"),
        routeros_ddns::ddns::RecordAction::Create
      );
      let errors: Vec<_> = report
        .errors()
        .iter()
        .map(|error| error.message())
        .collect();
      assert_eq!(errors.len(), 1, "{errors:?}");
      assert!(errors[0].contains("Cannot read d.example.net from provider cloudflare"));
      assert!(errors[0].contains("credentials rejected"), "{errors:?}");
      // Non-strict: no notice about the next start.
      assert!(!report.render(None, true).contains("In strict mode"));
    }
    // The token works again: the blocked name is read and reconciled.
    fixture.rejected.store(false, Ordering::SeqCst);
    let report = controller.sync().await.unwrap();
    assert!(report.errors().is_empty(), "{:?}", report.errors());
    assert_eq!(
      action(&report, "d.example.net"),
      routeros_ddns::ddns::RecordAction::Create
    );
  }

  #[test]
  fn fatal_error_is_emitted_to_tracing_only_after_logging_init() {
    use std::sync::Mutex;
    use tracing::Subscriber;
    use tracing_subscriber::Layer as _;
    use tracing_subscriber::layer::SubscriberExt as _;

    struct Capture(Arc<Mutex<Vec<(tracing::Level, String)>>>);
    impl<S: Subscriber> tracing_subscriber::Layer<S> for Capture {
      fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _context: tracing_subscriber::layer::Context<'_, S>,
      ) {
        struct Message(String);
        impl tracing::field::Visit for Message {
          fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            if field.name() == "message" {
              self.0.push_str(value);
            }
          }
          fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
              use std::fmt::Write as _;
              let _ = write!(self.0, "{value:?}");
            }
          }
        }
        let mut message = Message(String::new());
        event.record(&mut message);
        self
          .0
          .lock()
          .unwrap()
          .push((*event.metadata().level(), message.0));
      }
    }

    let captured = Arc::new(Mutex::new(Vec::new()));
    let subscriber =
      tracing_subscriber::registry().with(Capture(Arc::clone(&captured)).with_filter(
        logging::own_targets(tracing_subscriber::filter::LevelFilter::INFO),
      ));
    let error = Layer(
      "cannot open the database",
      Some(Box::new(Layer("connection refused", None))),
    );
    let expected = "Error: cannot open the database\ncaused by: connection refused";

    tracing::subscriber::with_default(subscriber, || {
      // Before logging::init, only the stderr report is returned.
      assert_eq!(report_fatal_error(&error, false), expected);
      assert!(captured.lock().unwrap().is_empty());

      // After logging::init, the fatal error is also emitted at ERROR level.
      assert_eq!(report_fatal_error(&error, true), expected);
    });

    let events = captured.lock().unwrap();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].0, tracing::Level::ERROR);
    assert_eq!(events[0].1, expected);
  }

  #[cfg(feature = "otlp")]
  #[tokio::test]
  async fn fatal_startup_error_after_logging_init_reaches_otlp_logs_before_shutdown() {
    use opentelemetry::logs::{AnyValue, Severity};
    use opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge;
    use opentelemetry_sdk::logs::{InMemoryLogExporter, SdkLoggerProvider};
    use tracing::instrument::WithSubscriber as _;
    use tracing_subscriber::Layer as _;
    use tracing_subscriber::filter::LevelFilter as TracingLevelFilter;
    use tracing_subscriber::layer::SubscriberExt as _;

    let log_exporter = InMemoryLogExporter::default();
    let logger_provider = SdkLoggerProvider::builder()
      .with_simple_exporter(log_exporter.clone())
      .build();
    let subscriber = tracing_subscriber::registry().with(
      OpenTelemetryTracingBridge::new(&logger_provider)
        .with_filter(logging::otlp_log_targets(TracingLevelFilter::INFO, &[])),
    );

    // Build a valid CLI/config parse whose startup fails inside `start(...)`
    // because the database endpoint is an unreachable external WebSocket URL.
    let cli = CLIConfig::try_parse_from([
      "rosddns",
      "--db-type",
      "external",
      "--db-endpoint",
      "ws://127.0.0.1:1",
      "--db-user",
      "root",
    ])
    .unwrap();
    let env = |key: &str| match key {
      "ROSDDNS_DNS_PROVIDER" => Ok("cloudflare".to_owned()),
      "ROSDDNS_ROUTEROS_ENDPOINT" => Ok("https://router.example".to_owned()),
      "ROSDDNS_DNS_PROVIDER_CREDENTIALS" => Ok("token:example.com:startup-secret".to_owned()),
      "ROSDDNS_DATABASE_PASSWORD" => Ok("secret".to_owned()),
      _ => Err(std::env::VarError::NotPresent),
    };
    let (config, source_mapping) = configuration::parse_with_env(&cli, &env).unwrap();

    let report = async {
      let error = start(&config, source_mapping, false)
        .await
        .err()
        .expect("unreachable database must fail startup");
      report_fatal_error(error.as_ref(), true)
    }
    .with_subscriber(subscriber)
    .await;

    logger_provider.force_flush().unwrap();
    let logs = log_exporter.get_emitted_logs().unwrap();
    let fatal_log = logs
      .iter()
      .find(|entry| {
        entry.record.severity_number() == Some(Severity::Error)
          && matches!(
            entry.record.body(),
            Some(AnyValue::String(text)) if text.as_str() == report
          )
      })
      .unwrap_or_else(|| panic!("fatal startup error not found in OTLP logs: {logs:#?}"));
    assert!(
      matches!(
        fatal_log.record.body(),
        Some(AnyValue::String(text)) if text.as_str().starts_with("Error: ")
      ),
      "{:?}",
      fatal_log.record.body()
    );

    logger_provider.shutdown().unwrap();
  }
}
