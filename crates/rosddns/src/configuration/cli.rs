use super::{
  ConfigError, RawConfig, RawDatabaseConfig, RawDnsConfig, RawHttpConfig, RawRouterOsAuth,
  RawTransport, Result, Source,
};
use clap::builder::PossibleValue;
use clap::{Args, Parser, Subcommand, ValueEnum};
use routeros_ddns::ddns::Subdomain;
use routeros_ddns::parser::parse_interface_mapping;
use std::fmt::{Display, Formatter};
use std::sync::LazyLock;

/// The text of `--version` and of the first log line: the program version and
/// the database schema version this program reads and writes. An operator needs
/// the schema version to consent to a migration (`--migrate-db=<version>`).
pub static VERSION: LazyLock<String> = LazyLock::new(|| {
  format!(
    "{} (database schema {})",
    env!("CARGO_PKG_VERSION"),
    routeros_ddns::db::SCHEMA_VERSION
  )
});

/// Command-line options, before merging with the configuration file and
/// environment variables. `None` means the flag was not given, so a value from
/// the environment or configuration file can still apply.
#[derive(Default, Parser)]
#[command(
  about = "RouterOS-to-Cloudflare DNS reconciliation.",
  long_about = None,
  version = VERSION.as_str()
)]
pub struct CLIConfig {
  /// RouterOS connection and annotation options.
  #[command(flatten)]
  pub ros_config: RouterOSCliConfig,
  /// DNS provider; `cloudflare` is the only built-in provider.
  #[arg(short, long, value_name = "PROVIDER", visible_aliases = ["dns-provider"])]
  pub provider: Option<String>,
  /// Override the DNS API base URL (Cloudflare v4 by default).
  #[arg(long, value_name = "URL")]
  pub dns_endpoint: Option<String>,
  /// Permit plaintext HTTP to the DNS provider API (sends provider credentials unencrypted).
  #[arg(long, value_name = "BOOLEAN", num_args = 0..=1, default_missing_value = "true", require_equals = true)]
  pub allow_provider_http: Option<bool>,
  /// Disable DNS provider certificate verification (HTTPS only).
  #[arg(long, value_name = "BOOLEAN", num_args = 0..=1, default_missing_value = "true", require_equals = true)]
  pub skip_provider_tls_verify: Option<bool>,
  /// Add a PEM CA certificate to the normal DNS provider trust roots (HTTPS only).
  #[arg(long, value_name = "PATH")]
  pub provider_ca_cert: Option<String>,
  /// Repeatable. Replace the provider's request limits: REQUESTS/DURATION (for example 1200/5m), or `off`.
  #[arg(long, value_name = "REQUESTS/DURATION|off")]
  pub provider_rate_limit: Vec<String>,
  /// How often to poll the DNS provider, for example 20s or 1m (defaults to the provider's own interval).
  #[arg(long, value_name = "DURATION")]
  pub provider_read_interval: Option<String>,
  /// Skip the check that creates and deletes a probe record in each zone at startup (default: false).
  #[arg(long, value_name = "BOOLEAN", num_args = 0..=1, default_missing_value = "true", require_equals = true)]
  pub skip_write_check: Option<bool>,
  /// How long the history of changes is kept, for example 30d or 12h (default: 30d).
  #[arg(long, value_name = "DURATION")]
  pub history_retention: Option<String>,
  /// Log verbosity.
  #[arg(long, short = 'v', value_name = "LEVEL", visible_aliases = ["verbosity"])]
  pub log_level: Option<log::LevelFilter>,

  /// Repeatable. Map a RouterOS interface to one or more DNS A records (`INTERFACE:RECORD[,RECORD...]`).
  /// Repeat `-m` for each mapping, for example: `-m pppoe1:my.domain.com -m pppoe2:first.domain.com,second.domain.com`.
  #[arg(long, short = 'm', value_name = "INTERFACE:DNS_RECORD(S)", visible_aliases = ["iface-mapping", "mapping", "map"])]
  pub interface_mapping: Vec<String>,
  /// Refuse to start if the first cycle finds a problem you can fix, and reject the same record from different sources (default: true).
  #[arg(long, value_name = "BOOLEAN", num_args = 0..=1, default_missing_value = "true")]
  pub strict: Option<bool>,
  /// When --strict=false, merge fields from overlapping record declarations by source priority (default: true).
  #[arg(long, value_name = "BOOLEAN", num_args = 0..=1, default_missing_value = "true")]
  pub priority_fallback: Option<bool>,
  /// Database selection and login options.
  #[command(flatten)]
  pub db_config: DBConfig,
  /// Listen address for the optional read-only HTTP API (for example `127.0.0.1:8000` or `[::1]:8000`). Disabled when omitted.
  #[arg(long, value_name = "ADDR")]
  pub http_listen: Option<String>,
  /// Directory where `POST /export` is permitted to write JSON exports (disabled when omitted).
  #[arg(long, value_name = "DIR")]
  pub http_export_dir: Option<String>,
  /// TOML configuration file (or ROSDDNS_CONFIG); the environment and the command line override its values.
  #[arg(long, value_name = "PATH", global = true)]
  pub config: Option<String>,
  /// Keep polling. Defaults to false for preview, true without a subcommand.
  #[arg(long, value_name = "BOOLEAN", global = true)]
  pub r#loop: Option<bool>,
  /// `preview` or `dump-config`; without one, the application runs the reconciliation.
  #[command(subcommand)]
  pub command: Option<Cmd>,
}

/// Subcommands; without one, `rosddns` runs the reconciliation.
#[derive(Subcommand, Clone)]
pub enum Cmd {
  /// Show proposed DNS changes without changing DNS or the persistent database.
  #[command(visible_aliases = ["dry-run", "diff"])]
  Preview,
  /// Dump configuration with credentials redacted to stdout (default) or a file.
  DumpConfig {
    /// Path to write the redacted JSON configuration.
    #[arg(short = 'o', long, value_name = "PATH")]
    path: Option<String>,
  },
}

/// Storage location plus whether internal storage was explicitly requested.
///
/// Configuration validation may infer `External` from connection options when
/// the location is `InternalDefault`. The same options conflict with an explicit
/// `Internal` choice. Both internal variants use the same embedded engine once
/// that validation has completed.
#[derive(Clone, ValueEnum)]
pub enum DBLocation {
  /// Connect to an independently running SurrealDB service.
  External,
  /// Keep state in memory for this run only.
  Internal,
  /// Not given: memory, unless database connection options select external.
  #[value(hide = true)]
  InternalDefault,
}

impl DBLocation {
  /// The value as written on the command line, for example `external`.
  pub fn as_str(&self) -> &str {
    match self {
      Self::External => "external",
      Self::Internal => "internal",
      Self::InternalDefault => "internal-default",
    }
  }
}

impl Display for DBLocation {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    f.write_str(self.as_str())
  }
}

/// Optional CLI database settings, before merging with the configuration file
/// and environment variables.
///
/// `None` preserves omission so validation can distinguish an inferred external
/// database from an explicit request. This type represents input options, not
/// persisted state.
///
/// This group deliberately disables Clap's automatic command descriptions:
/// these Rustdoc paragraphs describe a Rust input type, not the whole program.
/// The top-level CLI owns its operator-facing `--help` description.
#[derive(Default, Args)]
#[command(about = None, long_about = None)]
pub struct DBConfig {
  /// Where state is stored: `internal` (memory, the default) or `external`.
  #[arg(long, visible_aliases = ["database-type"])]
  pub db_type: Option<DBLocation>,
  /// User for an external database; set the password via ROSDDNS_DATABASE_PASSWORD or the configuration file (`database.password` or `database.password_file`).
  #[arg(long, visible_aliases = ["database-user", "db-username", "database-username"])]
  pub db_user: Option<String>,
  /// Authentication scope for an external database.
  #[arg(long, visible_aliases = ["database-auth-type", "database-authentication-type"], value_parser = [PossibleValue::new("root"), PossibleValue::new("database"), PossibleValue::new("namespace")])]
  pub db_auth_type: Option<String>,
  /// External SurrealDB endpoint, ws:// or wss://.
  #[arg(long, visible_aliases = ["database-endpoint"])]
  pub db_endpoint: Option<String>,
  /// Database name in an external SurrealDB (default: ddns).
  #[arg(long, visible_aliases = ["db", "db-name", "database-name", "dbname"])]
  pub database: Option<String>,
  /// Namespace in an external SurrealDB (default: ddns).
  #[arg(long, visible_aliases = ["database-namespace", "ns"])]
  pub db_namespace: Option<String>,
  /// Add a PEM CA certificate to the built-in roots for a wss:// database.
  #[arg(long, value_name = "PATH", visible_aliases = ["database-ca-cert"])]
  pub db_ca_cert: Option<String>,
  /// Disable database certificate verification (wss:// only).
  #[arg(long, value_name = "BOOLEAN", num_args = 0..=1, default_missing_value = "true", require_equals = true, visible_aliases = ["skip-database-tls-verify"])]
  pub skip_db_tls_verify: Option<bool>,
  /// Consent to migrate an older database to this schema version (only the application's version is accepted).
  #[arg(long, value_name = "VERSION", require_equals = true)]
  pub migrate_db: Option<u32>,
}

/// RouterOS options accepted on the command line, before merging with the
/// configuration file and environment variables.
#[derive(Default, Args)]
#[group(multiple = true)]
pub struct RouterOSCliConfig {
  /// RouterOS REST endpoint; HTTPS unless --allow-ros-http is given.
  #[arg(long, value_name = "PROTOCOL://ADDRESS:PORT", visible_aliases = ["ros-endpoint"])]
  pub routeros_endpoint: Option<String>,
  /// RouterOS user (default: admin); set the password via ROSDDNS_ROUTEROS_PASSWORD or the configuration file (`routeros.password` or `routeros.password_file`).
  #[arg(long, value_name = "STRING", visible_aliases = ["routeros-username", "ros-user", "ros-username"])]
  pub routeros_user: Option<String>,
  /// Ignore @ddns(...) annotations in RouterOS interface comments (default: false).
  #[arg(long, value_name = "BOOLEAN", visible_aliases = ["no-annotations"])]
  pub ignore_annotations: Option<bool>,
  /// Permit plaintext HTTP to RouterOS (incompatible with TLS options).
  #[arg(long, value_name = "BOOLEAN", num_args = 0..=1, default_missing_value = "true", require_equals = true)]
  pub allow_ros_http: Option<bool>,
  /// Disable RouterOS certificate verification (HTTPS only).
  #[arg(long, value_name = "BOOLEAN", num_args = 0..=1, default_missing_value = "true", require_equals = true)]
  pub skip_ros_tls_verify: Option<bool>,
  /// Add a PEM CA certificate to the normal RouterOS trust roots (HTTPS only).
  #[arg(long, value_name = "PATH")]
  pub ros_ca_cert: Option<String>,
}

/// Convert explicit CLI options and CLI record declarations into a raw
/// configuration layer without reading environment variables or files.
///
/// Optional booleans stay `None` when omitted so a missing CLI flag never
/// overrides a value from the environment or configuration file. Database
/// choices stay raw until [`super::parse_db_config`] sees the merged values.
pub fn from_cli(cli: &CLIConfig) -> Result<(RawConfig, Vec<Subdomain>)> {
  let mapping = parse_interface_mapping(&cli.interface_mapping, Source::CLI)
    .map_err(|error| ConfigError::Message(format!("Unable to parse CLI mappings: {error}")))?;
  let raw = RawConfig {
    log_level: cli.log_level.map(|level| level.as_str().to_owned()),
    r#loop: cli.r#loop,
    strict: cli.strict,
    skip_write_check: cli.skip_write_check,
    history_retention: cli.history_retention.clone(),
    priority_fallback: cli.priority_fallback,
    annotations_support: cli.ros_config.ignore_annotations.map(|ignore| !ignore),
    provider_rate_limit: (!cli.provider_rate_limit.is_empty())
      .then(|| cli.provider_rate_limit.join(",")),
    provider_read_interval: cli.provider_read_interval.clone(),
    migrate_db: cli.db_config.migrate_db,
    routeros_authentication: RawRouterOsAuth {
      routeros_endpoint: cli.ros_config.routeros_endpoint.clone(),
      routeros_user: cli.ros_config.routeros_user.clone(),
      ..Default::default()
    },
    routeros_transport: RawTransport {
      allow_http: cli.ros_config.allow_ros_http,
      skip_tls_verify: cli.ros_config.skip_ros_tls_verify,
      ca_cert: cli.ros_config.ros_ca_cert.clone(),
    },
    dns: RawDnsConfig {
      provider: cli.provider.clone(),
      endpoint: cli.dns_endpoint.clone(),
      ..Default::default()
    },
    provider_transport: RawTransport {
      allow_http: cli.allow_provider_http,
      skip_tls_verify: cli.skip_provider_tls_verify,
      ca_cert: cli.provider_ca_cert.clone(),
    },
    database: RawDatabaseConfig {
      kind: cli.db_config.db_type.as_ref().map(ToString::to_string),
      endpoint: cli.db_config.db_endpoint.clone(),
      user: cli.db_config.db_user.clone(),
      namespace: cli.db_config.db_namespace.clone(),
      name: cli.db_config.database.clone(),
      auth_type: cli.db_config.db_auth_type.clone(),
      ca_cert: cli.db_config.db_ca_cert.clone(),
      skip_tls_verify: cli.db_config.skip_db_tls_verify,
      ..Default::default()
    },
    http: RawHttpConfig {
      listen: cli.http_listen.clone(),
      export_dir: cli.http_export_dir.clone(),
    },
    ..Default::default()
  };
  Ok((raw, mapping))
}
