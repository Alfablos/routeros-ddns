//! Network-free configuration parsing and database-option consistency.
//!
//! Ordinary options merge by source precedence (`defaults < file < env < CLI`)
//! into a typed [`RawConfig`] and validate once into an [`AppConfig`]. Record
//! declarations stay separate by [`Source`] until the controller merges fields
//! alongside live RouterOS annotations.
//!
//! `dump-config` runs right after [`parse`] and before [`parse_db_config`], so
//! database mode and login scope remain in [`AppConfig::database`] until
//! startup validates them and builds [`routeros_ddns::db::DatabaseOptions`] via
//! [`database_options`].
//!
//! See the [configuration guide](../../../operator-guide.html#configuration-sources)
//! and [startup description](../../../architecture.html#startup).

use routeros_ddns::db::MigrationPolicy;
use routeros_ddns::ddns::state::ProviderMetadata;
use routeros_ddns::ddns::{CycleOptions, OverlapPolicy, Subdomain};
use routeros_ddns::provider::RequestLimits;
use routeros_ddns::routeros::ROSAuth;
use routeros_ddns::transport::TransportPolicy;
use routeros_ddns_providers::cloudflare::{CloudFlareClient, DNSProviderError};
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use std::fmt::{Debug, Formatter};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

/// Clap definitions of the command-line options.
pub mod cli;
mod database;
mod env;
pub mod file;
mod provider;
mod transport;

#[cfg(test)]
mod tests;

pub use cli::{CLIConfig, from_cli};
pub use database::{
  ExternalDatabaseConfig, RawDatabaseConfig, ResolvedDatabaseConfig, database_options,
  database_warning, parse_db_config,
};
pub use env::from_env;
pub use provider::{DNSProvider, provider_from_config, provider_metadata};
pub use routeros_ddns::ddns::state::Source;
pub use transport::RawTransport;

/// Configuration parsing, provider selection, or validation error.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
  /// A validation or parsing error with an operator-facing message.
  #[error("{0}")]
  Message(String),
  /// A required configuration field was missing.
  #[error("configuration property {0:?} not found")]
  NotFound(String),
  /// The configuration names no DNS provider.
  #[error("No DNS provider was specified in the configuration")]
  NoProviderSpecified,
  /// The configuration names a DNS provider this build does not support.
  #[error("Provider `{0}` is not supported")]
  NoSuchProvider(String),
  /// The selected DNS provider client could not be constructed.
  #[error(transparent)]
  Provider(#[from] DNSProviderError),
}

/// Result of configuration parsing and validation.
pub type Result<T> = core::result::Result<T, ConfigError>;

/// Parsed CLI and environment record declarations; each [`Subdomain`] carries
/// its own [`Source`] and RouterOS interface name.
pub type SourceMappings = Vec<Subdomain>;

/// RouterOS endpoint and login fields before validation.
#[derive(Clone, Default, PartialEq, Eq, Serialize)]
pub struct RawRouterOsAuth {
  /// RouterOS REST endpoint URL.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub routeros_endpoint: Option<String>,
  /// RouterOS username.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub routeros_user: Option<String>,
  /// RouterOS password.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub routeros_password: Option<String>,
}

impl RawRouterOsAuth {
  fn or(self, fallback: Self) -> Self {
    Self {
      routeros_endpoint: self.routeros_endpoint.or(fallback.routeros_endpoint),
      routeros_user: self.routeros_user.or(fallback.routeros_user),
      routeros_password: self.routeros_password.or(fallback.routeros_password),
    }
  }

  fn is_empty(&self) -> bool {
    *self == Self::default()
  }
}

impl Debug for RawRouterOsAuth {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("RawRouterOsAuth")
      .field("routeros_endpoint", &self.routeros_endpoint)
      .field("routeros_user", &self.routeros_user)
      .field(
        "routeros_password",
        &self.routeros_password.as_ref().map(|_| "[REDACTED]"),
      )
      .finish()
  }
}

/// DNS provider selection, endpoint override, and opaque credentials before validation.
#[derive(Clone, Default, PartialEq, Eq, Serialize)]
pub struct RawDnsConfig {
  /// DNS provider name (for example `cloudflare`).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub provider: Option<String>,
  /// Optional provider API base URL override.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub endpoint: Option<String>,
  /// Opaque credentials string parsed by the selected provider.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub credentials: Option<String>,
}

impl RawDnsConfig {
  fn or(self, fallback: Self) -> Self {
    Self {
      provider: self.provider.or(fallback.provider),
      endpoint: self.endpoint.or(fallback.endpoint),
      credentials: self.credentials.or(fallback.credentials),
    }
  }

  fn is_empty(&self) -> bool {
    *self == Self::default()
  }
}

impl Debug for RawDnsConfig {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("RawDnsConfig")
      .field("provider", &self.provider)
      .field("endpoint", &self.endpoint)
      .field(
        "credentials",
        &self.credentials.as_ref().map(|_| "[REDACTED]"),
      )
      .finish()
  }
}

/// Optional read-only HTTP API settings before validation.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct RawHttpConfig {
  /// Socket address to bind the HTTP server to (for example `127.0.0.1:8000`).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub listen: Option<String>,
  /// Directory where `POST /export` is permitted to write JSON exports.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub export_dir: Option<String>,
}

impl RawHttpConfig {
  fn or(self, fallback: Self) -> Self {
    Self {
      listen: self.listen.or(fallback.listen),
      export_dir: self.export_dir.or(fallback.export_dir),
    }
  }

  fn is_empty(&self) -> bool {
    *self == Self::default()
  }
}

/// Validated settings for the optional read-only HTTP API server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpApiConfig {
  /// Socket address the HTTP server binds to (for example `127.0.0.1:8000`).
  pub listen: SocketAddr,
  /// Optional directory where `POST /export` is permitted to write JSON exports.
  /// When `None`, `POST /export` refuses writes with `403 Forbidden`.
  pub export_dir: Option<PathBuf>,
}

/// Unvalidated configuration values collected from one source before merging.
/// Field names match the redacted JSON schema produced by `dump-config`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct RawConfig {
  /// Log verbosity level as written.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub log_level: Option<String>,
  /// Extra log target filters (`ROSDDNS_EXTRA_LOG_TARGETS`).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub extra_log_targets: Option<String>,
  /// Whether to keep polling after the first cycle.
  #[serde(rename = "loop", skip_serializing_if = "Option::is_none")]
  pub r#loop: Option<bool>,
  /// Strict startup and overlap handling.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub strict: Option<bool>,
  /// Skip the provider startup write check.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub skip_write_check: Option<bool>,
  /// History retention duration string (for example `30d`).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub history_retention: Option<String>,
  /// Merge overlapping declarations by source priority when not strict.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub priority_fallback: Option<bool>,
  /// Read `@ddns(...)` annotations from RouterOS interface comments.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub annotations_support: Option<bool>,
  /// Custom provider request limits or `off`.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub provider_rate_limit: Option<String>,
  /// Periodic provider read interval string (for example `30s`).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub provider_read_interval: Option<String>,
  /// Explicit schema version consent for database migration.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub migrate_db: Option<u32>,
  /// Custom root certificate bundle path (`SSL_CERT_FILE`).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub ssl_cert_file: Option<String>,
  /// RouterOS endpoint and login fields.
  #[serde(default, skip_serializing_if = "RawRouterOsAuth::is_empty")]
  pub routeros_authentication: RawRouterOsAuth,
  /// RouterOS transport flags.
  #[serde(default, skip_serializing_if = "RawTransport::is_empty")]
  pub routeros_transport: RawTransport,
  /// DNS provider selection, endpoint, and credentials.
  #[serde(default, skip_serializing_if = "RawDnsConfig::is_empty")]
  pub dns: RawDnsConfig,
  /// DNS provider transport flags.
  #[serde(default, skip_serializing_if = "RawTransport::is_empty")]
  pub provider_transport: RawTransport,
  /// Database mode, endpoint, login, and transport fields.
  #[serde(default, skip_serializing_if = "RawDatabaseConfig::is_empty")]
  pub database: RawDatabaseConfig,
  /// Optional read-only HTTP API listen address and disk export directory.
  #[serde(default, skip_serializing_if = "RawHttpConfig::is_empty")]
  pub http: RawHttpConfig,
}

impl RawConfig {
  /// Application defaults (`loop_default` is `false` for `preview`, `true` otherwise).
  pub fn defaults(loop_default: bool) -> Self {
    Self {
      log_level: Some("INFO".into()),
      r#loop: Some(loop_default),
      strict: Some(true),
      skip_write_check: Some(false),
      priority_fallback: Some(true),
      annotations_support: Some(true),
      routeros_authentication: RawRouterOsAuth {
        routeros_endpoint: None,
        routeros_user: Some("admin".into()),
        routeros_password: Some(String::new()),
      },
      database: RawDatabaseConfig {
        kind: Some("internal-default".into()),
        ..Default::default()
      },
      ..Default::default()
    }
  }

  /// Fill any omitted field from `fallback`, preserving every value set in `self`.
  pub fn or(self, fallback: Self) -> Self {
    Self {
      log_level: self.log_level.or(fallback.log_level),
      extra_log_targets: self.extra_log_targets.or(fallback.extra_log_targets),
      r#loop: self.r#loop.or(fallback.r#loop),
      strict: self.strict.or(fallback.strict),
      skip_write_check: self.skip_write_check.or(fallback.skip_write_check),
      history_retention: self.history_retention.or(fallback.history_retention),
      priority_fallback: self.priority_fallback.or(fallback.priority_fallback),
      annotations_support: self.annotations_support.or(fallback.annotations_support),
      provider_rate_limit: self.provider_rate_limit.or(fallback.provider_rate_limit),
      provider_read_interval: self
        .provider_read_interval
        .or(fallback.provider_read_interval),
      migrate_db: self.migrate_db.or(fallback.migrate_db),
      ssl_cert_file: self.ssl_cert_file.or(fallback.ssl_cert_file),
      routeros_authentication: self
        .routeros_authentication
        .or(fallback.routeros_authentication),
      routeros_transport: self.routeros_transport.or(fallback.routeros_transport),
      dns: self.dns.or(fallback.dns),
      provider_transport: self.provider_transport.or(fallback.provider_transport),
      database: self.database.or(fallback.database),
      http: self.http.or(fallback.http),
    }
  }
}

/// Validated application configuration ready for startup and polling.
///
/// Every secret field (`ros_password`, `dns_credentials`, `database`, `raw`)
/// redacts itself in `Debug`. Database options remain in [`Self::database`]
/// until [`parse_db_config`] runs after `dump-config`.
#[derive(Clone, Debug)]
pub struct AppConfig {
  /// Parsed log verbosity level.
  pub log_level: log::LevelFilter,
  /// Optional extra log targets (`ROSDDNS_EXTRA_LOG_TARGETS`).
  pub extra_log_targets: Option<String>,
  /// Whether to keep polling after the first cycle.
  pub with_loop: bool,
  /// Reconciliation cycle options.
  pub cycle_options: CycleOptions,
  /// How long write history entries are retained.
  pub history_retention: Duration,
  /// Optional override for the provider's periodic read interval.
  pub provider_read_interval: Option<Duration>,
  /// Database schema migration consent.
  pub migration_policy: MigrationPolicy,
  /// Custom PEM root bundle (`SSL_CERT_FILE`), if set.
  pub root_bundle: Option<PathBuf>,
  /// RouterOS REST endpoint URL.
  pub ros_endpoint: String,
  /// RouterOS username.
  pub ros_user: String,
  ros_password: SecretString,
  /// Validated RouterOS transport policy.
  pub ros_transport: TransportPolicy,
  /// Selected DNS provider.
  pub provider: DNSProvider,
  /// Optional DNS provider API endpoint override.
  pub dns_endpoint: Option<String>,
  dns_credentials: SecretString,
  /// Validated DNS provider transport policy.
  pub provider_transport: TransportPolicy,
  /// Validated provider request rate limits.
  pub request_limits: RequestLimits,
  /// Merged raw database settings, validated later by [`parse_db_config`].
  pub database: RawDatabaseConfig,
  /// Validated read-only HTTP API server configuration, or `None` when disabled.
  pub http: Option<HttpApiConfig>,
  raw: RawConfig,
}

impl AppConfig {
  /// Validate a merged [`RawConfig`] into a strongly typed [`AppConfig`].
  pub fn from_raw(raw: RawConfig) -> Result<Self> {
    let provider = provider::parse_provider(raw.dns.provider.as_deref())?;
    let dns_credentials = provider::validate_credentials(provider, raw.dns.credentials.as_deref())?;
    let root_bundle = root_bundle_from_raw(&raw)?;
    let ros_transport = transport::resolve_ros_transport(
      raw.routeros_authentication.routeros_endpoint.as_deref(),
      &raw.routeros_transport,
      root_bundle.clone(),
    )?;
    let provider_transport = transport::resolve_provider_transport(
      raw.dns.endpoint.as_deref(),
      &raw.provider_transport,
      root_bundle.clone(),
    )?;
    let request_limits = provider::parse_request_limits(raw.provider_rate_limit.as_deref())?;
    let provider_read_interval =
      provider::parse_provider_read_interval(raw.provider_read_interval.as_deref())?;
    let history_retention = provider::parse_history_retention(raw.history_retention.as_deref())?;
    let cycle_options = cycle_options(&raw)?;
    let log_level = match raw.log_level.as_deref() {
      Some(level) => log::LevelFilter::from_str(level)
        .map_err(|_| ConfigError::Message(format!("Invalid log level {level:?}")))?,
      None => log::LevelFilter::Info,
    };
    let migration_policy = raw
      .migrate_db
      .map_or(MigrationPolicy::Refuse, MigrationPolicy::MigrateTo);
    let http = parse_http_config(&raw.http)?;
    let ros_endpoint = raw
      .routeros_authentication
      .routeros_endpoint
      .clone()
      .ok_or_else(|| ConfigError::NotFound("routeros_authentication.routeros_endpoint".into()))?;
    let ros_user = raw
      .routeros_authentication
      .routeros_user
      .clone()
      .unwrap_or_else(|| "admin".into());
    let ros_password = SecretString::from(
      raw
        .routeros_authentication
        .routeros_password
        .clone()
        .unwrap_or_default(),
    );

    Ok(Self {
      log_level,
      extra_log_targets: raw.extra_log_targets.clone(),
      with_loop: raw.r#loop.unwrap_or(true),
      cycle_options,
      history_retention,
      provider_read_interval,
      migration_policy,
      root_bundle,
      ros_endpoint,
      ros_user,
      ros_password,
      ros_transport,
      provider,
      dns_endpoint: raw.dns.endpoint.clone(),
      dns_credentials,
      provider_transport,
      request_limits,
      database: raw.database.clone(),
      http,
      raw,
    })
  }

  /// RouterOS endpoint and login for [`routeros_ddns::routeros::ROSClient::new`].
  pub fn ros_auth(&self) -> ROSAuth {
    ROSAuth::new(
      self.ros_endpoint.clone(),
      self.ros_user.clone(),
      self.ros_password.expose_secret().to_owned(),
    )
  }

  /// Provider name metadata for the storage provider check (contains no secrets).
  pub fn provider_metadata(&self) -> ProviderMetadata {
    ProviderMetadata::new(self.provider.to_string())
  }

  /// True when the validated provider transport uses plain HTTP.
  pub fn provider_plain_http(&self) -> bool {
    self.provider_transport == TransportPolicy::Http
  }

  /// Construct the configured DNS provider client from the already-validated fields.
  pub fn build_provider(&self) -> std::result::Result<CloudFlareClient, DNSProviderError> {
    provider::build_provider(
      self.provider,
      &self.dns_credentials,
      self.dns_endpoint.as_deref(),
      self.provider_transport.clone(),
      self.request_limits.clone(),
    )
  }

  /// The merged raw configuration as supplied, for `dump-config` redaction.
  pub fn raw(&self) -> &RawConfig {
    &self.raw
  }

  /// RouterOS password value for unit tests; never log or print this value.
  #[cfg(test)]
  pub(crate) fn ros_password(&self) -> &str {
    self.ros_password.expose_secret()
  }

  /// Opaque provider credentials for unit tests; never log or print this value.
  #[cfg(test)]
  pub(crate) fn dns_credentials(&self) -> &str {
    self.dns_credentials.expose_secret()
  }
}

/// Assemble and validate configuration from defaults, the optional
/// configuration file, environment variables, and CLI flags, keeping CLI and
/// environment record declarations separate by [`Source`].
pub fn parse(cli: &CLIConfig) -> Result<(AppConfig, SourceMappings)> {
  parse_with_env(cli, &|key| std::env::var(key))
}

/// [`parse`] with `env_lookup` in place of the process environment.
pub fn parse_with_env(
  cli: &CLIConfig,
  env_lookup: &impl Fn(&str) -> std::result::Result<String, std::env::VarError>,
) -> Result<(AppConfig, SourceMappings)> {
  // 1. Read each source into its own unvalidated layer.
  let file_raw = match file::path(cli.config.as_deref(), env_lookup)? {
    Some(path) => file::load(&path)?,
    None => RawConfig::default(),
  };
  let (env_raw, env_mapping) = env::from_env_with(env_lookup)?;
  let (cli_raw, cli_mapping) = cli::from_cli(cli)?;

  // 2. Merge ordinary options by precedence: CLI > environment > file > defaults.
  let loop_default = !matches!(cli.command, Some(cli::Cmd::Preview));
  let merged = cli_raw
    .or(env_raw)
    .or(file_raw)
    .or(RawConfig::defaults(loop_default));

  // 3. Validate once into the typed application configuration.
  let config = AppConfig::from_raw(merged)?;
  let mut mappings = cli_mapping;
  mappings.extend(env_mapping);
  Ok((config, mappings))
}

/// Build [`CycleOptions`] from a [`RawConfig`]'s `strict`, `priority_fallback`,
/// `annotations_support`, and `skip_write_check` fields.
pub fn cycle_options(raw: &RawConfig) -> Result<CycleOptions> {
  let strict = raw
    .strict
    .ok_or_else(|| ConfigError::NotFound("strict".into()))?;
  let priority_fallback = raw
    .priority_fallback
    .ok_or_else(|| ConfigError::NotFound("priority_fallback".into()))?;
  let annotations = raw
    .annotations_support
    .ok_or_else(|| ConfigError::NotFound("annotations_support".into()))?;
  let overlap = if !strict && priority_fallback {
    OverlapPolicy::MergeByPriority
  } else {
    OverlapPolicy::Reject
  };
  let write_check = !raw.skip_write_check.unwrap_or(false);
  Ok(
    CycleOptions::default()
      .with_overlap_policy(overlap)
      .with_annotations(annotations)
      .with_strict(strict)
      .applying(write_check),
  )
}

/// Validate the optional `SSL_CERT_FILE` root bundle path from a raw layer.
pub(crate) fn root_bundle_from_raw(raw: &RawConfig) -> Result<Option<PathBuf>> {
  match raw.ssl_cert_file.as_deref() {
    Some(path) if path.trim().is_empty() => Err(ConfigError::Message(
      "SSL_CERT_FILE must not be empty".into(),
    )),
    Some(path) => Ok(Some(PathBuf::from(path))),
    None => Ok(None),
  }
}

/// Validate the optional read-only HTTP API listen address and disk export directory.
///
/// An empty or whitespace-only `export_dir` is always rejected even when
/// `listen` is omitted, while a non-empty `export_dir` without `listen` is
/// accepted and stays unused until `listen` is set (preserving it in
/// [`AppConfig::raw`] for `dump-config`).
fn parse_http_config(raw: &RawHttpConfig) -> Result<Option<HttpApiConfig>> {
  let export_dir = match raw.export_dir.as_deref() {
    Some(dir) if dir.trim().is_empty() => {
      return Err(ConfigError::Message(
        "--http-export-dir / ROSDDNS_HTTP_EXPORT_DIR / [http] export_dir must not be empty".into(),
      ));
    }
    Some(dir) => Some(PathBuf::from(dir)),
    None => None,
  };
  let Some(listen_raw) = raw.listen.as_deref() else {
    return Ok(None);
  };
  let trimmed = listen_raw.trim();
  if trimmed.is_empty() {
    return Err(ConfigError::Message(
      "--http-listen / ROSDDNS_HTTP_LISTEN / [http] listen must not be empty".into(),
    ));
  }
  let listen: SocketAddr = trimmed.parse().map_err(|_| {
    ConfigError::Message(format!(
      "Invalid HTTP listen address {listen_raw:?} for --http-listen / ROSDDNS_HTTP_LISTEN / [http] listen; expected IP:PORT such as 127.0.0.1:8000 or [::1]:8000"
    ))
  })?;
  Ok(Some(HttpApiConfig { listen, export_dir }))
}
