//! Reading `ROSDDNS_*` and `SSL_CERT_FILE` environment variables into a raw
//! configuration layer.

use super::{
  ConfigError, RawConfig, RawDatabaseConfig, RawDnsConfig, RawHttpConfig, RawRouterOsAuth,
  RawTransport, Result, Source,
};
use routeros_ddns::ddns::Subdomain;
use routeros_ddns::parser::parse_interface_mapping;
use std::env::VarError;

/// Read supported process environment variables and environment record
/// declarations.
///
/// Missing variables contribute no override. Every recognized variable rejects
/// non-UTF-8 values instead of ignoring them; boolean variables accept only
/// Rust's `true` and `false`, not shell spellings such as `yes` or `1`.
///
/// Tests call the same reader with a local lookup function so they do not
/// mutate process-global environment variables.
pub fn from_env() -> Result<(RawConfig, Vec<Subdomain>)> {
  from_env_with(&|key| std::env::var(key))
}

/// Read an optional environment variable, returning an explicit error when the
/// value is not valid Unicode.
pub(crate) fn read_env(
  key: &str,
  env: &impl Fn(&str) -> std::result::Result<String, VarError>,
) -> Result<Option<String>> {
  match env(key) {
    Ok(value) => Ok(Some(value)),
    Err(VarError::NotPresent) => Ok(None),
    Err(VarError::NotUnicode(_)) => {
      Err(ConfigError::Message(format!("{key} is not valid Unicode")))
    }
  }
}

/// Read an optional boolean variable (`true` or `false`).
fn read_bool(
  key: &str,
  env: &impl Fn(&str) -> std::result::Result<String, VarError>,
) -> Result<Option<bool>> {
  read_env(key, env)?
    .map(|value| {
      value.parse().map_err(|_| {
        ConfigError::Message(format!(
          "Cannot parse {value} as bool for environment variable {key}"
        ))
      })
    })
    .transpose()
}

/// Read an optional path variable, rejecting empty or whitespace-only values.
fn read_non_empty_path(
  key: &str,
  option: &str,
  env: &impl Fn(&str) -> std::result::Result<String, VarError>,
) -> Result<Option<String>> {
  match read_env(key, env)? {
    Some(path) if path.trim().is_empty() => {
      Err(ConfigError::Message(format!("{option} must not be empty")))
    }
    other => Ok(other),
  }
}

/// Read an optional database schema version number, such as `ROSDDNS_MIGRATE_DB=2`.
fn read_schema_version(
  key: &str,
  env: &impl Fn(&str) -> std::result::Result<String, VarError>,
) -> Result<Option<u32>> {
  read_env(key, env)?
    .map(|value| {
      value.trim().parse().map_err(|_| {
        ConfigError::Message(format!(
          "{key} must be a schema version number, for example {key}=2; got {value:?}"
        ))
      })
    })
    .transpose()
}

/// Read every recognized environment variable through `env`, keeping record
/// declarations separate from ordinary options.
pub(crate) fn from_env_with(
  env: &impl Fn(&str) -> std::result::Result<String, VarError>,
) -> Result<(RawConfig, Vec<Subdomain>)> {
  // Parse record declarations first so malformed environment mappings report
  // this source immediately.
  let mapping = match read_env("ROSDDNS_INTERFACE_MAPPING", env)? {
    Some(mapping) => parse_interface_mapping(&[mapping], Source::Env).map_err(|error| {
      ConfigError::Message(format!(
        "Unable to parse ROSDDNS_INTERFACE_MAPPING: {error}"
      ))
    })?,
    None => Vec::new(),
  };

  let raw = RawConfig {
    log_level: read_env("ROSDDNS_LOG_LEVEL", env)?,
    extra_log_targets: read_env("ROSDDNS_EXTRA_LOG_TARGETS", env)?
      .filter(|value| !value.trim().is_empty()),
    r#loop: read_bool("ROSDDNS_LOOP", env)?,
    strict: read_bool("ROSDDNS_STRICT", env)?,
    skip_write_check: read_bool("ROSDDNS_SKIP_WRITE_CHECK", env)?,
    history_retention: read_env("ROSDDNS_HISTORY_RETENTION", env)?,
    priority_fallback: read_bool("ROSDDNS_PRIORITY_FALLBACK", env)?,
    annotations_support: read_bool("ROSDDNS_IGNORE_ANNOTATIONS", env)?.map(|ignore| !ignore),
    provider_rate_limit: read_env("ROSDDNS_PROVIDER_RATE_LIMIT", env)?,
    provider_read_interval: read_env("ROSDDNS_PROVIDER_READ_INTERVAL", env)?,
    migrate_db: read_schema_version("ROSDDNS_MIGRATE_DB", env)?,
    // Standard OpenSSL variable name: replaces the built-in roots of every verified connection.
    ssl_cert_file: read_non_empty_path("SSL_CERT_FILE", "SSL_CERT_FILE", env)?,
    routeros_authentication: RawRouterOsAuth {
      routeros_endpoint: read_env("ROSDDNS_ROUTEROS_ENDPOINT", env)?,
      routeros_user: read_env("ROSDDNS_ROUTEROS_USER", env)?,
      routeros_password: read_env("ROSDDNS_ROUTEROS_PASSWORD", env)?,
    },
    routeros_transport: RawTransport {
      allow_http: read_bool("ROSDDNS_ROUTEROS_ALLOW_HTTP", env)?,
      skip_tls_verify: read_bool("ROSDDNS_ROUTEROS_SKIP_TLS_VERIFY", env)?,
      ca_cert: read_non_empty_path(
        "ROSDDNS_ROUTEROS_CA_CERT",
        "--ros-ca-cert / ROSDDNS_ROUTEROS_CA_CERT",
        env,
      )?,
    },
    dns: RawDnsConfig {
      provider: read_env("ROSDDNS_DNS_PROVIDER", env)?,
      endpoint: read_env("ROSDDNS_DNS_ENDPOINT", env)?,
      credentials: read_env("ROSDDNS_DNS_PROVIDER_CREDENTIALS", env)?,
    },
    provider_transport: RawTransport {
      allow_http: read_bool("ROSDDNS_ALLOW_PROVIDER_HTTP", env)?,
      skip_tls_verify: read_bool("ROSDDNS_PROVIDER_SKIP_TLS_VERIFY", env)?,
      ca_cert: read_non_empty_path(
        "ROSDDNS_PROVIDER_CA_CERT",
        "--provider-ca-cert / ROSDDNS_PROVIDER_CA_CERT",
        env,
      )?,
    },
    database: RawDatabaseConfig {
      kind: read_env("ROSDDNS_DATABASE_TYPE", env)?,
      endpoint: read_env("ROSDDNS_DATABASE_ENDPOINT", env)?,
      user: read_env("ROSDDNS_DATABASE_USER", env)?,
      password: read_env("ROSDDNS_DATABASE_PASSWORD", env)?,
      namespace: read_env("ROSDDNS_DATABASE_NAMESPACE", env)?,
      name: read_env("ROSDDNS_DATABASE_NAME", env)?,
      auth_type: read_env("ROSDDNS_DATABASE_AUTH_TYPE", env)?,
      ca_cert: read_non_empty_path(
        "ROSDDNS_DATABASE_CA_CERT",
        "--db-ca-cert / ROSDDNS_DATABASE_CA_CERT",
        env,
      )?,
      skip_tls_verify: read_bool("ROSDDNS_DATABASE_SKIP_TLS_VERIFY", env)?,
    },
    http: RawHttpConfig {
      listen: read_env("ROSDDNS_HTTP_LISTEN", env)?,
      export_dir: read_non_empty_path(
        "ROSDDNS_HTTP_EXPORT_DIR",
        "--http-export-dir / ROSDDNS_HTTP_EXPORT_DIR",
        env,
      )?,
    },
  };
  Ok((raw, mapping))
}
