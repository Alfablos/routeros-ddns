//! The optional configuration file, selected with `--config PATH` or
//! `ROSDDNS_CONFIG` (the CLI wins).
//!
//! The file is TOML and holds ordinary options and secrets, never record
//! declarations. Its values sit between the defaults and the environment:
//! defaults < file < environment < CLI. A secret can be written in place or
//! read from another file with a `*_file` key, which is how Docker and
//! Kubernetes provide secrets. Relative paths in the file are resolved against
//! the file's own directory. The file's permissions are not checked: RouterOS
//! containers cannot change them.
//!
//! ```toml
//! log_level = "info"
//! strict = true
//!
//! [routeros]
//! endpoint = "https://router.lan"
//! user = "ddns"
//! password_file = "/run/secrets/routeros"
//! ca_cert = "router-ca.pem"
//!
//! [provider]
//! name = "cloudflare"
//! credentials_file = "/run/secrets/cloudflare"
//! rate_limit = ["600/5m", "200/1s"]
//! read_interval = "30s"
//!
//! [database]
//! endpoint = "wss://db.lan:8000"
//! user = "ddns"
//! password = "in-place secret"
//! ```
//!
//! See the [operator guide](../../../operator-guide.html#configuration-file).

use super::{
  ConfigError, RawConfig, RawDatabaseConfig, RawDnsConfig, RawHttpConfig, RawRouterOsAuth,
  RawTransport, Result, env,
};
use serde::Deserialize;
use std::path::{Path, PathBuf};

/// Environment variable that names the configuration file.
pub const CONFIG_ENV: &str = "ROSDDNS_CONFIG";

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct FileRoot {
  log_level: Option<String>,
  #[serde(rename = "loop")]
  r#loop: Option<bool>,
  strict: Option<bool>,
  skip_write_check: Option<bool>,
  history_retention: Option<String>,
  priority_fallback: Option<bool>,
  #[serde(default)]
  routeros: RouterOsSection,
  #[serde(default)]
  provider: ProviderSection,
  #[serde(default)]
  database: DatabaseSection,
  #[serde(default)]
  http: HttpSection,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RouterOsSection {
  endpoint: Option<String>,
  user: Option<String>,
  password: Option<String>,
  password_file: Option<String>,
  allow_http: Option<bool>,
  skip_tls_verify: Option<bool>,
  ca_cert: Option<String>,
  ignore_annotations: Option<bool>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ProviderSection {
  name: Option<String>,
  endpoint: Option<String>,
  credentials: Option<String>,
  credentials_file: Option<String>,
  allow_http: Option<bool>,
  skip_tls_verify: Option<bool>,
  ca_cert: Option<String>,
  rate_limit: Option<RateLimit>,
  read_interval: Option<String>,
}

/// `rate_limit = "off"`, `rate_limit = "600/5m"` or a list of limits.
#[derive(Deserialize)]
#[serde(untagged)]
enum RateLimit {
  One(String),
  Many(Vec<String>),
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct DatabaseSection {
  #[serde(rename = "type")]
  kind: Option<String>,
  endpoint: Option<String>,
  user: Option<String>,
  password: Option<String>,
  password_file: Option<String>,
  namespace: Option<String>,
  name: Option<String>,
  auth_type: Option<String>,
  ca_cert: Option<String>,
  skip_tls_verify: Option<bool>,
  migrate: Option<u32>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct HttpSection {
  listen: Option<String>,
  export_dir: Option<String>,
}

/// Return the configuration file path from `--config` or `ROSDDNS_CONFIG`, if either is set.
///
/// When neither is set, no file is read: startup never searches default paths on its own.
pub(crate) fn path(
  cli: Option<&str>,
  lookup: &impl Fn(&str) -> std::result::Result<String, std::env::VarError>,
) -> Result<Option<PathBuf>> {
  let named = match cli {
    Some(path) => Some(path.to_owned()),
    None => env::read_env(CONFIG_ENV, lookup)?,
  };
  match named {
    Some(path) if path.trim().is_empty() => Err(ConfigError::Message(format!(
      "--config / {CONFIG_ENV} must not be empty"
    ))),
    Some(path) => Ok(Some(PathBuf::from(path))),
    None => Ok(None),
  }
}

/// Read and check the configuration file at `path` into a raw configuration layer.
///
/// A missing or unreadable file, invalid TOML, an unknown key (record
/// declarations included), a secret given both in place and by file, an
/// unreadable secret file, and an empty path are errors. Error messages name
/// the file and the key, never a secret value.
pub(crate) fn load(path: &Path) -> Result<RawConfig> {
  let shown = path.display();
  // Read and deserialize the TOML document strictly (unknown keys fail).
  let text = std::fs::read_to_string(path).map_err(|error| {
    ConfigError::Message(format!(
      "cannot read the configuration file {shown}: {}",
      error.kind()
    ))
  })?;
  let root: FileRoot = toml::from_str(&text).map_err(|error| {
    let line = error
      .span()
      .map(|span| text[..span.start].lines().count().max(1));
    ConfigError::Message(match line {
      Some(line) => format!(
        "invalid configuration file {shown}, line {line}: {}",
        error.message()
      ),
      None => format!("invalid configuration file {shown}: {}", error.message()),
    })
  })?;

  // Resolve relative certificate and secret paths against the config file's directory.
  let base = path.parent().unwrap_or(Path::new("."));
  let resolve = |key: &str, value: Option<String>| -> Result<Option<String>> {
    match value {
      Some(value) if value.trim().is_empty() => Err(ConfigError::Message(format!(
        "{key} in the configuration file {shown} must not be empty"
      ))),
      Some(value) => Ok(Some(base.join(value).to_string_lossy().into_owned())),
      None => Ok(None),
    }
  };
  let secret = |key: &str, value: Option<String>, file: Option<String>| -> Result<Option<String>> {
    match (value, resolve(&format!("{key}_file"), file)?) {
      (Some(_), Some(_)) => Err(ConfigError::Message(format!(
        "{key} and {key}_file in the configuration file {shown} conflict; keep one"
      ))),
      (Some(value), None) => Ok(Some(value)),
      (None, Some(file)) => std::fs::read_to_string(&file)
        .map(|content| Some(content.trim_end_matches(['\n', '\r']).to_owned()))
        .map_err(|error| {
          ConfigError::Message(format!(
            "cannot read {key}_file {file} named in the configuration file {shown}: {}",
            error.kind()
          ))
        }),
      (None, None) => Ok(None),
    }
  };

  let routeros = root.routeros;
  let provider = root.provider;
  let database = root.database;
  let http = root.http;
  Ok(RawConfig {
    log_level: root.log_level,
    r#loop: root.r#loop,
    strict: root.strict,
    skip_write_check: root.skip_write_check,
    history_retention: root.history_retention,
    priority_fallback: root.priority_fallback,
    annotations_support: routeros.ignore_annotations.map(|ignore| !ignore),
    provider_rate_limit: provider.rate_limit.map(|limit| match limit {
      RateLimit::One(limit) => limit,
      RateLimit::Many(limits) => limits.join(","),
    }),
    provider_read_interval: provider.read_interval,
    migrate_db: database.migrate,
    routeros_authentication: RawRouterOsAuth {
      routeros_endpoint: routeros.endpoint,
      routeros_user: routeros.user,
      routeros_password: secret(
        "routeros.password",
        routeros.password,
        routeros.password_file,
      )?,
    },
    routeros_transport: RawTransport {
      allow_http: routeros.allow_http,
      skip_tls_verify: routeros.skip_tls_verify,
      ca_cert: resolve("routeros.ca_cert", routeros.ca_cert)?,
    },
    dns: RawDnsConfig {
      provider: provider.name,
      endpoint: provider.endpoint,
      credentials: secret(
        "provider.credentials",
        provider.credentials,
        provider.credentials_file,
      )?,
    },
    provider_transport: RawTransport {
      allow_http: provider.allow_http,
      skip_tls_verify: provider.skip_tls_verify,
      ca_cert: resolve("provider.ca_cert", provider.ca_cert)?,
    },
    database: RawDatabaseConfig {
      kind: database.kind,
      endpoint: database.endpoint,
      user: database.user,
      password: secret(
        "database.password",
        database.password,
        database.password_file,
      )?,
      namespace: database.namespace,
      name: database.name,
      auth_type: database.auth_type,
      ca_cert: resolve("database.ca_cert", database.ca_cert)?,
      skip_tls_verify: database.skip_tls_verify,
    },
    http: RawHttpConfig {
      listen: http.listen,
      export_dir: resolve("http.export_dir", http.export_dir)?,
    },
    ..Default::default()
  })
}
