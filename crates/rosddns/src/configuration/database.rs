//! Database storage-mode selection, authentication-scope validation, and
//! conversion to [`routeros_ddns::db::DatabaseOptions`].

use super::{ConfigError, Result, transport::resolve_database_transport};
use routeros_ddns::db::{
  AuthScope, DEFAULT_DATABASE, DEFAULT_NAMESPACE, DatabaseOptions, ExternalDatabase,
};
use routeros_ddns::transport::TransportPolicy;
use secrecy::SecretString;
use serde::Serialize;
use std::fmt::{Debug, Formatter};

/// Unvalidated database settings merged from file, environment, and CLI.
#[derive(Clone, Default, PartialEq, Eq, Serialize)]
pub struct RawDatabaseConfig {
  /// Storage mode (`internal`, `internal-default`, or `external`).
  #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
  pub kind: Option<String>,
  /// External SurrealDB endpoint (`ws://` or `wss://`).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub endpoint: Option<String>,
  /// Login user for an external database.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub user: Option<String>,
  /// Login password for an external database.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub password: Option<String>,
  /// Namespace name in an external database.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub namespace: Option<String>,
  /// Database name in an external database.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
  /// Explicit authentication scope (`root`, `namespace`, or `database`).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub auth_type: Option<String>,
  /// Path to an additional PEM CA certificate for a `wss://` database.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub ca_cert: Option<String>,
  /// Disable certificate verification for a `wss://` database.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub skip_tls_verify: Option<bool>,
}

impl RawDatabaseConfig {
  /// Fill missing database fields from a lower-priority layer.
  pub(crate) fn or(self, fallback: Self) -> Self {
    Self {
      kind: self.kind.or(fallback.kind),
      endpoint: self.endpoint.or(fallback.endpoint),
      user: self.user.or(fallback.user),
      password: self.password.or(fallback.password),
      namespace: self.namespace.or(fallback.namespace),
      name: self.name.or(fallback.name),
      auth_type: self.auth_type.or(fallback.auth_type),
      ca_cert: self.ca_cert.or(fallback.ca_cert),
      skip_tls_verify: self.skip_tls_verify.or(fallback.skip_tls_verify),
    }
  }

  /// True when no database option was supplied in this layer.
  pub(crate) fn is_empty(&self) -> bool {
    self.kind.is_none() && !self.has_external_hints()
  }

  /// True when any option that belongs only to an external database is set.
  fn has_external_hints(&self) -> bool {
    self.endpoint.is_some()
      || self.user.is_some()
      || self.password.is_some()
      || self.name.is_some()
      || self.namespace.is_some()
      || self.auth_type.is_some()
      || self.ca_cert.is_some()
      || self.skip_tls_verify.is_some()
  }
}

impl Debug for RawDatabaseConfig {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("RawDatabaseConfig")
      .field("kind", &self.kind)
      .field("endpoint", &self.endpoint)
      .field("user", &self.user)
      .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
      .field("namespace", &self.namespace)
      .field("name", &self.name)
      .field("auth_type", &self.auth_type)
      .field("ca_cert", &self.ca_cert)
      .field("skip_tls_verify", &self.skip_tls_verify)
      .finish()
  }
}

/// Validated storage mode and login scope produced by [`parse_db_config`].
#[derive(Clone, Debug)]
pub enum ResolvedDatabaseConfig {
  /// Embedded in-memory SurrealDB store.
  Internal,
  /// External SurrealDB server with validated login scope and credentials.
  External(ExternalDatabaseConfig),
}

/// Validated login and connection inputs for an external SurrealDB server,
/// before endpoint and WebSocket transport checks in [`database_options`].
/// `password` is a [`SecretString`], so `Debug` redacts it automatically.
#[derive(Clone, Debug)]
pub struct ExternalDatabaseConfig {
  /// External SurrealDB endpoint (`ws://` or `wss://`), required by [`database_options`].
  pub endpoint: Option<String>,
  /// Login user.
  pub user: String,
  /// Login password.
  pub password: SecretString,
  /// Validated authentication scope.
  pub scope: AuthScope,
  /// Explicitly supplied namespace name, if any.
  pub namespace: Option<String>,
  /// Explicitly supplied database name, if any.
  pub name: Option<String>,
  /// Path to an additional PEM CA certificate for `wss://`.
  pub ca_cert: Option<String>,
  /// Whether `wss://` certificate verification is disabled.
  pub skip_tls_verify: bool,
}

/// Select storage mode and validate the requested SurrealDB login scope.
///
/// `internal-default` (or `None`) promotes to external when any external
/// option is present; an explicit `internal` rejects those options, and an
/// explicit `external` with no options fails. External connections infer the
/// narrowest [`AuthScope`] supported by the supplied location names and reject
/// any explicit scope narrower than that (`requested < computed`).
///
/// See the [database guide](../../../operator-guide.html#database-authentication).
pub fn parse_db_config(config: &RawDatabaseConfig) -> Result<ResolvedDatabaseConfig> {
  let db_type = config.kind.as_deref().unwrap_or("internal-default");
  if !matches!(db_type, "internal" | "internal-default" | "external") {
    return Err(ConfigError::Message(format!(
      "Bad value `{db_type}` for the --db-type option or the ROSDDNS_DATABASE_TYPE environment variable, the only supported values are: [ internal, external ]"
    )));
  }

  match (db_type, config.has_external_hints()) {
    ("internal", true) => {
      return Err(ConfigError::Message(
        "Database type was EXPLICITLY set to internal (embedded) but parameters for external database authentication were passed in. This is not allowed.".into(),
      ));
    }
    ("external", false) => {
      return Err(ConfigError::Message(
        "External database type is set to `external` but no auth data was provided.".into(),
      ));
    }
    ("internal" | "internal-default", false) => return Ok(ResolvedDatabaseConfig::Internal),
    ("internal-default" | "external", true) => {}
    _ => unreachable!("db_type was checked against the three supported values above"),
  }

  let (user, password, computed) = infer_auth_scope(
    config.name.as_deref(),
    config.namespace.as_deref(),
    config.user.as_deref(),
    config.password.as_deref(),
  )?;
  let scope = match config.auth_type.as_deref() {
    Some(raw) => {
      let requested: AuthScope = raw.parse().map_err(|_| {
        ConfigError::Message(format!(
          "Wrong value for database authentication type, found `{raw}`, expected one of [ root, namespace, database ]"
        ))
      })?;
      // Narrower scopes sort first (`Database < Namespace < Root`), so
      // `requested < computed` means the supplied names cannot satisfy `requested`.
      if requested < computed {
        return Err(ConfigError::Message(format!(
          "Provided DB authentication data is not enough to perform requested \"{raw}\" authentication type. It only allows for {}",
          computed.as_str()
        )));
      }
      requested
    }
    None => computed,
  };

  Ok(ResolvedDatabaseConfig::External(ExternalDatabaseConfig {
    endpoint: config.endpoint.clone(),
    user: user.to_owned(),
    password: SecretString::from(password.to_owned()),
    scope,
    namespace: config.namespace.clone(),
    name: config.name.clone(),
    ca_cert: config.ca_cert.clone(),
    skip_tls_verify: config.skip_tls_verify.unwrap_or(false),
  }))
}

/// Infer the most specific external login scope supported by the supplied
/// location names, requiring both username and password.
fn infer_auth_scope<'a>(
  database: Option<&str>,
  namespace: Option<&str>,
  username: Option<&'a str>,
  password: Option<&'a str>,
) -> Result<(&'a str, &'a str, AuthScope)> {
  let username = username.ok_or_else(|| {
    ConfigError::Message(
      "An external database needs a user: --db-user, ROSDDNS_DATABASE_USER or database.user in the configuration file".into(),
    )
  })?;
  let password = password.ok_or_else(|| {
    ConfigError::Message(
      "An external database needs a password: ROSDDNS_DATABASE_PASSWORD, or database.password or database.password_file in the configuration file (never from the command line)".into(),
    )
  })?;
  // Database login requires both names; namespace login requires a namespace;
  // a database name without its namespace falls back to root login.
  let scope = match (database, namespace) {
    (Some(_), Some(_)) => AuthScope::Database,
    (_, Some(_)) => AuthScope::Namespace,
    _ => AuthScope::Root,
  };
  Ok((username, password, scope))
}

/// Build the typed [`DatabaseOptions`] from a configuration already validated
/// by [`parse_db_config`].
pub fn database_options(config: &ResolvedDatabaseConfig) -> Result<DatabaseOptions> {
  let ResolvedDatabaseConfig::External(external) = config else {
    return Ok(DatabaseOptions::Memory);
  };
  let endpoint = external
    .endpoint
    .clone()
    .ok_or_else(|| ConfigError::NotFound("database.endpoint".into()))?;
  let transport = resolve_database_transport(
    &endpoint,
    external.ca_cert.as_deref(),
    external.skip_tls_verify,
  )?;
  Ok(DatabaseOptions::External(ExternalDatabase {
    transport,
    endpoint,
    scope: external.scope,
    username: external.user.clone(),
    password: external.password.clone(),
    namespace: external
      .namespace
      .clone()
      .unwrap_or_else(|| DEFAULT_NAMESPACE.into()),
    database: external
      .name
      .clone()
      .unwrap_or_else(|| DEFAULT_DATABASE.into()),
  }))
}

/// Startup warning for an insecure database connection, or `None`.
pub fn database_warning(options: &DatabaseOptions) -> Option<String> {
  let DatabaseOptions::External(external) = options else {
    return None;
  };
  match external.transport {
    TransportPolicy::Http => Some(
      "The database uses plain ws://. The database password and the stored state are sent without TLS encryption; use wss://."
        .into(),
    ),
    _ => external.transport.warning("The database"),
  }
}
