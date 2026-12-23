//! Network-free configuration parsing and database-option consistency.
//!
//! There are two different merges. Ordinary options (endpoints, credentials,
//! loop mode and so on) use defaults, then the optional configuration file
//! ([`mod@file`]), then environment values, then explicitly
//! supplied CLI values. Record declarations are kept separate by [`Source`]:
//! an environment declaration does not disappear just because the CLI declares
//! the same record. The controller later validates overlap and chooses each
//! requested field independently, after reading RouterOS annotations.
//!
//! See the [configuration guide](../../../operator-guide.html#configuration-sources)
//! and its [worked merge example](../../../operator-guide.html#source-merging).
//! The [startup description](../../../architecture.html#startup) connects
//! this module to clients, storage and the controller.
//!
//! # Parsing is not reconciliation
//!
//! [`parse`] reads the optional TOML configuration file (including any `*_file`
//! secret files), process environment variables, and the parsed CLI flags. It
//! validates record-mapping syntax, selects the configured DNS provider, parses
//! its credentials, and checks transport and rate-limit settings. It returns
//! the merged settings alongside separate CLI and environment record mappings.
//! It does not connect to RouterOS, contact Cloudflare, open a database,
//! resolve current IP addresses, or accept a desired state. Malformed values in
//! any source return an error even if a higher-priority source could override
//! them.
//!
//! The executable's `dump-config` branch runs after this step but before
//! [`parse_db_config`] and client construction. A successful redacted dump is
//! therefore not proof that the database options or remote credentials work;
//! it also contains no live annotations or merged desired records.
//!
//! # Authentication has two owners
//!
//! Provider credentials arrive as one opaque value, `ROSDDNS_DNS_PROVIDER_CREDENTIALS`
//! or the configuration file, never the command line (stored as
//! `dns.credentials`); the environment replaces the file value as a whole. `rosddns` does
//! not interpret it: the selected provider parses it, and decides on every call
//! whether those credentials grant access. The
//! storage provider check compares only the provider name with the one stored
//! with retained observations; it reads no secrets.
//! [`parse_db_config`] instead determines the **SurrealDB** storage mode and
//! login scope, and [`database_options`] turns the result into the typed
//! [`routeros_ddns::db::DatabaseOptions`] that [`routeros_ddns::db::open`] uses to connect and sign in. A database login does not replace provider access.
//!
//! # Defaults and explicit requests
//!
//! Optional CLI fields preserve omission so a missing CLI flag cannot erase an
//! environment value. `internal-default` records that memory storage was not an
//! explicit user choice: any DB connection or auth-scope hint then requests
//! external storage. An explicit `internal` choice rejects the same hints.
//! Record-setting defaults are not applied here; doing that before the source
//! merge would hide explicit lower-priority values.
//!
use crate::configuration::cli::CLIConfig;
use config::builder::DefaultState;
use config::{Config, ConfigBuilder as Cbuilder, ConfigError, Map};
use routeros_ddns::db::{
  AuthScope, DBAuthType, DEFAULT_DATABASE, DEFAULT_NAMESPACE, DatabaseOptions, ExternalDatabase,
  MigrationPolicy,
};
use routeros_ddns::ddns::state::ProviderMetadata;
use routeros_ddns::ddns::{CycleOptions, OverlapPolicy};
use routeros_ddns::ddns::{Interface, Subdomain};
use routeros_ddns::provider::{RequestLimit, RequestLimits};
use routeros_ddns::routeros::ROSAuth;
use routeros_ddns::transport::{TransportError, TransportPolicy};
use routeros_ddns_providers::cloudflare::DNSProviderError;
use routeros_ddns_providers::cloudflare::{CloudFlareClient, CloudflareAuth};
use secrecy::SecretString;
use serde::Deserialize;
use std::collections::HashMap;
use std::fmt::Display;
use std::path::PathBuf;
use surrealdb::opt::auth::{Database, Namespace, Root};
use url::Url;

/// Clap definitions of the command-line options.
pub mod cli;
pub mod file;

#[cfg(test)]
mod tests;
use routeros_ddns::parser::parse_interface_mapping;

pub use routeros_ddns::ddns::state::Source;

/// Result of configuration parsing and validation.
pub type Result<T> = core::result::Result<T, ConfigError>;

type SourceMappings = HashMap<Source, HashMap<Interface, Vec<Subdomain>>>;

/// Assemble configuration from defaults, the optional configuration file,
/// environment variables, and CLI flags, keeping CLI and environment record
/// declarations separate by [`Source`].
///
/// CLI values override environment values, and environment values override the
/// configuration file, only when explicitly supplied. Provider credentials and
/// passwords never come from the command line. Unsupported providers, malformed
/// credentials, and invalid source mappings return errors. [`check_config`]
/// verifies required authentication entries, RouterOS and provider transport
/// policies, and provider request limits.
///
/// The returned map always includes both CLI and environment sources, even when
/// a source has no declarations. An empty current source is authoritative at
/// startup rather than a request to resurrect previously stored declarations.
/// RouterOS annotations are read later by the controller and are deliberately
/// absent here.
///
/// Although this function is `async`, it performs no network or database I/O;
/// when a configuration file is named, [`mod@file`] reads the TOML file and
/// any referenced `*_file` secret files from disk. Database option validation
/// happens later in [`parse_db_config`], and desired-state merging happens in
/// the controller.
pub async fn parse(
  cli: &CLIConfig,
) -> Result<(Config, HashMap<Source, HashMap<Interface, Vec<Subdomain>>>)> {
  parse_with_env(cli, &|key| std::env::var(key))
}

/// [`parse`] with `env` in place of the process environment.
///
/// Every environment read (ordinary settings, `ROSDDNS_CONFIG` and the provider
/// credentials) goes through `env`, so tests supply local values; production
/// reads the process environment without copying it. The configuration file,
/// when one is named, is read from disk.
pub fn parse_with_env(
  cli: &CLIConfig,
  env: &impl Fn(&str) -> std::result::Result<String, std::env::VarError>,
) -> Result<(Config, SourceMappings)> {
  let file = match file::path(cli.config.as_deref(), env)? {
    Some(path) => Some(file::load(&path)?),
    None => None,
  };
  let (env_config, env_mapping) = from_env_with(env)?;
  let (cli_config, cli_mapping) = from_cli(cli)?;
  // Ordinary configuration is resolved file first, then the environment, then
  // explicit CLI values. Declarations stay separate: the runtime resolves their
  // fields, not whole rows, and the file holds none.
  let mut builder =
    defaults().set_default("loop", !matches!(cli.command, Some(cli::Cmd::Preview)))?;
  let mut file_credentials = None;
  if let Some(file) = file {
    builder = builder.add_source(file.config);
    file_credentials = file.credentials;
  }
  let config = builder
    .add_source(env_config)
    .add_source(cli_config)
    .build()?;
  // Secrets never come from the command line: a process command line is readable
  // by every local user. The value is opaque here; the selected provider parses
  // it. The environment replaces the file's value as a whole.
  let credentials = match env("ROSDDNS_DNS_PROVIDER_CREDENTIALS") {
    Ok(value) => value,
    Err(std::env::VarError::NotPresent) => match file_credentials {
      Some(value) => value,
      None => {
        return Err(ConfigError::Message(
          "ROSDDNS_DNS_PROVIDER_CREDENTIALS is required; it holds the provider credentials (the configuration file can hold them as provider.credentials or provider.credentials_file)".into(),
        ));
      }
    },
    Err(_) => {
      return Err(ConfigError::Message(
        "ROSDDNS_DNS_PROVIDER_CREDENTIALS is not valid Unicode".into(),
      ));
    }
  };
  let config = Config::builder()
    .add_source(config)
    .set_override("dns.credentials", credentials)?
    .build()?;
  // Parse once now so that malformed credentials fail before anything else runs.
  provider_auth_method(&config)?;
  check_config(&config)?;
  Ok((
    config,
    HashMap::from([(Source::CLI, cli_mapping), (Source::Env, env_mapping)]),
  ))
}

/// Build application defaults without masking optional record settings.
///
/// Memory storage, continuous polling, annotations, strict mode and priority
/// fallback are enabled by default. RouterOS user/password default to `admin`
/// and an empty password; endpoints and provider selection must still be
/// supplied. No TTL/proxying/comment/NoDelete defaults are inserted into input
/// declarations.
pub fn defaults() -> Cbuilder<DefaultState> {
  Config::builder()
    .set_default("routeros_authentication.routeros_user", "admin")
    .expect("Bad default value for routeros_authentication.routeros_user setting. This is a bug.")
    .set_default("routeros_authentication.routeros_password", "")
    .expect(
      "Bad default value for `routeros_authentication.routeros_password` setting. This is a bug.",
    )
    .set_default("annotations_support", true)
    .expect("Bad default value for `annotations_support` setting. This is a bug.")
    .set_default("log_level", "INFO")
    .expect("Bad default value for `log_level` setting. This is a bug.")
    .set_default("database.type", "internal-default")
    .expect("Bad default value for `database.type` setting. This is a bug.")
    .set_default("loop", true)
    .expect("Bad default value for `loop` setting. This is a bug.")
    .set_default("strict", true)
    .expect("Bad default value for `strict` setting. This is a bug.")
    .set_default("skip_write_check", false)
    .expect("Bad default value for `skip_write_check` setting. This is a bug.")
    .set_default("priority_fallback", true)
    .expect("Bad default value for `priority_fallback` setting. This is a bug.")
}

/// Parse explicit CLI options and this source's mappings without reading peers.
///
/// Optional booleans stay optional: an omitted CLI option is not `false` and
/// must not override the environment. Database choices remain raw until
/// [`parse_db_config`] sees the result of environment/CLI merging.
pub fn from_cli(cli: &cli::CLIConfig) -> Result<(Config, HashMap<Interface, Vec<Subdomain>>)> {
  let mapping = parse_interface_mapping(&cli.interface_mapping, Source::CLI)
    .map_err(|error| ConfigError::Message(format!("Unable to parse CLI mappings: {error}")))?;
  let config = Config::builder()
    .set_override("routeros_authentication", Map::from(&cli.ros_config))?
    .set_override_option(
      "routeros_transport.allow_http",
      cli.ros_config.allow_ros_http,
    )?
    .set_override_option(
      "routeros_transport.skip_tls_verify",
      cli.ros_config.skip_ros_tls_verify,
    )?
    .set_override_option(
      "routeros_transport.ca_cert",
      cli.ros_config.ros_ca_cert.clone(),
    )?
    .set_override_option("dns.provider", cli.provider.clone())?
    .set_override_option("dns.endpoint", cli.dns_endpoint.clone())?
    .set_override_option("provider_transport.allow_http", cli.allow_provider_http)?
    .set_override_option(
      "provider_transport.skip_tls_verify",
      cli.skip_provider_tls_verify,
    )?
    .set_override_option("provider_transport.ca_cert", cli.provider_ca_cert.clone())?
    .set_override_option(
      "provider_rate_limit",
      (!cli.provider_rate_limit.is_empty()).then(|| cli.provider_rate_limit.join(",")),
    )?
    .set_override_option("provider_read_interval", cli.provider_read_interval.clone())?
    .set_override_option(
      "annotations_support",
      cli.ros_config.ignore_annotations.map(|v| !v),
    )?
    .set_override_option("loop", cli.r#loop)?
    .set_override_option("strict", cli.strict)?
    .set_override_option("skip_write_check", cli.skip_write_check)?
    .set_override_option("history_retention", cli.history_retention.clone())?
    .set_override_option("priority_fallback", cli.priority_fallback)?
    .set_override_option("log_level", cli.log_level.map(|level| level.as_str()))?
    .set_override_option(
      "database.type",
      cli.db_config.db_type.as_ref().map(ToString::to_string),
    )?
    .set_override_option("database.user", cli.db_config.db_user.clone())?
    .set_override_option("database.endpoint", cli.db_config.db_endpoint.clone())?
    .set_override_option("database.namespace", cli.db_config.db_namespace.clone())?
    .set_override_option("database.name", cli.db_config.database.clone())?
    .set_override_option("database.auth_type", cli.db_config.db_auth_type.clone())?
    .set_override_option("database.ca_cert", cli.db_config.db_ca_cert.clone())?
    .set_override_option("database.skip_tls_verify", cli.db_config.skip_db_tls_verify)?
    .set_override_option("migrate_db", cli.db_config.migrate_db)?;
  Ok((config.build()?, mapping))
}

/// Read supported process environment variables and environment declarations.
///
/// Missing variables contribute no override. The declaration and boolean
/// readers reject invalid Unicode and malformed values rather than converting
/// them to omission. Boolean spellings are Rust's `true`/`false`, not shell
/// conventions such as `yes` or `1`. Other string options use `std::env::var`
/// with `.ok()`, so this function is not a blanket validator of every variable.
///
/// Tests exercise the same loading logic with a local environment lookup,
/// without mutating process-global variables or spawning the executable.
pub fn from_env() -> Result<(Config, HashMap<Interface, Vec<Subdomain>>)> {
  from_env_with(&|key| std::env::var(key))
}

fn from_env_with(
  env: &impl Fn(&str) -> std::result::Result<String, std::env::VarError>,
) -> Result<(Config, HashMap<Interface, Vec<Subdomain>>)> {
  let mapping = match env("ROSDDNS_INTERFACE_MAPPING") {
    Ok(mapping) => parse_interface_mapping(&[mapping], Source::Env).map_err(|error| {
      ConfigError::Message(format!(
        "Unable to parse ROSDDNS_INTERFACE_MAPPING: {error}"
      ))
    })?,
    Err(std::env::VarError::NotPresent) => HashMap::new(),
    Err(_) => {
      return Err(ConfigError::Message(
        "ROSDDNS_INTERFACE_MAPPING is not valid Unicode".into(),
      ));
    }
  };
  let config = Config::builder()
    .set_override_option("dns.provider", env("ROSDDNS_DNS_PROVIDER").ok())?
    .set_override_option("dns.endpoint", env("ROSDDNS_DNS_ENDPOINT").ok())?
    .set_override_option(
      "provider_transport.allow_http",
      parse_boolean_env("ROSDDNS_ALLOW_PROVIDER_HTTP", env)?,
    )?
    .set_override_option(
      "provider_transport.skip_tls_verify",
      parse_boolean_env("ROSDDNS_PROVIDER_SKIP_TLS_VERIFY", env)?,
    )?
    .set_override_option(
      "provider_transport.ca_cert",
      non_empty_path_env(
        "ROSDDNS_PROVIDER_CA_CERT",
        "--provider-ca-cert / ROSDDNS_PROVIDER_CA_CERT",
        env,
      )?,
    )?
    .set_override_option(
      "provider_rate_limit",
      match env("ROSDDNS_PROVIDER_RATE_LIMIT") {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(_) => {
          return Err(ConfigError::Message(
            "ROSDDNS_PROVIDER_RATE_LIMIT is not valid Unicode".into(),
          ));
        }
      },
    )?
    .set_override_option(
      "provider_read_interval",
      match env("ROSDDNS_PROVIDER_READ_INTERVAL") {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(_) => {
          return Err(ConfigError::Message(
            "ROSDDNS_PROVIDER_READ_INTERVAL is not valid Unicode".into(),
          ));
        }
      },
    )?
    .set_override_option("log_level", env("ROSDDNS_LOG_LEVEL").ok())?
    .set_override_option(
      "extra_log_targets",
      match env("ROSDDNS_EXTRA_LOG_TARGETS") {
        Ok(value) if !value.trim().is_empty() => Some(value),
        Ok(_) | Err(std::env::VarError::NotPresent) => None,
        Err(_) => {
          return Err(ConfigError::Message(
            "ROSDDNS_EXTRA_LOG_TARGETS is not valid Unicode".into(),
          ));
        }
      },
    )?
    .set_override_option(
      "routeros_authentication.routeros_endpoint",
      env("ROSDDNS_ROUTEROS_ENDPOINT").ok(),
    )?
    .set_override_option(
      "routeros_authentication.routeros_user",
      env("ROSDDNS_ROUTEROS_USER").ok(),
    )?
    .set_override_option(
      "routeros_authentication.routeros_password",
      env("ROSDDNS_ROUTEROS_PASSWORD").ok(),
    )?
    .set_override_option(
      "routeros_transport.allow_http",
      parse_boolean_env("ROSDDNS_ROUTEROS_ALLOW_HTTP", env)?,
    )?
    .set_override_option(
      "routeros_transport.skip_tls_verify",
      parse_boolean_env("ROSDDNS_ROUTEROS_SKIP_TLS_VERIFY", env)?,
    )?
    .set_override_option(
      "routeros_transport.ca_cert",
      match env("ROSDDNS_ROUTEROS_CA_CERT") {
        Ok(path) if path.trim().is_empty() => {
          return Err(ConfigError::Message(
            "--ros-ca-cert / ROSDDNS_ROUTEROS_CA_CERT must not be empty".into(),
          ));
        }
        Ok(path) => Some(path),
        Err(std::env::VarError::NotPresent) => None,
        Err(_) => {
          return Err(ConfigError::Message(
            "ROSDDNS_ROUTEROS_CA_CERT is not valid Unicode".into(),
          ));
        }
      },
    )?
    .set_override_option(
      "annotations_support",
      parse_boolean_env("ROSDDNS_IGNORE_ANNOTATIONS", env)?.map(|v| !v),
    )?
    .set_override_option("loop", parse_boolean_env("ROSDDNS_LOOP", env)?)?
    .set_override_option("strict", parse_boolean_env("ROSDDNS_STRICT", env)?)?
    .set_override_option(
      "skip_write_check",
      parse_boolean_env("ROSDDNS_SKIP_WRITE_CHECK", env)?,
    )?
    .set_override_option("history_retention", env("ROSDDNS_HISTORY_RETENTION").ok())?
    .set_override_option(
      "priority_fallback",
      parse_boolean_env("ROSDDNS_PRIORITY_FALLBACK", env)?,
    )?
    .set_override_option("database.type", env("ROSDDNS_DATABASE_TYPE").ok())?
    .set_override_option("database.user", env("ROSDDNS_DATABASE_USER").ok())?
    .set_override_option("database.endpoint", env("ROSDDNS_DATABASE_ENDPOINT").ok())?
    .set_override_option("database.password", env("ROSDDNS_DATABASE_PASSWORD").ok())?
    .set_override_option("database.namespace", env("ROSDDNS_DATABASE_NAMESPACE").ok())?
    .set_override_option("database.name", env("ROSDDNS_DATABASE_NAME").ok())?
    .set_override_option("database.auth_type", env("ROSDDNS_DATABASE_AUTH_TYPE").ok())?
    .set_override_option(
      "database.ca_cert",
      non_empty_path_env(
        "ROSDDNS_DATABASE_CA_CERT",
        "--db-ca-cert / ROSDDNS_DATABASE_CA_CERT",
        env,
      )?,
    )?
    .set_override_option(
      "database.skip_tls_verify",
      parse_boolean_env("ROSDDNS_DATABASE_SKIP_TLS_VERIFY", env)?,
    )?
    .set_override_option("migrate_db", schema_version_env("ROSDDNS_MIGRATE_DB", env)?)?
    // The standard name, not ROSDDNS_*: the same variable OpenSSL and other tools
    // read, and it replaces the built-in roots of every connection.
    .set_override_option(
      "ssl_cert_file",
      non_empty_path_env("SSL_CERT_FILE", "SSL_CERT_FILE", env)?,
    )?;
  Ok((config.build()?, mapping))
}

/// Select storage mode and validate the requested SurrealDB login scope.
///
/// Input is the already merged `database` table, with string keys `type`,
/// `endpoint`, `user`, `password`, `namespace`, `name`, `auth_type`, `ca_cert` and
/// `skip_tls_verify`.
/// The returned copy preserves supplied values and replaces `type` and, for
/// external storage, `auth_type` with the selected choices. No connection,
/// sign-in, schema inspection or default namespace/database creation occurs.
///
/// # Storage selection
///
/// `internal-default` means memory was implicit. Presence of **any** endpoint,
/// user, password, namespace, database name, authentication scope, CA path or
/// skip-verification flag changes that
/// choice to `external`; empty strings still count as supplied values.
/// The same options conflict with an explicit `internal` request.
/// With no hints, the implicit default becomes `internal`.
/// An explicit external request with no external options is rejected.
///
/// In particular, `--db-auth-type namespace` is an external-authentication
/// request, not an instruction that may be ignored while using memory. Without
/// the other required data it fails validation.
///
/// # Login scope
///
/// All external scopes require a username and password. Inference uses the
/// names the user actually supplied, before data-location defaults:
///
/// | Namespace supplied | Database supplied | Inferred scope |
/// | --- | --- | --- |
/// | No | No or yes | Root |
/// | Yes | No | Namespace |
/// | Yes | Yes | Database |
///
/// A database name without its namespace cannot identify a database-scoped
/// login. An explicit scope wins if its required names exist: requesting root
/// with both names is valid, while requesting database scope without both is
/// not. The scope ordering on [`DBAuthType`] implements this check by rejecting
/// **requested < inferred**, where narrower scopes sort first. It is not an
/// attempt to authenticate using several mechanisms until one succeeds.
///
/// # What the connection step still checks
///
/// [`database_options`] requires an endpoint for external storage, and
/// [`routeros_ddns::db::open`] signs in using the selected scope, then selects the data location. It defaults
/// missing selection names to `ddns`; these defaults do not satisfy the names
/// needed for namespace/database-scoped authentication. For example, root
/// credentials plus `name=mydns` select `ddns/mydns` after root sign-in.
///
/// Presence here is not a guarantee that credentials are nonempty, valid at the
/// server, authorized to create schema, or appropriate for the chosen account.
/// No DNS-provider check happens here.
///
/// # Errors and precondition
///
/// Unknown storage modes or authentication scopes, conflicts with an explicit
/// `internal` storage choice, absent external credentials, and insufficient
/// names return [`ConfigError`]. The merged input must contain `type`, as
/// installed by [`defaults`]; violating that caller precondition panics.
/// Endpoint validity and server failures are the connection layer's
/// responsibility.
///
/// See the [database guide](../../../operator-guide.html#database-authentication)
/// for complete root/namespace/database examples and failure cases.
pub fn parse_db_config(config: &HashMap<String, String>) -> Result<HashMap<String, String>> {
  let mut db_type = config
    .get("type")
    .expect("`database.type` should have a default value in the configuration!")
    .to_string(); // Configuration defaults retain whether memory was explicitly requested.
  if !["internal", "internal-default", "external"].contains(&db_type.as_str()) {
    return Err(ConfigError::Message(format!(
      "Bad value `{db_type}` for the --db-type option or the ROSDDNS_DATABASE_TYPE environment variable, the only supported values are: [ internal, external ]"
    )));
  }
  let db_endpoint = config.get("endpoint");
  let db_user = config.get("user");
  let db_password = config.get("password");
  let db_name = config.get("name");
  let db_namespace = config.get("namespace");

  // Any external connection, login, or TLS option implies an external database.
  let auth_type_external_based_on_data = db_endpoint.is_some()
    || db_user.is_some()
    || db_password.is_some()
    || db_name.is_some()
    || db_namespace.is_some()
    || config.contains_key("auth_type")
    || config.contains_key("ca_cert")
    || config.contains_key("skip_tls_verify");

  if auth_type_external_based_on_data {
    match db_type.as_str() {
      "internal-default" => {
        // External options were supplied without explicitly setting `--db-type`,
        // so promote the implicit default to external storage.
        db_type = "external".to_string();
      }
      "internal" => return Err(ConfigError::Message("Database type was EXPLICITLY set to internal (embedded) but parameters for external database authentication were passed in. This is not allowed.".to_string())),
      "external" => {}
      _ => unreachable!("There's a check at the beginning of this function!")
    }
  } else if !["internal", "internal-default"].contains(&db_type.as_str()) {
    return Err(ConfigError::Message(
      "External database type is set to `external` but no auth data was provided.".to_string(),
    ));
  }

  // Collapse the implicit default to `internal` now that external hints have
  // been checked.
  if db_type == "internal-default" {
    db_type = "internal".to_string();
  }

  // Clone the borrowed input map to build the normalized copy we return with
  // resolved `type` and `auth_type` entries.
  let mut db_config_cloned = config.clone();
  db_config_cloned.insert("type".to_string(), db_type);

  // Resolve the authentication scope for external databases, ensuring any
  // explicitly requested scope has the names it requires.
  let db_auth_type: Option<String> = if db_config_cloned.get("type").unwrap().eq("external") {
    let requested = db_config_cloned.get("auth_type");
    let computed = infer_auth_scope(&db_name, &db_namespace, &db_user, &db_password)?;
    if let Some(r) = requested {
      if !["root", "database", "namespace"].contains(&r.as_str()) {
        return Err(ConfigError::Message(format!(
          "Wrong value for database authentication type, found `{r}`, expected one of [ root, namespace, database ]"
        )));
      }

      if !(computed.to_string().eq(r)) {
        let fake_as_requested = scope_from_str(r.as_str())
          .expect("Failed to return a valid auth type while generating a fake one. This is a bug!");
        // Narrower scopes sort first on `DBAuthType`, so `requested < computed`
        // means the user asked for a narrower scope than their supplied names allow.
        if fake_as_requested.cmp(&computed).is_lt() {
          return Err(ConfigError::Message(format!(
            "Provided DB authentication data is not enough to perform requested \"{r}\" authentication type. It only allows for {}",
            computed.as_str()
          )));
        } else {
          // Broader scope than inferred (for example root login with namespace
          // and database names also supplied) is allowed.
          Some(r.to_string())
        }
      } else {
        Some(r.to_string())
      }
    } else {
      Some(computed.to_string())
    }
  } else {
    None // Internal storage needs no authentication scope.
  };

  if let Some(db_auth_type) = db_auth_type {
    db_config_cloned.insert("auth_type".to_string(), db_auth_type);
  }
  Ok(db_config_cloned)
}

/// Require authentication settings and validate the RouterOS transport policy,
/// the DNS provider transport policy, and the provider request limits.
///
/// These validation errors fail startup regardless of strict mode. This
/// function does not load CA certificate files from disk, call
/// [`parse_db_config`], verify credentials remotely, or prove that a
/// reconciliation cycle can run.
pub fn check_config(config: &Config) -> Result<()> {
  if config.get_table("routeros_authentication").is_err() {
    return Err(ConfigError::NotFound("routeros_authentication".to_string()));
  }

  if config.get_string("dns.credentials").is_err() {
    return Err(ConfigError::NotFound("dns.credentials".to_string()));
  }

  ros_transport(config)?;
  provider_transport(config)?;
  request_limits(config)?;

  Ok(())
}

/// Read an optional path variable; an empty or non-Unicode value is an error.
fn non_empty_path_env(
  key: &str,
  option: &str,
  env: &impl Fn(&str) -> std::result::Result<String, std::env::VarError>,
) -> Result<Option<String>> {
  match env(key) {
    Ok(path) if path.trim().is_empty() => {
      Err(ConfigError::Message(format!("{option} must not be empty")))
    }
    Ok(path) => Ok(Some(path)),
    Err(std::env::VarError::NotPresent) => Ok(None),
    Err(_) => Err(ConfigError::Message(format!("{key} is not valid Unicode"))),
  }
}

/// Read an optional schema version number, such as `ROSDDNS_MIGRATE_DB=2`.
fn schema_version_env(
  key: &str,
  env: &impl Fn(&str) -> std::result::Result<String, std::env::VarError>,
) -> Result<Option<u32>> {
  match env(key) {
    Ok(value) => value.trim().parse().map(Some).map_err(|_| {
      ConfigError::Message(format!(
        "{key} must be a schema version number, for example {key}=2; got {value:?}"
      ))
    }),
    Err(std::env::VarError::NotPresent) => Ok(None),
    Err(_) => Err(ConfigError::Message(format!("{key} is not valid Unicode"))),
  }
}

fn parse_boolean_env(
  key: &str,
  env: &impl Fn(&str) -> std::result::Result<String, std::env::VarError>,
) -> Result<Option<bool>> {
  match env(key) {
    Ok(value) => value.parse().map(Some).map_err(|_| {
      ConfigError::Message(format!(
        "Cannot parse {value} as bool for environment variable {key}"
      ))
    }),
    Err(std::env::VarError::NotPresent) => Ok(None),
    Err(_) => Err(ConfigError::Message(format!("{key} is not valid Unicode"))),
  }
}

// Typed values for the `routeros_ddns` and `routeros_ddns_providers` libraries.
//
// Neither library reads CLI flags, environment variables, or configuration
// files directly; the helpers below translate the merged `Config` into the
// typed values those crates accept.

/// RouterOS endpoint and credentials from the merged configuration.
pub fn ros_auth(config: &Config) -> Result<ROSAuth> {
  Ok(ROSAuth::new(
    config.get::<String>("routeros_authentication.routeros_endpoint")?,
    config.get::<String>("routeros_authentication.routeros_user")?,
    config.get::<String>("routeros_authentication.routeros_password")?,
  ))
}

/// Configuration keys and option names of one connection's transport options.
struct TransportOptions {
  /// Server name used in messages, for example `RouterOS`.
  peer: &'static str,
  endpoint_key: &'static str,
  endpoint_option: &'static str,
  /// Endpoint assumed when none is configured (the provider's HTTPS default).
  default_endpoint: Option<&'static str>,
  allow_http_key: &'static str,
  allow_http_option: &'static str,
  skip_tls_verify_key: &'static str,
  skip_tls_verify_option: &'static str,
  ca_cert_key: &'static str,
  ca_cert_option: &'static str,
  /// Message for an `http://` endpoint without the permission.
  http_refused: &'static str,
}

const ROUTEROS_TRANSPORT: TransportOptions = TransportOptions {
  peer: "RouterOS",
  endpoint_key: "routeros_authentication.routeros_endpoint",
  endpoint_option: "--routeros-endpoint / ROSDDNS_ROUTEROS_ENDPOINT",
  default_endpoint: None,
  allow_http_key: "routeros_transport.allow_http",
  allow_http_option: "--allow-ros-http / ROSDDNS_ROUTEROS_ALLOW_HTTP",
  skip_tls_verify_key: "routeros_transport.skip_tls_verify",
  skip_tls_verify_option: "--skip-ros-tls-verify / ROSDDNS_ROUTEROS_SKIP_TLS_VERIFY",
  ca_cert_key: "routeros_transport.ca_cert",
  ca_cert_option: "--ros-ca-cert / ROSDDNS_ROUTEROS_CA_CERT",
  http_refused: "HTTP RouterOS endpoints require --allow-ros-http / ROSDDNS_ROUTEROS_ALLOW_HTTP and cannot use --skip-ros-tls-verify / ROSDDNS_ROUTEROS_SKIP_TLS_VERIFY or --ros-ca-cert / ROSDDNS_ROUTEROS_CA_CERT",
};

const PROVIDER_TRANSPORT: TransportOptions = TransportOptions {
  peer: "DNS provider",
  endpoint_key: "dns.endpoint",
  endpoint_option: "--dns-endpoint / ROSDDNS_DNS_ENDPOINT",
  default_endpoint: Some("https://provider-default.invalid/"),
  allow_http_key: "provider_transport.allow_http",
  allow_http_option: "--allow-provider-http / ROSDDNS_ALLOW_PROVIDER_HTTP",
  skip_tls_verify_key: "provider_transport.skip_tls_verify",
  skip_tls_verify_option: "--skip-provider-tls-verify / ROSDDNS_PROVIDER_SKIP_TLS_VERIFY",
  ca_cert_key: "provider_transport.ca_cert",
  ca_cert_option: "--provider-ca-cert / ROSDDNS_PROVIDER_CA_CERT",
  http_refused: "The DNS provider endpoint uses http://, which sends provider credentials without TLS encryption; plain HTTP requires --allow-provider-http / ROSDDNS_ALLOW_PROVIDER_HTTP and cannot use --skip-provider-tls-verify / ROSDDNS_PROVIDER_SKIP_TLS_VERIFY or --provider-ca-cert / ROSDDNS_PROVIDER_CA_CERT",
};

/// The root bundle of every verified connection: the PEM file named by
/// `SSL_CERT_FILE`, or `None` for the Mozilla roots built into the binary.
///
/// The bundle replaces the built-in roots; `--ros-ca-cert`, `--provider-ca-cert`
/// and `--db-ca-cert` still add to it. See [`TransportPolicy::rustls_config`].
pub fn root_bundle(config: &Config) -> Result<Option<PathBuf>> {
  match config.get_string("ssl_cert_file") {
    Ok(path) => Ok(Some(PathBuf::from(path))),
    Err(ConfigError::NotFound(_)) => Ok(None),
    Err(_) => Err(ConfigError::Message(
      "SSL_CERT_FILE must be a certificate bundle path".into(),
    )),
  }
}

/// Select the RouterOS transport policy from the merged configuration (file,
/// environment, and CLI) before making requests.
///
/// Conflicting or unused transport options fail regardless of strict mode.
/// This checks option combinations and path values, not certificate file
/// contents; [`routeros_ddns::routeros::ROSClient::new`] loads the CA file.
/// The executable logs any insecure-transport warning once at startup.
pub fn ros_transport(config: &Config) -> Result<TransportPolicy> {
  transport_policy(config, &ROUTEROS_TRANSPORT)
}

/// Select the DNS provider transport, with the same matrix as RouterOS.
///
/// The two connections are independent: RouterOS options never affect the
/// provider and the other way round. An omitted endpoint is the provider's HTTPS
/// default. Every combination outside the matrix is an error in both strict
/// modes, including `--allow-provider-http` with an HTTPS endpoint.
pub fn provider_transport(config: &Config) -> Result<TransportPolicy> {
  transport_policy(config, &PROVIDER_TRANSPORT)
}

fn transport_policy(config: &Config, options: &TransportOptions) -> Result<TransportPolicy> {
  let invalid_endpoint = || {
    ConfigError::Message(format!(
      "{} must be a valid absolute HTTP or HTTPS URL with a host",
      options.endpoint_option
    ))
  };
  let endpoint = match (
    config.get_string(options.endpoint_key),
    options.default_endpoint,
  ) {
    (Ok(endpoint), _) => endpoint,
    (Err(ConfigError::NotFound(_)), Some(default)) => default.to_string(),
    _ => return Err(invalid_endpoint()),
  };
  let allow_http = optional_bool(config, options.allow_http_key, options.allow_http_option)?;
  let skip_tls_verify = optional_bool(
    config,
    options.skip_tls_verify_key,
    options.skip_tls_verify_option,
  )?;
  let ca_cert = match config.get::<config::Value>(options.ca_cert_key) {
    Ok(value) => match value.kind {
      config::ValueKind::String(path) if path.trim().is_empty() => {
        return Err(ConfigError::Message(format!(
          "{} must not be empty",
          options.ca_cert_option
        )));
      }
      config::ValueKind::String(path) => Some(PathBuf::from(path)),
      _ => {
        return Err(ConfigError::Message(format!(
          "{} must be a certificate path",
          options.ca_cert_option
        )));
      }
    },
    Err(ConfigError::NotFound(_)) => None,
    Err(_) => {
      return Err(ConfigError::Message(format!(
        "{} must be a certificate path",
        options.ca_cert_option
      )));
    }
  };
  if allow_http && (skip_tls_verify || ca_cert.is_some()) {
    // Name only the options actually given, so the message points at them.
    let given: Vec<&str> = [
      (skip_tls_verify, options.skip_tls_verify_option),
      (ca_cert.is_some(), options.ca_cert_option),
    ]
    .into_iter()
    .filter_map(|(set, option)| set.then_some(option))
    .collect();
    return Err(ConfigError::Message(format!(
      "{} conflicts with {}: plain HTTP has no TLS to verify",
      options.allow_http_option,
      given.join(" and ")
    )));
  }
  if skip_tls_verify && ca_cert.is_some() {
    return Err(ConfigError::Message(format!(
      "{} conflicts with {}",
      options.skip_tls_verify_option, options.ca_cert_option
    )));
  }
  let transport = if allow_http {
    TransportPolicy::Http
  } else if skip_tls_verify {
    TransportPolicy::Unverified
  } else {
    TransportPolicy::Verified {
      ca_cert,
      root_bundle: root_bundle(config)?,
    }
  };
  let url = Url::parse(&endpoint).map_err(|_| invalid_endpoint())?;
  transport.validate_endpoint(&url).map_err(|error| {
    ConfigError::Message(match error {
      TransportError::InvalidEndpoint => invalid_endpoint().to_string(),
      TransportError::HttpNotPermitted => options.http_refused.to_string(),
      TransportError::HttpPermissionWithHttps => format!(
        "{} is only valid with an HTTP {} endpoint; remove it for HTTPS",
        options.allow_http_option, options.peer
      ),
      other => other.to_string(),
    })
  })?;
  Ok(transport)
}

fn optional_bool(config: &Config, key: &str, option: &str) -> Result<bool> {
  let invalid = || ConfigError::Message(format!("{option} must be a bool (true or false)"));
  match config.get::<config::Value>(key) {
    Ok(value) => match value.kind {
      config::ValueKind::Boolean(value) => Ok(value),
      config::ValueKind::String(value) => value.parse().map_err(|_| invalid()),
      _ => Err(invalid()),
    },
    Err(ConfigError::NotFound(_)) => Ok(false),
    Err(_) => Err(invalid()),
  }
}

/// Cycle options from the `strict`, `priority_fallback`, `annotations_support`
/// and `skip_write_check` keys; missing or mistyped values are errors.
///
/// `rosddns` keeps both overlap flags and maps them to one [`OverlapPolicy`]:
/// a cross-source overlap is merged only when `strict` is false and
/// `priority_fallback` is true. In the other three combinations it is rejected.
pub fn cycle_options(config: &Config) -> Result<CycleOptions> {
  let strict = config.get_bool("strict")?;
  let priority_fallback = config.get_bool("priority_fallback")?;
  // `CycleOptions` is `#[non_exhaustive]`: outside the library it is built from
  // its default and then changed field by field.
  #[allow(clippy::field_reassign_with_default)]
  let mut options = CycleOptions::default();
  options.overlap = if !strict && priority_fallback {
    OverlapPolicy::MergeByPriority
  } else {
    OverlapPolicy::Reject
  };
  options.annotations = config.get_bool("annotations_support")?;
  options.strict = strict;
  options.write_check = !optional_bool(
    config,
    "skip_write_check",
    "--skip-write-check / ROSDDNS_SKIP_WRITE_CHECK",
  )?;
  Ok(options)
}

/// Migration consent from the `migrate_db` key, set by `--migrate-db=<version>`,
/// `ROSDDNS_MIGRATE_DB=<version>`, or `[database] migrate` in the configuration
/// file (CLI over environment over file).
///
/// A missing key refuses migrations. A supplied version is passed through
/// unchanged: the library accepts only its own current schema version and
/// refuses any other, so a value left in a container's configuration cannot
/// silently authorize a future migration to a newer version.
pub fn migration_policy(config: &Config) -> Result<MigrationPolicy> {
  match config.get::<u32>("migrate_db") {
    Ok(version) => Ok(MigrationPolicy::MigrateTo(version)),
    Err(ConfigError::NotFound(_)) => Ok(MigrationPolicy::Refuse),
    Err(_) => Err(ConfigError::Message(
      "--migrate-db / ROSDDNS_MIGRATE_DB must be a schema version number, for example ROSDDNS_MIGRATE_DB=2".into(),
    )),
  }
}

/// The transport of an external database, from its endpoint scheme and the
/// `ca_cert` and `skip_tls_verify` keys (see [`database_options`]).
fn database_transport(endpoint: &str, config: &HashMap<String, String>) -> Result<TransportPolicy> {
  const ENDPOINT: &str = "--db-endpoint / ROSDDNS_DATABASE_ENDPOINT";
  const CA_CERT: &str = "--db-ca-cert / ROSDDNS_DATABASE_CA_CERT";
  const SKIP_VERIFY: &str = "--skip-db-tls-verify / ROSDDNS_DATABASE_SKIP_TLS_VERIFY";
  let ca_cert = match config.get("ca_cert") {
    Some(path) if path.trim().is_empty() => {
      return Err(ConfigError::Message(format!("{CA_CERT} must not be empty")));
    }
    Some(path) => Some(PathBuf::from(path)),
    None => None,
  };
  let skip_tls_verify = match config.get("skip_tls_verify") {
    Some(value) => value
      .parse::<bool>()
      .map_err(|_| ConfigError::Message(format!("{SKIP_VERIFY} must be a bool (true or false)")))?,
    None => false,
  };
  let url = Url::parse(endpoint).map_err(|_| {
    ConfigError::Message(format!(
      "{ENDPOINT} must be an absolute ws:// or wss:// URL with a host"
    ))
  })?;
  let transport = match url.scheme() {
    "ws" if skip_tls_verify || ca_cert.is_some() => {
      return Err(ConfigError::Message(format!(
        "{CA_CERT} and {SKIP_VERIFY} need a wss:// database endpoint; {ENDPOINT} uses ws://"
      )));
    }
    "ws" => TransportPolicy::Http,
    _ if skip_tls_verify && ca_cert.is_some() => {
      return Err(ConfigError::Message(format!(
        "{SKIP_VERIFY} conflicts with {CA_CERT}"
      )));
    }
    _ if skip_tls_verify => TransportPolicy::Unverified,
    // The root bundle is added by the caller ([`root_bundle`]): this function
    // sees only the database table of the configuration.
    _ => TransportPolicy::Verified {
      ca_cert,
      root_bundle: None,
    },
  };
  transport.validate_websocket_endpoint(&url).map_err(|_| {
    ConfigError::Message(format!(
      "{ENDPOINT} must be an absolute ws:// or wss:// URL with a host"
    ))
  })?;
  Ok(transport)
}

/// Startup warning for an insecure database connection, or `None`.
///
/// `ws://` is allowed without a permission, so the warning is the only notice
/// that the database password travels without encryption.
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

/// Typed storage choice from a map already checked by [`parse_db_config`].
///
/// `internal` selects [`DatabaseOptions::Memory`]. `external` requires an
/// endpoint, user, password and `auth_type`; namespace and database names
/// default to [`DEFAULT_NAMESPACE`] and [`DEFAULT_DATABASE`] for selection, but
/// a namespace or database login scope requires the names it signs in to.
///
/// The endpoint must be `wss://` or `ws://`. `wss://` is verified against the
/// built-in roots plus `ca_cert`, or not verified with `skip_tls_verify`; the
/// two conflict. `ws://` is allowed without a permission, and the TLS options
/// are errors with it; see
/// [`database_warning`] for the startup warning.
pub fn database_options(config: &HashMap<String, String>) -> Result<DatabaseOptions> {
  let required = |key: &str| -> Result<String> {
    config
      .get(key)
      .cloned()
      .ok_or_else(|| ConfigError::NotFound(format!("database.{key}")))
  };
  match config.get("type").map(String::as_str).unwrap_or("internal") {
    "internal" | "internal-default" => Ok(DatabaseOptions::Memory),
    "external" => {
      let username = required("user")?;
      let password = SecretString::from(required("password")?);
      let inferred = infer_auth_scope(
        &config.get("name"),
        &config.get("namespace"),
        &config.get("user"),
        &config.get("password"),
      )?
      .as_str()
      .to_string();
      let scope = match config.get("auth_type").unwrap_or(&inferred).as_str() {
        "root" => AuthScope::Root,
        "namespace" => {
          required("namespace")?;
          AuthScope::Namespace
        }
        "database" => {
          required("namespace")?;
          required("name")?;
          AuthScope::Database
        }
        _ => {
          return Err(ConfigError::Message(
            "Unsupported database authentication scope".into(),
          ));
        }
      };
      let endpoint = required("endpoint")?;
      Ok(DatabaseOptions::External(ExternalDatabase {
        transport: database_transport(&endpoint, config)?,
        endpoint,
        scope,
        username,
        password,
        namespace: config
          .get("namespace")
          .cloned()
          .unwrap_or_else(|| DEFAULT_NAMESPACE.into()),
        database: config
          .get("name")
          .cloned()
          .unwrap_or_else(|| DEFAULT_DATABASE.into()),
      }))
    }
    _ => Err(ConfigError::Message("Unsupported database type".into())),
  }
}

/// Provider name of the effective DNS configuration, lowercased.
///
/// The database stores only this name, so that a database is not reused with
/// another provider. It reads no secret.
pub fn provider_metadata(config: &Config) -> Result<ProviderMetadata> {
  let provider = config
    .get_string("dns.provider")
    .map_err(|_| ConfigError::Message("No DNS provider was specified".into()))?;
  Ok(ProviderMetadata::new(provider))
}

/// Parse `dns.credentials` with the selected provider and return its method name.
fn provider_auth_method(config: &Config) -> Result<&'static str> {
  let credentials = config
    .get_string("dns.credentials")
    .map_err(|_| ConfigError::NotFound("dns.credentials".into()))?;
  match selected_provider(config)? {
    DNSProvider::CloudFlare => credentials
      .parse::<CloudflareAuth>()
      .map(|auth| auth.method())
      .map_err(|error| ConfigError::Message(error.to_string())),
  }
}

fn selected_provider(config: &Config) -> Result<DNSProvider> {
  let name = config
    .get_string("dns.provider")
    .map_err(|_| ConfigError::Message("No DNS provider was specified".into()))?;
  DNSProvider::try_from(name).map_err(|error| ConfigError::Message(error.to_string()))
}

/// Construct the configured DNS provider client (handling both reads and
/// writes) without discovering zones or contacting the provider API.
///
/// The selected provider parses the opaque `dns.credentials` value (supplied
/// via `ROSDDNS_DNS_PROVIDER_CREDENTIALS` or `[provider] credentials` /
/// `credentials_file` in the configuration file); `rosddns` never interprets
/// it. Transport settings and request limits are applied during construction.
/// Only Cloudflare is supported. Configuration, credential-parsing, and HTTP
/// client setup errors stop startup; zone visibility, read, and write errors
/// occur during polling.
pub async fn provider_from_config(
  config: &Config,
) -> std::result::Result<CloudFlareClient, DNSProviderError> {
  let dns_provider = config
    .get::<DNSProvider>("dns.provider")
    .map_err(|_| DNSProviderError::NoProviderSpecified)?;
  let invalid = |message: String| DNSProviderError::NotEnoughData(message);
  match dns_provider {
    DNSProvider::CloudFlare => {
      let auth = config
        .get_string("dns.credentials")
        .map_err(|_| invalid("ROSDDNS_DNS_PROVIDER_CREDENTIALS is required".into()))?
        .parse::<CloudflareAuth>()?;
      let endpoint = match config.get_string("dns.endpoint") {
        Ok(endpoint) => Some(endpoint),
        Err(ConfigError::NotFound(_)) => None,
        Err(_) => return Err(invalid("dns.endpoint must be an HTTP(S) base URL".into())),
      };
      let transport = provider_transport(config).map_err(|error| invalid(error.to_string()))?;
      let limits = request_limits(config).map_err(|error| invalid(error.to_string()))?;
      CloudFlareClient::new(auth, endpoint.as_deref(), transport)?.with_request_limits(limits)
    }
  }
}

/// Parse provider request limits from `--provider-rate-limit`,
/// `ROSDDNS_PROVIDER_RATE_LIMIT`, or `[provider] rate_limit` in the
/// configuration file (CLI over environment over file).
///
/// When unset, the provider's own declared limits apply. Otherwise, the value
/// is either `off` or one or more `REQUESTS/DURATION` entries (repeated on the
/// command line, comma-separated in the environment, or a string/list in the
/// configuration file). `REQUESTS` is a positive integer and `DURATION` is a
/// positive integer with unit `ms`, `s`, `m`, `h`, or `d` (for example
/// `1200/5m`). Custom limits replace all declared limits. If the resulting
/// limits are too tight for the declared records and read interval, startup
/// rejects the configuration rather than ignoring the budget.
pub fn request_limits(config: &Config) -> Result<RequestLimits> {
  let value = match config.get_string("provider_rate_limit") {
    Ok(value) => value,
    Err(ConfigError::NotFound(_)) => return Ok(RequestLimits::Declared),
    Err(error) => return Err(error),
  };
  let invalid = |reason: &str| {
    ConfigError::Message(format!(
      "--provider-rate-limit / ROSDDNS_PROVIDER_RATE_LIMIT must be REQUESTS/DURATION (for example 1200/5m), repeated for several limits, or off; got {value:?}: {reason}"
    ))
  };
  let parts: Vec<&str> = value.split(',').map(str::trim).collect();
  if parts.contains(&"off") {
    return if parts.len() == 1 {
      Ok(RequestLimits::Off)
    } else {
      Err(invalid("off cannot be combined with limits"))
    };
  }
  let mut limits = Vec::new();
  for part in parts {
    let (requests, duration) = part
      .split_once('/')
      .ok_or_else(|| invalid(&format!("{part:?} has no `/`")))?;
    let requests = requests.parse::<std::num::NonZeroU32>().map_err(|_| {
      invalid(&format!(
        "{requests:?} is not a positive number of requests"
      ))
    })?;
    let per = positive_duration(duration).map_err(|reason| invalid(&reason))?;
    limits.push(RequestLimit { requests, per });
  }
  Ok(RequestLimits::Custom(limits))
}

/// A positive integer with the unit `ms`, `s`, `m`, `h` or `d`, for example `5m`.
fn positive_duration(text: &str) -> std::result::Result<std::time::Duration, String> {
  let digits = text.trim_end_matches(|character: char| character.is_ascii_alphabetic());
  let amount: u64 = digits
    .parse()
    .map_err(|_| format!("{text:?} is not a duration such as 5m"))?;
  let duration = match &text[digits.len()..] {
    "ms" => std::time::Duration::from_millis(amount),
    "s" => std::time::Duration::from_secs(amount),
    "m" => std::time::Duration::from_secs(amount.saturating_mul(60)),
    "h" => std::time::Duration::from_secs(amount.saturating_mul(3600)),
    "d" => std::time::Duration::from_secs(amount.saturating_mul(86_400)),
    unit => {
      return Err(format!(
        "unknown duration unit {unit:?}; use ms, s, m, h or d"
      ));
    }
  };
  if duration.is_zero() {
    return Err("the duration must be longer than zero".into());
  }
  Ok(duration)
}

/// The provider read interval from `--provider-read-interval` /
/// `ROSDDNS_PROVIDER_READ_INTERVAL` / `[provider] read_interval` (CLI over environment
/// over file), in the duration syntax of the request limits (for example `20s`).
///
/// `None` keeps the interval the provider declares
/// (`Provider::read_interval`). Zero and malformed values are errors.
pub fn provider_read_interval(config: &Config) -> Result<Option<std::time::Duration>> {
  let value = match config.get_string("provider_read_interval") {
    Ok(value) => value,
    Err(ConfigError::NotFound(_)) => return Ok(None),
    Err(error) => return Err(error),
  };
  positive_duration(value.trim()).map(Some).map_err(|reason| {
    ConfigError::Message(format!(
      "--provider-read-interval / ROSDDNS_PROVIDER_READ_INTERVAL must be a duration such as 20s or 1m; got {value:?}: {reason}"
    ))
  })
}

/// Check the plain-HTTP permission for the provider API and report whether it is used.
///
/// True when the provider transport is plain HTTP, which [`provider_transport`]
/// permits only with `--allow-provider-http` and an `http://` endpoint. The
/// executable warns once at startup when this returns `true`.
pub fn provider_plain_http(config: &Config) -> std::result::Result<bool, ConfigError> {
  Ok(provider_transport(config)? == TransportPolicy::Http)
}

/// Infer the most specific external login scope from explicitly supplied names.
///
/// Requires username and password for every result. A database name without
/// its namespace cannot identify a database-scoped user, so it falls back to
/// root. This only chooses a scope; it neither connects nor signs in.
fn infer_auth_scope(
  database: &Option<&String>,
  namespace: &Option<&String>,
  username: &Option<&String>,
  password: &Option<&String>,
) -> std::result::Result<DBAuthType, ConfigError> {
  // All external authentication scopes require both credentials; in-memory
  // connections use DBAuthType::Memory and do not go through this constructor.
  let username = username
    .ok_or_else(|| {
      ConfigError::Message(
        "An external database needs a user: --db-user, ROSDDNS_DATABASE_USER or database.user in the configuration file".into(),
      )
    })?
    .to_string();
  let password = password
    .ok_or_else(|| {
      ConfigError::Message(
        "An external database needs a password: ROSDDNS_DATABASE_PASSWORD, or database.password or database.password_file in the configuration file (never from the command line)".into(),
      )
    })?
    .to_string();
  // Select the most specific scope supported by the supplied names: database
  // authentication needs both a database and its namespace; a namespace alone
  // selects namespace authentication. Without a namespace, use root credentials
  // even if a database name was supplied, since that name cannot identify a scope.
  Ok(match (database, namespace) {
    (Some(database), Some(namespace)) => DBAuthType::Database(Database {
      database: database.to_string(),
      namespace: namespace.to_string(),
      username,
      password,
    }),
    (_, Some(namespace)) => DBAuthType::Namespace(Namespace {
      namespace: namespace.to_string(),
      username,
      password,
    }),
    _ => DBAuthType::Root(Root { username, password }),
  })
}
/// Construct a scope-only comparison value with empty credential fields.
///
/// Used by configuration validation to compare a requested scope with the
/// scope supported by supplied names. Do not use this value to authenticate;
/// the empty strings are not fallback credentials.
fn scope_from_str(value: &str) -> std::result::Result<DBAuthType, String> {
  match value {
    "memory" => Ok(DBAuthType::Memory),
    "root" => Ok(DBAuthType::Root(Root {
      username: String::new(),
      password: String::new(),
    })),
    "namespace" => Ok(DBAuthType::Namespace(Namespace {
      namespace: String::new(),
      username: String::new(),
      password: String::new(),
    })),
    "database" => Ok(DBAuthType::Database(Database {
      namespace: String::new(),
      database: String::new(),
      username: String::new(),
      password: String::new(),
    })),
    _ => Err("Unknown database authentication method".into()),
  }
}

/// DNS provider selected by `--provider` / `ROSDDNS_DNS_PROVIDER`.
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
#[serde(try_from = "String")]
pub enum DNSProvider {
  /// Cloudflare, from `routeros_ddns_providers`.
  CloudFlare,
}

impl Display for DNSProvider {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(
      f,
      "{}",
      match &self {
        DNSProvider::CloudFlare => "cloudflare",
      }
    )
  }
}

impl TryFrom<String> for DNSProvider {
  type Error = DNSProviderError;

  fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
    match value.to_ascii_lowercase().as_str() {
      "cloudflare" => Ok(Self::CloudFlare),
      s => Err(DNSProviderError::NoSuchProvider(s.to_string())),
    }
  }
}

/// How long the history of changes is kept, from `--history-retention` /
/// `ROSDDNS_HISTORY_RETENTION` / `history_retention` in the configuration file (CLI over
/// environment over file). Default 30 days.
///
/// The value is a positive integer with the unit `m`, `h` or `d`, for example
/// `30d` or `12h`; zero, other units and malformed values are errors.
pub fn history_retention(config: &Config) -> Result<std::time::Duration> {
  let value = match config.get_string("history_retention") {
    Ok(value) => value,
    Err(ConfigError::NotFound(_)) => return Ok(std::time::Duration::from_secs(30 * 86_400)),
    Err(error) => return Err(error),
  };
  let invalid = |reason: &str| {
    ConfigError::Message(format!(
      "--history-retention / ROSDDNS_HISTORY_RETENTION must be a duration in minutes, hours or days, such as 30d or 12h; got {value:?}: {reason}"
    ))
  };
  let text = value.trim();
  if !(text.ends_with('m') || text.ends_with('h') || text.ends_with('d')) || text.ends_with("ms") {
    return Err(invalid("use the unit m, h or d"));
  }
  positive_duration(text).map_err(|reason| invalid(&reason))
}
