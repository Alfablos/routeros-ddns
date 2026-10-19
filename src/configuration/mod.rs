//! Network-free configuration parsing and database-option consistency.
//!
//! There are two different merges. Ordinary options (endpoints, credentials,
//! loop mode and so on) use defaults, then environment values, then explicitly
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
//! [`parse`] reads process environment and the parsed CLI, validates mapping
//! syntax, selects the supported provider and parses its authentication data.
//! It returns ordinary configuration plus distinct CLI/environment mappings.
//! It does not read RouterOS annotations, contact Cloudflare, open a database,
//! resolve current IP addresses, or accept a desired state. Malformed values in
//! a source are errors even if a later source could override them.
//!
//! The executable's `dump-config` branch runs after this step but before
//! [`parse_db_config`] and client construction. A successful redacted dump is
//! therefore not proof that the database options or remote credentials work;
//! it also contains no live annotations or merged desired records.
//!
//! # Authentication has two owners
//!
//! Provider credential parsing builds the effective `dns.auth` value; the
//! provider decides on every call whether those credentials grant access. The
//! storage provider check compares only the provider name with the one stored
//! with retained observations; it reads no secrets.
//! [`parse_db_config`] instead determines the **SurrealDB** storage mode and
//! login scope. [`crate::db::from_config`] uses those validated options to
//! connect and sign in. A database login does not replace provider access.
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
use crate::db::DBAuthType;
use crate::ddns::{Interface, Subdomain};
use crate::dns::providers::ConfigBuilder;
use crate::dns::providers::cloudflare::auth::NoZones;
use config::builder::DefaultState;
use config::{Config, ConfigBuilder as Cbuilder, ConfigError};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt::Formatter;

pub mod cli;

#[cfg(test)]
mod tests;
use crate::parser::parse_interface_mapping;

pub type Result<T> = core::result::Result<T, ConfigError>;

type SourceMappings = HashMap<Source, HashMap<Interface, Vec<Subdomain>>>;

/// Declaration priority: Annotation > CLI > Env.
///
/// Ordering expresses declaration priority, not chronological order or a
/// preferred router interface. It is used only after validation permits source
/// overlap. The controller picks a supplier per field rather than selecting one
/// entire winning declaration. Annotation removal can expose a retained CLI or
/// environment value; competing interfaces are never treated as failover.
#[derive(Serialize, Deserialize, Debug, Eq, Hash, PartialEq, Clone, Copy)]
pub enum Source {
  Annotation,
  CLI,
  Env,
}

impl std::fmt::Display for Source {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    match *self {
      Source::Annotation => write!(f, "Annotation"),
      Source::CLI => write!(f, "CLI"),
      Source::Env => write!(f, "Env"),
    }
  }
}

impl PartialOrd<Self> for Source {
  fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
    Some(self.cmp(other))
  }
}

impl Ord for Source {
  fn cmp(&self, other: &Self) -> Ordering {
    match self {
      Source::Annotation => {
        if other == &Source::Annotation {
          Ordering::Equal
        } else {
          Ordering::Greater
        }
      }
      Source::CLI => match *other {
        Source::Annotation => Ordering::Less,
        Source::CLI => Ordering::Equal,
        _ => Ordering::Greater,
      },
      Source::Env => match *other {
        Source::Env => Ordering::Equal,
        _ => Ordering::Less,
      },
    }
  }
}

/// Assemble ordinary configuration and retain each startup declaration source.
///
/// CLI values override environment values only when supplied. Provider auth has
/// its own merge rules (for example, CLI tokens override matching environment
/// zones); unsupported providers and invalid source mappings return errors.
/// [`check_config`] checks required tables, the effective RouterOS transport and
/// the provider plain-HTTP permission.
///
/// The returned map contains CLI and environment sources, including empty
/// mappings. An empty current source is authoritative at startup, not a request
/// to resurrect its stored declarations. Annotations belong to the controller's
/// current-run reads and are deliberately absent here.
///
/// Although the signature is async, parsing currently performs no network or
/// storage I/O. Database-option consistency is a later [`parse_db_config`] step;
/// desired-state validation and merging belong to the controller.
pub async fn parse(
  cli: &CLIConfig,
) -> Result<(Config, HashMap<Source, HashMap<Interface, Vec<Subdomain>>>)> {
  parse_with_env(cli, &|key| std::env::var(key))
}

// Both ordinary settings and provider credentials use this lookup. Tests supply
// local values; production reads the process environment without copying it.
fn parse_with_env(
  cli: &CLIConfig,
  env: &impl Fn(&str) -> std::result::Result<String, std::env::VarError>,
) -> Result<(Config, SourceMappings)> {
  let (env_config, env_mapping) = from_env_with(env)?;
  let (cli_config, cli_mapping) = from_cli(cli)?;
  // Ordinary configuration is resolved environment first, then explicit CLI values.
  // Declarations stay separate: the runtime resolves their fields, not whole rows.
  let config = defaults()
    .set_default("loop", !matches!(cli.command, Some(cli::Cmd::Preview)))?
    .add_source(env_config)
    .add_source(cli_config)
    .build()?;
  let auth_data = match config.get_string("dns.provider")?.as_str() {
    "cloudflare" => crate::dns::providers::cloudflare::CloudflareProvider::<NoZones>::parse_config(
      Some(cli),
      &HashMap::new(),
      env,
    )
    .map_err(|error| ConfigError::Message(error.to_string()))?,
    provider => {
      return Err(ConfigError::Message(format!(
        "Unsupported provider: {provider}"
      )));
    }
  };
  let config = Config::builder()
    .add_source(config)
    .set_override("dns.auth", auth_data)?
    .build()?;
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
    .set_override("routeros_authentication", IndexMap::from(&cli.ros_config))?
    .set_override_option("routeros_transport.allow_http", cli.ros_config.allow_ros_http)?
    .set_override_option("routeros_transport.skip_tls_verify", cli.ros_config.skip_ros_tls_verify)?
    .set_override_option("routeros_transport.ca_cert", cli.ros_config.ros_ca_cert.clone())?
    .set_override_option("dns.provider", cli.provider.clone())?
    .set_override_option("dns.endpoint", cli.dns_endpoint.clone())?
    .set_override_option("provider_transport.allow_http", cli.allow_provider_http)?
    .set_override_option(
      "annotations_support",
      cli.ros_config.ignore_annotations.map(|v| !v),
    )?
    .set_override_option("loop", cli.r#loop)?
    .set_override_option("strict", cli.strict)?
    .set_override_option("priority_fallback", cli.priority_fallback)?
    .set_override_option("log_level", cli.log_level.map(|level| level.as_str()))?
    .set_override_option(
      "database.type",
      cli.db_config.db_type.as_ref().map(ToString::to_string),
    )?
    .set_override_option("database.user", cli.db_config.db_user.clone())?
    .set_override_option("database.endpoint", cli.db_config.db_endpoint.clone())?
    .set_override_option("database.password", cli.db_config.db_password.clone())?
    .set_override_option("database.namespace", cli.db_config.db_namespace.clone())?
    .set_override_option("database.name", cli.db_config.database.clone())?
    .set_override_option("database.auth_type", cli.db_config.db_auth_type.clone())?;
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
  let mapping = match env("INTERFACE_MAPPING") {
    Ok(mapping) => parse_interface_mapping(&[mapping], Source::Env).map_err(|error| {
      ConfigError::Message(format!("Unable to parse INTERFACE_MAPPING: {error}"))
    })?,
    Err(std::env::VarError::NotPresent) => HashMap::new(),
    Err(_) => {
      return Err(ConfigError::Message(
        "INTERFACE_MAPPING is not valid Unicode".into(),
      ));
    }
  };
  let config = Config::builder()
    .set_override_option("dns.provider", env("DNS_PROVIDER").ok())?
    .set_override_option("dns.endpoint", env("DNS_ENDPOINT").ok())?
    .set_override_option(
      "provider_transport.allow_http",
      parse_boolean_env("ALLOW_PROVIDER_HTTP", env)?,
    )?
    .set_override_option("log_level", env("LOG_LEVEL").ok())?
    .set_override_option(
      "routeros_authentication.routeros_endpoint",
      env("ROUTEROS_ENDPOINT").ok(),
    )?
    .set_override_option(
      "routeros_authentication.routeros_user",
      env("ROUTEROS_USER").ok(),
    )?
    .set_override_option(
      "routeros_authentication.routeros_password",
      env("ROUTEROS_PASSWORD").ok(),
    )?
    .set_override_option(
      "routeros_transport.allow_http",
      parse_boolean_env("ROUTEROS_ALLOW_HTTP", env)?,
    )?
    .set_override_option(
      "routeros_transport.skip_tls_verify",
      parse_boolean_env("ROUTEROS_SKIP_TLS_VERIFY", env)?,
    )?
    .set_override_option(
      "routeros_transport.ca_cert",
      match env("ROUTEROS_CA_CERT") {
        Ok(path) if path.trim().is_empty() => {
          return Err(ConfigError::Message(
            "--ros-ca-cert / ROUTEROS_CA_CERT must not be empty".into(),
          ));
        }
        Ok(path) => Some(path),
        Err(std::env::VarError::NotPresent) => None,
        Err(_) => return Err(ConfigError::Message("ROUTEROS_CA_CERT is not valid Unicode".into())),
      },
    )?
    .set_override_option(
      "annotations_support",
      parse_boolean_env("IGNORE_ANNOTATIONS", env)?.map(|v| !v),
    )?
    .set_override_option("loop", parse_boolean_env("LOOP", env)?)?
    .set_override_option("strict", parse_boolean_env("STRICT", env)?)?
    .set_override_option("priority_fallback", parse_boolean_env("PRIORITY_FALLBACK", env)?)?
    .set_override_option("database.type", env("DATABASE_TYPE").ok())?
    .set_override_option("database.user", env("DATABASE_USER").ok())?
    .set_override_option("database.endpoint", env("DATABASE_ENDPOINT").ok())?
    .set_override_option("database.password", env("DATABASE_PASSWORD").ok())?
    .set_override_option(
      "database.namespace",
      env("DATABASE_NAMESPACE").ok(),
    )?
    .set_override_option("database.name", env("DATABASE_NAME").ok())?
    .set_override_option(
      "database.auth_type",
      env("DATABASE_AUTH_TYPE").ok(),
    )?;
  Ok((config.build()?, mapping))
}

/// Select storage mode and validate the requested SurrealDB login scope.
///
/// Input is the already merged `database` table, with string keys `type`,
/// `endpoint`, `user`, `password`, `namespace`, `name`, and `auth_type`.
/// The returned copy preserves supplied values and replaces `type` and, for
/// external storage, `auth_type` with the selected choices. No connection,
/// sign-in, schema inspection or default namespace/database creation occurs.
///
/// # Storage selection
///
/// `internal-default` means memory was implicit. Presence of **any** endpoint,
/// user, password, namespace, database name or authentication scope changes that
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
/// [`crate::db::from_config`] requires an endpoint for external storage, signs
/// in using the selected scope, and then selects the data location. It defaults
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
/// Unknown mode/scope values, explicit-internal conflicts, absent external
/// credentials and insufficient names return [`ConfigError`]. The merged
/// input must contain `type`, as installed by [`defaults`]; violating that
/// caller precondition panics. Endpoint validity and server failures are the
/// connection layer's responsibility.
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
      "Bad value `{db_type}` for the --db-type option or the DATABASE_TYPE environment variable, the only supported values are: [ internal, external ]"
    )));
  }
  // We need to clone because I wouldn't be able to use db_config as mutable otherwise
  let db_endpoint = config.get("endpoint");
  let db_user = config.get("user");
  let db_password = config.get("password");
  let db_name = config.get("name");
  let db_namespace = config.get("namespace");

  // If any of this is true the user should be requesting an external DB config
  let auth_type_external_based_on_data = db_endpoint.is_some()
    || db_user.is_some()
    || db_password.is_some()
    || db_name.is_some()
    || db_namespace.is_some()
    || config.contains_key("auth_type");

  if auth_type_external_based_on_data {
    match db_type.as_str() {
      "internal-default" => {
        /* The user set options for external authentication without specifying database type to be external. Ok. */
        db_type = "external".to_string();
      }
      "internal" => return Err(ConfigError::Message("Database type was EXPLICITLY set to internal (embedded) but parameters for external database authentication were passed in. This is not allowed.".to_string())),
      "external" => { /* Consistent, ok */ }
      _ => unreachable!("There's a check at the beginning of this function!")
    }
  } else if !["internal", "internal-default"].contains(&db_type.as_str()) {
    return Err(ConfigError::Message(
      "External database type is set to `external` but no auth data was provided.".to_string(),
    ));
  }

  // No benefits from having a third option from now on
  if db_type == "internal-default" {
    // auth_type_external_based_on_data  is false
    db_type = "internal".to_string();
  }

  // Update db type
  // Must clone because the original has immutable reference (.get()) pending that cannot be dropped
  let mut db_config_cloned = config.clone();
  db_config_cloned.insert("type".to_string(), db_type);

  // db_auth_type
  let db_auth_type: Option<String> = if db_config_cloned.get("type").unwrap().eq("external") {
    let requested = db_config_cloned.get("auth_type");
    let computed = DBAuthType::from_raw(&db_name, &db_namespace, &db_user, &db_password)?;
    if let Some(r) = requested {
      if !["root", "database", "namespace"].contains(&r.as_str()) {
        return Err(ConfigError::Message(format!(
          "Wrong value for database authentication type, found `{r}`, expected one of [ root, namespace, database ]"
        )));
      }

      // If equivalent proceed with the user request else ...
      if !(computed.to_string().eq(r)) {
        let fake_as_requested = DBAuthType::fake_from_str(r.as_str())
          .expect("Failed to return a valid auth type while generating a fake one. This is a bug!");
        // If there's not enough data to use the requested method return an error
        if fake_as_requested.cmp(&computed).is_lt() {
          return Err(ConfigError::Message(format!(
            "Provided DB authentication data is not enough to perform requested \"{r}\" authentication type. It only allows for {}",
            computed.as_str()
          )));
        } else {
          // more info than required so ok
          Some(r.to_string())
        }
      } else {
        Some(r.to_string())
      }
    } else {
      Some(computed.to_string())
    }
  } else {
    None // Only if db_type is internal (internal-default was converted to internal)
  };

  if let Some(db_auth_type) = db_auth_type {
    db_config_cloned.insert("auth_type".to_string(), db_auth_type);
  }
  Ok(db_config_cloned)
}

/// Require authentication tables and validate the effective RouterOS transport
/// and the provider plain-HTTP permission.
///
/// Transport errors are fatal regardless of strict mode. This does not load CA
/// files, call [`parse_db_config`], check credentials remotely, or prove a
/// reconciliation cycle can run.
pub fn check_config(config: &Config) -> Result<()> {
  if config.get_table("routeros_authentication").is_err() {
    log::error!("Unable to get table for routeros_authentication");
    return Err(ConfigError::NotFound("routeros_authentication".to_string()));
  }

  if config.get_table("dns.auth").is_err() {
    log::error!("Unable to get table for dns.auth");
    return Err(ConfigError::NotFound("dns.auth".to_string()));
  }

  crate::routeros::ROSTransport::from_config(config)?;
  crate::dns::provider_plain_http(config)?;

  Ok(())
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
