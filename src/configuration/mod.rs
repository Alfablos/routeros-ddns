use crate::configuration::cli::CLIConfig;
use crate::db::{DBAuthType, DBLocation};
use crate::ddns::{Interface, Subdomain};
use crate::dns::providers::{ConfigBuilder, Provider, Providers};
use crate::routeros::{ROSAuth, ROSClient};
use crate::{configuration, db, validators};
use config::builder::DefaultState;
use config::{Config, ConfigBuilder as Cbuilder, ConfigError, Value};
use config::{File, FileFormat, Map};
use indexmap::IndexMap;
use serde::{Deserialize, Deserializer, Serialize};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet, hash_map::Entry};
use std::fmt::{Display, Formatter};
use surrealdb::Surreal;
use surrealdb::opt::auth::{Database, Namespace, Root};
use crate::dns::providers::cloudflare::auth::NoZones;

pub mod cli;
use crate::parser::parse_interface_mapping;

pub type Result<T> = core::result::Result<T, ConfigError>;

/// Annotation > CLI > File > Env
#[derive(Serialize, Deserialize, Debug, Eq, Hash, PartialEq, Clone, Copy)]
pub enum Source {
  Annotation,
  CLI,
  // File,
  Env,
}

impl std::fmt::Display for Source {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    match *self {
      Source::Annotation => write!(f, "Annotation"),
      Source::CLI => write!(f, "CLI"),
      // Source::File => write!(f, "File"),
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
      Source::CLI => match other {
        &Source::Annotation => Ordering::Less,
        &Source::CLI => Ordering::Equal,
        _ => Ordering::Greater,
      },
      // Source::File => match other {
      //   &Source::Annotation | &Source::CLI => Ordering::Less,
      //   &Source::File => Ordering::Equal,
      //   &Source::Env => Ordering::Greater,
      // },
      Source::Env => match other {
        &Source::Env => Ordering::Equal,
        _ => Ordering::Less,
      },
    }
  }
}

pub async fn parse(
  cli: &CLIConfig,
) -> Result<(Config, HashMap<Source, HashMap<Interface, Vec<Subdomain>>>)> {
  let (env_config, env_mapping) = configuration::from_env()?;

  let mut subdomains: Vec<&str> = env_mapping.values().flatten().map(|s| s.name()).collect();

  let (cli_config, cli_mapping) = configuration::from_cli(&cli)?;

  subdomains.extend(cli_mapping.values().flatten().map(|s| s.name()));

  // Build a partial configuration to be able to use the RouterOS client and
  // fetch annotations if necessary.
  // Needed to merge RouterOS authentication settings before crating the client.
  // Expensive but only done once at startup.
  let mut partial_config = defaults();
  partial_config = partial_config.add_source(cli_config.clone());
  partial_config = partial_config.add_source(env_config.clone());
  let tmp_config = partial_config.build_cloned()?;

  let with_annotations = tmp_config
    .get_bool("annotations_support")
    .expect("`annotations_support` should have a default value in the configuration!");

  let mut source_mapping: HashMap<Source, HashMap<Interface, Vec<Subdomain>>> =
    HashMap::from([(Source::CLI, cli_mapping), (Source::Env, env_mapping)]);

  if with_annotations {
    let ros_auth = ROSAuth::try_from(&tmp_config)?;
    let ros_client = ROSClient::new(ros_auth).map_err(|e| {
      ConfigError::Message(format!(
        "Error while creating RouterOS client to fetch annotations: {}",
        e
      ))
    })?;
    let router_mapping = ros_client.get_annotated_interface_mapping().await.unwrap();
    let _ = source_mapping.insert(Source::Annotation, router_mapping);
  }

  // Check if different providers are specified via env and cli
  let Ok(dns_provider) = &tmp_config.get_string("dns.provider") else {
    return Err(ConfigError::NotFound("dns.provider".to_string()));
  };

  let auth_data = match dns_provider.as_str() {
    "cloudflare" => crate::dns::providers::cloudflare::CloudflareProvider::<NoZones>::parse_config(
      Some(cli),
      &source_mapping
        .values()
        .fold(HashMap::new(), |mut acc, map| {
          acc.extend(map.clone());
          acc
        }),
    ).map_err(|e| ConfigError::Message(e.to_string()))?,
    provider => {
      return Err(ConfigError::NotFound(format!(
        "Unsupported provider: {provider}"
      )));
    }
  };

  let mut config = configuration::defaults();
  config = config.set_override("dns.auth", auth_data)?;
  config = config.add_source(env_config);
  config = config.add_source(cli_config);
  let config = config.build()?;

  configuration::check_config(&config)?;

  Ok((config, source_mapping))
}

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
}

/// Parses configuration and mappings from CLI
pub fn from_cli(cli: &cli::CLIConfig) -> Result<(Config, HashMap<Interface, Vec<Subdomain>>)> {
  // let mapping = parse_interface_mapping(&cli.interface_mapping, Source::CLI)?;
  let split_mapping: Vec<String> = cli
    .interface_mapping
    .iter()
    .map(|s| s.to_string())
    .map(|s| s.split(',').map(String::from).collect::<Vec<String>>())
    .flatten()
    .collect();
  let mapping = parse_interface_mapping(&split_mapping, Source::CLI).map_err(|e| {
    ConfigError::Message(format!(
      "Unable to parse mappings from CLI with content '{split_mapping:?}': {e}",
    ))
  })?;

  // let cloudflare_auth = if let Some(cf_auth) = cli.provider_auth.clone() {
  //   Some(IndexMap::try_from(cf_auth)?)
  // } else {
  //   None
  // };
  //

  let routeros_auth = IndexMap::from(&cli.ros_config);

  let db_type = cli.db_config.db_type.clone();
  let db_endpoint = cli.db_config.db_endpoint.clone();
  let db_user = cli.db_config.db_user.clone();
  let db_password = cli.db_config.db_password.clone();
  let db_namespace = cli.db_config.db_namespace.clone();
  let db_name = cli.db_config.database.clone();
  let db_auth_type = cli.db_config.db_auth_type.clone();

  let mut config = config::Config::builder()
    // No set_override_option here because the From<ROSCLIConfig> for IndexMap<String,String> trait is
    // implemented in such a way that None values are never written (no empty string of course)
    .set_override("routeros_authentication", routeros_auth)?
    .set_override_option("dns.provider", cli.provider.clone())?; // Will change on adding more!;

  // cli.provider_auth.as_ref().and_then(|auth| {
  //   if auth.api_token_credentials.len() > 0 {
  //     config = config.set_override("dns.auth.type", "api_token").unwrap()
  //       .set_override("zones", Provider::parse_auth(&auth.api_token_credentials).into()).unwrap();
  //   } else {
  //     auth.global_api_key_credentials.and_then(|key_credentials| {
  //       let (email, key) = Provider::parse_auth(&[key_credentials]).;
  //       config = config.set_override("dns.auth.type", "global_api_key").unwrap()
  //         .set_override("email", .into()).unwrap();
  //       Some(providers::AuthType::GlobalApiKey(Provider::parse_auth(&[auth.global_api_key_credentials.unwrap()])))
  //     })
  //   }
  // });

  config = config
    // .set_override_option("dns.auth", cloudflare_auth)?
    .set_override_option(
      "annotations_support",
      cli.ros_config.ignore_annotations.and_then(|b| Some(!b)),
    )?
    .set_override_option("loop", cli.r#loop)?
    // .set_override_option("config_file", cli.config_file.clone())?
    .set_override_option("log_level", cli.log_level.and_then(|l| Some(l.as_str())))?
    .set_override_option("database.type", db_type.and_then(|l| Some(l.to_string())))?
    .set_override_option("database.user", db_user)?
    .set_override_option("database.endpoint", db_endpoint)?
    .set_override_option("database.password", db_password)?
    .set_override_option("database.namespace", db_namespace)?
    .set_override_option("database.name", db_name)?
    .set_override_option("database.auth_type", db_auth_type)?;

  Ok((config.build()?, mapping))
}

pub fn from_env() -> Result<(Config, HashMap<Interface, Vec<Subdomain>>)> {
  let all_vars = std::env::vars();
  let sensitive_vars = [
    "DNS_PROVIDER_GLOBAL_API_KEY_MAPPING",
    "DNS_PROVIDER_API_TOKEN_MAPPING",
    "ROUTEROS_PASSWORD",
    "DATABASE_PASSWORD",
  ];
  let config_vars: [&str; 16] = [
    "DNS_PROVIDER_GLOBAL_API_KEY_MAPPING",
    "DNS_PROVIDER_API_TOKEN_MAPPING",
    "ROUTEROS_ENDPOINT",
    "ROUTEROS_USER",
    "ROUTEROS_PASSWORD",
    "DATABASE_ENDPOINT",
    "DATABASE_USER",
    "DATABASE_PASSWORD",
    "DATABASE_NAMESPACE",
    "DATABASE_NAME",
    "DATABASE_AUTH_TYPE",
    "DATABASE_TYPE",
    "IGNORE_ANNOTATIONS",
    "LOG_LEVEL",
    "CONFIG_FILE",
    "INTERFACE_MAPPING",
  ];
  println!(
    "Found environment variables {:#?}",
    all_vars
      .into_iter()
      .filter(|(k, _)| config_vars.contains(&k.as_str()))
      // .map(|(k, _)| format!("Found {k} environment variable."))
      .map(|(k, v)| {
        if sensitive_vars.contains(&k.as_str()) {
          format!("{k}: ****")
        } else {
          format!("{k}: {v}")
        }
      })
      .collect::<Vec<String>>()
      .join(", ")
  );

  // // CLOUDFLARE_GLOBAL_API_KEY_MAPPING: email:key
  // // CLOUDFLARE_API_TOKEN_MAPPING: zone1:token1,zone2:token2,zone3:token3
  // let cloudflare_global_api_key_mapping = std::env::var("CLOUDFLARE_GLOBAL_API_KEY_MAPPING");
  // let cloudflare_global_api_key_mapping = if let Ok(cloudflare_global_api_key_mapping) = cloudflare_global_api_key_mapping {
  //   // let mut auth_map: IndexMap<String, Value> = Map::new();
  //   // auth_map.insert("type".into(), "global_api_key".into());
  //   let mut map = CloudflareCliCconfig::global_from_str(&cloudflare_global_api_key_mapping).map_err(|_| {
  //     ConfigError::Message("No Cloudflare Global API Key authentication provided. May be ok".into())
  //   })?;
  //   Ok(map)
  // } else {
  //   Err(ConfigError::Message(
  //     "No Cloudflare Global API Key authentication provided. May be ok".into(),
  //   ))
  // };
  //
  // let cloudflare_api_token_mapping = std::env::var("CLOUDFLARE_API_TOKEN_MAPPING");
  // let cloudflare_api_token_mapping = if cloudflare_api_token_mapping.is_ok() {
  //   let list = cloudflare_api_token_mapping
  //     .unwrap()
  //     .split(',')
  //     .map(String::from)
  //     .collect::<Vec<_>>();
  //   let mut map = CloudflareCliCconfig::api_token_auth_from_list(&list)?;
  //   let _ = map.insert("type".into(), "api_token".into());
  //   Ok(map)
  // } else {
  //   Err(ConfigError::Message("Ok.".into()))
  // };
  //
  // // API Token authentication will be preferred
  // let whatever_cloudflare_auth_config =
  //   cloudflare_api_token_mapping.or(cloudflare_global_api_key_mapping);

  let env_domain_mappings = std::env::var("INTERFACE_MAPPING").ok();
  let mapping = if let Some(env_domain_mappings) = env_domain_mappings {
    let env_domain_mappings = env_domain_mappings;
    let split: Vec<String> = env_domain_mappings.split(',').map(String::from).collect();
    parse_interface_mapping(&split, Source::Env)
            .map_err(|e| ConfigError::Message(format!("Unable to parse mappings from INTERFACE_MAPPINGS environment variable with content '{env_domain_mappings}': {e}", )))?
  } else {
    HashMap::new()
  };

  let database_endpoint = std::env::var("DATABASE_ENDPOINT").ok();
  let database_user = std::env::var("DATABASE_USER").ok();
  let database_password = std::env::var("DATABASE_PASSWORD").ok();
  let database_namespace = std::env::var("DATABASE_NAMESPACE").ok();
  let database_name = std::env::var("DATABASE_NAME").ok();
  let database_auth_type = std::env::var("DATABASE_AUTH_TYPE").ok();
  let database_type = std::env::var("DATABASE_TYPE").ok();

  let annotations_support = parse_boolean_env("IGNORE_ANNOTATIONS")?.and_then(|v| Some(!v)); // Negate for adding support
  let r#loop = parse_boolean_env("LOOP")?;

  let config = Config::builder()
    .set_override_option("log_level", std::env::var("LOG_LEVEL").ok())?
    .set_override_option(
      "routeros_authentication.routeros_endpoint",
      std::env::var("ROUTEROS_ENDPOINT").ok(),
    )?
    .set_override_option(
      "routeros_authentication.routeros_user",
      std::env::var("ROUTEROS_USER").ok(),
    )?
    .set_override_option(
      "routeros_authentication.routeros_password",
      std::env::var("ROUTEROS_PASSWORD").ok(),
    )?
    // .set_override_option(
    //   "dns.provider",
    //   whatever_cloudflare_auth_config
    //     .as_ref()
    //     .and_then(|_| Ok(Some("Cloudflare")))
    //     .ok(),
    // )? // Will change on adding more!
    // .set_override_option(
    //   "dns.auth",
    //   whatever_cloudflare_auth_config.ok(),
    // )?
    .set_override_option("annotations_support", annotations_support)?
    .set_override_option("loop", r#loop)?
    .set_override_option("database.type", database_type)?
    .set_override_option("database.user", database_user)?
    .set_override_option("database.endpoint", database_endpoint)?
    .set_override_option("database.password", database_password)?
    .set_override_option("database.namespace", database_namespace)?
    .set_override_option("database.name", database_name)?
    .set_override_option("database.auth_type", database_auth_type)?;
  //.set_override_option("config_file", std::env::var("CONFIG_FILE").ok())?;

  Ok((config.build()?, mapping))
}
/// Parses the database configuration in input and ouptuts the computed on after applying some logics
/// 1. The user can only input "internal" or "external" as database_type (internal-default is allowed as default value)
/// 2. Checks if the input database_type is consistent with the provided data (data has precedence over database_type: if the user didn't set database_type but provided external auth data database_type becomes "external"
/// 3. Makes sure that if the user explicitly set database_type to internal, then no auth data is provided
/// 4. If the user provided a database_auth_type, it tries to build a DBAuthType independently. If the constructed one is < than the one the user requested, it fails because there's not enough information to perform it
/// 5. If the user didn't provide any hint about the authentication type, the computed one will be used
/// It is possible for the user to specify more data than requested by the auth method, additional data will be used as configuration:
/// If the user specifies `root` as an auth type (which only needs user and password), but also provides a database, then a namespace with a default name will be created and, inside it, a database with the name provided by the user.
pub fn parse_db_config(mut db_config: HashMap<String, String>) -> Result<HashMap<String, String>> {
  let mut db_type = db_config
    .get("type")
    .as_ref()
    .expect("`database.type` should have a default value in the configuration!")
    .to_string(); // Clap defaults to "internal-default"
  if !["internal", "internal-default", "external"].contains(&db_type.as_str()) {
    return Err(ConfigError::Message(format!(
      "Bad value `{db_type}` for the --db-type option or the DATABASE_TYPE environment variable, the only supported values are: [ internal, external ]"
    )));
  }
  // We need to clone because I wouldn't be able to use db_config as mutable otherwise
  let db_endpoint = db_config.get("endpoint");
  let db_user = db_config.get("user");
  let db_password = db_config.get("password");
  let db_name = db_config.get("name");
  let db_namespace = db_config.get("namespace");
  let db_auth_type = db_config.get("auth_type");

  // If any of this is true the user should be requesting an external DB config
  let auth_type_external_based_on_data = db_endpoint.is_some()
    || db_user.is_some()
    || db_password.is_some()
    || db_name.is_some()
    || db_namespace.is_some();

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
  } else {
    if !["internal", "internal-default"].contains(&db_type.as_str()) {
      return Err(ConfigError::Message(
        "External database type is set to `external` but no auth data was provided.".to_string(),
      ));
    }
  }

  // No benefits from having a third option from now on
  if db_type == "internal-default" {
    // auth_type_external_based_on_data  is false
    db_type = "internal".to_string();
  }

  // Update db type
  // Must clone because the original has immutable reference (.get()) pending that cannot be dropped
  let mut db_config_cloned = db_config.clone();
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

pub fn check_config(config: &Config) -> Result<()> {
  if config.get_table("routeros_authentication").is_err() {
    log::error!("Unable to get table for routeros_authentication");
    return Err(ConfigError::NotFound("routeros_authentication".to_string()));
  }

  /*
    THIS will change if new DNS servers are added!
  */
  if config.get_table("dns.auth").is_err() {
    log::error!("Unable to get table for dns.auth");
    return Err(ConfigError::NotFound("dns.auth".to_string()));
  }

  Ok(())
}

fn parse_boolean_env(key: &str) -> core::result::Result<Option<bool>, crate::validators::ValidationError> {
  if let Some(val) = std::env::var(key).ok() {
    let parsed = val.parse::<bool>().map_err(|_| {
      validators::ValidationError::InvalidString(format!(
        "Cannot parse {val} as bool for environment variable {key}"
      ))
    })?;
    // Negating!!
    Ok(Some(parsed))
  } else {
    Ok(None)
  }
}

#[derive(Debug)]
pub enum Error {
  InvalidCloudflareGlobalApiKeyError,
  InvalidCloudflareApiTokenError,
  InvalidEmailError,
  InvalidCloudflareZoneIdError,
}

impl Display for Error {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Error::InvalidCloudflareGlobalApiKeyError => write!(f, "Invalid Cloudflare API key"),
      Error::InvalidCloudflareApiTokenError => write!(f, "Invalid Cloudflare API token"),
      Error::InvalidEmailError => write!(f, "Invalid email"),
      Error::InvalidCloudflareZoneIdError => write!(f, "Invalid zone ID"),
    }
  }
}

impl std::error::Error for Error {}
