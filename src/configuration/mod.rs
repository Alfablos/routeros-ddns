use crate::cloudflare::auth::{CloudflareAuth, CloudflareAuthType};
use crate::cloudflare::{auth::NoZones, CloudflareCliCconfig};
use crate::configuration::cli::CLIConfig;
use crate::ddns::{Interface, Subdomain};
use crate::routeros::{ROSAuth, ROSClient};
use crate::{db, validators};
use config::{Config, ConfigError, Value};
use config::{File, FileFormat, Map};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{hash_map::Entry, HashMap, HashSet};
use std::fmt::{format, Display, Formatter};
use std::ops::Deref;
use std::sync::Arc;
use surrealdb::{Connection, Surreal};

pub mod cli;
use crate::parser::{parse_interface_mapping, DomainParser};

/// CLI > Annotation > File > Env
#[derive(Serialize, Deserialize, Debug, Eq, Hash, PartialEq, Clone, Copy)]
pub enum Source {
  Annotation,
  CLI,
  File,
  Env,
}

impl std::fmt::Display for Source {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    match *self {
      Source::Annotation => write!(f, "Annontation"),
      Source::CLI => write!(f, "CLI"),
      Source::File => write!(f, "File"),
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
      Source::File => match other {
        &Source::Annotation | &Source::CLI => Ordering::Less,
        &Source::File => Ordering::Equal,
        &Source::Env => Ordering::Greater,
      },
      Source::Env => match other {
        &Source::Env => Ordering::Equal,
        _ => Ordering::Less,
      },
    }
  }
}



/// Parses configuration and mappings from CLI
fn from_cli(
  cli: &cli::CLIConfig,
) -> Result<(Config, HashMap<Interface, Vec<Subdomain>>), ConfigError> {
  let mapping = parse_interface_mapping(&cli.interface_mapping, Source::CLI)?;

  let cloudflare_auth = if let Some(cf_auth) = cli.cloudflare_auth.clone() {
    Some(IndexMap::try_from(cf_auth)?)
  } else {
    None
  };

  let routeros_auth = IndexMap::from(&cli.ros_config);

  let config = config::Config::builder()
    .set_override_option("routeros_authentication", Some(routeros_auth))?
    .set_override_option("cloudflare_authentication", cloudflare_auth)?
    .set_override("ignore_annotations", cli.ros_config.ignore_annotations)?
    .set_override_option("config_file", cli.config_file.clone())?
    .set_override("log_level", cli.log_level.as_str())?;
  // .set_override("interface_mapping", mappings)?;

  Ok((config.build()?, mapping))
}

fn from_env() -> Result<(Config, HashMap<Interface, Vec<Subdomain>>), ConfigError> {
  // CLOUDFLARE_GLOBAL_API_KEY_MAPPING: email:key
  // CLOUDFLARE_API_TOKEN_MAPPING: zone1:token1,zone2:token2,zone3:token3
  let cloudflare_global_api_key_mapping = std::env::var("CLOUDFLARE_GLOBAL_API_KEY_MAPPING");
  let cloudflare_global_api_key_mapping = if cloudflare_global_api_key_mapping.is_ok() {
    let mapping = cloudflare_global_api_key_mapping.unwrap();
    let mut map = CloudflareCliCconfig::global_from_str(&mapping).map_err(|e| {
      ConfigError::Message("No Cloudflare Global API Key authentication provided. May be ok".into())
    })?;
    map.insert("type".into(), "global_api_key".into());
    Ok(map)
  } else {
    Err(ConfigError::Message(
      "No Cloudflare Global API Key authentication provided. May be ok".into(),
    ))
  };

  let cloudflare_api_token_mapping = std::env::var("CLOUDFLARE_API_TOKEN_MAPPING");
  let cloudflare_api_token_mapping = if cloudflare_api_token_mapping.is_ok() {
    let list = cloudflare_api_token_mapping
      .unwrap()
      .split(',')
      .map(String::from)
      .collect::<Vec<_>>();
    let mut map = CloudflareCliCconfig::api_token_from_list(&list)?;
    let _ = map.insert("type".into(), "api_token".into());
    Ok(map)
  } else {
    Err(ConfigError::Message("Ok.".into()))
  };

  // API Token authentication will be preferred
  let whatever_auth_config = cloudflare_api_token_mapping.or(cloudflare_global_api_key_mapping);

  let env_domain_mappings = std::env::var("INTERFACE_MAPPING").ok();
  let mapping = if env_domain_mappings.is_some() {
    let env_domain_mappings = env_domain_mappings.unwrap();
    let split: Vec<String> = env_domain_mappings.split(',').map(String::from).collect();
    parse_interface_mapping(&split, Source::Env)
            .map_err(|e| ConfigError::Message(format!("Unable to parse mappings from INTERFACE_MAPPINGS environment value with content '{env_domain_mappings}': {e}", )))?
  } else {
    HashMap::new()
  };

  let config = Config::builder()
    .set_override_option("log_level", std::env::var("LOG_LEVEL").ok())?
    .set_override_option(
      "routeros_authentication.routeros_endpoint",
      std::env::var("ROUTEROS_ENDPOINT").ok(),
    )
    .unwrap()
    .set_override_option(
      "routeros_authentication.routeros_username",
      std::env::var("ROUTEROS_USERNAME").ok(),
    )
    .unwrap()
    .set_override_option(
      "routeros_authentication.routeros_password",
      std::env::var("ROUTEROS_PASSWORD").ok(),
    )
    .unwrap()
    .set_override_option("cloudflare_authentication", whatever_auth_config.ok())?
    .set_override(
      "ignore_annotations",
      std::env::var("IGNORE_ANNOTATIONS").map_or_else(|_| false, |v| v.parse().unwrap()),
    )?
    // .set_override("interface_mapping", mapping?)?
    .set_override_option("config_file", std::env::var("CONFIG_FILE").ok())?;

  Ok((config.build()?, mapping))
}

pub async fn init<C: Connection>(
  cli: &cli::CLIConfig,
  db: Arc<Surreal<C>>,
) -> Result<Config, ConfigError> {
  let (cli_config, cli_mapping) = from_cli(cli)?;
  let (env_config, env_mapping) = from_env()?;
  let file_path = env_config
    .get_string("config_file")
    .ok()
    .or(cli_config.get_string("config_file").ok());

  let mut interface_mapping: HashMap<Source, HashMap<Interface, Vec<Subdomain>>> = HashMap::new();
  
  let with_annotations = !(cli_config.get_bool("ignore_annotations").unwrap() || env_config.get_bool("ignore_annotations").unwrap_or_default());
  log::info!("With annotations? {}", with_annotations);
  
  interface_mapping.insert(Source::CLI, cli_mapping);
  interface_mapping.insert(Source::Env, env_mapping);
  
  

  let mut config = Config::builder()
    .set_default("routeros_authentication.routeros_username", "admin")
    .unwrap()
    .set_default("routeros_authentication.routeros_password", "")
    .unwrap()
    .add_source(env_config);

  if let Some(path) = file_path {
    config = config.add_source(File::new(path.as_str(), FileFormat::Json).required(true));
  }
  // CLI takes precedence
  config = config.add_source(cli_config);

  let cloned_config = config.build_cloned()?;

  let ros_auth = ROSAuth::try_from(&cloned_config)?;
  let ros_client = ROSClient::new(ros_auth, Arc::clone(&db)).map_err(|e| {
    ConfigError::Message(format!(
      "Unable to build a RouterOS client from provided authentication data: {e}"
    ))
  })?;
  
  if with_annotations {
    let router_annotations_mapping = ros_client.get_annontated_interface_mapping().await.map_err(|e| {
      ConfigError::Message(format!(
        "Unable to collect interface mapping from RouterOS client: {e}"
      ))
    })?;
    interface_mapping.insert(Source::Annotation, router_annotations_mapping);
  }


  
db::sync_db(Arc::clone(&db), &ros_client, interface_mapping).await
    .map_err(|e| ConfigError::Message(format!("Failed to sync db for the first time: {e}")))?;
  
  
  // 
  // 
  // // lowest priority first
  // for (mut interface, mut subdomains) in env_mapping {
  //   if !router_interfaces_str.contains(&interface.name()) {
  //     log::error!("Interface `{interface}` declared in {} is not (yet?) present on the router, not including it. The mapping will not be effective until the interface shows up and acquires an IP address.", interface.source());
  //     interface.disable();
  //     subdomains.iter_mut().for_each(|s| s.disable())
  //   }
  //   db::upsert_handles_mapping(Arc::clone(&db), &interface, &subdomains, Source::Env)
  //     .await
  //     .map_err(|e| ConfigError::Message(format!("Unable to insert mapping from ENV in DB: {e}")))?;
  // }
  // for (mut interface, mut subdomains) in cli_mapping {
  //   if !router_interfaces_str.contains(&interface.name()) {
  //     log::error!("Interface `{interface}` declared in {} is not (yet?) present on the router, not including it. The mapping will not be effective until the interface shows up and acquires an IP address.", interface.source());
  //     interface.disable();
  //     subdomains.iter_mut().for_each(|s| s.disable())
  //   }
  //   db::upsert_handles_mapping(Arc::clone(&db), &interface, &subdomains, Source::CLI)
  //     .await
  //     .map_err(|e| ConfigError::Message(format!("Unable to insert mapping from CLI in DB: {e}")))?;
  // }
  // for (mut interface, mut subdomains) in router_annotations_mapping {
  //   if !router_interfaces_str.contains(&interface.name()) {
  //     log::error!("Interface `{interface}` declared in an {} is not (yet?) present on the router, storing it as disabled. The mapping will not be effective until the interface shows up and acquires an IP address.", interface.source());
  //     interface.disable();
  //     subdomains.iter_mut().for_each(|s| s.disable())
  //   }
  //   db::upsert_handles_mapping(Arc::clone(&db), &interface, &subdomains, Source::Annotation)
  //     .await
  //     .map_err(|e| {
  //       ConfigError::Message(format!(
  //         "Unable to insert mapping from annotations in DB: {e}"
  //       ))
  //     })?;
  // }
  // 
  // ros_client.insert_address_mapping().await.map_err(|e| {
  //   ConfigError::Message(format!(
  //     "Unable to store address mapping in the database: {e}"
  //   ))
  // })?;
  
  

  let config = config.build()?;
  check_config(&config)?;
  Ok(config)
}

fn check_config(config: &Config) -> Result<(), ConfigError> {
  if config.get_table("routeros_authentication").is_err() {
    log::error!("Unable to get table for routeros_authentication");
    return Err(ConfigError::NotFound("routeros_authentication".to_string()));
  }

  if config.get_table("cloudflare_authentication").is_err() {
    log::error!("Unable to get table for cloudflare_authentication");
    return Err(ConfigError::NotFound(
      "cloudflare_authentication".to_string(),
    ));
  }

  Ok(())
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
