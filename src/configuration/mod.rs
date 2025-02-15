use clap::Parser;
use config::{Config, ConfigError, Value};
use config::{File, FileFormat, Map};
use indexmap::map::Entry;
use std::collections::{HashMap, HashSet};
use std::env::VarError;
use std::fmt::Display;
use indexmap::IndexMap;
use serde::de::IntoDeserializer;
use crate::cloudflare::{CloudflareCliCconfig, auth::NoZones};
use crate::cloudflare::auth::{CloudflareAuth, CloudflareAuthType};
use crate::routeros::{ROSAuth, ROSClient};
use crate::validators;
use crate::{CLOUDFLARE_AUTH_API_TOKEN, CLOUDFLARE_AUTH_GLOBAL_API_KEY};
use crate::configuration::cli::CLIConfig;

pub mod cli;

/// Parses configuration from CLI
fn from_cli(cli: &cli::CLIConfig) -> Result<Config, ConfigError> {
    let mappings = parse_interface_mapping(&cli.interface_mapping)?;
    
  
    let cloudflare_auth = if let Some(cf_auth) = cli.cloudflare_auth.clone() {
        Some(IndexMap::try_from(cf_auth)?)
    } else { None };

    let routeros_auth = IndexMap::from(&cli.ros_config);
    
    let config = config::Config::builder()
        .set_override_option("routeros_authentication", Some(routeros_auth))?
        .set_override_option("cloudflare_authentication", cloudflare_auth)?
        .set_override(
            "ignore_annotations",
            cli.ros_config.ignore_annotations,
        )?
        .set_override_option("config_file", cli.config_file.clone())?
        .set_override("log_level", cli.log_level.as_str())?
        .set_override("interface_mapping", mappings)?;

    config.build()
}

fn from_env() -> Result<Config, ConfigError> {
    // CLOUDFLARE_GLOBAL_API_KEY_MAPPING: email:key
    // CLOUDFLARE_API_TOKEN_MAPPING: zone1:token1,zone2:token2,zone3:token3
    let cloudflare_global_api_key_mapping=
        std::env::var("CLOUDFLARE_GLOBAL_API_KEY_MAPPING");
    let cloudflare_global_api_key_mapping = if cloudflare_global_api_key_mapping.is_ok() {
        let mapping = cloudflare_global_api_key_mapping.unwrap();
        let mut map  = CloudflareCliCconfig::global_from_str(&mapping)
            .map_err(|e| ConfigError::Message("No Cloudflare Global API Key authentication provided. May be ok".into()))?;
        map.insert("type".into(), "global_api_key".into());
        Ok(map)
    } else { Err(ConfigError::Message("No Cloudflare Global API Key authentication provided. May be ok".into())) };
    
    let cloudflare_api_token_mapping=
        std::env::var("CLOUDFLARE_API_TOKEN_MAPPING");
    let cloudflare_api_token_mapping = if cloudflare_api_token_mapping.is_ok() {
        let list = cloudflare_api_token_mapping.unwrap().split(',').map(String::from).collect::<Vec<_>>();
        let mut map = CloudflareCliCconfig::api_token_from_list(&list)?;
        let _ = map.insert("type".into(), "api_token".into());
        Ok(map)
    } else { Err(ConfigError::Message("Ok.".into())) };

    // API Token authentication will be preferred
    let whatever_auth_config = cloudflare_api_token_mapping.or(cloudflare_global_api_key_mapping);

    let env_domain_mappings = std::env::var("INTERFACE_MAPPING").ok();
    let mapping = if env_domain_mappings.is_some() {
        let env_domain_mappings = env_domain_mappings.unwrap();
        let split: Vec<String> = env_domain_mappings.split(',').map(String::from).collect();
        parse_interface_mapping(&split)
            .map_err(|e| ConfigError::Message(format!("Unable to parse mappings from INTERFACE_MAPPINGS environment value with content '{env_domain_mappings}': {e}", )))
    } else {
        Ok(Map::new())
    };

    let config = Config::builder()
        .set_override_option("log_level", std::env::var("LOG_LEVEL").ok())?
        .set_override_option("routeros_authentication.routeros_endpoint", std::env::var("ROUTEROS_ENDPOINT").ok()).unwrap()
        .set_override_option("routeros_authentication.routeros_username", std::env::var("ROUTEROS_USERNAME").ok()).unwrap()
        .set_override_option("routeros_authentication.routeros_password", std::env::var("ROUTEROS_PASSWORD").ok()).unwrap()
        .set_override_option("cloudflare_authentication", whatever_auth_config.ok())?
        .set_override(
            "ignore_annotations",
            std::env::var("IGNORE_ANNOTATIONS").map_or_else(|_| false, |v| v.parse().unwrap()),
        )?
        .set_override("interface_mapping", mapping?)?
        .set_override_option("config_file", std::env::var("CONFIG_FILE").ok())?;

    config.build()
}

pub async fn build_config(cli: &cli::CLIConfig) -> Result<Config, ConfigError> {
    let cli_config = from_cli(cli)?;
    let env_config = from_env()?;
    let file_path = env_config
        .get_string("config_file")
        .ok()
        .or(cli_config.get_string("config_file").ok());

    let with_annotations = !(cli_config.get_bool("ignore_annotations")?
        || !env_config.get_bool("ignore_annotations")?);
    log::info!("With annotations? {}", with_annotations);

    // TODO: read interfaces annotations before returning the config. When should the RouterOS client be built? How to build it before returning the configuratio??

    let mut config = Config::builder()
        .set_default("routeros_authentication.routeros_username", "admin").unwrap()
        .set_default("routeros_authentication.routeros_password", "").unwrap()
        .add_source(env_config);

    if let Some(path) = file_path {
        config = config.add_source(File::new(path.as_str(), FileFormat::Json).required(true));
    }
    // CLI takes precedence
    config = config.add_source(cli_config);

    let cloned_config = config.build_cloned().unwrap();

    // let ros_auth = ROSAuth::new(
    //     cloned_config.get::<String>("routeros_authentication.routeros_endpoint")?,
    //     cloned_config.get::<String>("routeros_authentication.routeros_username")?,
    //     cloned_config.get::<String>("routeros_authentication.routeros_password")?,
    // );
    let ros_auth = ROSAuth::try_from(&cloned_config).unwrap();
    let ros_client = ROSClient::try_from(ros_auth).unwrap();
        // .map_err(|e| ConfigError::Message(format!("Unable to build a RouterOS client with provided authentication data: {e}")))?;

    let router_annotations_mapping = ros_client.get_interface_mapping()
        .await
        .map_err(|e| ConfigError::Message(format!("{e}"))).unwrap();
    
    config = config.set_override("interface_mapping", router_annotations_mapping).unwrap();
        

    let config = config.build().unwrap();

    check_config(&config).unwrap();

    Ok(config)
}

fn check_config(config: &Config) -> Result<(), ConfigError> {
    if config.get_table("routeros_authentication").is_err() {
        log::error!("Unable to get table for routeros_authentication");
        return Err(ConfigError::NotFound("routeros_authentication".to_string()));
    }
    
    if config.get_table("cloudflare_authentication").is_err() {
        log::error!("Unable to get table for cloudflare_authentication");
        return Err(ConfigError::NotFound("cloudflare_authentication".to_string()));
    }
    

    // Valid domains with domain regex
    Ok(())
}

fn parse_interface_mapping(mappings: &Vec<String>) -> Result<Map<String, Vec<String>>, ConfigError> {
    let mut result: Map<String, Vec<String>> = Map::new();
    let mut result_set: HashSet<String> = HashSet::new();

    for mapping in mappings {
        validators::validate_colon_mapping(&mapping).map_err(|e| ConfigError::Message(e.to_string()))?;

        // Regex already matched
        let (_, [interface, record]) = validators::MAPPING_REGEX
            .captures(&mapping)
            .unwrap()
            .extract();

        log::debug!(
            "Matched {} to {} from mapping \"{}\"",
            interface,
            record,
            mapping
        );

        // Avoiding duplicate records!
        // &str wouldn't live long enough, not as much as result_set
        let is_new = result_set.insert(record.into());
        if !is_new {
            return Err(ConfigError::Message(format!(
                "Duplicate mapping for {record}"
            )));
        }

        match result.entry(interface.into()) {
            Entry::Occupied(records) => {
                if records.get().contains(&record.to_string()) {
                    continue;
                }
                records.into_mut().push(record.into());
            }
            Entry::Vacant(_) => {
                let _ = result.insert(interface.into(), vec![record.into()]);
            }
        }
    }

    Ok(result)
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
