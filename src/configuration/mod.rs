use clap::Parser;
use config::{Config, ConfigError};
use config::{File, FileFormat, Map};
use indexmap::map::Entry;
use std::collections::{HashMap, HashSet};
use std::env::VarError;
use std::fmt::Display;
use serde::de::IntoDeserializer;
use crate::cloudflare::{CloudflareCliCconfig, auth::NoZones};
use crate::cloudflare::auth::{CloudflareAuth, CloudflareAuthType};
use crate::routeros::{ROSAuth, ROSClient};
use crate::validators;
use crate::{CLOUDFLARE_AUTH_API_TOKEN, CLOUDFLARE_AUTH_GLOBAL_API_KEY};
use crate::configuration::cli::CLIConfig;

pub mod cli;

/// Parses configuration from CLI
fn from_cli() -> Result<Config, ConfigError> {
    let cli = CLIConfig::parse();
    let mappings = parse_interface_mapping(&cli.interface_mapping)?;

    let cloudflare_auth: Option<Map<String, config::Value>> =
        if let Some(auth) = cli.cloudflare_auth.clone() {
            let auth: CloudflareAuth<NoZones> = auth.auth::<NoZones>()?;
            Some(Map::from(auth))
        } else {
            None
        };

    let routeros_auth = cli.ros_config.auth();
    
    let config = config::Config::builder()
        .set_override_option("routeros_authentication.routeros_endpoint", routeros_auth.get("routeros_endpoint").unwrap().to_owned())?
        .set_override_option("routeros_authentication.routeros_username", routeros_auth.get("routeros_username").unwrap().to_owned())?
        .set_override_option("routeros_authentication.routeros_password", routeros_auth.get("routeros_password").unwrap().to_owned())?
        .set_override_option("cloudflare_authentication", cloudflare_auth)?
        .set_override(
            "ignore_annotations",
            cli.ros_config.ignore_annotations,
        )?
        .set_override_option("config_file", cli.config_file)?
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
        CloudflareCliCconfig::global_from_str(&mapping)
            .map_err(|e| ConfigError::Message("No Cloudflare Global API Key authentication provided. May be ok".into()))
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
        .set_override_option("routeros_authentication.routeros_endpoint", std::env::var("ROUTEROS_ENDPOINT").ok())?
        .set_override_option("routeros_authentication.routeros_username", std::env::var("ROUTEROS_USERNAME").ok())?
        .set_override_option("routeros_authentication.routeros_password", std::env::var("ROUTEROS_PASSWORD").ok())?
        .set_override_option("cloudflare_authentication", whatever_auth_config.ok())?
        .set_override(
            "ignore_annotations",
            std::env::var("IGNORE_ANNOTATIONS").map_or_else(|_| false, |v| v.parse().unwrap()),
        )?
        .set_override("interface_mapping", mapping?)?
        .set_override_option("config_file", std::env::var("CONFIG_FILE").ok())?;

    config.build()
}

pub async fn build_config() -> Result<Config, ConfigError> {
    let cli_config = from_cli()?;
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
        .set_default("routeros_authentication.routeros_username", "admin")?
        .set_default("routeros_authentication.routeros_password", "")?
        .add_source(env_config)
        .add_source(cli_config);

    if let Some(path) = file_path {
        config = config.add_source(File::new(path.as_str(), FileFormat::Json).required(true));
    }

    let cloned_config = config.build_cloned()?;
    println!("{cloned_config:#?}");
    let ros_auth = ROSAuth::new(
        cloned_config.get_string("routeros_authentication.routeros_endpoint")?,
        cloned_config.get_string("routeros_authentication.routeros_username")?,
        cloned_config.get_string("routeros_authentication.routeros_password")?,
    );
    let ros_client = ROSClient::try_from(ros_auth)
        .map_err(|e| ConfigError::Message(format!("Unable to build a RouterOS client with provided authentication data: {e}")))?;

    let router_annotations_mapping = ros_client.get_interface_mapping()
        .await
        .map_err(|e| ConfigError::Message(format!("{e}")))?;
    
    config = config.set_override("interface_mapping", router_annotations_mapping)?;
        

    let config = config.build()?;

    check_config(&config)?;

    Ok(config)
}

fn check_config(config: &Config) -> Result<(), ConfigError> {
    if config.get_string("routeros_authentication.routeros_endpoint").is_err() {
        println!(
            "{:#?}",
            config
                .clone()
                .try_deserialize::<HashMap<String, String>>()?
        );
        return Err(ConfigError::NotFound("routeros_endpoint".to_string()));
    }
    
    if config.get_string("cloudflare_authentication.type").is_err() {
        println!(
            "{:#?}",
            config
                .clone()
                .try_deserialize::<HashMap<String, String>>()?
        );
        return Err(ConfigError::NotFound("routeros_endpoint".to_string()));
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
