use clap::Parser;
use config::{File, FileFormat, Map};
use config::{Config, ConfigError};
use indexmap::map::Entry;
use regex;
use std::collections::{HashMap, HashSet};
use crate::cloudflare::CloudflareAuthCLI;
use crate::MAPPING_REGEX;

mod cli;

fn from_cli() -> Result<Config, ConfigError> {
    let cli_config = cli::CLIConfig::parse();

    let mappings = parse_interface_mapping(cli_config.interface_mapping)?;

    let cloudflare_auth: Option<Map<String, String>> = if let Some(auth) = cli_config.cloudflare_auth {
        Some(auth.try_into()
            .map_err(|e| ConfigError::Message(format!("Unable to parse credentials mapping: {e}")))?)
    } else { None };


    let config = config::Config::builder()
        .set_override_option("routeros_endpoint", cli_config.ros_config.routeros_endpoint)?
        .set_override_option("routeros_username", cli_config.ros_config.routeros_username)?
        .set_override_option("routeros_password", cli_config.ros_config.routeros_password)?
        .set_override_option("cloudflare_authentication", cloudflare_auth)?
        .set_override("ignore_annotations", cli_config.ros_config.ignore_annotations)?
        .set_override_option("config_file", cli_config.config_file)?
        .set_override("log_level", cli_config.log_level.as_str())?
        .set_override("interface_mapping", mappings)?;
    
    

    config.build()
}

fn from_env() -> Result<Config, ConfigError> {
    let env_domain_mappings = std::env::var("INTERFACE_MAPPING").ok();
    let mapping = if env_domain_mappings.is_some() {
        let env_domain_mappings = env_domain_mappings.unwrap();
        parse_interface_mapping(env_domain_mappings.split(',').map(|domain| domain.to_string()).collect())
            .map_err(|e| ConfigError::Message(format!("Unable to parse mappings from INTERFACE_MAPPINGS environment value with content '{env_domain_mappings}': {e}", )))
    } else { Ok(Map::new()) };

    // if let Some(auth) = std::env::var("CLOUDFLARE_GLOBAL_API_KEY_MAPPING")
    //     .or(std::env::var("CLOUDFLARE_API_TOKEN_MAPPINGS")


    
    let cloudflare_auth: Option<Map<String, String>> = if let Ok(cf_auth) = std::env::var("CLOUDFLARE_API_TOKEN_MAPPINGS") {
        let list = cf_auth.split(',')
            .map(|s| s.to_string()).collect::<Vec<String>>();
        Some(CloudflareAuthCLI::api_token_from_list(&list)
            .map_err(|e| ConfigError::Message(format!("Invalid mapping for Cloudflare Api Token Authentication: {}", e)))?)
    } else if let Ok(cf_auth) = std::env::var("CLOUDFLARE_API_TOKEN_MAPPINGS") {
        Some(CloudflareAuthCLI::global_from_str(&cf_auth)
            .map_err(|e| ConfigError::Message(format!("Invalid mapping for Cloudflare Global Api Key Authentication: {}", e)))?)
    } else { None };
    
    
    let config = Config::builder()
        .set_override_option("log_level", std::env::var("LOG_LEVEL").ok())?
        .set_override_option("routeros_endpoint", std::env::var("ROUTEROS_ENDPOINT").ok())?
        .set_override_option("routeros_username", std::env::var("ROUTEROS_USERNAME").ok())?
        .set_override_option("routeros_password", std::env::var("ROUTEROS_PASSWORD").ok())?
        .set_override_option("cloudflare_authentication", cloudflare_auth)?
        .set_override("ignore_annotations", std::env::var("IGNORE_ANNOTATIONS").ok())?
        .set_override("interface_mapping", mapping?)?
        .set_override_option("config_file", std::env::var("CONFIG_FILE").ok())?;

    
        
    config    
        .build()
}

pub fn build_config() -> Result<Config, ConfigError> {
    let cli_config = from_cli()?;
    let env_config = from_env()?;
    let file_path = env_config.get_string("config_file").ok()
        .or(cli_config.get_string("config_file").ok());
    
    let mut config = Config::builder()
        .set_default("routeros_username", "admin")?
        .set_default("routeros_password", "")?
        .add_source(env_config)
        .add_source(cli_config);

    
    
    if let Some(path) = file_path {
        config = config.add_source(File::new(path.as_str(), FileFormat::Json).required(true));
    }
    
    let config = config
        .build()?;
    
    check_config(&config)?;

    Ok(config)
}

fn check_config(config: &Config) -> Result<(), ConfigError> {
    if config.get_string("routeros_endpoint").is_err() {
        println!("{:#?}", config.clone().try_deserialize::<HashMap<String, String>>()?);
        return Err(ConfigError::NotFound("routeros_endpoint".to_string()));
    }

    if config.get_table("interface_mapping").is_err() {
        println!("{:#?}", config.clone().try_deserialize::<HashMap<String, String>>()?);
        return Err(ConfigError::NotFound("interface_mappings".to_string()));
    }
    

    Ok(())
}

fn parse_interface_mapping(mappings: Vec<String>) -> Result<Map<String, Vec<String>>, ConfigError> {
    let mut result: Map<String, Vec<String>> = Map::new();
    let mut result_set: HashSet<String> = HashSet::new();

    let mapping_regex = regex::Regex::new(MAPPING_REGEX).unwrap();

    for mapping in mappings {
        let captures = mapping_regex.captures(&mapping);
        if captures.is_none() {
            log::warn!("Mapping {} did not match regex `(.+):(.+)` and will be excluded", mapping);
            continue
        }

        for (_, [interface, record]) in captures.iter()
            .map(|c| c.extract())
        {
            println!("Matched {} to {} from mapping \"{}\"", interface, record, mapping);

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


    }

    Ok(result)
}
