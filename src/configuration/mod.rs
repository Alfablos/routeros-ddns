use clap::Parser;
use config::{File, FileFormat, Map};
use config::{Config, ConfigError};
use indexmap::map::Entry;
use std::collections::{HashMap, HashSet};
use std::env::VarError;
use std::fmt::Display;
use crate::validators;
use crate::cloudflare::CloudflareAuthCconfig;


mod cli;

const CLOUDFLARE_AUTH_GLOBAL_API_KEY: &str = "global_api_key";
const CLOUDFLARE_AUTH_API_TOKEN: &str = "api_token";

/// Higher level
#[derive(Clone, Debug)]
enum CloudflareAuthType {
    GlobalApiKey(Map<String, String>),
    ApiToken(Map<String, String>)
}

impl CloudflareAuthType {
    fn auth_type(&self) -> &'static str {
        match self {
            CloudflareAuthType::GlobalApiKey(_) => CLOUDFLARE_AUTH_GLOBAL_API_KEY,
            CloudflareAuthType::ApiToken(_) => CLOUDFLARE_AUTH_API_TOKEN
        }
    }
    fn credentials(&self) -> &Map<String, String> {
        match self {
            Self::GlobalApiKey(global_api_key) => global_api_key,
            Self::ApiToken(api_token) => api_token
        }
    }
}

/// API Tokens take precedence over the Global API Key
impl<'a> TryFrom<&'a CloudflareAuthCconfig> for CloudflareAuthType {
    type Error = ConfigError;

    fn try_from(value: &'a CloudflareAuthCconfig) -> Result<Self, Self::Error> {
        if ! value.cloudflare_api_token_auth.is_empty() {
            let auth = value.cloudflare_api_token_auth.clone();
            return Ok(CloudflareAuthType::ApiToken(
                CloudflareAuthCconfig::api_token_from_list(&auth)
                    .map_err(|e| ConfigError::Message(format!("Unable to parse api token auth from strings: {e}")))?
            ));
        } else if value.cloudflare_global_api_key_auth.as_ref().is_some() {
            let auth = value.cloudflare_global_api_key_auth.clone().unwrap();
            return Ok(CloudflareAuthType::GlobalApiKey(
                CloudflareAuthCconfig::global_from_str(&auth)
                    .map_err(|e| ConfigError::Message(format!("Unable to parse api token auth from string: {e}")))?
            ))
        }
        
        Err(ConfigError::NotFound("No configuration found for Cloudflare from CLI There should have been one!".to_string()))
    }
}


fn from_cli() -> Result<Config, ConfigError> {
    let cli_config = cli::CLIConfig::parse();

    let mappings = parse_interface_mapping(cli_config.interface_mapping)?;

    let cloudflare_auth: Option<Map<String, String>> = if let Some(auth) = cli_config.cloudflare_auth {
        Some(auth.try_into()
            .map_err(|e| ConfigError::Message(format!("Unable to parse Cloudflare credentials from CLI mapping: {e}")))?)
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
    // CLOUDFLARE_GLOBAL_API_KEY_MAPPING: email:key
    // CLOUDFLARE_API_TOKEN_MAPPING: zone1:token1,zone2:token2,zone3:token3
    let cloudfllare_global_api_key_mapping: Option<Map<String, String>> = std::env::var("CLOUDFLARE_GLOBAL_API_KEY_MAPPING")
        .and_then(|mapping_str| CloudflareAuthCconfig::global_from_str(&mapping_str)
            .map_err(|_| VarError::NotPresent))
        .ok();
    let cloudflare_api_token_mapping: Option<Map<String, String>> = std::env::var("CLOUDFLARE_API_TOKEN_MAPPING")
        .and_then(|mapping_str| {
            let list = mapping_str.split(',').map(String::from).collect::<Vec<_>>();
            CloudflareAuthCconfig::api_token_from_list(&list)
                .map_err(|_| VarError::NotPresent)
        })
        .ok();

    let whatever_auth_config = cloudflare_api_token_mapping.or(cloudfllare_global_api_key_mapping);


    let env_domain_mappings = std::env::var("INTERFACE_MAPPING").ok();
    let mapping = if env_domain_mappings.is_some() {
        let env_domain_mappings = env_domain_mappings.unwrap();
        parse_interface_mapping(env_domain_mappings.split(',').map(|domain| domain.to_string()).collect())
            .map_err(|e| ConfigError::Message(format!("Unable to parse mappings from INTERFACE_MAPPINGS environment value with content '{env_domain_mappings}': {e}", )))
    } else { Ok(Map::new()) };

    
    let config = Config::builder()
        .set_override_option("log_level", std::env::var("LOG_LEVEL").ok())?
        .set_override_option("routeros_endpoint", std::env::var("ROUTEROS_ENDPOINT").ok())?
        .set_override_option("routeros_username", std::env::var("ROUTEROS_USERNAME").ok())?
        .set_override_option("routeros_password", std::env::var("ROUTEROS_PASSWORD").ok())?
        .set_override_option("cloudflare_authentication", whatever_auth_config)?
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

    // Valid domains with domain regex
    

    Ok(())
}

fn parse_interface_mapping(mappings: Vec<String>) -> Result<Map<String, Vec<String>>, ConfigError> {
    let mut result: Map<String, Vec<String>> = Map::new();
    let mut result_set: HashSet<String> = HashSet::new();

    

    for mapping in mappings {
        validators::validate_colon_mapping(&mapping)
            .map_err(|e| ConfigError::Message(e))?;

        // Regex already matched
        let (_, [interface, record]) = validators::MAPPING_REGEX
            .captures(&mapping)
            .unwrap()
            .extract();
        
        log::debug!("Matched {} to {} from mapping \"{}\"", interface, record, mapping);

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
    InvalidCloudflareZoneIdError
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

impl std::error::Error for Error {
    
}

