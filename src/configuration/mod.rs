use clap::Parser;
use config::{File, FileFormat, Map};
use config::{Config, ConfigError};
use indexmap::map::Entry;
use regex;
use std::collections::{HashMap, HashSet};
use mikrotik_cloudflare::validators;
use mikrotik_cloudflare::validators::validate_colon_mapping;
use crate::cloudflare::CloudflareAuthCLI;


mod cli;

const CLOUDFLARE_AUTH_GLOBAL_API_KEY: &str = "global_api_key";
const CLOUDFLARE_AUTH_API_TOKEN: &str = "api_token";


#[derive(Clone, Debug)]
enum CloudflareAuthType {
    GlobalApiKey((String, String)),
    ApiToken((String, String))
}
impl CloudflareAuthType {
    fn auth_type(&self) -> String {
        match self {
            CloudflareAuthType::GlobalApiKey(_) => CLOUDFLARE_AUTH_GLOBAL_API_KEY.into(),
            CloudflareAuthType::ApiToken(_) => CLOUDFLARE_AUTH_API_TOKEN.into()
        }
    }
    fn credentials(&self) -> Map<String, String> {
        let mut map: Map<String, String> = Map::new();
        match self {
            CloudflareAuthType::GlobalApiKey(credentials) => {
                let email = credentials.to_owned().0;
                let api_key = credentials.to_owned().1;
                
                let _ = map.insert("email".into(), email);
                let _ = map.insert("api_key".into(), api_key);
            },
            CloudflareAuthType::ApiToken(credentials) => {
                let _ = map.insert(
                    credentials.0.clone(),  // Zone ID
                    credentials.1.clone(),  // Token
                );
            }
        }
        map
    }
}

/// API Tokens take precedence over the Global API Key
impl<'a> TryFrom<&'a cli::CloudflareAuthConfig> for CloudflareAuthType {
    type Error = ConfigError;

    fn try_from(value: &'a CloudflareAuthConfig) -> Result<Self, Self::Error> {
        if ! value.cloudflare_api_token_credentials.is_empty() {
            return Ok(CloudflareAuthType::ApiToken(value.cloudflare_api_token_credentials.clone()))
        } else if value.cloudflare_global_api_key_credentials.as_ref().is_some() {
            return Ok(CloudflareAuthType::GlobalApiKey(value.cloudflare_global_api_key_credentials.clone().unwrap()))
        }
        
        Err(ConfigError::NotFound("No configuration found for Cloudflare from CLI. May be Ok.".to_string()))
    }
}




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
    // CLOUDFLARE_GLOBAL_API_KEY_MAPPING: email:key
    // CLOUDFLARE_API_TOKEN_MAPPING: zone1:token1,zone2:token2,zone3:token3
    let cloudfllare_global_api_key_mapping = std::env::var("CLOUDFLARE_GLOBAL_API_KEY_MAPPING")
        .and_then(|mapping_str| {
            let pos = mapping_str.find(':');
            if pos.is_none() {
                log::error!("Unable to parse API token mapping, expected 'zone_id:token' got {}", mapping_str);
                process::exit(1);
            }
            let pos = pos.unwrap();
            let pair = (mapping_str[..pos].to_owned(), mapping_str[pos + 1..].to_owned());
            Ok(CloudflareAuthType::GlobalApiKey(pair))
        }).ok();
    let cloudflare_api_token_mapping = std::env::var("CLOUDFLARE_API_TOKEN_MAPPING")
        .and_then(|mapping_str| {
            let list = mapping_str.split(',').collect::<Vec<&str>>();
            let mut pairs: Vec<(String, String)> = Vec::with_capacity(list.len());
            for pair in list {
                let pos = pair.find(':');
                if pos.is_none() {
                    log::error!("Unable to parse API token mapping, expected 'zone_id:token' got {}", pair);
                    process::exit(1)
                }
                
                let pos = pos.unwrap();
                pairs.push((pair[..pos].to_string(), pair[pos + 1..].to_string()));
                
            }
            Ok(CloudflareAuthType::ApiToken(pairs))
        })
        .ok();

    let whatever_auth_config = cloudflare_api_token_mapping.or(cloudfllare_global_api_key_mapping);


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
enum Error {
    InvalidCloudflareGlobalApiKeyError,
    InvalidCloudflareApiTokenError,
    InvalidEmailError,
    InvalidCloudflareZoneIdError
}


impl Display for Error {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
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
