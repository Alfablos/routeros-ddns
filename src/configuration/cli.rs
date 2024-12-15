use clap::ArgAction;
use std::error::Error;
use std::fmt::{Debug, Display, Formatter};
use clap::{Args, Parser};
use crate::configuration::cli::FindKeyValueError::{KeyValidationError, ParseError, ValueValidationError};
use crate::configuration::CloudflareAuthType;
use crate::configuration::Error::{InvalidCloudflareGlobalApiKeyError, InvalidEmailError, InvalidCloudflareZoneIdError, InvalidCloudflareApiTokenError};

type StrValidator = dyn Fn(&str) -> Result<(), Box<dyn std::error::Error>>;

#[derive(Parser)]
pub struct CLIConfig {
    #[command(flatten)]
    pub ros_config: RouterOSCliConfig,
    #[command(flatten)]
    pub cloudflare_auth: CloudflareAuthConfig,
    
    #[arg(
        long,
        short = 'v',
        value_name = "LEVEL",
        alias = "verbosity",
        default_value = "info"
    )]
    pub log_level: log::LevelFilter,
    /// Repeatable. Mapping between interface and DNS record. ONLY RECORDS of type A are supported. INTERFACE:DNS_RECORD
    /// Example: pppoe1:my.domain.com pppoe1:first.domain.com,second.domain.com pppoe1:*.domain.com
    #[arg(long, short = 'm', value_name = "INTERFACE:DNS_RECORD", aliases = ["iface-mapping", "mapping", "map"])]
    pub interface_mapping: Vec<String>,
    #[arg(long, short = 'c', value_name = "PATH", aliases = ["config"])]
    pub config_file: Option<String>,

    
    // TODO: exclude interfaces?
    // TODO: exclude ip ranges?
}

/// The token syntax follows the RFC6750 Section 2.1
/// Reserved characters for the token: "-" / "." / "_" / "~" / "+" / "/"
#[derive(Args, Debug)]
#[group(multiple = false)]
pub struct CloudflareAuthConfig {
    /// In the format EMAIL:API_KEY
    #[arg(
        long,
        value_name = "EMAIL:API_KEY",
        aliases = ["cf-global-api-credentials", "cf-global-credentials"],
        value_parser = parse_cf_global_api_credentials
    )]
    pub cloudflare_global_api_key_credentials: CloudflareAuthType,
    
    /// In the format ZONE_ID:API_TOKEN
    /// Recommended as It requires an *API Token* rather than an API Key
    #[arg(
        long,
        value_name = "ZONE_ID:API_TOKEN",
        aliases = ["cf-api-token-credentials", "cf-token-map"],
        num_args = 0..,
        action = ArgAction::Set,
        value_parser = parse_cf_api_token_credentials
    )]
    pub cloudflare_api_token_credentials: Vec<CloudflareAuthType>   // TODO: check if it's possible within clap to get a single struct from a repeatable option
}

#[derive(Args)]
#[group(multiple = true)]
pub struct RouterOSCliConfig {
    #[arg(long, value_name = "ADDRESS:PORT", aliases = ["ros-endpoint"])]
    pub routeros_endpoint: Option<String>,
    #[arg(long, value_name = "STRING", aliases = ["ros-user"])]
    pub routeros_username: Option<String>,
    #[arg(long, value_name = "STRING", aliases = ["ros-pass"])]
    pub routeros_password: Option<String>,
    #[arg(long, value_name = "BOOL", default_value = "false")]
    pub ignore_annotations: bool
}

// https://github.com/clap-rs/clap/blob/master/examples/typed-derive.rs
fn parse_cf_global_api_credentials(s: &str) -> Result<CloudflareAuthType, Box<dyn Error + Send + Sync + 'static>>
{
    let (email, api_key): (String, String) = find_key_val(s, vec![], vec![])?;
    
    Ok(CloudflareAuthType::GlobalApiKey((email.to_string(), api_key.to_string())))
}
fn parse_cf_api_token_credentials(s: &str) -> Result<CloudflareAuthType, Box<dyn Error + Send + Sync + 'static>>
{
    let (zone_id, token): (String, String) = find_key_val(s, vec![], vec![])?;


    Ok(CloudflareAuthType::ApiToken((zone_id.to_string(), token.to_string())))
}

fn find_key_val<'s>(s: &'s str, key_validators: Vec<Box<StrValidator>>, value_validators: Vec<Box<StrValidator>>) -> Result<(String, String), FindKeyValueError> {
    let pos = s.find(':')
        .ok_or_else(|| ParseError(s.to_string()))?;

    let key = &s[..pos];
    
    for key_validator in key_validators {
        key_validator(key)
            .map_err(|e| KeyValidationError(key.to_string()))?;
    }
    
    let val = &s[pos + 1 ..];

    for val_validator in value_validators {
        val_validator(key)
            .map_err(|e| ValueValidationError(val.to_string()))?;
    }
    
    Ok((key.to_string(), val.to_string()))
}

#[derive(Debug)]
enum FindKeyValueError {
    ParseError(String),
    KeyValidationError(String),
    ValueValidationError(String)
}

impl Display for FindKeyValueError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            FindKeyValueError::ParseError(e) => write!(f, "Unable to parse string, expected 'key:value', got {}", e),
            FindKeyValueError::KeyValidationError(_) => write!(f, "Failed to validate key."),
            FindKeyValueError::ValueValidationError(_) => write!(f, "Failed to validate value")
        }
    }
}

impl std::error::Error for FindKeyValueError {}
