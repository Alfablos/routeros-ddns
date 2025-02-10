use std::fmt::Display;
use clap::Args;
use config::{ConfigError, Map};

use crate::{
    utils::Pair,
    errors::ParseError,
    validators::validate_email
};


use crate::{
    CLOUDFLARE_AUTH_GLOBAL_API_KEY,
    CLOUDFLARE_AUTH_API_TOKEN
};


#[derive(Args)]
#[group(multiple = false)]
pub struct CloudflareCliCconfig {
    #[arg(
        long,
        value_name = "EMAIL:API_KEY",
        aliases = ["cf-global-api-credentials", "cf-global-credentials"]
    )]
    pub cloudflare_global_api_key_credentials: Option<String>,
    #[arg(
        long,
        value_name = "ZONE_ID:API_TOKEN",
        aliases = ["cf-api-token-credentials", "cf-token-map"]
    )]
    pub cloudflare_api_token_credentials: Vec<String>,
}


impl CloudflareCliCconfig {
    pub fn global_from_str(s: &str) -> Result<Map<String, String>, ParseError> {
        let mut map: Map<String, String> = Map::new();
        let _ = map.insert("auth_type".to_string(), "global_api_key".to_string());
        let pair = Pair::with_separator(s,',')?;
        validate_email(pair.key())
            .map_err(|e| ParseError::new(e))?;
        let _ = map.insert(pair.key().to_string(), pair.value().to_string());
        Ok(map)
    }
    
    pub fn api_token_from_list(list: &Vec<String>) -> Result<Map<String, String>, ParseError> {
        let mut map: Map<String, String> = Map::new();
        let _ = map.insert("auth_type".to_string(), "api_token".to_string());
        for pair in list {
            let pair = Pair::with_separator(&pair,':')?;
            map.insert(pair.key().to_string(), pair.value().to_string());
        }
        Ok(map)
    }
}

impl TryInto<Map<String, String>> for CloudflareCliCconfig {
    type Error = ParseError;

    fn try_into(self) -> Result<Map<String, String>, Self::Error> {
        // The first key of the map is the authentication type.
        // If type is global api key, only one additional key-value is needed,
        // to store the email:global_api_key mapping. Use map.get_range(1).
        // If the type is api_token read to end with map.get_range(1..)
        let auth_type = (! self.cloudflare_api_token_credentials.is_empty())
            .then_some(CLOUDFLARE_AUTH_API_TOKEN)
            .or(Some(CLOUDFLARE_AUTH_GLOBAL_API_KEY)).unwrap();
        
        Ok(match auth_type {
            CLOUDFLARE_AUTH_GLOBAL_API_KEY => Self::global_from_str(&self.cloudflare_global_api_key_credentials.as_ref().unwrap())?,
            CLOUDFLARE_AUTH_API_TOKEN => Self::api_token_from_list(&self.cloudflare_api_token_credentials)?,
            _ => unreachable!()
        })
    }
}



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
impl<'a> TryFrom<&'a CloudflareCliCconfig> for CloudflareAuthType {
    type Error = ConfigError;

    fn try_from(value: &'a CloudflareCliCconfig) -> Result<Self, Self::Error> {
        if ! value.cloudflare_api_token_credentials.is_empty() {
            let auth = value.cloudflare_api_token_credentials.clone();
            return Ok(CloudflareAuthType::ApiToken(
                CloudflareCliCconfig::api_token_from_list(&auth)
                    .map_err(|e| ConfigError::Message(format!("Unable to parse api token auth from strings: {e}")))?
            ));
        } else if value.cloudflare_global_api_key_credentials.as_ref().is_some() {
            let auth = value.cloudflare_global_api_key_credentials.clone().unwrap();
            return Ok(CloudflareAuthType::GlobalApiKey(
                CloudflareCliCconfig::global_from_str(&auth)
                    .map_err(|e| ConfigError::Message(format!("Unable to parse api token auth from string: {e}")))?
            ))
        }

        Err(ConfigError::NotFound("No configuration found for Cloudflare from CLI There should have been one!".to_string()))
    }
}