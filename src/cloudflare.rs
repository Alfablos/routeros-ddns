use std::fmt::Display;
use clap::Args;
use config::Map;
use serde::de::Expected;
use mikrotik_cloudflare::{Pair, ParseError};
use mikrotik_cloudflare::validators::validate_email;

pub enum AuthType {
    GlobalApiKey,
    ApiToken
}

impl Display for AuthType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let str = match self {
            AuthType::GlobalApiKey => "global_api_key".to_string(),
            AuthType::ApiToken => "api_token".to_string()
        };
        write!(f, "{}", str)
    }
}



#[derive(Args)]
#[group(multiple = false)]
pub struct CloudflareAuthCLI {
    #[arg(
        long,
        value_name = "EMAIL:API_KEY",
        aliases = ["cf-global-api-credentials", "cf-global-credentials"]
    )]
    pub cloudflare_global_api_key_auth: Option<String>,
    #[arg(
        long,
        value_name = "ZONE_ID:API_TOKEN",
        aliases = ["cf-api-token-credentials", "cf-token-map"]
    )]
    pub cloudflare_api_token_auth: Vec<String>,
}

impl CloudflareAuthCLI {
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

impl TryInto<Map<String, String>> for CloudflareAuthCLI {
    type Error = ParseError;

    fn try_into(self) -> Result<Map<String, String>,Self::Error> {
        // The first key of the map is the authentication type.
        // If type is global api key, only one additional key-value is needed,
        // to store the email:global_api_key mapping. Use map.get_range(1).
        // If the type is api_token read to end with map.get_range(1..)
        let auth_type = (! self.cloudflare_api_token_auth.is_empty())
            .then_some(AuthType::ApiToken)
            .or(Some(AuthType::GlobalApiKey)).unwrap();
        
        Ok(match auth_type {
            AuthType::GlobalApiKey => Self::global_from_str(&self.cloudflare_global_api_key_auth.as_ref().unwrap())?,
            AuthType::ApiToken => Self::api_token_from_list(&self.cloudflare_api_token_auth)?,
        })
    }
}