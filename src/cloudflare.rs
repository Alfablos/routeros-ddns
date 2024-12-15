use std::fmt::Display;
use clap::Args;
use config::Map;
use serde::de::Expected;
use mikrotik_cloudflare::{Pair, ParseError};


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
struct CloudflareAuthCLI {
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

impl TryInto<Map<String, String>> for CloudflareAuthCLI {
    type Error = ParseError;

    fn try_into(self) -> Result<Map<String, String>,Self::Error> {
        let mut map: Map<String, String> = Map::new();
        // The first key of the map is the authentication type.
        // If type is global api key, only one additional key-value is needed,
        // to store the email:global_api_key mapping. Use map.get_range(1).
        // If the type is api_token read to end with map.get_range(1..)
        let auth_type = (! self.cloudflare_api_token_auth.is_empty())
            .then_some(AuthType::ApiToken)
            .or(Some(AuthType::GlobalApiKey)).unwrap();

        let _ = map.insert("auth_type".to_string(), auth_type.to_string());

        match auth_type {
            AuthType::GlobalApiKey => {
                let pair = Pair::with_separator(&self.cloudflare_global_api_key_auth.as_ref().unwrap(),',')?;
                map.insert(pair.key().to_string(), pair.value().to_string());
            }
            AuthType::ApiToken => {
                for pair in self.cloudflare_api_token_auth.into_iter() {
                    let pair = Pair::with_separator(&pair,',')?;
                    map.insert(pair.key().to_string(), pair.value().to_string());
                }
            }
        }

        Ok(map)
    }
}