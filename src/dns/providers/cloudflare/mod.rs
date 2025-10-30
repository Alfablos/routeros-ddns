use crate::{
  CLIConfig,
  validators
};
use config::ValueKind;
use indexmap::IndexMap;
use std::arch::x86_64::_blci_u32;
use std::collections::HashMap;
use std::env::VarError;
use std::marker::PhantomData;

pub(super) mod api;
pub mod auth;
use config;
use crate::dns::{AuthError, DNSProviderError};
use auth::Zone;
use crate::ddns::{Interface, Subdomain};
use crate::dns::providers::{AuthData, AuthMethod, ConfigBuilder};

pub(super) const CLOUDFLARE_ZONES_BASEURL: &str = "https://api.cloudflare.com/client/v4/zones";
pub(super) const CLOUDFLARE_DEFAULT_TTL: u32 = 1;

pub(crate) struct CloudflareProvider<Z: Zone> {
  // client: CloudFlareClient<Z>,
  _phantom: PhantomData<Z>,
}

/// Parses CLI flags and environment to try and build a Cloudflare-compatible config.
// Keep in mind that HashMap::extend OVERWRITES the existing value in the old hashmap while "merging" if the new one contains the new key: it's not a merge! Things with LOWER PRIORITY MUST BE INSERTED BEFORE those with higher priority
/// Auth metod priority order:
/// 1. API Token
/// 2. Global API Key
/// Source priority order:
/// 1. CLI
/// 2. File (disabled)
/// 3. Env
// 
// so
// HashMap::extend order:
// 1. Env
// 2. File (disabled)
// 3. CLI
// TODO: create a function that accepts closures to parse data. Closures are provider-specific but the rest is always the same.
impl<Z: crate::dns::providers::cloudflare::auth::Zone> ConfigBuilder for CloudflareProvider<Z> {

  fn parse_config(
    cli_config: Option<&CLIConfig>,
    mappings: &HashMap<Interface, Vec<Subdomain>>
  ) -> crate::dns::providers::Result<AuthData> {

    if mappings.is_empty() {
      return Err(DNSProviderError::NotEnoughData("error while building cloudflare authentication. No mapping between interfaces and domains have been provided via env or CLI, I can't validate authentication data against an empty list of domains.".into()))
    }
    
    let env_global_api_key = std::env::var("DNS_PROVIDER_GLOBAL_API_KEY_MAPPING");
    let env_api_token = std::env::var("DNS_PROVIDER_API_TOKEN_MAPPING");
    
    // If this check passes it's safe to call .unwrap() on auth_method
    if cli_config.is_none()
    && env_global_api_key.is_err()
    && env_api_token.is_err() {
      return Err(DNSProviderError::AuthConfigError { provider: "cloudflare".into(), error: AuthError::MissingAuth { dns_provider: "cloudflare".into() } })
    }
  
    
    let mut auth_method: Option<AuthMethod> = None;
    // let mut auth_mapping: HashMap<String, String> = HashMap::new();
    
    
    // Env
    // Env::global_api_key
    if let Some(email_and_key) = std::env::var("DNS_PROVIDER_GLOBAL_API_KEY_MAPPING").ok() {
      validators::validate_colon_mapping(&email_and_key)?;

      let creds = &email_and_key.split_once(':').expect("Mapping format in DNS_PROVIDER_API_TOKEN_MAPPING should have already been validated. This is a bug!");
      auth_method.replace(AuthMethod::GlobalApiKey { email: Some(creds.0.to_string()), key: creds.1.to_string() });
      
      // At this point the user states that all the mappings they're using can be handled with that global API key
      // let mut zones = HashMap::new();
      // for domain in mappings.values().flatten() {
      //     let _ = zones.insert(domain.name().to_string(), email_and_key.clone());
      // }
    }
    
    //  Env::api_token
    // tries to split the content of the DNS_PROVIDER_API_TOKEN_MAPPING env variable into k, v pairs of `zone:token`, trimming spaces if any
    // Example: DNS_PROVIDER_API_TOKEN_MAPPING="my.domain.com:abcdefg,your.domain.com:hijklmnop, test.example.com:qrstuvz" becomes:
    // {
    //   "my.domain.com": "abcdefg",
    //   "your.domain.com": "hijklmnop",
    //   "test.example.com": "qrstuvz"
    // }
    if let Some(env_mapping) = std::env::var("DNS_PROVIDER_API_TOKEN_MAPPING").ok() {
      if auth_method.is_some() {
        return Err(DNSProviderError::AuthConfigError { provider: "cloudflare".into(), error: AuthError::ConflictingAuthConfig("Both DNS_PROVIDER_GLOBAL_API_KEY_MAPPING and DNS_PROVIDER_API_TOKEN_MAPPING environment variables have been specified. Only one authentication method at a time is supported for Cloudflare".into()) })
      }
      
      let each = env_mapping.split(",");
      let mut zones = HashMap::new();
      for kv in each {
        validators::validate_colon_mapping(kv)?;

        let split = kv.split_once(':').expect("Mapping format in DNS_PROVIDER_API_TOKEN_MAPPING should have already been validated. This is a bug!");
        if let Some(already) = zones.insert(split.0.to_string(), split.1.to_string()) {
          return Err(DNSProviderError::AuthConfigError { provider: "cloudflare".into(), error: AuthError::DuplicatedZone(split.0.to_string()) });
        }
      }
      auth_method.replace(AuthMethod::ZonesApiToken(zones));
    }


    // CLI
    // CLI::global_api_key
    if let Some(cli_global_api_credentials) = cli_config.and_then(|c| c.get_global_api_key_credentials()) {
      // This computation happens anyway, even in case the auth method is set but since I chose to provide more details about why this is failing and this computation is not very big, we'll risk wasting some CPU clock...
      validators::validate_colon_mapping(&cli_global_api_credentials)?;
      let split = &cli_global_api_credentials.split_once(":").expect("CLI Global API Key credentials format should have already been validated. This is a bug!");
      validators::validate_email(split.0)?;

      // let mut hm:  HashMap<String, String> = HashMap::new();
      // for domain in mappings.values().flatten() {
      //   let _ = hm.insert(domain.name().to_string(), cli_global_api_credentials.clone());
      // } this will happen in crate::dns::providers
      
      // if auth_method is set and the CLI is used for the global API key method:
      // - if auth method is set to API token then there's a conflict: error.
      // - if auth methos is set to global API key already then the user should only chose between CLI and env to set the global API key: error
      // if auth method is not set: great! Let's get going!
      if let Some(auth_method) = auth_method {
        match auth_method {
            AuthMethod::ZonesApiToken(_) => return Err(DNSProviderError::AuthConfigError { provider: "cloudflare".into(), error: AuthError::ConflictingAuthConfig("Environment variable DNS_PROVIDER_API_TOKEN_MAPPING is set but the flag `--api-token-credentials| --token-map` was passed. Only one authentication method at a time is supported for Cloudflare".into()) }),
            AuthMethod::GlobalApiKey { email, key } => return Err(DNSProviderError::AuthConfigError { provider: "cloudflare".into(), error: AuthError::ConflictingAuthConfig("Environment variable DNS_PROVIDER_GLOBAL_API_KEY_MAPPING is set AND the flag `--global-api-credentials | --global-credentials | --api-key` was passed. Please, only set authentication data once for global API key method.".into()) })
        }
      } else {
        let _ = auth_method.replace(AuthMethod::GlobalApiKey { email: Some(split.0.to_string()), key: split.1.to_string() });
      }
    }


    //  Env::api_token
    if let Some(mut cli_api_token_credentials) = cli_config.and_then(|c| c.get_api_token_credentials()) {
      
      // If an auth method is set:
      // - if it's global API key then there's a conflict: error.
      // - if it's API token mapping then MERGE
      // If it's not set, great!
      
      let final_mapping = if let Some(auth_method) = &auth_method {
        match auth_method {
          AuthMethod::GlobalApiKey { .. } => return Err(DNSProviderError::AuthConfigError { provider: "cloudflare".into(), error: AuthError::ConflictingAuthConfig("Environment variable DNS_PROVIDER_GLOBAL_API_KEY_MAPPING is set but the flag `--api-token-credentials | --token-map` is set. Only one authentication method at a time is supported for Cloudflare".into()) }),
            AuthMethod::ZonesApiToken(previous_auth) => {
              cli_api_token_credentials.extend(previous_auth.clone());
              cli_api_token_credentials
            }
        }
      } else {
        cli_api_token_credentials
      };
      
      let _ = auth_method.replace(AuthMethod::ZonesApiToken(final_mapping));

    }
    
    // Check that requested domains are consistent with
    
    
    // Ok(AuthData {
    //   r#type: "global_api_key".to_string(),
    //   zones: auth_mapping.into_iter().collect::<IndexMap<String, String>>(),
    // }.into()) will be done in crate::dns::providers
    let auth_method = auth_method.expect("Not all scenario have been foreseen while building Cloudflare authentication config. This is a bug!");
    
    match auth_method {
        AuthMethod::ZonesApiToken(zones) => Ok(AuthData { r#type: "api_token".into(), zones: zones.into_iter().collect() }),
        AuthMethod::GlobalApiKey { email, key } => Ok(AuthData { r#type: "global_api_key".into(), zones: mappings.values().into_iter()
            .flatten()
            .map(|d| (
              d.name().into(),
              format!("{}:{key}", email.as_deref().expect("The email field in Cloudflare AuthData should really have returned a Some variant at this point"))
            ))
            .collect::<IndexMap<String, String>>() })
    }
  }

  // todo("Use HashMap::extend to establish a priority for merging CLI and ENV; ERROR if env specifies both ...GLOBAL_API_KEY and ...API_TOKEN")
}


// impl<Z> Provider for CloudflareProvider<Z>
// where
//   Z: Zone
// {
//   fn auth<A: Auth>(&self) -> &A {
//     &self.client.auth()
//   }
//
//   fn parse_auth(lines: &[String]) -> HashMap<String, String> {
//
//   }
// }
