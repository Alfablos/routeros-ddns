use std::collections::HashMap;
use std::error::Error;
use clap::{Args, Parser};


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
        value_parser = parse_api_credentials::<String, String>
    )]
    pub cloudflare_global_api_key_credentials: Option<(String, String)>,
    
    /// In the format ZONE_ID:API_TOKEN
    /// Recommended as It requires an *API Token* rather than an API Key
    #[arg(
        long,
        value_name = "ZONE_ID:API_TOKEN",
        aliases = ["cf-api-token-credentials", "cf-token-map"],
        value_parser = parse_api_credentials::<String, String>
    )]
    pub cloudflare_api_token_credentials: Vec<(String, String)>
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
fn parse_api_credentials<T, U>(s: &str) -> Result<(T, U), Box<dyn Error + Send + Sync + 'static>>
where
    T: std::str::FromStr,
    T::Err: Error + Send + Sync + 'static,
    U: std::str::FromStr,
    U::Err: Error + Send + Sync + 'static,
{
    let pos = s.find(':')
        .ok_or_else(|| format!("invalid api credentials key-value format: expected 'key:value', found {}", s))?;

    Ok((
        s[..pos].parse()?,
        s[pos + 1..].parse()?
    ))
}