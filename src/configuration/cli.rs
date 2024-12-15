use clap::{Args, Parser};
use crate::cloudflare::CloudflareAuthCLI;

#[derive(Parser)]
pub struct CLIConfig {
    #[command(flatten)]
    pub ros_config: RouterOSCliConfig,
    #[command(flatten)]
    pub cloudflare_auth: Option<CloudflareAuthCLI>,
    
    #[arg(
        long,
        short = 'v',
        value_name = "LEVEL",
        alias = "verbosity",
        default_value = "info"
    )]
    pub log_level: log::LevelFilter,
    /// Repeatable. Mapping between interface and DNS record. ONLY RECORDS of type A are supported. INTERFACE:DNS_RECORD
    #[arg(long, short = 'm', value_name = "MAPPING", aliases = ["iface-mapping", "mapping", "map"])]
    pub interface_mapping: Vec<String>,
    #[arg(long, short = 'c', value_name = "PATH", aliases = ["config"])]
    pub config_file: Option<String>,
    
    // TODO: exclude interfaces
    // TODO: exclude ip ranges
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





/* Cloudflare
    --cf-global-api-auth me@gmail.com:toooooooken
    // or
    --cf-api-token-auth 29034875:toooooken1 --cf-api-token-auth 4359874:toooooken2
*/