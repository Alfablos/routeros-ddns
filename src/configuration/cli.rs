use clap::{Args, Parser};
use crate::cloudflare::CloudflareAuthCconfig;

#[derive(Parser)]
pub struct CLIConfig {
    #[command(flatten)]
    pub ros_config: RouterOSCliConfig,
    #[command(flatten)]
    pub cloudflare_auth: Option<CloudflareAuthCconfig>,
    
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

#[derive(Args)]
#[group(multiple = true)]
pub struct RouterOSCliConfig {
    #[arg(long, value_name = "ADDRESS:PORT", aliases = ["ros-endpoint"])]
    pub routeros_endpoint: Option<String>,
    #[arg(long, value_name = "STRING", aliases = ["ros-user", "ros-username"])]
    pub routeros_username: Option<String>,
    #[arg(long, value_name = "STRING", aliases = ["ros-pass", "ros-password"])]
    pub routeros_password: Option<String>,
    #[arg(long, value_name = "BOOL", default_value = "false")]
    pub ignore_annotations: bool
}


