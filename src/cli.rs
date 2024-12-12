use clap::Parser;


#[derive(Parser)]
pub struct CLIConfig {
    #[arg(long, value_name = "ADDRESS:PORT", aliases = ["ros-endpoint"])]
    pub routeros_endpoint: Option<String>,
    #[arg(long, value_name = "STRING", aliases = ["ros-user"])]
    pub routeros_username: Option<String>,
    #[arg(long, value_name = "STRING", aliases = ["ros-pass"])]
    pub routeros_password: Option<String>,
    #[arg(
        long,
        short = 'v',
        value_name = "LEVEL",
        alias = "verbosity",
        default_value = "info"
    )]
    pub log_level: log::LevelFilter,
    /// Repeatable. Mapping between interface and DNS record. ONLY RECORDS of type A are supported. INTERFACE:DNS
    #[arg(long, short = 'm', value_name = "MAPPING", aliases = ["iface-mapping", "mapping"])]
    pub interface_mapping: Vec<String>,
    #[arg(long, short = 'c', value_name = "PATH", aliases = ["config"])]
    pub config_file: Option<String>,
    
    // TODO: exclude interfaces
    // TODO: exclude ip ranges
}
