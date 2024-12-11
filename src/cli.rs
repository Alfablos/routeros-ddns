use clap::Parser;
use config::{Map, Source, Value};

#[derive(Parser)]
pub struct Configuration {
    #[arg(long, value_name = "ADDRESS:PORT", alias = "ros-endpoint")]
    pub routeros_endpoint: Option<String>,
    #[arg(long, value_name = "STRING", alias = "ros-user")]
    pub routeros_username: Option<String>,
    #[arg(long, value_name = "STRING", alias = "ros-pass")]
    pub routeros_password: Option<String>,
    #[arg(long, short = 'v', value_name = "LEVEL", alias = "verbosity", default_value = "warn",)]
    pub log_level: log::LevelFilter
}


