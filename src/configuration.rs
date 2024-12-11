use std::fmt::{Debug, Display, Formatter};
use config::{Config, ConfigError};
use clap::Parser;

use crate::{cli, configuration};



fn from_cli() -> Result<Config, ConfigError> {
    let cli_config = cli::Configuration::parse();
    let config = config::Config::builder();
    
    config
        .set_override_option("routeros_endpoint", cli_config.routeros_endpoint)?
        .set_override_option("routeros_username", cli_config.routeros_username)?
        .set_override_option("routeros_password", cli_config.routeros_password)?
        .set_override("log_level", cli_config.log_level.as_str())?
        .build()
}

fn from_env() -> Result<Config, ConfigError> {
    Config::builder()
        .set_override_option("routeros_endpoint", std::env::var("ROUTEROS_ENDPOINT").ok())?
        .set_override_option("routeros_username", std::env::var("ROUTEROS_USERNAME").ok())?
        .set_override_option("routeros_password", std::env::var("ROUTEROS_PASSWORD").ok())?
        .set_override_option("log_level", std::env::var("LOG_LEVEL").ok())?
        .build()
}



pub fn build_config() -> Result<Config, ConfigError> {

    let config = Config::builder()
        .set_default("routeros_username", "admin")?
        .set_default("routeros_password", "")?
        .add_source(configuration::from_cli()?)
        .add_source(configuration::from_env()?)
        .build()?;
    check_config(&config)?;
    
    Ok(config)
}

fn check_config(config: &Config) -> Result<(), ConfigError> {
    if config.get_string("routeros_endpoint").is_err() {
        dbg!(config);
        return Err(ConfigError::NotFound("routeros_endpoint".to_string()));
    }
    
    Ok(())
}