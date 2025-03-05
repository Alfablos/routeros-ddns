use crate::cloudflare::CloudflareCliCconfig;
use crate::db;
use crate::routeros::RouterOSCliConfig;
use clap::{Args, Parser};

#[derive(Parser)]
pub struct CLIConfig {
  #[command(flatten)]
  pub ros_config: RouterOSCliConfig,
  #[command(flatten)]
  pub cloudflare_auth: Option<CloudflareCliCconfig>,

  #[arg(
    long,
    short = 'v',
    value_name = "LEVEL",
    alias = "verbosity",
    default_value = "info"
  )]
  pub log_level: log::LevelFilter,

  /// Repeatable. Mapping between interface and DNS record. ONLY RECORDS of type A are supported. INTERFACE:DNS_RECORD(S)
  /// Example: pppoe1:my.domain.com pppoe1:first.domain.com,second.domain.com pppoe1:*.domain.com
  #[arg(long, short = 'm', value_name = "INTERFACE:DNS_RECORD(S)", aliases = ["iface-mapping", "mapping", "map"])]
  pub interface_mapping: Vec<String>,
  #[arg(long, short = 'c', value_name = "PATH", aliases = ["config"])]
  pub config_file: Option<String>,
  // TODO: exclude interfaces?
  // TODO: exclude ip ranges?
  #[command(flatten)]
  pub db_config: db::DBConfig,
}
