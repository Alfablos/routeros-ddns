use crate::db;
use crate::dns::providers::ProviderCliAuth;
use crate::routeros::RouterOSCliConfig;
use clap::{Args, Parser, Subcommand};
use std::collections::HashMap;

#[derive(Parser)]
pub struct CLIConfig {
  #[command(flatten)]
  pub ros_config: RouterOSCliConfig,
  #[arg(short, long, value_name = "PROVIDER", aliases = ["dns-provider"])]
  pub provider: Option<String>,
  #[command(flatten)]
  pub provider_auth: Option<ProviderCliAuth>,
  /// DNS Provider. Supported: cloudflare
  #[arg(long, short = 'v', value_name = "LEVEL", alias = "verbosity")]
  pub log_level: Option<log::LevelFilter>,

  /// Repeatable. Mapping between interface and DNS record. ONLY RECORDS of type A are supported. INTERFACE:DNS_RECORD(S)
  /// Example: pppoe1:my.domain.com pppoe1:first.domain.com,second.domain.com pppoe1:*.domain.com
  #[arg(long, short = 'm', value_name = "INTERFACE:DNS_RECORD(S)", aliases = ["iface-mapping", "mapping", "map"])]
  pub interface_mapping: Vec<String>,
  // #[arg(long, short = 'c', value_name = "PATH", aliases = ["config"])]
  // pub config_file: Option<String>,
  // TODO: exclude interfaces?
  // TODO: exclude ip ranges?
  #[command(flatten)]
  pub db_config: db::DBConfig,
  /// Keep running and update records as IP addresses change. Set to `false` for a one-time sync.
  #[arg(long, value_name = "BOOLEAN")]
  pub r#loop: Option<bool>,
  #[command(subcommand)]
  pub command: Option<Cmd>,
}

impl CLIConfig {
  pub fn get_global_api_key_credentials(&self) -> Option<HashMap<String, String>> {
    if let Some(p_auth) = self.provider_auth.as_ref() {
      let global_api_key_credentials = p_auth.global_api_key_credentials.as_ref().and_then(|s| {
        Some(s.split_once(":").expect(
          "The validity of the user input for auth mapping hasn't been checked. This is a bug.",
        ))
      });
      global_api_key_credentials
        .and_then(|(k, v)| Some(HashMap::from([(k.to_string(), v.to_string())])))
    } else {
      None
    }
  }
  pub fn get_api_token_credentials(&self) -> Option<HashMap<String, String>> {
    self.provider_auth
      .as_ref()
      .and_then(|auth| if auth.api_token_credentials.is_empty() {
        None
      } else {
        Some(auth.api_token_credentials.iter().map(|s| s.split_once(":").expect("The validity of the user input for auth mapping hasn't been checked. This is a bug"))
          .map(|(k, v)| (k.to_string(), v.to_string())).collect())
      }
    )
  }
}

#[derive(Subcommand, Clone)]
pub enum Cmd {
  /// Dumps the configuration to stdout (default) or file
  DumpConfig {
    /// The path where to save the JSON configuration
    #[arg(short = 'o', long, value_name = "PATH")]
    path: Option<String>,
  },
}
