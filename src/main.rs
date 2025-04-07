use clap::Parser;
use config::ConfigError;
use log::LevelFilter;
use mikrotik_cloudflare::configuration::{Registrar, Source};
use mikrotik_cloudflare::ddns::{DDNSController, DNSClient, DNSClientNoInit, Interface, Subdomain};
use mikrotik_cloudflare::{
  configuration, db, routeros, CLIConfig, CloudFlareClient, CloudflareAuth, HTTPClient,
};
use routeros::{ROSAuth, ROSClient};
use simple_logger::SimpleLogger;
use std::collections::HashMap;
use std::fmt::Debug;
use std::process;
use std::str::FromStr;
use std::sync::Arc;
use surrealdb::{
  engine::any::{self, Any},
  engine::local::Mem,
  opt::auth::{Database, Root},
  Surreal,
};
use mikrotik_cloudflare::api::CFRecordResponse;


#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
  let cli = CLIConfig::parse();

  let (env_config, env_mapping) = configuration::from_env()?;
  let (cli_config, cli_mapping) = configuration::from_cli(&cli)?;
  let mut source_mapping: HashMap<Source, HashMap<Interface, Vec<Subdomain>>> = HashMap::new();
  source_mapping.insert(Source::CLI, cli_mapping);
  source_mapping.insert(Source::Env, env_mapping);

  // TODO: file config + mappings!
  let mut config = configuration::defaults();
  config = config.add_source(env_config);
  config = config.add_source(cli_config);
  let config = config.build()?;

  let log_level = &config.get_string("log_level").unwrap();
  SimpleLogger::new()
    .with_colors(true)
    .with_level(
      LevelFilter::from_str(log_level.as_str()).unwrap_or_else(|e| {
        eprintln!("Failed to parse log level from value `{log_level}`: {e}");
        std::process::exit(2)
      }),
    )
    .with_utc_timestamps()
    .init()
    .unwrap();

  let with_annotations = config.get_bool("annotations_support").unwrap();
  log::info!(
    "Annotation support? {}",
    with_annotations.then_some("yes").unwrap_or("no")
  );

  configuration::check_config(&config)?;

  let db_config: HashMap<String, String> = config
    .get_table("database")
    .unwrap()
    .into_iter()
    .map(|(k, v)| (k, v.to_string())) // None values?
    .collect();
  let db_config = configuration::parse_db_config(db_config)?;
  let db = db::from_config(db_config).await?;

  // ROS Client
  let ros_auth = ROSAuth::try_from(&config)?;
  let ros_client = ROSClient::new(ros_auth)?;


  let registrar = config.get::<Registrar>("registrar").unwrap();
  
  let dns_client: Arc<dyn DNSClient> = match &registrar {
    Registrar::CloudFlare => {
      let cloudflare_auth = CloudflareAuth::try_from(&config)?;
      let uninit_client = CloudFlareClient::new(HTTPClient::new(reqwest::Client::new()), cloudflare_auth);
      Arc::new(uninit_client.consolidate().await?)
    }
  };
  
  let mut ddns_controller =
    DDNSController::new(&db, ros_client, cf_client, with_annotations, source_mapping).await?;

  let with_loop = config.get_bool("loop").unwrap();
  
  let sync = match registrar {
    Registrar::CloudFlare => ddns_controller.sync::<CFRecordResponse>()
  };
  
  let r#loop = match registrar {
    Registrar::CloudFlare => ddns_controller.r#loop::<CFRecordResponse>()
  };

  if with_loop { 
    r#loop
      .await
      .map_err(|e| format!("Error iterating routine: {e}."))?
  } else {
    sync.await?;
    // And then update cloudflare
  }

  // println!("{config:#?}");
  Ok(())
}
