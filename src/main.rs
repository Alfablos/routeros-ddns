use clap::Parser;
use config::{Config, ConfigError};
use log::LevelFilter;
use mikrotik_cloudflare::api::CFRecordResponse;
use mikrotik_cloudflare::configuration::{DNSServer, Source};
use mikrotik_cloudflare::ddns::{DDNSController, Interface, Subdomain};
use mikrotik_cloudflare::dns::DNSClient;
use mikrotik_cloudflare::{
  configuration, db, routeros, CLIConfig, CloudFlareClient, CloudflareAuth};
use routeros::{ROSAuth, ROSClient};
use simple_logger::SimpleLogger;
use std::collections::HashMap;
use std::path::Path;
use std::process;
use std::str::FromStr;
use std::sync::Arc;
use surrealdb::{
  engine::any::{self, Any},
  engine::local::Mem,
  opt::auth::{Database, Root},
  Surreal,
};
use tokio::io::AsyncWriteExt;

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

  if let Some(command) = cli.command {
    match command {
      configuration::cli::Cmd::DumpConfig { path } => {
        let config_str = dump_config(config).await?;

        match path {
          None => println!("{config_str}"),
          Some(p) => {
            let mut config_dump = tokio::fs::OpenOptions::new()
              .write(true)
              .read(false)
              .create(true)
              .append(false)
              .open(p)
              .await?;

            config_dump.write_all(config_str.as_bytes()).await?
          }
        }
      }
    }
    std::process::exit(0);
  }


  let log_level = &config.get_string("log_level")
    .expect("`log_level` should have a default value in the configuration!");
  SimpleLogger::new()
    .with_colors(true)
    .with_level(
      LevelFilter::from_str(log_level.as_str()).unwrap_or_else(|e| {
        eprintln!("Failed to parse log level from value `{log_level}`: {e}");
        std::process::exit(2)
      }),
    )
    .with_utc_timestamps()
    .init()?;

  let with_annotations = config.get_bool("annotations_support")
    .expect("`annotations_support` should have a default value in the configuration!");
  log::info!(
    "Annotation support? {}",
    with_annotations.then_some("yes").unwrap_or("no")
  );

  configuration::check_config(&config)?;

  let db_config: HashMap<String, String> = config
    .get_table("database")?
    .into_iter()
    .map(|(k, v)| (k, v.to_string())) // None values?
    .collect();
  let db_config = configuration::parse_db_config(db_config)?;
  let db = db::from_config(db_config).await?;

  // ROS Client
  let ros_auth = ROSAuth::try_from(&config)?;
  let ros_client = ROSClient::new(ros_auth)?;

  let dns_server: &DNSServer = &config.get::<DNSServer>("dns_server")?;

  let dns_client: Arc<dyn DNSClient> = match dns_server {
    DNSServer::CloudFlare => {
      let cloudflare_auth = CloudflareAuth::try_from(&config)?;
      let mut uninit_client =
        CloudFlareClient::new(cloudflare_auth);
      Arc::new(uninit_client.fetch_zones().await?)
    }
  };

  let mut ddns_controller = DDNSController::new(
    &db,
    ros_client,
    dns_client,
    with_annotations,
    source_mapping,
  );



  let with_loop = config.get_bool("loop")
    .expect("`loop` should have a default value in the configuration!");

  if with_loop {
    ddns_controller
      .r#loop()
      .await
      .map_err(|e| format!("Error iterating routine: {e}."))?
  } else {
    ddns_controller.sync().await?;
  }

  Ok(())
}


async fn dump_config(config: Config) -> anyhow::Result<String> {
  let object_config = config.try_deserialize::<HashMap<String, serde_json::Value>>()?;
  serde_json::to_string_pretty(&object_config).map_err(serde_json::error::Error::into)
}
