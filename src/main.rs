use clap::Parser;
use config::ConfigError;
use mikrotik_cloudflare::configuration::Source;
use mikrotik_cloudflare::ddns::{Interface, Subdomain};
use mikrotik_cloudflare::{
  configuration, db, routeros, CLIConfig, CloudFlareClient, CloudflareAuth, HTTPClient,
};
use routeros::{ROSAuth, ROSClient};
use simple_logger::SimpleLogger;
use std::collections::HashMap;
use std::sync::Arc;
use surrealdb::{
  engine::any::{self, Any},
  engine::local::Mem,
  opt::auth::{Database, Root},
  Surreal,
};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
  let cli = CLIConfig::parse();

  SimpleLogger::new()
    .with_colors(true)
    .with_level(cli.log_level)
    .with_utc_timestamps()
    .init()
    .unwrap();

  let (env_config, env_mapping) = configuration::from_env()?;
  let (cli_config, cli_mapping) = configuration::from_cli(&cli)?;
  let mut interface_mapping: HashMap<Source, HashMap<Interface, Vec<Subdomain>>> = HashMap::new();
  interface_mapping.insert(Source::CLI, cli_mapping);
  interface_mapping.insert(Source::Env, env_mapping);

  // TODO: file config + mappings!
  let mut config = configuration::defaults();
  config = config.add_source(env_config);
  config = config.add_source(cli_config);
  let config = config.build()?;

  let with_annotations = config.get_bool("annotations_support").unwrap();
  log::info!(
    "Annotation support? {}",
    with_annotations.then_some("yes").unwrap_or("no")
  );

  configuration::check_config(&config)?;
  
  let db_config: HashMap<String, String> = config.get_table("database").unwrap()
      .into_iter()
      .map(|(k, v)| (k, v.to_string()))   // None values?
      .collect();
  let db = db::from_config(
    configuration::parse_db_config(db_config)?
  )
  .await?;

  // ROS Client
  let ros_auth = ROSAuth::try_from(&config)?;
  let ros_client = ROSClient::new(ros_auth, Arc::clone(&db))?;

  if with_annotations {
    let router_annotations_mapping = ros_client
      .get_annontated_interface_mapping()
      .await
      .map_err(|e| {
        ConfigError::Message(format!(
          "Unable to collect interface mapping from RouterOS client: {e}"
        ))
      })?;
    interface_mapping.insert(Source::Annotation, router_annotations_mapping);
  } else {
    db.query(r#"DELETE interfaces WHERE source == "Annotation" RETURN NONE"#)
      .await
      .map_err(|e| {
        ConfigError::Message(format!(
          "Unable to cleanup DB from previous interfaces defined via annotation: {e}"
        ))
      })?;
  }
  
  ros_client.insert_address_mapping().await?;

  db::sync_db(Arc::clone(&db), &ros_client, interface_mapping)
    .await
    .map_err(|e| ConfigError::Message(format!("Failed to sync db for the first time: {e}")))?;

  let cloudflare_auth = CloudflareAuth::try_from(&config)?;


  let mut cf_client =
    CloudFlareClient::new(HTTPClient::new(reqwest::Client::new()), cloudflare_auth);

  // let zones = cf_client.consolidate().await;

  println!("{config:#?}");

  Ok(())
}
