use clap::Parser;
use simple_logger::SimpleLogger;
use std::str::FromStr;
use std::sync::Arc;
use surrealdb::Surreal;
use surrealdb::opt::auth::Root;
use mikrotik_cloudflare::{
  configuration, routeros, CLIConfig, CloudFlareClient, CloudflareAuth, HTTPClient,
};


use routeros::{ROSAuth, ROSClient};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
  let db = surrealdb::engine::any::connect("ws://10.0.100.10:8000")
      .await?;
  db.signin(Root{
    username: "root",
    password: "password"
  }).await?;

  db
      .query("BEGIN TRANSACTION")
      .query("DEFINE NAMESPACE IF NOT EXISTS ddns2;")
      .query("USE NAMESPACE ddns2")
      .query("DEFINE DATABASE IF NOT EXISTS ddns2;")
      .query("USE DATABASE ddns2")
      .query("DEFINE TABLE IF NOT EXISTS interfaces")
      .query("DEFINE TABLE IF NOT EXISTS subdomains")
      .query("DEFINE TABLE IF NOT EXISTS handles TYPE RELATION FROM interfaces TO subdomains")
      .query(r#"DEFINE FIELD OVERWRITE key ON TABLE handles VALUE <string>[in, out].sort()"#)
      .query(r#"DEFINE INDEX unique_handles ON TABLE friends_with FIELDS key UNIQUE"#)
      .query("COMMIT TRANSACTION")
      .await?;
  db.use_ns("ddns2").use_db("ddns2").await?;

  let db = Arc::new(db);

  let cli = CLIConfig::parse();
  
  SimpleLogger::new()
    .with_colors(true)
    .with_level(cli.log_level)
    .with_utc_timestamps()
    .init()
    .unwrap();

  let config = configuration::init(&cli, Arc::clone(&db)).await;
  if config.is_err() {
    log::error!("Configuration error: {}", config.err().unwrap());
    std::process::exit(3);
  }
  let config = config?;

  let cloudflare_auth = CloudflareAuth::try_from(&config)?;

  let ros_auth = ROSAuth::try_from(&config).unwrap();

  let mut cf_client =
    CloudFlareClient::new(HTTPClient::new(reqwest::Client::new()), cloudflare_auth);

  let zones = cf_client.consolidate().await;

  let ros_client = ROSClient::new(ros_auth, Arc::clone(&db))?;

  // match &ros_client.get_ip_mapping(Arc::clone(&db), &config).await {
  //     Ok(map) => println!("{:#?}", map),
  //     Err(e) => eprintln!("{}", e)
  // }

  // println!("{:#?}", config);

  Ok(())
}




