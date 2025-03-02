use clap::Parser;
use mikrotik_cloudflare::{configuration, db, routeros, CLIConfig, CloudFlareClient, CloudflareAuth, HTTPClient};
use simple_logger::SimpleLogger;
use std::str::FromStr;
use std::sync::Arc;
use surrealdb::opt::auth::Root;
use surrealdb::Surreal;

use routeros::{ROSAuth, ROSClient};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
  let cli = CLIConfig::parse();

  SimpleLogger::new()
    .with_colors(true)
    .with_level(cli.log_level)
    .with_utc_timestamps()
    .init()
    .unwrap();

  let db = surrealdb::engine::any::connect("ws://10.0.100.10:8000").await?;
  db.signin(Root {
    username: "root",
    password: "password",
  })
  .await?;

  db.use_ns("ddns2").use_db("ddns2").await?;
  let db = Arc::new(db);


  let init_errors = db::init(Arc::clone(&db))
      .await?
      .take_errors();
  if !init_errors.is_empty() {
    init_errors
        .into_iter()
        .for_each(|(_, e)| log::error!("Database initialization error: {e}"));
    std::process::exit(2)
  }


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
  
  let address_mapping = ros_client.insert_address_mapping().await?;

  // match &ros_client.get_ip_mapping(Arc::clone(&db), &config).await {
  //     Ok(map) => println!("{:#?}", map),
  //     Err(e) => eprintln!("{}", e)
  // }

  // println!("{:#?}", config);

  Ok(())
}
