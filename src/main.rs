use std::collections::HashMap;
use clap::Parser;
use mikrotik_cloudflare::configuration::Source;
use mikrotik_cloudflare::{
  configuration, db, routeros, CLIConfig, CloudFlareClient, CloudflareAuth, HTTPClient,
};
use routeros::{ROSAuth, ROSClient};
use simple_logger::SimpleLogger;
use std::str::FromStr;
use std::sync::Arc;
use config::ConfigError;
use surrealdb::{
  engine::local::Mem,
  engine::any::{self, Any},
  opt::auth::{Database, Root},
  Surreal,
};
use surrealdb::engine::local::Db;
use mikrotik_cloudflare::db::DBAuthType;
// let db_auth = db::DBAuthType::Database(Database {
//   namespace: "ddns2",
//   database: "ddns2",
//   username: "ddns",
//   password: "passsword",
// });

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
  let cli = CLIConfig::parse();

  SimpleLogger::new()
    .with_colors(true)
    .with_level(cli.log_level)
    .with_utc_timestamps()
    .init()
    .unwrap();

  let config = configuration::init(&cli).await;
  if config.is_err() {
    log::error!("Configuration error: {}", config.err().unwrap());
    std::process::exit(3);
  }
  let config = config?;
  
  let cloudflare_auth = CloudflareAuth::try_from(&config)?;

  let ros_auth = ROSAuth::try_from(&config).unwrap();

  let mut cf_client =
      CloudFlareClient::new(HTTPClient::new(reqwest::Client::new()), cloudflare_auth);

  // let zones = cf_client.consolidate().await;

  let db: Arc<Surreal<Any>>= match config.get_string("database.type").as_ref().unwrap().as_str() {
    "internal" => {
      let db = Arc::new(any::connect("memory".to_owned()).await?);
      let jwt = db::init(Arc::clone(&db), DBAuthType::Memory, None, None).await?;
      db
    },
    "external" => {
      let db_config: HashMap<String, String> = config.get_table("database").as_ref().unwrap()
          .into_iter()
          // We know all values are strings
          .map(|(k, v)| (k.to_string(), v.to_string()))
          .collect();
      let auth_type = db_config.get("auth_type").expect("database.auth_type should be present anyway!");
      log::info!("Inferred auth type for external DB: {auth_type}");
      
      let endpoint = db_config.get("endpoint")
          .ok_or(ConfigError::NotFound("An external database is being used but no endpoint was specified".to_string()))?;
      
      let auth = DBAuthType::from_raw(
        &db_config.get("name"),
        &db_config.get("namespace"),
        &db_config.get("username"),
        &db_config.get("password")
      )?;
      
      if auth_type.ne(auth.as_str()) {
        // The user provided a level of authentication in --db-auth-type or DATABASE_AUTH_TYPE
        // that REQUIRES LESS INFO than those actually provided
        /*
          The user runs with --db-auth-type=root but also provides --db-name and --db-namespace;
          We'll perform Root authentication and create the namespace and the database the user provided.
        */
        let db = Arc::new(any::connect(endpoint).await?);
        let jwt = db::init(
          Arc::clone(&db),
          auth,
          db_config.get("name").and_then(|s| Some(s.as_str())),
          db_config.get("namespace").and_then(|s| Some(s.as_str()))
        ).await?;
        db
      } else {
        // The authentication level computed is coherent with what the user asked (or with the default given, but that's for sure)
        // We're sure that auth contains all the data required
        let db = Arc::new(any::connect(endpoint).await?);
        let jwt = db::init(
          Arc::clone(&db),
          auth,
          None, // config.get_string("database.name").ok().and_then(|s| Some(s.as_str())),
          None  // config.get_string("database.namespace").ok().and_then(|s| Some(s.as_str()))
        ).await?;
        db
      }

    }
    _ => unreachable!("It should be impossible to have values other than `internal` or `external` for database.type")
  };
  
  let ros_client = ROSClient::new(ros_auth, Arc::clone(&db))?;

  println!("{config:#?}");
  





  // match &ros_client.get_ip_mapping(Arc::clone(&db), &config).await {
  //     Ok(map) => println!("{:#?}", map),
  //     Err(e) => eprintln!("{}", e)
  // }

  // println!("{:#?}", config);

  Ok(())
}
