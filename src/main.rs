

use std::str::FromStr;
use clap::Parser;
use simple_logger::SimpleLogger;


use mikrotik_cloudflare::{routeros, configuration, CloudflareAuth, CloudFlareClient, CLIConfig, HTTPClient};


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

    let config = configuration::build_config(&cli).await;
    if config.is_err() {
        eprintln!("Configuration error: {}", config.err().unwrap());
        std::process::exit(3);
    }
    let config = config?;
    
    let cloudflare_auth = CloudflareAuth::try_from(&config)?;
    
    let ros_auth = ROSAuth::try_from(&config).unwrap();
    
    let mut cf_client = CloudFlareClient::new(
        HTTPClient::new(reqwest::Client::new()), cloudflare_auth
    );
    
    let zones = cf_client.consolidate().await;

    // let ros_client = ROSClient::try_from(ros_auth)?;

    
    // match &ros_client.get_ip_mapping(&config).await {
    //     Ok(map) => println!("{:#?}", map),
    //     Err(e) => eprintln!("{}", e)
    // }
    
    
    
    // println!("{:#?}", config);
    
    Ok(())
}
