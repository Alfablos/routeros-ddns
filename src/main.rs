

use std::str::FromStr;
use clap::Parser;
use simple_logger::SimpleLogger;


use mikrotik_cloudflare::{routeros, configuration, CloudflareAuth};


use routeros::{ROSAuth, ROSClient};


#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    
    let config = configuration::build_config().await;
    if config.is_err() {
        eprintln!("Configuration error: {}", config.err().unwrap());
        std::process::exit(3);
    }
    let config = config?;

    SimpleLogger::new()
        .with_colors(true)
        .with_level(
            log::LevelFilter::from_str(config.get_string("log_level").unwrap().as_str()).unwrap(),
        )
        .with_utc_timestamps()
        .init()
        .unwrap();

    let cloudflare_auth = CloudflareAuth::try_from(&config)?;
    
    let ros_auth = ROSAuth::new(
        config.get_string("routeros_authentication.routeros_endpoint")
            .map_err(|e| e.to_string())?,
        config.get_string("routeros_authentication.routeros_username")
            .map_err(|e| e.to_string())?,
        config.get_string("routeros_authentication.routeros_password")
            .map_err(|e| e.to_string())?,
    );
    
    let cf_auth_type = config.get_string("cloudflare_authentication.type").unwrap();
    println!("{cf_auth_type}");

    // let ros_client = ROSClient::try_from(ros_auth)?;

    
    // match &ros_client.get_ip_mapping(&config).await {
    //     Ok(map) => println!("{:#?}", map),
    //     Err(e) => eprintln!("{}", e)
    // }
    
    
    
    // println!("{:#?}", config);
    
    Ok(())
}
