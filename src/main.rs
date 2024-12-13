use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::process;
use std::str::FromStr;
use simple_logger::SimpleLogger;
use crate::ddns::DDNS;

mod cli;
mod configuration;

mod routeros;
mod ddns;


use routeros::{ROSAuth, ROSClient};
use crate::routeros::Error;

const MAPPING_REGEX: &str = r"(.+):(.+)";
const DDNS_ANNOTATION_TAG_STR: &str = "ddns:";


#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = configuration::build_config();
    if config.is_err() {
        eprintln!("Configuration error: {}", config.err().unwrap());
        std::process::exit(3);
    }
    let config = config.unwrap();

    SimpleLogger::new()
        .with_colors(true)
        .with_level(
            log::LevelFilter::from_str(config.get_string("log_level").unwrap().as_str()).unwrap(),
        )
        .with_utc_timestamps()
        .init()
        .unwrap();

    let ros_auth = ROSAuth::new(
        config.get_string("routeros_endpoint")
            .map_err(|e| e.to_string())?,
        config.get_string("routeros_username")
            .map_err(|e| e.to_string())?,
        config.get_string("routeros_password")
            .map_err(|e| e.to_string())?,
    );

    let ros_client = ROSClient::try_from(ros_auth)?;


    
    match &ros_client.get_ip_mapping(&config).await {
        Ok(map) => println!("{:#?}", map),
        Err(e) => eprintln!("{}", e)
    }
    
    
    println!("mapping from config:");
    println!("{:?}", config.get_table("interface_mapping").unwrap());


    Ok(())
}
