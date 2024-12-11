
use std::str::FromStr;
use simple_logger::SimpleLogger;



mod cli;
mod configuration;

mod routeros;


use crate::routeros::{ROSAuth, ROSClient};

const MAPPING_REGEX: &str = r"(.+):(.+)";
const DDNS_ANNOTATION_TAG: &str = "ddns:";


#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = configuration::build_config();
    if config.is_err() {
        eprintln!("Configuration error: {}", config.err().unwrap());
        std::process::exit(3);
    }
    let mut config = config.unwrap();

    SimpleLogger::new()
        .with_colors(true)
        .with_level(
            log::LevelFilter::from_str(config.get_string("log_level").unwrap().as_str()).unwrap(),
        )
        .with_utc_timestamps()
        .init()
        .unwrap();

    let routeros_auth = ROSAuth::new(
        config.get_string("routeros_endpoint")?,
        config.get_string("routeros_username")?,
        config.get_string("routeros_password")?,
    );
    
    let routeros_client = ROSClient::try_from(routeros_auth)?;
    
    let interfaces = routeros_client.get_interfaces()
        .await?;
    
    interfaces.into_iter()
        .for_each(|i| {
            i.get_ddns_in_comment()
                .unwrap()
                .into_iter()
                .for_each(|ddns_line| println!("{}", ddns_line));
            // let mut line = String::new();
            // write!(&mut line, "| Id: {} ", i.id()).unwrap();
            // write!(&mut line, "Name: {}", i.name()).unwrap();
            // if let Some(comment) = i.comment() {
            //     write!(&mut line, " Comment: {}", comment).unwrap();
            // }
            // println!("{}", line);
        });
    

    Ok(())
}
