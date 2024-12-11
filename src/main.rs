mod mikrotik;
mod cli;
mod configuration;

use std::error::Error;
use std::str::FromStr;
use config::{Config, ConfigBuilder};
use log::{error, warn};
use mikrotik_rs::command::CommandBuilder;
use mikrotik_rs::command::response::CommandResponse::Reply;
use mikrotik_rs::command::response::ReplyResponse;
use simple_logger::SimpleLogger;
use crate::mikrotik::new_client;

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
        .with_level(log::LevelFilter::from_str(config.get_string("log_level").unwrap().as_str()).unwrap())
        .with_utc_timestamps()
        .init()
        .unwrap();


    
    eprintln!("{config:?}");
    
    let mikrotik_client =  match new_client(&config)
        .await { 
        Ok(client) => client,
        Err(e) => {
            
            log::error!("Unable to connect to RouterOS instance: {:#?}", e);
            std::process::exit(3);
        }
    };
    
    
    
    

    
    let command = CommandBuilder::new()
        .command("/ip/address/print")
        .build();
    
    let mut response_channel = mikrotik_client.send_command(command).await;
    
    while let Some(response) = response_channel.recv().await {
        if response.is_err() { panic!("{}", response.err().unwrap()) }
        let response = response.unwrap();
        
        
        
        match response {
            Reply(reply_response) => {
                let if_name = reply_response.attributes
                    .get("interface")
                    .as_ref()
                    .unwrap()
                    .as_ref()
                    .unwrap();
                let address = reply_response.attributes
                    .get("address")
                    .as_ref()
                    .unwrap()
                    .as_ref()
                    .unwrap();
                
                println!("{} address {}", if_name, address);
            }
            _ => {}
        }
        
    }
    
    Ok(())
}
