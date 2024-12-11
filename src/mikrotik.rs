use tokio::io;
use mikrotik_rs::MikrotikDevice;

use config::Config;


pub async fn new_client(config: &Config) -> io::Result<MikrotikDevice> {
    use std::process::exit;

    let endpoint = config.get_string("routeros_endpoint");
    if endpoint.is_err() {
        log::error!("Missing RouterOS Endpoint");
        exit(2)
    }
    let endpoint = endpoint.unwrap();
    log::debug!("Connecting to RouterOS endpoint: {}", endpoint);
    
    // Defaults to "admin"
    let username = config.get_string("routeros_username").unwrap();
    
    // Defaults to ""
    let password: Option<String> = config.get("routeros_password").ok();
    
    MikrotikDevice::connect(
        endpoint,
        &username,
        password.as_deref(),
    ).await
}






