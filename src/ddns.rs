use crate::routeros::{ROSAuth, ROSClient};

pub struct DDNS {
    routeros_client: ROSClient,
    config: config::Config,
}

impl DDNS {
    pub fn new(config: config::Config) -> Result<Self, String> {
        let routeros_auth = ROSAuth::new(
            config
                .get_string("routeros_endpoint")
                .map_err(|e| e.to_string())?,
            config
                .get_string("routeros_username")
                .map_err(|e| e.to_string())?,
            config
                .get_string("routeros_password")
                .map_err(|e| e.to_string())?,
        );

        let routeros_client = ROSClient::try_from(routeros_auth).map_err(|e| e.to_string())?;

        Ok(Self {
            routeros_client,
            config,
        })
    }
}
