use config::{self, Config};

#[derive(Debug)]
pub struct ROSAuth {
    endpoint: String,
    username: String,
    password: String,
}

impl ROSAuth {
    pub fn new(endpoint: String, username: String, password: String) -> ROSAuth {
        ROSAuth { endpoint, username, password }
    }
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
    pub fn username(&self) -> &str {
        &self.username
    }
    pub fn password(&self) -> &str {
        &self.password
    }
}

impl TryFrom<&Config> for ROSAuth {
    type Error = config::ConfigError;

    fn try_from(config: &Config) -> Result<Self, Self::Error> {
        let endpoint = config.get::<String>("routeros_authentication.routeros_endpoint")?;
        let username = config.get::<String>("routeros_authentication.routeros_username")?;
        let password = config.get::<String>("routeros_authentication.routeros_password")?;

        Ok(ROSAuth { endpoint, username, password })
    }
}