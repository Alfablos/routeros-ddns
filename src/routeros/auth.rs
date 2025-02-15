#[derive(Debug)]
pub struct ROSAuth {
    endpoint: String,
    username: String,
    password: String,
}

impl ROSAuth {
    pub fn new(address: String, username: String, password: String) -> ROSAuth {
        ROSAuth {
            endpoint: address,
            username,
            password,
        }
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
