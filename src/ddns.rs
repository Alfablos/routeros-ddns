use serde::{Deserialize, Serialize};
use crate::routeros::{ROSAuth, ROSClient};

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Domain {
  name: String,
  #[serde(flatten)]
  config: Option<DomainConfig>
}

impl Domain {
  pub fn config(&self) -> &Option<DomainConfig> {
    &self.config
  }
}


impl Domain {
  pub fn new(name: String) -> Self {
    Self { name, config: None }
  }
  pub fn with_config(name: String, config: DomainConfig) -> Self {
    let DomainConfig { ttl, proxied, comment } = config;
    Self { name, config: Some(DomainConfig { ttl, proxied, comment }) }
  }
  pub fn name(&self) -> &str {
    &self.name
  }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct DomainConfig {
  ttl: Option<u32>,
  proxied: Option<bool>,
  comment: Option<String>
}

impl DomainConfig {
  pub fn new(ttl: Option<u32>, proxied: Option<bool>, comment: Option<String>) -> Self {
    Self { ttl, proxied, comment }
  }
  pub fn ttl(&self) -> &Option<u32> {
    &self.ttl
  }
  pub fn proxied(&self) -> &Option<bool> {
    &self.proxied
  }
  pub fn comment(&self) -> &Option<String> {
    &self.comment
  }
}


