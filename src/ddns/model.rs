use crate::configuration::Source;
use serde::{Deserialize, Serialize};
use std::fmt::{Display, Formatter};

#[derive(Serialize, Deserialize, Debug, Clone, Eq, PartialEq, Hash)]
pub struct Subdomain {
  name: String,
  interface: String,
  enabled: bool,
  source: Source,
  config: Option<SubdomainConfig>,
}

impl Subdomain {
  pub fn new(name: String, interface: String, source: Source) -> Self {
    Self {
      name,
      interface,
      enabled: true,
      source,
      config: None,
    }
  }

  pub fn with_config(
    name: String,
    interface: String,
    config: SubdomainConfig,
    source: Source,
  ) -> Self {
    Self {
      config: Some(config),
      ..Self::new(name, interface, source)
    }
  }

  pub fn name(&self) -> &str {
    &self.name
  }

  pub fn interface(&self) -> &str {
    &self.interface
  }

  pub fn config(&self) -> Option<&SubdomainConfig> {
    self.config.as_ref()
  }

  pub fn source(&self) -> &Source {
    &self.source
  }

  pub fn enabled(&self) -> bool {
    self.enabled
  }

  pub fn enable(&mut self) {
    self.enabled = true;
  }

  pub fn disable(&mut self) {
    self.enabled = false;
  }
}

impl Display for Subdomain {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    write!(f, "{}", self.name)?;
    if let Some(config) = &self.config {
      write!(f, "{}", config)?;
    }
    Ok(())
  }
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, Eq, PartialEq, Hash)]
pub struct SubdomainConfig {
  ttl: Option<u32>,
  proxied: Option<bool>,
  comment: Option<String>,
  no_delete: Option<bool>,
}

impl SubdomainConfig {
  pub fn new(
    ttl: Option<u32>,
    proxied: Option<bool>,
    comment: Option<String>,
    no_delete: Option<bool>,
  ) -> Self {
    Self {
      ttl,
      proxied,
      comment,
      no_delete,
    }
  }

  pub fn ttl(&self) -> &Option<u32> {
    &self.ttl
  }

  pub fn proxied(&self) -> &Option<bool> {
    &self.proxied
  }

  pub fn comment(&self) -> Option<&String> {
    self.comment.as_ref()
  }

  pub fn no_delete(&self) -> Option<bool> {
    self.no_delete
  }
}

impl Display for SubdomainConfig {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    write!(f, "<")?;
    let mut separator = "";
    if let Some(ttl) = self.ttl {
      write!(f, "{separator}ttl={ttl}")?;
      separator = ";";
    }
    if let Some(proxied) = self.proxied {
      write!(f, "{separator}proxied={proxied}")?;
      separator = ";";
    }
    if let Some(comment) = &self.comment {
      write!(f, "{separator}comment={comment}")?;
      separator = ";";
    }
    if let Some(no_delete) = self.no_delete {
      write!(f, "{separator}NoDelete={no_delete}")?;
    }
    write!(f, ">")
  }
}

#[derive(Serialize, Deserialize, Debug, Clone, Eq, PartialEq, Hash)]
pub struct Interface {
  name: String,
  enabled: bool,
  source: Source,
}

impl Interface {
  pub fn new(name: String, source: Source) -> Self {
    Self {
      name,
      enabled: true,
      source,
    }
  }

  pub fn name(&self) -> &str {
    &self.name
  }

  pub fn source(&self) -> &Source {
    &self.source
  }

  pub fn enabled(&self) -> bool {
    self.enabled
  }

  pub fn enable(&mut self) {
    self.enabled = true;
  }

  pub fn disable(&mut self) {
    self.enabled = false;
  }
}

impl Display for Interface {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    write!(f, "{}", self.name)
  }
}
