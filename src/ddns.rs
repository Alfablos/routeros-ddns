use std::cmp::Ordering;
use std::fmt::{Display, Formatter};
use std::net::ToSocketAddrs;
use std::sync::Arc;
use config::{Map, Value};
use serde::{Deserialize, Serialize};
use surrealdb::kvs::Val;
use surrealdb::{RecordId, Surreal};
use crate::routeros::{ROSAuth, ROSClient};

use crate::configuration::Source;
use crate::db::DB_INTERFACES_TABLE;

#[derive(serde::Serialize, Deserialize, Debug, Clone, Eq, Hash)]
pub struct Subdomain {
  id: RecordId,
  name: String,
  enabled: bool,
  source: Source,
  config: Option<SubdomainConfig>,
}


impl Subdomain
{
  pub fn new<S: ToString + Clone>(name: &S, source: Source) -> Self {
    Self {
      id: RecordId::from(("subdomains", name.clone().to_string())),
      name: name.to_string(),
      enabled: true,
      source,
      config: None
    }
  }
  pub fn with_config<S: ToString>(name: &S, config: SubdomainConfig, source: Source ) -> Self {
    let SubdomainConfig { ttl, proxied, comment } = config;
    Self {
      id: RecordId::from(("subdomains", name.to_string().clone())),
      name: name.to_string(),
      enabled: true,
      source,
      config: Some(SubdomainConfig { ttl, proxied, comment }) }
  }
  pub fn name(&self) -> &str {
    &self.name
  }
  pub fn config(&self) -> Option<&SubdomainConfig> {
    self.config.as_ref()
  }
  pub fn id(&self) -> &RecordId {
    &self.id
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

impl PartialEq for Subdomain {
  fn eq(&self, other: &Self) -> bool {
    self.name == other.name && self.config == other.config
  }
}



#[derive(Serialize, Deserialize, Debug, Clone, Eq, Hash)]
pub struct SubdomainConfig {
  ttl: Option<u32>,
  proxied: Option<bool>,
  comment: Option<String>
}

impl SubdomainConfig {
  pub fn new(ttl: Option<u32>, proxied: Option<bool>, comment: Option<String>) -> Self {
    Self { ttl, proxied, comment }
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
}

impl Display for SubdomainConfig {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    write!(f, "<")?;
    if let Some(ttl) = self.ttl {
      write!(f, "ttl={};",ttl)?;
    }
    if let Some(proxied) = self.proxied {
      write!(f, "proxied={};",proxied)?;
    }
    if let Some(comment) = &self.comment {
      write!(f, "comment={}",comment)?;
    }
    write!(f, ">")
  }
}


impl PartialEq for SubdomainConfig {
  fn eq(&self, other: &Self) -> bool {
    self.ttl == other.ttl &&
        self.proxied == other.proxied &&
        self.comment == other.comment
  }
}

#[derive(Serialize, Deserialize, Debug, Clone, Hash)]
pub struct Interface {
  id: RecordId,
  name: String,
  enabled: bool,
  source: Source
}

impl Interface {
  pub fn new(name: String, source: Source) -> Self {
    Interface {
      id: RecordId::from((DB_INTERFACES_TABLE, name.clone())),
      name,
      enabled: true,
      source
    }
  }
  pub fn id(&self) -> &RecordId {
    &self.id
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

impl std::fmt::Display for Interface {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    write!(f, "{}", &self.name)
  }
}

impl PartialEq<Self> for Interface {
  fn eq(&self, other: &Self) -> bool {
    self.name == other.name
        // && self.id == other.id       // Not needed since it only depends on name and table (which is a const)
        && self.source == other.source
  }
}

impl Eq for Interface {

}


#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Handles {
  id: RecordId,
  /*
    No matter what value is given to `key`,
    the field in the DB is computed as
    `VALUE <string>[in, out].sort()`;
    Not using SELECT ... OMIT in queries, since I
    could never use native methods from the SDK.
  */
  key: String,
  #[serde(rename = "in")]
  interface: RecordId,
  #[serde(rename = "out")]
  subdomain: RecordId,
  source: Source
}


impl Handles {
  pub fn new(interface_id: RecordId, subdomain_id: RecordId, source: Source) -> Self {
    let subdomain_id_key = subdomain_id.key().to_string();
    let clean_subdomain_id_key = subdomain_id_key
        .trim_start_matches('⟨')
        .trim_end_matches('⟩');
    Self {
      id: RecordId::from(("handles", clean_subdomain_id_key)),
      key: String::new(),
      interface: interface_id,
      subdomain: subdomain_id,
      source
    }
  }
  pub fn interface(&self) -> String {
    self.interface.key().to_string()
  }
  pub fn subdomain(&self) -> String {
    self.subdomain.key().to_string()
  }
  pub fn id(&self) -> &RecordId {
    &self.id
  }
}

impl Eq for Handles {}

impl PartialEq<Self> for Handles {
  fn eq(&self, other: &Self) -> bool {
    self.id.eq(&other.id)
  }
}

impl PartialOrd<Self> for Handles {
  fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
    Some(self.interface.cmp(&other.interface))
  }
}

impl Ord for Handles {
  fn cmp(&self, other: &Self) -> Ordering {
    self.interface.cmp(&other.interface)
  }
}

impl std::fmt::Display for Handles {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    write!(f,
           "{} -> handles -> {}",
           self.interface.key(),
           self.subdomain.key()
    )
  }
}


#[derive(Serialize, Deserialize)]
pub struct IPContent {
  id: RecordId,
  content: String,
  #[serde(skip_serializing)]
  ip_version: u8
}

#[derive(Serialize, Deserialize)]
pub struct HasIp {
  id: RecordId,
  #[serde(rename = "in")]
  interface: RecordId,
  #[serde(rename = "out")]
  ip: RecordId
}

