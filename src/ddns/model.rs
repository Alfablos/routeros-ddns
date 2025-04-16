use crate::configuration::Source;
use crate::db::SurrealId;
use serde::{Deserialize, Serialize};
use std::arch::x86_64::__get_cpuid_max;
use std::cmp::Ordering;
use std::fmt::{Display, Formatter};
use surrealdb::RecordId;
use crate::ddns::ToDNSRecord;

// Generic, for DB
#[derive(Serialize, Deserialize, Debug)]
pub struct DNSRecord {
  pub id: RecordId,
  pub server_id: String,
  pub content: String,
  pub comment: Option<String>,
  pub name: String,
  // Not supported by all DNS servers
  pub proxied: Option<bool>,
  #[serde(default)]
  pub tags: Vec<String>,
  #[serde(default)]
  pub ttl: Option<u32>,
  pub r#type: String,
  pub no_delete: bool,
}

impl DNSRecord {
  pub fn set_server_id(&mut self, server_id: String) {
    self.server_id = server_id;
  }
  pub fn set_no_delete(&mut self, no_delete: bool) {
    self.no_delete = no_delete
  }
}

impl SurrealId for DNSRecord {
  const TABLE_NAME: &'static str = "records";

  fn id(&self) -> &RecordId {
    &self.id
  }
}


impl From<Box<dyn ToDNSRecord + Send>> for DNSRecord {
  fn from(value: Box<dyn ToDNSRecord + Send>) -> Self {
    Self {
      id: RecordId::from((DNSRecord::TABLE_NAME, value.name())),
      server_id: value.id().to_string(),
      content: value.content().to_string(),
      comment: value.comment().and_then(|c| Some(c.to_string())),
      name: value.name().to_string(),
      proxied: value.proxied().clone(),
      tags: value.tags().clone(),
      ttl: value.ttl(),
      r#type: value.r#type().to_string(),
      no_delete: true,  // Placeholder must be set manually according to the subdomain configuration
    }
  }
}


#[derive(serde::Serialize, Deserialize, Debug, Clone, Eq, Hash)]
pub struct Subdomain {
  id: RecordId,
  name: String,
  interface: String,
  enabled: bool,
  source: Source,
  config: Option<SubdomainConfig>,
}

impl SurrealId for Subdomain {
  const TABLE_NAME: &'static str = "subdomains";
  fn id(&self) -> &RecordId {
    &self.id
  }
}

impl CanResolveTo for Subdomain {
  fn enity_dns_name(&self) -> &str {
    &self.name
  }
  fn table(&self) -> &str {
    self.id.table()
  }
}

impl Subdomain {
  pub fn new(name: String, interface: String, source: Source) -> Self {
    Self {
      id: RecordId::from(("subdomains", name.clone().to_string())),
      name: name.to_string(),
      interface: interface.to_string(),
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
    let SubdomainConfig {
      ttl,
      proxied,
      comment,
      no_delete,
    } = config;
    Self {
      id: RecordId::from(("subdomains", name.to_string().clone())),
      name,
      interface,
      enabled: true,
      source,
      config: Some(SubdomainConfig {
        ttl,
        proxied,
        comment,
        no_delete,
      }),
    }
  }
  pub fn name(&self) -> &str {
    &self.name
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
  /// Returns whether the program is allowed to delete DNS records on IP removal
  pub fn delete_ok(&self) -> bool {
    if let Some(config) = self.config.as_ref() {
      !config.no_delete
    } else {
      false // Defaults no avoid deleting records
    }
  }
  pub fn disable(&mut self) {
    self.enabled = false;
  }
  pub fn make_resolve_to(&self, address: &IPAddress) -> Result<ResolvesTo, String> {
    ResolvesTo::new(self, address)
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
    self.name == other.name
      && self.config == other.config
      && self.interface == other.interface
      && self.enabled == other.enabled
  }
}

#[derive(Serialize, Deserialize, Debug, Clone, Eq, Hash)]
pub struct SubdomainConfig {
  ttl: Option<u32>,
  proxied: Option<bool>,
  comment: Option<String>,
  no_delete: bool,
}

impl SubdomainConfig {
  pub fn new(
    ttl: Option<u32>,
    proxied: Option<bool>,
    comment: Option<String>,
    no_delete: bool,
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
}

impl Display for SubdomainConfig {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    write!(f, "<")?;
    if let Some(ttl) = self.ttl {
      write!(f, "ttl={};", ttl)?;
    }
    if let Some(proxied) = self.proxied {
      write!(f, "proxied={};", proxied)?;
    }
    if let Some(comment) = &self.comment {
      write!(f, "comment={}", comment)?;
    }
    write!(f, "NoDelete={}", self.no_delete)?;
    write!(f, ">")
  }
}

impl PartialEq for SubdomainConfig {
  fn eq(&self, other: &Self) -> bool {
    self.ttl == other.ttl
      && self.proxied == other.proxied
      && self.comment == other.comment
      && self.no_delete == other.no_delete
  }
}

#[derive(Serialize, Deserialize, Debug, Clone, Hash)]
pub struct Interface {
  id: RecordId,
  name: String,
  enabled: bool,
  source: Source,
}

impl crate::db::SurrealId for Interface {
  const TABLE_NAME: &'static str = "interfaces";
  fn id(&self) -> &RecordId {
    &self.id
  }
}

impl Interface {
  pub fn new(name: String, source: Source) -> Self {
    Interface {
      id: RecordId::from((Interface::TABLE_NAME, name.clone())),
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
            && self.enabled == other.enabled
  }
}

impl Eq for Interface {}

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
  #[serde(skip_serializing)]
  key: String,
  #[serde(rename = "in")]
  interface: RecordId,
  #[serde(rename = "out")]
  subdomain: RecordId,
  source: Source,
}

impl SurrealId for Handles {
  const TABLE_NAME: &'static str = "handles";
  fn id(&self) -> &RecordId {
    &self.id
  }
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
      source,
    }
  }
  pub fn interface(&self) -> String {
    self.interface.key().to_string()
  }
  pub fn subdomain(&self) -> String {
    self.subdomain.key().to_string()
  }
}

impl Eq for Handles {}

impl PartialEq<Self> for Handles {
  fn eq(&self, other: &Self) -> bool {
    self.id == other.id
      && self.subdomain == other.subdomain
      && self.interface == other.interface
      && self.source == other.source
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
    write!(
      f,
      "{} -> handles -> {}",
      self.interface.key(),
      self.subdomain.key()
    )
  }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct IPAddress {
  id: RecordId,
  #[serde(skip_serializing, skip_deserializing)]
  name: String,
  content: String,
  enabled: bool,
  // The IP version will be assigned by the database in insert
  #[serde(skip_serializing)]
  version: u8,
}

impl SurrealId for IPAddress {
  const TABLE_NAME: &'static str = "ip_addresses";
  fn id(&self) -> &RecordId {
    &self.id
  }
}

impl IPAddress {
  pub fn new(content: String, interface: &str, enabled: bool) -> Self {
    let id = RecordId::from((IPAddress::TABLE_NAME, interface));
    Self {
      id,
      name: interface.to_string(),
      content,
      enabled,
      version: 0,
    }
  }
  pub fn content(&self) -> &str {
    &self.content
  }
  pub fn name(&self) -> &str {
    &self.name
  }
  pub fn enabled(&self) -> bool {
    self.enabled
  }
  pub fn version(&self) -> u8 {
    self.version
  }
}

impl PartialEq for IPAddress {
  // Excludes the `version` field
  fn eq(&self, other: &Self) -> bool {
    self.id == other.id && self.content == other.content
  }
}

impl Eq for IPAddress {}

#[derive(Serialize, Deserialize)]
pub struct HasIp {
  id: RecordId,
  #[serde(rename = "in")]
  interface: RecordId,
  #[serde(rename = "out")]
  ip_address: RecordId,
  /*
    No matter what value is given to `key`,
    the field in the DB is computed as
    `VALUE <string>[in, out].sort()`;
    Not using SELECT ... OMIT in queries, since I
    could never use native methods from the SDK.
  */
  #[serde(skip_serializing)]
  key: String,
}

impl SurrealId for HasIp {
  const TABLE_NAME: &'static str = "has_ip";
  fn id(&self) -> &RecordId {
    &self.id
  }
}

impl HasIp {
  pub fn new(interface: &Interface, ip_address: &RecordId) -> Self {
    let id = RecordId::from((HasIp::TABLE_NAME, interface.name()));
    let interface = interface.id().clone();
    Self {
      id,
      interface,
      ip_address: ip_address.clone(),
      key: "".to_string(),
    }
  }
}

impl PartialEq<Self> for HasIp {
  // Excludes the `key` field
  fn eq(&self, other: &Self) -> bool {
    self.id == other.id && self.ip_address == other.ip_address && self.interface == other.interface
  }
}

impl Eq for HasIp {}

impl std::fmt::Display for HasIp {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    write!(
      f,
      "{} -> has_ip -> {}",
      self.interface.key(),
      self.ip_address.key()
    )
  }
}

pub trait CanResolveTo: SurrealId {
  fn enity_dns_name(&self) -> &str;
  fn table(&self) -> &str;
}

#[derive(Serialize, Deserialize, Debug)]
pub struct ResolvesTo {
  id: RecordId,
  // Both a CFRecord and a Subdomain can resolve to an IP
  #[serde(rename = "in")]
  entity: RecordId,
  #[serde(rename = "out")]
  ip_address: RecordId,
  /*
    No matter what value is given to `key`,
    the field in the DB is computed as
    `VALUE <string>[in, out].sort()`;
    Not using SELECT ... OMIT in queries, since I
    could never use native methods from the SDK.
  */
  key: String,
}

impl SurrealId for ResolvesTo {
  const TABLE_NAME: &'static str = "resolves_to";
  fn id(&self) -> &RecordId {
    &self.id
  }
}

impl ResolvesTo {
  pub fn new<R: CanResolveTo>(entity: &R, address: &IPAddress) -> Result<Self, String> {
    let entity_table = entity.table();
    if ! Subdomain::TABLE_NAME.eq(entity_table) {
      return Err(format!(
                "Cannot create relation `resolves_to` between IP addresses and {entity_table}, only Subdomains are allowed as IN"
            ));
    }
    Ok(Self {
      id: RecordId::from((ResolvesTo::TABLE_NAME, entity.enity_dns_name())),
      entity: entity.id().clone(),
      ip_address: address.id.clone(),
      key: "".to_string(),
    })
  }
}

impl PartialEq for ResolvesTo {
  // Excludes the `key` field
  fn eq(&self, other: &Self) -> bool {
    self.id == other.id && self.entity == other.entity && self.ip_address == other.ip_address
  }
}

impl Eq for ResolvesTo {}

impl std::fmt::Display for ResolvesTo {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    write!(
      f,
      "{} -> has_ip -> {}",
      self.entity.key(),
      self.ip_address.key()
    )
  }
}
