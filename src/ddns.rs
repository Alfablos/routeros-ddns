use crate::routeros::{ROSAuth, ROSClient};
use config::{ConfigError, Map, Value};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt::{write, Display, Formatter};
use std::sync::Arc;
use futures::StreamExt;
use log::error;
use surrealdb::{Action, Connection, Error, RecordId, Surreal};
use surrealdb::engine::any::Any;
use surrealdb::method::Stream;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use crate::cloudflare::auth::{NoZones, WithZones};
use crate::cloudflare::CFRecord;
use crate::{db, CloudFlareClient};
use crate::configuration::Source;
use crate::configuration::Source::{Annotation, Env, File, CLI};
use crate::db::SurrealId;
use crate::ddns::DDNSClientError::DNSClientError;

pub struct DDNSClient<C: Connection> {
  annotations_support: bool,

  db: Arc<Surreal<C>>,
  ros_client: ROSClient,
  cf_client: Option<CloudFlareClient<WithZones>>,
  env_cli_mapping: HashMap<Source, HashMap<Interface, Vec<Subdomain>>>
}

impl<C: Connection> DDNSClient<C> {
  pub async fn new(
    db: &Arc<Surreal<C>>,
    ros_client: ROSClient,
    mut cf_client: CloudFlareClient<NoZones>,
    annotations_support: bool,
    env_cli_mapping: HashMap<Source, HashMap<Interface, Vec<Subdomain>>>
  ) -> Result<DDNSClient<C>, crate::Error> {
    let cf_client = Some(cf_client.consolidate().await?);
    
    Ok(DDNSClient {
      annotations_support,
      db: Arc::clone(db),
      ros_client,
      cf_client,
      env_cli_mapping
    })
  }

  pub async fn sync(&mut self) -> Result<(), DDNSClientError> {
    let router_addresses = self.ros_client.get_addresses()
        .await?
        .into_iter()
        .map(|a| (a.interface().to_string(), a))
        .collect();
    
    self.sync_address_mapping().await?;

    for source in [CLI, File, Env] {
      let mapping = self.env_cli_mapping.remove(&source);
      if mapping.is_none() { continue }
      let _ = self.env_cli_mapping.insert(source, self.ros_client.check_interface_mapping(&router_addresses, mapping.unwrap()).await?);
    }

    let mut annotations_mapping: HashMap<Source, HashMap<Interface, Vec<Subdomain>>> = HashMap::new();
    if self.annotations_support {
      let mapping = self.ros_client.get_annontated_interface_mapping().await?;
      let mapping = self.ros_client.check_interface_mapping(&router_addresses, mapping).await?;
      if let Some(_) = annotations_mapping.insert(Source::Annotation, mapping) {
        panic!("No data from annotations should have been inserted yet, annotations are treated as ephemeral.")
      };
    } else {
      log::info!("Making sure interfaces defined via annotation are not present since support for those is disabled.");
      self.db.query(r#"DELETE interfaces WHERE source == "Annotation" RETURN NONE"#)
          .await?;
    }


    if ! self.env_cli_mapping.is_empty() {
      log::info!("Current interface interface mapping:");
      let mut total_mappings: HashMap<&Source, &HashMap<Interface, Vec<Subdomain>>> = HashMap::new();
      total_mappings.extend(self.env_cli_mapping.iter());
      total_mappings.extend(annotations_mapping.iter());
      for (source, map) in total_mappings.iter() {
        let str_map: Vec<String> = map.iter()
            .map(|(i, s)| {
              let s_str = s.iter().map(|s| s.to_string())
                  .collect::<Vec<String>>()
                  .join(", ");
              let i = i.name();
              format!("{i} -> [ {s_str} ]")
            }).collect();
        if ! str_map.is_empty() {
          log::info!("| {source} | {}", str_map.join(" | "));
        }
      }
    }

    db::sync_interface_mapping(Arc::clone(&self.db), &self.env_cli_mapping)
        .await?;
    db::sync_interface_mapping(Arc::clone(&self.db), &annotations_mapping)
        .await?;

    Ok(())
  }
  
  pub async fn r#loop(&mut self) -> Result<(), DDNSClientError> {
    use tokio::{
      time::{ self, Duration },
      sync::mpsc
    };
    /*
      Listens for changes in:
        - Subdomains (enabled only): on new Subdomains it  fetches the related IP and creates the DNS record via the DNS client (and the db). On subdomain deletion it deletes the records via the client (and in the db)
        - IPAddresses (enabled only): On ip address change it updates records. Create => create record, Update => Update record, Disable => do nothing, Enable => check db, update if necessary
    */

    let cf_client = self.cf_client.take().unwrap();
    let db = Arc::clone(&self.db);
    tokio::spawn(async move { cf_client.listen(db).await });


    let db = Arc::clone(&self.db);
    let (ip_tx, mut ip_rx): (UnboundedSender<(Action, IPAddress)>, UnboundedReceiver<(Action, IPAddress)>) = mpsc::unbounded_channel();
    let ip_watcher = tokio::spawn(async move {
      let mut stream: Stream<Vec<IPAddress>> = db.select(IPAddress::TABLE_NAME).live().await.unwrap();
      while let Some(data) = stream.next().await {
        if data.is_err() { log::error!(target: "DDNSClient::ip_watcher", "Unable to get updates from the DB.") }
        let data = data.unwrap();
        ip_tx.send((data.action, data.data)).unwrap();
      }
    });

    let db = Arc::clone(&self.db);
    tokio::spawn(async move {
      use crate::parser;
      while let Some(message) = ip_rx.recv().await {
        let (action, ip_address): (Action, IPAddress) = message;
        let interface_name = parser::trim_escape(ip_address.id().key().to_string());
        let subdomains: Vec<Subdomain> = db.query(format!("SELECT VALUE ->handles->subdomains.* FROM type::thing({}, $interface)", Interface::TABLE_NAME))
            .bind(("interface", interface_name))
        .await.unwrap()
        .take::<Vec<Vec<Subdomain>>>("subs").unwrap()
            .into_iter()
            .flatten()
            .collect();

        match action {
          Action::Create => log::info!("Creating new records [{}] with address {}",subdomains.iter().map(|s| s.name()).collect::<Vec<&str>>().join(", ") , ip_address.content()),
          Action::Update => log::info!("Updating IP address for records [{}]. New calue: {}",subdomains.iter().map(|s| s.name()).collect::<Vec<&str>>().join(", ") , ip_address.content()),
          Action::Delete => {
            let subdomains_str = subdomains.iter().map(|s| s.name()).collect::<Vec<&str>>().join("\", \"");
            log::info!("Deleting records [{}] with old address {}",subdomains_str , ip_address.content());
            // ...
            db.query(format!(r#"DELETE {} WHERE name in [{}]"#, Subdomain::TABLE_NAME, subdomains_str)).await.unwrap();
          },
          _ => {}
        }
      }
    });

    loop {
      self.sync().await?;
      println!();
      println!();
      println!();
      time::sleep(Duration::from_secs(5)).await
    }
  }

  // TODO: Here or in "sync"?
  pub async fn sync_address_mapping(&self) -> Result<(), DDNSClientError> {
    let interfaces: Vec<Interface> = self.db.select(Interface::TABLE_NAME).await?;

    db::sync_address_mapping(Arc::clone(&self.db), self.ros_client.get_address_mapping(interfaces).await?).await?;
    Ok(())
  }

}

#[derive(Debug)]
pub enum DDNSClientError {
  RouterOSError(crate::routeros::Error),
  DBModuleError(db::Error),
  DatabaseError(surrealdb::Error),
  DNSClientError(String)
}

impl Display for DDNSClientError {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    match &self {
      DDNSClientError::RouterOSError(e) => write!(f, "RouterOS error: {e}"),
      DDNSClientError::DBModuleError(e) => write!(f, "The database module returned an error: {e}"),
      DDNSClientError::DatabaseError(e) => write!(f, "Database error: {e}"),
      DDNSClientError::DNSClientError(s) => write!(f, "The DNS client returned an error: {s}")
    }
  }
}

impl std::error::Error for DDNSClientError {}

impl From<db::Error> for DDNSClientError {
  fn from(value: db::Error) -> Self {
    Self::DBModuleError(value)
  }
}
impl From<crate::routeros::Error> for DDNSClientError {
  fn from(value: crate::routeros::Error) -> Self {
    Self::RouterOSError(value)
  }
}
impl From<surrealdb::Error> for DDNSClientError {
  fn from(value: Error) -> Self {
    Self::DatabaseError(value)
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
}

impl SubdomainConfig {
  pub fn new(ttl: Option<u32>, proxied: Option<bool>, comment: Option<String>) -> Self {
    Self {
      ttl,
      proxied,
      comment,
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
    write!(f, ">")
  }
}

impl PartialEq for SubdomainConfig {
  fn eq(&self, other: &Self) -> bool {
    self.ttl == other.ttl && self.proxied == other.proxied && self.comment == other.comment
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
  pub fn enabled(&self) -> bool { self.enabled }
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
    if ![CFRecord::TABLE_NAME, Subdomain::TABLE_NAME].contains(&entity_table) {
      return Err(format!(
        "Cannot create relation `resolves_to` between IP addresses and {entity_table}, only CFRecords and Subdomains are allowed as IN"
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
