use crate::cloudflare::auth::{NoZones, WithZones};
use crate::configuration::Source;
use crate::configuration::Source::{Env, File, CLI};
use crate::db::SurrealId;
pub use crate::ddns::model::{
  CanResolveTo, Handles, HasIp, IPAddress, Interface, ResolvesTo, Subdomain, SubdomainConfig,
};
use crate::routeros::{ROSAuth, ROSClient};
use crate::{db, CloudFlareClient, DNSRecord, HTTPClientError};
use async_trait::async_trait;
use config::{ConfigError, Map, Value};
use futures::StreamExt;
use log::error;
use serde::{Deserialize, Serialize};
use std::any::Any;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fmt::{format, write, Display, Formatter};
use std::sync::Arc;
use surrealdb::method::Stream;
use surrealdb::{Action, Connection, Error, RecordId, Surreal};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};

pub(crate) mod model;

#[async_trait]
pub trait DNSClient {
  // fn ensure(&self, record: &DNSRecord) -> Result<(), DNSClientError>;
  // fn ensure_list(&self, list: &[DNSRecord]) -> Result<(), DNSClientError>;
  async fn to_records(
    &self,
    subdomains: &[Subdomain],
  ) -> Result<Vec<Box<dyn ToDNSRecord + Send>>, DNSClientError>;
  async fn create(
    &self,
    subdomains: &[(Subdomain, IPAddress)],
  ) -> Result<Vec<Box<dyn ToDNSRecord + Send>>, DNSClientError>;
}

pub trait ToDNSRecord {
  fn id(&self) -> &str;
  fn name(&self) -> &str;
  fn content(&self) -> &str;
  fn tags(&self) -> &Vec<String>;
  fn ttl(&self) -> Option<u32>;
  fn proxied(&self) -> &Option<bool>;
  fn r#type(&self) -> &String;
  fn comment(&self) -> Option<&String>;
}

pub struct DDNSController<C: Connection, D: DNSClient + ?Sized> {
  annotations_support: bool,
  // rate_limiter:
  db: Arc<Surreal<C>>,
  ros_client: ROSClient,
  dns_client: Arc<D>,
  env_cli_mapping: HashMap<Source, HashMap<Interface, Vec<Subdomain>>>,
}

impl<C: Connection, D: DNSClient + ?Sized> DDNSController<C, D> {
  pub fn new(
    db: &Arc<Surreal<C>>,
    ros_client: ROSClient,
    dns_client: Arc<D>,
    annotations_support: bool,
    env_cli_mapping: HashMap<Source, HashMap<Interface, Vec<Subdomain>>>,
  ) -> DDNSController<C, D> {
    DDNSController {
      annotations_support,
      db: Arc::clone(db),
      ros_client,
      dns_client,
      env_cli_mapping,
    }
  }

  pub async fn sync(&mut self) -> Result<(), DDNSControllerError> {
    let router_addresses = self
      .ros_client
      .get_addresses()
      .await?
      .into_iter()
      .map(|a| (a.interface().to_string(), a))
      .collect();

    for source in [CLI, File, Env] {
      let mapping = self.env_cli_mapping.remove(&source);
      if mapping.is_none() {
        continue;
      }
      let _ = self.env_cli_mapping.insert(
        source,
        self
          .ros_client
          .check_interface_mapping(&router_addresses, mapping.unwrap())
          .await?,
      );
    }

    let mut annotations_mapping: HashMap<Source, HashMap<Interface, Vec<Subdomain>>> =
      HashMap::new();
    if self.annotations_support {
      let mapping = self.ros_client.get_annontated_interface_mapping().await?;
      let mapping = self
        .ros_client
        .check_interface_mapping(&router_addresses, mapping)
        .await?;
      if let Some(_) = annotations_mapping.insert(Source::Annotation, mapping) {
        panic!("No data from annotations should have been inserted yet, annotations are treated as ephemeral.")
      };
    } else {
      log::info!("Making sure interfaces defined via annotation are not present since support for those is disabled.");
      self
        .db
        .query(r#"DELETE interfaces WHERE source == "Annotation" RETURN NONE"#)
        .await?;
    }

    if !self.env_cli_mapping.is_empty() {
      log::info!("Current interface interface mapping:");
      let mut total_mappings: HashMap<&Source, &HashMap<Interface, Vec<Subdomain>>> =
        HashMap::new();
      total_mappings.extend(self.env_cli_mapping.iter());
      total_mappings.extend(annotations_mapping.iter());
      for (source, map) in total_mappings.iter() {
        let str_map: Vec<String> = map
          .iter()
          .map(|(i, s)| {
            let s_str = s
              .iter()
              .map(|s| s.to_string())
              .collect::<Vec<String>>()
              .join(", ");
            let i = i.name();
            format!("{i} -> [ {s_str} ]")
          })
          .collect();
        if !str_map.is_empty() {
          log::info!("| {source} | {}", str_map.join(" | "));
        }
      }
    }

    db::sync_interface_mapping(Arc::clone(&self.db), &self.env_cli_mapping).await?;
    db::sync_interface_mapping(Arc::clone(&self.db), &annotations_mapping).await?;
    self.sync_address_mapping().await?;

    let enabled_subdomains: Vec<Subdomain> = self
      .db
      .query(r#"SELECT * from type::table($st) WHERE enabled == true"#)
      .bind(("st", Subdomain::TABLE_NAME))
      .await?
      .take(0)?;

    // Fetch existing records from Cloudflare and convert them to DB records
    log::debug!("Fetching records for subdomains");
    let existing: Vec<Box<dyn ToDNSRecord + Send>> = (&self.dns_client)
      .to_records(&enabled_subdomains)
      .await
      .map_err(|e| DDNSControllerError::DNSClientError(e.to_string()))?;

    // And try to insert it. It's ok if it already exists!
    let existing_to_records = self
      .reconcile_records(existing, &enabled_subdomains)
      .await?;

    let existing_string: HashSet<String> =
      existing_to_records.iter().map(|r| r.name.clone()).collect();

    for r in existing_to_records {
      /*
        BIG TODO: if the record exists on the server AND IT'S DIFFERENT from desired, UPDATE IT!
      */
      let res = self.db.insert::<Option<DNSRecord>>(r.id()).content(r).await;
      if res.is_err() {
        eprintln!("{}", res.unwrap_err().to_string()); // TODO: handle this better
      }
    }

    // Have the DNS client create non-existing records
    let subs_to_create: Vec<&Subdomain> = enabled_subdomains
      .iter()
      .filter(|s| !existing_string.contains(s.name()))
      .collect();

    let mut to_create: Vec<(Subdomain, IPAddress)> = Vec::with_capacity(subs_to_create.len());

    for sub in subs_to_create {
      let address: Vec<IPAddress> = (&self.db)
        .query(
          r#"SELECT VALUE ->resolves_to->ip_addresses.* FROM ONLY type::thing("subdomains", $sub)"#,
        )
        .bind(("sub", sub.name().to_string()))
        .await?
        .take(0)?;
      if address.len() > 1 {
        log::error!(
          "Found multiple addresses for domain {}. This shouldn't have happened.",
          sub.name()
        );
        continue;
      }
      if address.is_empty() {
        log::error!(
          "Could not find address for domain {}. This shouldn't have happened.",
          sub.name()
        );
        panic!("");
        continue;
      }
      let address = address.get(0).unwrap().clone();
      to_create.push((sub.clone(), address));
    }

    let created = self
      .dns_client
      .create(&to_create)
      .await
      .map_err(|e| {
        DDNSControllerError::DNSClientError(format!("Error creating DNS records on server: {e}"))
      })?
      .into_iter()
      .map(DNSRecord::from);

    // write on db
    for record in created {
      let name = record.id().key().to_string();
      if let Err(e) = (&self.db)
        .create::<Option<DNSRecord>>(record.id())
        .content(record)
        .await
      {
        log::error!("Error inserting record in DB after creation on server: {e}");
        continue;
      }
      log::debug!("Created Record for {} in the database.", name)
    }

    Ok(())
  }

  pub async fn r#loop(&mut self) -> Result<(), DDNSControllerError> {
    use tokio::{
      sync::mpsc,
      time::{self, Duration},
    };
    /*
      Listens for changes in:
        - Subdomains (enabled only): on new Subdomains it  fetches the related IP and creates the DNS record via the DNS client (and the db). On subdomain deletion it deletes the records via the client (and in the db)
        - IPAddresses (enabled only): On ip address change it updates records. Create => create record, Update => Update record, Disable => do nothing, Enable => check db, update if necessary
    */

    let cc_client = Arc::clone(&self.dns_client);
    let db = Arc::clone(&self.db);
    // tokio::spawn(async move { cclient.listen(db).await });

    // Subdomains handler //

    // Ip address handler //
    let db = Arc::clone(&self.db);
    let (ip_tx, mut ip_rx): (
      UnboundedSender<(Action, IPAddress)>,
      UnboundedReceiver<(Action, IPAddress)>,
    ) = mpsc::unbounded_channel();
    let ip_watcher = tokio::spawn(async move {
      let mut stream: Stream<Vec<IPAddress>> =
        db.select(IPAddress::TABLE_NAME).live().await.unwrap();
      while let Some(data) = stream.next().await {
        if data.is_err() {
          log::error!(target: "DDNSClient::ip_watcher", "Unable to get updates from the DB.")
        }
        let data = data.unwrap();
        ip_tx.send((data.action, data.data)).unwrap();
      }
    });

    let db = Arc::clone(&self.db);
    let cclient = Arc::clone(&self.dns_client);
    tokio::spawn(async move {
      use crate::parser;
      while let Some(message) = ip_rx.recv().await {
        let (action, ip_address): (Action, IPAddress) = message;
        log::error!("Address: {}", ip_address.content());
        let interface_name = parser::trim_escape(ip_address.id().key().to_string());
        log::error!("Interface: {}", interface_name);
        let subdomains: Vec<Subdomain> = db
          .query(format!(
            "SELECT VALUE ->handles->subdomains.* FROM type::thing({}, $interface)",
            Interface::TABLE_NAME
          ))
          .bind(("interface", interface_name))
          .await
          .unwrap()
          .take::<Vec<Vec<Subdomain>>>(0)
          .unwrap()
          .into_iter()
          .flatten()
          .collect();
        log::error!("Subdomains: {:?}", subdomains);

        match action {
          Action::Create => {
            log::info!(
              "Creating new records [{}] with address {}",
              subdomains
                .iter()
                .map(|s| s.name())
                .collect::<Vec<&str>>()
                .join(", "),
              ip_address.content()
            );
            // let records = db.create ...
            // cclient.create_multiple(&subdomains, &ip_address);
            // db.create records
          }

          // The UPDATE case MUST handle the DISABLED case: if an address is disabled it must not be updated
          Action::Update => {
            if ip_address.enabled() {
              log::info!(
                "Updating IP address for records [ {} ]. New value: {}",
                subdomains
                  .iter()
                  .map(|s| s.name())
                  .collect::<Vec<&str>>()
                  .join(", "),
                ip_address.content()
              );
              // let records = db.select ...
              // cclient.update_multiple(&subdomains, &ip_address);
              // db.update records
            } else {
              log::info!(
                "Address {} was disabled, not updating DNS records",
                ip_address.name()
              );
            }
          }
          Action::Delete => {
            let mut to_delete: Vec<&Subdomain> = vec![];

            for sub in &subdomains {
              log::warn!(
                "Deleting record {} with old address {} as NoDelete=false",
                sub,
                ip_address.content()
              );
              // let record = db.select
              if sub.delete_ok() {
                to_delete.push(sub);
              } // use record
            }

            if !to_delete.is_empty() {
              // cclient.delete_multiple(&records)
            }
          }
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
  pub async fn sync_address_mapping(&self) -> Result<(), DDNSControllerError> {
    let interfaces: Vec<Interface> = self.db.select(Interface::TABLE_NAME).await?;

    db::sync_address_mapping(
      Arc::clone(&self.db),
      self.ros_client.get_address_mapping(interfaces).await?,
    )
    .await?;
    Ok(())
  }

  /// Builds DNSRecords starting from a response from the server.
  /// It cannot blindly create a DNSRecord, it has to compare what's
  /// already present with our desired configuration for that subdomain
  async fn reconcile_records<R: ToDNSRecord + Send + ?Sized>(
    &self,
    srv_records: Vec<Box<R>>,
    subdomains: &[Subdomain],
  ) -> surrealdb::Result<Vec<DNSRecord>> {
    let mut records: Vec<DNSRecord> = Vec::with_capacity(srv_records.len());
    let mut subs_map: HashMap<&str, &Subdomain> =
      subdomains.iter().map(|s| (s.name(), s)).collect();

    for srv_record in srv_records {
      let subdomain = subs_map.remove(srv_record.name()).unwrap(); // Must exist
      let subdomain_cfg = &subdomain.config();
      let name = subdomain.name().to_string();
      let address: Vec<IPAddress> = self
        .db
        .query(
          r#"SELECT VALUE ->resolves_to->ip_addresses.* FROM ONLY type::thing("subdomains", $s)"#,
        )
        .bind(("s", name))
        .await?
        .take(0)?;
      // TODO: this errored once, fix
      let address = address
        .get(0)
        .expect(format!("Subdomain {} must have an IP address", srv_record.name()).as_str());
      records.push(DNSRecord {
        id: RecordId::from((DNSRecord::TABLE_NAME, subdomain.name())),
        server_id: srv_record.id().to_string(),
        content: address.content().to_string(),
        comment: subdomain_cfg.and_then(|c| c.comment().and_then(|c| Some(c.to_string()))),
        name: subdomain.name().to_string(),
        proxied: subdomain_cfg.and_then(|c| *c.proxied()),
        tags: srv_record.tags().clone(),
        ttl: subdomain_cfg.and_then(|c| *c.ttl()).or(srv_record.ttl()),
        r#type: if address.version() == 4 {
          "A".to_string()
        } else {
          "AAAA".to_string()
        },
        no_delete: !subdomain.delete_ok(),
      })
    }
    Ok(records)
  }
}

#[derive(Debug)]
pub enum DDNSControllerError {
  RouterOSError(crate::routeros::Error),
  DBModuleError(db::Error),
  DatabaseError(surrealdb::Error),
  DNSClientError(String),
}

impl Display for DDNSControllerError {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    match &self {
      DDNSControllerError::RouterOSError(e) => write!(f, "RouterOS error: {e}"),
      DDNSControllerError::DBModuleError(e) => {
        write!(f, "The database module returned an error: {e}")
      }
      DDNSControllerError::DatabaseError(e) => write!(f, "Database error: {e}"),
      DDNSControllerError::DNSClientError(s) => write!(f, "The DNS client returned an error: {s}"),
    }
  }
}

impl std::error::Error for DDNSControllerError {}

impl From<db::Error> for DDNSControllerError {
  fn from(value: db::Error) -> Self {
    Self::DBModuleError(value)
  }
}
impl From<crate::routeros::Error> for DDNSControllerError {
  fn from(value: crate::routeros::Error) -> Self {
    Self::RouterOSError(value)
  }
}
impl From<surrealdb::Error> for DDNSControllerError {
  fn from(value: Error) -> Self {
    Self::DatabaseError(value)
  }
}

#[derive(Debug)]
pub enum DNSClientError {
  AuthError(String),
  ZoneNotFound(String),
  DuplicatedZone(String),
  ParseError(String),
  DeserializationError(serde_json::Error),
  HTTPError(HTTPClientError),
}

impl Display for DNSClientError {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    match self {
      DNSClientError::AuthError(s) => write!(f, "DDNS Client - Auth error: {s}"),
      DNSClientError::ZoneNotFound(s) => write!(f, "DDNS Client - Zone `{s}` was not found."),
      DNSClientError::DuplicatedZone(s) => {
        write!(f, "DDNS Client - Zone `{s}` already exists in mappings")
      }
      DNSClientError::ParseError(s) => write!(
        f,
        "DDNS Client - Error parsing authentication data from given structure: {s}"
      ),
      DNSClientError::DeserializationError(e) => {
        write!(f, "DDNS Client - Unable to deserialize reponse: {e}")
      }
      DNSClientError::HTTPError(e) => write!(f, "DDNS Client - HTTP error: {e}"),
    }
  }
}

impl std::error::Error for DNSClientError {}

impl From<DNSClientError> for crate::Error {
  fn from(value: DNSClientError) -> Self {
    Self::DNSError(value)
  }
}
