use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt::{write, Debug, Display, Formatter};
use std::sync::Arc;
use surrealdb::{Connection, RecordId, Response, Surreal};
use surrealdb::rpc::Method::Query;
use crate::configuration::Source;
use crate::db;
use crate::ddns::{Handles, HasIp, IPAddress, Interface, ResolvesTo, Subdomain};
use crate::routeros::{ROSClient, Error as ROSError};

pub trait SurrealId {
  const TABLE_NAME: &'static str;
  fn id(&self) -> &RecordId;
}


pub async fn sync_db<C: Connection>(db: Arc<Surreal<C>>, ros_client: &ROSClient<C>, mut mappings: HashMap<Source, HashMap<Interface, Vec<Subdomain>>>) -> Result<(), Error> {
  // Here we're calling ros_client.check_interface_mapping() as many times as the sources
  // because merging sources first and then calling it would cause the loss of fine-grained logging
  // (for example signaling when a domain is being specified more than once using a different source with a different priority) 
  for source in [ Source::Env, Source::File, Source::CLI, Source::Annotation ] {
    let mapping = mappings.remove(&source);
    if mapping.is_none() { continue }
    
    let original_mapping = mapping.unwrap().clone();
    let final_mapping = ros_client.check_interface_mapping(original_mapping).await?;
    
    // lowest priority first
    for (interface, subdomains) in final_mapping {
      db::upsert_handles_mapping(Arc::clone(&db), &interface, &subdomains, source)
          .await?;
    }

  }

  let new_interfaces_names = mappings.values()
      .map(|h| h.keys().collect::<Vec<&Interface>>())
      .flatten()
      .map(|i| i.name())
      .collect::<Vec<&str>>();

  
  let db_interfaces: Vec<Interface> = db.select(Interface::TABLE_NAME).await?;

  // Cleanup: we're only interested if they need to be kept or not.
  // We can't use the whole &Interface since PartialEq would consider as different a
  // disabled interface with the same name
  for interface in db_interfaces {
    if !new_interfaces_names.contains(&interface.name()) {
      // cleanup_interface(Arc::clone(&db), interface.name().to_string())
      //     .await?;
      log::warn!(target: "db::sync_db", "Removing interface {} because it's not in `db::sync_db -> new_interfaces`", interface.name());
      db.delete::<Option<Interface>>(interface.id()).await?;
    }
  }

  // These also validate previous mappings
  ros_client.insert_interface_mapping().await?;
  ros_client.insert_address_mapping().await?;

  Ok(())
}


pub async fn upsert_handles_mapping<C: Connection>(
  db: Arc<Surreal<C>>,
  interface: &Interface,
  subdomains: &Vec<Subdomain>,
  source: Source,
) -> surrealdb::Result<()> {
  let if_name = interface.to_string().clone();



  let query = r#"SELECT VALUE ->handles->subdomains.* FROM type::thing(interfaces, $interface)"#;
  let fetched_subdomains_for_if: Vec<Subdomain> = db
    .query(query)
    .bind((Interface::TABLE_NAME, if_name.clone()))
    .await?
    .take::<Vec<Vec<Subdomain>>>(0)?
    .into_iter()
    .flatten()
    .collect();

  // let fetched_domains_hs: HashSet<&Subdomain> = fetched_domains_for_if.into_iter().collect();
  if !fetched_subdomains_for_if.is_empty() {
    log::debug!(
      "Found the following domains for interface `{}` in database while inserting new ones: {}",
      &if_name,
      &fetched_subdomains_for_if
        .iter()
        .map(|s| s.name())
        .collect::<Vec<&str>>()
        .join(", ")
    );
  }

  // let new_domains_hs: HashSet<&Subdomain> = subdomains.into_iter().collect();
  log::debug!(
    "Received new domains to insert for interface `{}`: {}",
    &if_name,
    subdomains
      .iter()
      .map(|s| s.name())
      .collect::<Vec<&str>>()
      .join(", ")
  );

  // Delete no longer needed domains
  for fetched_subdomain in fetched_subdomains_for_if {
    if !subdomains.contains(&fetched_subdomain) {
      log::info!("Deleting subdomain {fetched_subdomain} since no longer needed");
      db.delete::<Option<Subdomain>>(fetched_subdomain.id())
          .await?;
      log::info!("Deleting handles {interface} -> handles -> {} since no longer needed", fetched_subdomain.name());
      db.delete::<Option<Handles>>((Handles::TABLE_NAME, fetched_subdomain.name()))
          .await?;
      log::info!("Deleting handles {interface} -> resolves_to -> {} since no longer needed", fetched_subdomain.name());
      db.delete::<Option<ResolvesTo>>((ResolvesTo::TABLE_NAME, fetched_subdomain.name()))
          .await?;
    }
  }

  let existing_if: Option<Interface> = db.select((Interface::TABLE_NAME, interface.name())).await?;
  if existing_if.is_some() {
    let existing = existing_if.unwrap();
    // if !(existing.source() == interface.source()) {
    //     log::warn!("Replacing existing interface `{}` (declared via {}) with current one (declared via {})", existing.name(), existing.source(), interface.source())
    // }
    match interface.source().cmp(existing.source()) {
      Ordering::Greater => {
        log::warn!("Replacing existing interface `{}` (declared via {}) with one from a higher priority source ({})", existing.name(), existing.source(), interface.source());
        db.upsert::<Vec<Interface>>(Interface::TABLE_NAME)
            .content(interface.clone())
            .await?;
      }
      Ordering::Equal => {
        if interface.eq(&existing) {
          log::debug!("No update needed for interface `{interface}` in the database")
        } else {
          log::debug!("Updating interface `{interface}` in the database with one with different specs from the same source ({})", interface.source());
          db.upsert::<Vec<Interface>>(Interface::TABLE_NAME)
              .content(interface.clone())
              .await?;
        }
      }
      Ordering::Less => {
        log::error!("Refusing to update interface `{existing}` (declared via {}) in database with one from a lower priority source ({})", existing.source(), interface.source());
        // Do nothing with the interface, but see if domains declared via lower priority source are to be inserted/updated
      }
    }
  } else {
    db.create::<Option<Interface>>(interface.id())
        .content(interface.clone())
        .await?;
  }

  for subdomain in subdomains {
    let all_subdomains: HashMap<String, Subdomain> = db
        .select::<Vec<Subdomain>>(Subdomain::TABLE_NAME)
        .await?
        .into_iter()
        .map(|s| (s.name().to_string(), s))
        .collect();
    
    let existing: Option<&Subdomain> = all_subdomains.get(subdomain.name());
    if existing.is_some() {
      let existing = existing.unwrap();
      match subdomain.source().cmp(existing.source()) {
        Ordering::Less => {
          log::warn!("Replacing existing subdomain `{}` for interface `{interface}` (declared via {}) with one from a higher priority source ({})", existing.name(), existing.source(), interface.source());
          db.upsert::<Vec<Subdomain>>(Subdomain::TABLE_NAME)
              .content(subdomain.clone())
              .await?;
        }
        Ordering::Equal => {
          if subdomain.eq(&existing) {
            log::debug!("No update needed for subdomain `{subdomain}` in the database");
          } else {
            log::debug!("Updating subdomain `{subdomain}` for interface `{interface}` in the database with one with different specs from the same source ({})", interface.source());
            db.upsert::<Vec<Subdomain>>(Subdomain::TABLE_NAME)
                .content(subdomain.clone())
                .await?;
          }
        }
        Ordering::Greater => {
          log::error!("Refusing to update subdomain `{existing}` for interface `{interface}` (declared via {}) in database with one from a higher priority source ({})", existing.source(), subdomain.source());
          continue;
        }
      }
    } else {
      db.create::<Option<Subdomain>>(subdomain.id())
          .content(subdomain.clone())
          .await?;
    }

    

    let existing_handles: Option<Handles> =
      db.select((Handles::TABLE_NAME, subdomain.name())).await?;
    let new_handles = Handles::new(
      interface.id().clone(),
      subdomain.id().clone(),
      source.clone(),
    );

    if let Some(existing_handles) = existing_handles {
      if existing_handles.eq(&new_handles) {
        log::debug!("No need to create or update {existing_handles} in the database");
        continue
      }
    }

    if let Some(existing) = db
      .delete::<Option<Handles>>(("handles", subdomain.name()))
      .await? {
      log::debug!("Deleted relation {existing}");
    }

    log::debug!("Creating relation {new_handles}");
    db.insert::<Vec<Handles>>(())
      .relation(vec![new_handles])
      .await?;
  }

  // Uncomment this only if you want a single interface to be managed by a single source
  // log::debug!("Previous domains on interface {}: {}", if_name, fetched_domains_str);
  // log::debug!("New domains on interface {}: {}", if_name, new_domains_str);
  // let subdomains_difference = fetched_domains_hs.difference(&new_domains_hs);
  // dbg!(&subdomains_difference);
  // for s in subdomains_difference {
  //     if !new_domains_hs.contains(s) {
  //         log::info!("Deleting {} [interface = `{}`]", s.name(), if_name);
  //         db.delete::<Option<Subdomain>>(("subdomains", s.name()))
  //             .await?;
  //     }
  // }

  Ok(())
}

/// Maps interfaces and subdomains to IP addresses
// TODO: replace with event, the IPAddress must contain the interface name
pub async fn upsert_ip_mapping<C: Connection>(
  db: Arc<Surreal<C>>,
  interface: &Interface,
  address: &IPAddress,
) -> surrealdb::Result<()> {
  let _: Interface = db
    .select((Interface::TABLE_NAME, interface.name()))
    .await?
    .unwrap(); // The interface has to exist, it's a bug otherwise

  let existing_address: Option<IPAddress> = db
    .select(address.id())
    .await?;
  if existing_address.is_some() {
    if existing_address.unwrap().eq(address) {
      log::trace!(
        "IP address with content `{}` on interface `{interface}` already exists, no need to update.",
        address.content()
      )
    } else {
      log::debug!("Updating IP address with content `{}` on interface `{interface}`", address.content());
      db.update::<Option<IPAddress>>(address.id())
        .content(address.clone())
        .await?;
    }
  } else {
    log::debug!("Creating IP Address with content `{}` on interface `{interface}`", address.content());
    db.create::<Option<IPAddress>>(IPAddress::TABLE_NAME)
      .content(address.clone())
      .await?;
  }

  // HasIP for Interface
  let has_ip = HasIp::new(interface, address.id());

  let existing_has_ip: Option<HasIp> = db.select((HasIp::TABLE_NAME, interface.name())).await?;
  if existing_has_ip.is_some() {
    if existing_has_ip.unwrap().eq(&has_ip) {
      log::trace!("No need to update relation `{has_ip}`");
    } else {
      db.delete::<Option<HasIp>>(has_ip.id()).await?;
      db.insert::<Vec<HasIp>>(())
        .relation(vec![has_ip])
        .await?;
    }
  } else {
    log::debug!("Creating relation `{has_ip}` in the database.");
    db.insert::<Vec<HasIp>>(())
        .relation(vec![has_ip]).await?;
  }

  let interface_str = interface.name().to_string();
  // ResolvesTo for Subdomain managed by that interface
  let mut subdomains_for_interface = db.query("SELECT VALUE ->handles->subdomains.* FROM type::thing($if_table, $interface)")
      .bind(("if_table", Interface::TABLE_NAME))
      .bind(("interface", interface_str))
      .await?;
  let subdomains_for_interface: Vec<Subdomain> = subdomains_for_interface.take::<Vec<Vec<Subdomain>>>(0)?
      .into_iter()
      .flatten()
      .collect();

  for subdomain in subdomains_for_interface {
    let resolves_to = subdomain.make_resolve_to(address).unwrap(); // Safe unwrap
    if let Some(existing) = db.select::<Option<ResolvesTo>>(resolves_to.id())
        .await? {
      if !resolves_to.eq(&existing) {
        dbg!(&resolves_to); dbg!(&existing);
        db.delete::<Option<ResolvesTo>>(existing.id())
            .await?;
        log::info!("Deleted mapping {existing} from database");
      }
    }
    db.insert::<Vec<ResolvesTo>>(())
        .relation(vec![resolves_to])
        .await?;
  }
  
  Ok(())
}

// let's insert a @ddns(test2.mydomain.com<ttl=99;proxied=false>,    tetetetetetest.mydomain.com)
// TODO: replace with event
async fn cleanup_interface<C: Connection>(db: Arc<Surreal<C>>, interface: String) -> surrealdb::Result<()> {
  log::debug!("Deleting interface `{interface}`, its subdomains, ip addresses and relations from database since no longer required");
  // Safe unwrap since the interface has just been fetched from the DB
  let interface = db.select::<Option<Interface>>((Interface::TABLE_NAME, &interface)).await?.unwrap();
    // Delete Handles, Subdomains, HasIP, IPAddress, ResolvesTo, CFRecord that resolves to
    // TODO: Find a way to avoid hardcoding the interfaces table!
    let mut resp = db
        .query("BEGIN TRANSACTION")
        .query("DELETE type::table($s_table) WHERE $if_name IN (<-handles<-interfaces.name) RETURN BEFORE")
        .query("DELETE type::table($ip_table) WHERE $if_name IN (<-has_ip<-interfaces.name) RETURN BEFORE")
        .query("DELETE type::thing($if_table, $if_name) RETURN BEFORE")
        .query("COMMIT TRANSACTION")
        .bind(("s_table", Subdomain::TABLE_NAME))
        .bind(("ip_table", IPAddress::TABLE_NAME))
        .bind(("if_table", Interface::TABLE_NAME))
        .bind(("if_name", interface.name().to_string()))
        .await?;

  dbg!(&resp);
  let errors = resp.take_errors();
  if !errors.is_empty() {
    errors.into_iter()
        .for_each(|(_, e)| log::error!("Interface removal error: {e}"))
  }

  Ok(())
}



pub async fn init<C: Connection>(db: Arc<Surreal<C>>) -> surrealdb::Result<Response>{
  db
      .query("BEGIN TRANSACTION")
      .query("DEFINE NAMESPACE IF NOT EXISTS ddns2")
      .query("USE NAMESPACE ddns2")
      .query("DEFINE DATABASE IF NOT EXISTS ddns2")
      .query("USE DATABASE ddns2")
      // Records
      .query(r#"DEFINE TABLE OVERWRITE records SCHEMAFULL"#)
      .query(r#"DEFINE FIELD OVERWRITE cf_id ON TABLE records TYPE string"#)
      .query(r#"DEFINE FIELD OVERWRITE content ON TABLE records TYPE string ASSERT $value.is_ip()"#)
      .query(r#"DEFINE FIELD OVERWRITE name ON TABLE records TYPE string"#)
      .query(r#"DEFINE FIELD OVERWRITE proxied ON TABLE records TYPE bool"#)
      // .query(r#"DEFINE FIELD OVERWRITE tags ON TABLE records TYPE array<string>"#)
      .query(r#"DEFINE FIELD OVERWRITE ttl ON TABLE records TYPE number ASSERT ($value == 1 || $value in 60..=86400)"#)
      .query(r#"DEFINE FIELD OVERWRITE comment ON TABLE records TYPE string"#)
      .query(r#"DEFINE FIELD OVERWRITE type ON TABLE records TYPE string"#)

      .query("DEFINE TABLE OVERWRITE interfaces")
      .query("DEFINE TABLE OVERWRITE subdomains")
      
      // Handle
      .query("DEFINE TABLE OVERWRITE handles TYPE RELATION FROM interfaces TO subdomains")
      .query("DEFINE FIELD OVERWRITE key ON TABLE handles VALUE <string>[in, out].sort()")
      .query("DEFINE INDEX OVERWRITE unique_handles ON TABLE handles FIELDS key UNIQUE")
      
      // IP Addresses
      .query("DEFINE TABLE OVERWRITE ip_addresses SCHEMAFULL")
      .query("DEFINE FIELD OVERWRITE content ON TABLE ip_addresses TYPE string ASSERT $value.is_ip()")
      .query("DEFINE FIELD OVERWRITE enabled ON TABLE ip_addresses TYPE bool")
      .query("DEFINE FIELD OVERWRITE version ON TABLE ip_addresses VALUE IF content.is_ipv4() THEN { 4 } ELSE { 6 } END")
      
      // HasIP
      .query("DEFINE TABLE OVERWRITE has_ip TYPE RELATION FROM interfaces TO ip_addresses")
      .query("DEFINE FIELD OVERWRITE key ON TABLE has_ip VALUE <string>[in, out].sort()")
      .query("DEFINE INDEX OVERWRITE unique_has_ip ON TABLE has_ip FIELDS key UNIQUE")
      
      // ResolvesTo
      .query("DEFINE TABLE OVERWRITE resolves_to TYPE RELATION FROM records | subdomains TO ip_addresses")
      .query("DEFINE FIELD OVERWRITE key ON TABLE resolves_to VALUE <string>[in, out].sort()")
      .query("DEFINE INDEX OVERWRITE unique_resolves_to ON TABLE resolves_to FIELDS key UNIQUE")
      .query(r#"
      DEFINE EVENT OVERWRITE cleanup_interface ON TABLE interfaces WHEN $event == "DELETE" THEN {
        LET $if_name = $before.id.id(); -- NOT .id (only returns the interface name, escaped if necessary)
        LET $address = type::thing("ip_addresses", $if_name);
        LET $subdomains = SELECT id FROM subdomains WHERE interface == $if_name;

        DELETE $address RETURN NONE;
        FOR $sub in $subdomains { DELETE $sub RETURN NONE; };
      };
      "#)
      .query("COMMIT TRANSACTION")
      .await
}

#[derive(Debug)]
pub enum Error {
  DBError(surrealdb::Error),
  ROSClientError(ROSError)
}

impl From<ROSError> for Error {
  fn from(value: ROSError) -> Self {
    Self::ROSClientError(value)
  }
}

impl From<surrealdb::Error> for Error {
  fn from(value: surrealdb::Error) -> Self {
    Self::DBError(value)
  }
}

impl Display for Error {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    match &self {
      Error::DBError(e) => write!(f, "Database error: {e}"),
      Error::ROSClientError(e) => write!(f, "RouterOS client error: {e}")
    }
  }
}

impl std::error::Error for Error {}