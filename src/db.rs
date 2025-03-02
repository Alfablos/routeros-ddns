use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fmt::{write, Display, Formatter};
use std::sync::Arc;
use surrealdb::{Connection, RecordId, Response, Surreal};

use crate::configuration::Source;

use crate::ddns::{CanResolveTo, Handles, HasIp, IPAddress, Interface, ResolvesTo, Subdomain};

pub trait SurrealId {
  const TABLE_NAME: &'static str;
  fn id(&self) -> &RecordId;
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
    log::trace!(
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

  let existing_if: Option<Interface> = db.select((Interface::TABLE_NAME, interface.name())).await?;
  if existing_if.is_some() {
    let existing = existing_if.unwrap();
    // if !(existing.source() == interface.source()) {
    //     log::warn!("Replacing existing interface `{}` (declared via {}) with current one (declared via {})", existing.name(), existing.source(), interface.source())
    // }
    match interface.source().cmp(existing.source()) {
      Ordering::Greater => {
        log::warn!("Replacing existing interface `{}` (declared via {}) with one from a higher priority source ({})", existing.name(), existing.source(), interface.source());
      }
      Ordering::Equal => {
        if interface.eq(&existing) {
          log::trace!("No update needed for interface `{interface}` in the database")
        } else {
          log::debug!("Updating interface `{interface}` in the database with one with different specs from the same source ({})", interface.source());
        }
      }
      Ordering::Less => {
        log::error!("Refusing to update interface `{existing}` (declared via {}) in database with one from a lower priority source ({})", existing.source(), interface.source());
        return Ok(());
      }
    }
  }

  db.upsert::<Vec<Interface>>(Interface::TABLE_NAME)
    .content(interface.clone())
    .await?;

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
        Ordering::Greater => {
          log::warn!("Replacing existing subdomain `{}` for interface `{interface}` (declared via {}) with one from a higher priority source ({})", existing.name(), existing.source(), interface.source());
        }
        Ordering::Equal => {
          if subdomain.eq(&existing) {
            log::trace!("No update needed for subdomain `{subdomain}` in the database");
            log::info!("No update needed for subdomain `{subdomain}` in the database");
          } else {
            log::trace!("Updating subdomain `{subdomain}` for interface `{interface}` in the database with one with different specs from the same source ({})", interface.source());
            log::info!("Updating subdomain `{subdomain}` for interface `{interface}` in the database with one with different specs from the same source ({})", interface.source());
          }
        }
        Ordering::Less => {
          log::error!("Refusing to update subdomain `{existing}` for interface `{interface}` (declared via {}) in database with one from a lower priority source ({})", existing.source(), interface.source());
          continue;
        }
      }
    }

    db.upsert::<Vec<Subdomain>>(Subdomain::TABLE_NAME)
      .content(subdomain.clone())
      .await?;

    let existing_handles: Option<Handles> =
      db.select((Handles::TABLE_NAME, subdomain.name())).await?;
    let new_handles = Handles::new(
      interface.id().clone(),
      subdomain.id().clone(),
      source.clone(),
    );

    if let Some(existing_handles) = existing_handles {
      if existing_handles.eq(&new_handles) {
        log::trace!("No need to create or update {existing_handles} in the database");
        log::info!("No need to create or update {existing_handles} in the database");
        continue
      }
    }

    let _ = db
      .delete::<Option<Handles>>(("handles", subdomain.name()))
      .await?;

    log::trace!("Creating relation {new_handles} in the database");
    log::info!("Creating relation {new_handles} in the database");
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
    .select((IPAddress::TABLE_NAME, address.content()))
    .await?;
  if existing_address.is_some() {
    if existing_address.unwrap().eq(address) {
      log::trace!(
        "IP address with content `{}` already exists, no need to update.",
        address.content()
      )
    } else {
      log::trace!("Updating IP address with content `{}`", address.content());
      db.update::<Option<IPAddress>>((IPAddress::TABLE_NAME, address.content()))
        .content(address.clone())
        .await?;
    }
  } else {
    log::debug!("Creating IP Address with content `{}`", address.content());
    db.create::<Option<IPAddress>>((IPAddress::TABLE_NAME, address.content()))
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
      
      // IP Addresse
      .query("DEFINE TABLE OVERWRITE ip_addresses SCHEMAFULL")
      .query("DEFINE FIELD OVERWRITE content ON TABLE ip_addresses TYPE string ASSERT $value.is_ip()")
      .query("DEFINE FIELD OVERWRITE version ON TABLE ip_addresses VALUE IF content.is_ipv4() THEN { 4 } ELSE { 6 } END")
      
      // HasIP
      .query("DEFINE TABLE OVERWRITE has_ip TYPE RELATION FROM interfaces TO ip_addresses")
      .query("DEFINE FIELD OVERWRITE key ON TABLE has_ip VALUE <string>[in, out].sort()")
      .query("DEFINE INDEX OVERWRITE unique_has_ip ON TABLE has_ip FIELDS key UNIQUE")
      
      // ResolvesTo
      .query("DEFINE TABLE OVERWRITE resolves_to TYPE RELATION FROM records | subdomains TO ip_addresses")
      .query("DEFINE FIELD OVERWRITE key ON TABLE resolves_to VALUE <string>[in, out].sort()")
      .query("DEFINE INDEX OVERWRITE unique_resolves_to ON TABLE resolves_to FIELDS key UNIQUE")
      .query("COMMIT TRANSACTION")
      .await
}