use crate::configuration::Source;
use crate::db;
use crate::ddns::{Handles, HasIp, IPAddress, Interface, ResolvesTo, Subdomain};
use crate::routeros::{Error as ROSError, ROSClient};
use clap::builder::PossibleValue;
use clap::{Args, ValueEnum};
use config::{Config, ConfigError, Map};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt::{write, Debug, Display, Formatter};
use std::net::ToSocketAddrs;
use std::sync::Arc;
use surrealdb::engine::any;
use surrealdb::engine::any::Any;
use surrealdb::error::Api;
use surrealdb::opt::auth::{Credentials, Database, Jwt, Namespace, Root, Signin};
use surrealdb::opt::{auth as SurrealAuth, IntoQuery};
use surrealdb::{Action, Connection, RecordId, Response, Surreal};
use url::quirks::username;

pub const DEFAULT_NAMESPACE: &str = "ddns";
pub const DEFAULT_DATABASE: &str = "ddns";

pub trait SurrealId {
  const TABLE_NAME: &'static str;
  fn id(&self) -> &RecordId;
}

#[derive(Clone, ValueEnum)]
pub enum DBLocation {
  External,
  // The user passed "internal" as a parameter
  Internal,
  // The user did not pass a parameter, so we use the default value
  InternalDefault,
}

impl DBLocation {
  pub fn to_string(&self) -> String {
    self.as_str().to_string()
  }
  pub fn as_str(&self) -> &str {
    match &self {
      DBLocation::External => "external",
      DBLocation::Internal => "internal",
      DBLocation::InternalDefault => "internal-default",
    }
  }
}

impl std::fmt::Display for DBLocation {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    match &self {
      DBLocation::External => write!(f, "external"),
      DBLocation::Internal => write!(f, "internal"),
      DBLocation::InternalDefault => write!(f, "internal-default"),
    }
  }
}

#[derive(Clone)]
pub enum DBAuthType<'a> {
  Memory,
  Root(Root<'a>),
  Database(Database<'a>),
  Namespace(Namespace<'a>),
}

impl<'a> DBAuthType<'a> {
  pub fn from_raw(
    database: &Option<&'a String>,
    namespace: &Option<&'a String>,
    username: &Option<&'a String>,
    password: &Option<&'a String>,
  ) -> Result<DBAuthType<'a>, ConfigError> {
    let username = username.ok_or(ConfigError::NotFound(
      "A username is required when external database authentication is selected".to_string(),
    ))?;
    let password = password.ok_or(ConfigError::NotFound(
      "A password is required when external database authentication is selected".to_string(),
    ))?;

    let db_auth = if let Some(database) = database {
      if let None = namespace {
        None
      } else {
        Some(DBAuthType::Database(Database {
          namespace: namespace.unwrap(),
          database,
          username,
          password,
        }))
      }
    } else {
      None
    };

    let ns_auth = namespace.and_then(|namespace| {
      Some(DBAuthType::Namespace(Namespace {
        namespace,
        username,
        password,
      }))
    });

    let root_auth = Some(DBAuthType::Root(Root { username, password }));

    // Start from the most complete
    for auth in [db_auth, ns_auth, root_auth] {
      if auth.is_some() {
        return Ok(auth.unwrap());
      }
    }

    unreachable!()
  }
  pub fn to_string(&self) -> String {
    self.as_str().to_string()
  }
  pub fn as_str(&self) -> &str {
    match &self {
      DBAuthType::Memory => "memory",
      DBAuthType::Root(_) => "root",
      DBAuthType::Database(_) => "database",
      DBAuthType::Namespace(_) => "namespace",
    }
  }
  pub async fn authenticate<C: Connection>(self, db: Arc<Surreal<C>>) -> surrealdb::Result<Jwt> {
    match self {
      DBAuthType::Memory => Ok(Jwt::from("".to_string())),
      DBAuthType::Root(a) => db.signin(a).await,
      DBAuthType::Database(a) => db.signin(a).await,
      DBAuthType::Namespace(a) => db.signin(a).await,
    }
  }
  pub fn fake_from_str(s: &'a str) -> Result<DBAuthType<'a>, String> {
    match s {
      "memory" => Ok(Self::Memory),
      "root" => Ok(Self::Root(Root {
        username: "",
        password: "",
      })),
      "namespace" => Ok(Self::Namespace(Namespace {
        namespace: "",
        username: "",
        password: "",
      })),
      "database" => Ok(Self::Database(Database {
        namespace: "",
        database: "",
        username: "",
        password: "",
      })),
      _ => Err("There's no such a db auth type.".to_string()),
    }
  }
}

impl DBAuthType<'_> {
  pub fn cmp(&self, other: &Self) -> Ordering {
    use DBAuthType::*;
    match &self {
      Memory => match other {
        Memory => Ordering::Equal,
        _ => Ordering::Greater,
      },
      Root(_) => match other {
        Memory => Ordering::Less,
        Root(_) => Ordering::Equal,
        _ => Ordering::Greater,
      },
      Namespace(_) => match other {
        Database(_) => Ordering::Greater,
        Namespace(_) => Ordering::Equal,
        _ => Ordering::Less,
      },
      Database(_) => match other {
        Database(_) => Ordering::Equal,
        _ => Ordering::Less,
      },
    }
  }
}

#[derive(Args)]
pub struct DBConfig {
  #[arg(long, visible_aliases = ["database-type"])]
  pub db_type: Option<DBLocation>,
  #[arg(long, visible_aliases = ["database-user", "db-username", "database-username"])]
  pub db_user: Option<String>,
  /// Only if you want to use an external database. Possible values are "root", "namespace", "database"
  #[arg(long, visible_aliases = ["database-auth-type", "database-authentication-type"], value_parser = [PossibleValue::new("root"), PossibleValue::new("database"), PossibleValue::new("namespace")])]
  pub db_auth_type: Option<String>,
  #[arg(long, visible_aliases = ["database-endpoint"])]
  pub db_endpoint: Option<String>,
  #[arg(long, visible_aliases = ["database-passord", "db-pass", "database-password"])]
  pub db_password: Option<String>,
  #[arg(long, visible_aliases = ["db", "db-name", "database-name", "dbname"])]
  pub database: Option<String>,
  #[arg(long, visible_aliases = ["database-namespace", "ns"])]
  pub db_namespace: Option<String>,
}

pub async fn sync_interface_mapping<C: Connection>(
  db: Arc<Surreal<C>>,
  mappings: &HashMap<Source, HashMap<Interface, Vec<Subdomain>>>,
) -> Result<(), Error> {
  use Source::*;
  // Here we're calling ros_client.check_interface_mapping() as many times as the sources
  // because merging sources first and then calling it would cause the loss of fine-grained logging
  // (for example signaling when a domain is being specified more than once using a different source with a different priority)
  // for source in [ Source::Env, Source::File, Source::CLI, Source::Annotation ] {
  for source in [Annotation, CLI, File, Env] {
    let interface_mapping = mappings.get(&source);
    if interface_mapping.is_none() {
      continue;
    }
    let interface_mapping = interface_mapping.unwrap();

    // lowest priority first
    for (interface, subdomains) in interface_mapping.iter() {
      upsert_handles_mapping(Arc::clone(&db), interface, subdomains, source).await?;
    }
    
    let db_interfaces: Vec<Interface> = db
      .query(r#"SELECT * FROM type::table($t) WHERE source == $s"#)
      .bind(("t", Interface::TABLE_NAME))
      .bind(("s", source.to_string()))
      .await?
      .take(0)?;
    let new_interfaces_names_for_source = interface_mapping
      .keys()
      .map(|i| i.name())
      .collect::<Vec<&str>>();

    // Cleanup: we're only interested if they need to be kept or not.
    // We can't use the whole &Interface since PartialEq would consider as different a
    // disabled interface with the same name
    for interface in db_interfaces {
      if !new_interfaces_names_for_source.contains(&interface.name()) {
        // cleanup_interface(Arc::clone(&db), interface.name().to_string())
        //     .await?;
        log::warn!(target: "db::sync_db", "Removing interface {} because it's no longer needed.", interface.name());
        db.delete::<Option<Interface>>(interface.id()).await?;
      }
    }
  }

  Ok(())
}

pub async fn sync_address_mapping<C: Connection>(db: Arc<Surreal<C>>, mapping: HashMap<Interface, IPAddress>) -> Result<(), Error> {
  for (interface, address) in &mapping {
    
    upsert_ip_mapping(Arc::clone(&db), interface, address).await?
  }

  let db_addresses: Vec<IPAddress> = db.select(IPAddress::TABLE_NAME)
      .await?;
  
  let device_addresses: Vec<&IPAddress> = mapping.values().collect();
  
  for address in db_addresses {
    if ! device_addresses.contains(&&address) {
      log::info!("Deleting address for interface {} because it's no longer needed", address.id().key().to_string());
      db.delete::<Option<IPAddress>>(address.id()).await?;
    }
  }
  
  
  Ok(())
}


pub async fn upsert_handles_mapping<C: Connection>(
  db: Arc<Surreal<C>>,
  interface: &Interface,
  subdomains: &Vec<Subdomain>,
  source: Source,
) -> surrealdb::Result<()> {
  let if_name = interface.to_string().clone();

  let query = format!("SELECT VALUE ->handles->subdomains.* FROM type::thing({}, $interface)", Interface::TABLE_NAME);
  let fetched_subdomains_for_if: Vec<Subdomain> = db
    .query(query)
    .bind(("interface", if_name.clone()))
    .await?
    .take::<Vec<Vec<Subdomain>>>(0)?
    .into_iter()
    .flatten()
      .filter(|s| s.source().eq(&source))   // Not filtering on DB query since interfaces might be declared via a different source
    .collect();

  // let fetched_domains_hs: HashSet<&Subdomain> = fetched_domains_for_if.into_iter().collect();
  if !fetched_subdomains_for_if.is_empty() {
    log::debug!(
      "Found the following domains for interface `{}` in database while inserting new ones (source: {source}): {}",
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
    "The following domains are required for interface `{}` (source: {source}): {}",
    &if_name,
    subdomains
      .iter()
      .map(|s| s.name())
      .collect::<Vec<&str>>()
      .join(", ")
  );

  // Delete no longer needed domains: those that are in the database but are not in this run.
  // Only looking in a specific source
  for fetched_subdomain in fetched_subdomains_for_if.into_iter()
      .filter(|s| s.source().eq(&source)){
    if !subdomains.contains(&fetched_subdomain) {
      log::info!("Deleting subdomain {fetched_subdomain} since no longer needed");
      db.delete::<Option<Subdomain>>(fetched_subdomain.id())
        .await?;
      log::info!(
        "Deleting relation {interface} -> handles -> {} since no longer needed",
        fetched_subdomain.name()
      );
      db.delete::<Option<Handles>>((Handles::TABLE_NAME, fetched_subdomain.name()))
        .await?;
      log::info!(
        "Deleting relation {interface} -> resolves_to -> {} since no longer needed",
        fetched_subdomain.name()
      );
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
        // log::warn!("Refusing to update interface `{existing}` (declared via {}) in database with one from a lower priority source ({})", existing.source(), interface.source());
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
          log::warn!("Refusing to replace existing subdomain `{}` for interface `{interface}` (declared via {}) with one from a lower priority source ({})", existing.name(), existing.source(), subdomain.source());
          continue
        }
        Ordering::Equal => {
          if subdomain.eq(&existing) {
            log::debug!("No update needed for subdomain `{subdomain}` in the database");
          } else {
            log::debug!("Updating subdomain `{subdomain}` for interface `{interface}` in the database with one with different specs from the same source ({})", subdomain.source());
            db.upsert::<Vec<Subdomain>>(Subdomain::TABLE_NAME)
              .content(subdomain.clone())
              .await?;
          }
        }
        Ordering::Greater => {
          log::warn!("Replacing subdomain `{existing}` for interface `{interface}` (declared via {}) in database with one from a higher priority source ({})", existing.source(), subdomain.source());
          db.upsert::<Vec<Subdomain>>(Subdomain::TABLE_NAME)
              .content(subdomain.clone())
              .await?;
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
        continue;
      }
    }

    if let Some(existing) = db
      .delete::<Option<Handles>>(("handles", subdomain.name()))
      .await?
    {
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

  let existing_address: Option<IPAddress> = db.select(address.id()).await?;
  if existing_address.is_some() {
    let existing_address = existing_address.unwrap();
    if existing_address.eq(address) && existing_address.enabled() == address.enabled() {
      log::trace!(
        "IP address with content `{}` on interface `{interface}` already exists, no need to update.",
        address.content()
      )
    } else {
      log::debug!(
        "Updating IP address with content `{}` on interface `{interface}`",
        address.content()
      );
      db.update::<Option<IPAddress>>(address.id())
        .content(address.clone())
        .await?;
    }
  } else {
    log::debug!(
      "Creating IP Address with content `{}` on interface `{interface}`",
      address.content()
    );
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
      db.insert::<Vec<HasIp>>(()).relation(vec![has_ip]).await?;
    }
  } else {
    log::debug!("Creating relation `{has_ip}` in the database.");
    db.insert::<Vec<HasIp>>(()).relation(vec![has_ip]).await?;
  }

  let interface_str = interface.name().to_string();
  // ResolvesTo for Subdomain managed by that interface
  let mut subdomains_for_interface = db
    .query("SELECT VALUE ->handles->subdomains.* FROM type::thing($if_table, $interface)")
    .bind(("if_table", Interface::TABLE_NAME))
    .bind(("interface", interface_str))
    .await?;
  let subdomains_for_interface: Vec<Subdomain> = subdomains_for_interface
    .take::<Vec<Vec<Subdomain>>>(0)?
    .into_iter()
    .flatten()
    .collect();

  for subdomain in subdomains_for_interface {
    let resolves_to = subdomain.make_resolve_to(address).unwrap(); // Safe unwrap
    if let Some(existing) = db.select::<Option<ResolvesTo>>(resolves_to.id()).await? {
      if !resolves_to.eq(&existing) {
        db.delete::<Option<ResolvesTo>>(existing.id()).await?;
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
async fn cleanup_interface<C: Connection>(
  db: Arc<Surreal<C>>,
  interface: String,
) -> surrealdb::Result<()> {
  log::debug!("Deleting interface `{interface}`, its subdomains, ip addresses and relations from database since no longer required");
  // Safe unwrap since the interface has just been fetched from the DB
  let interface = db
    .select::<Option<Interface>>((Interface::TABLE_NAME, &interface))
    .await?
    .unwrap();
  // Delete Handles, Subdomains, HasIP, IPAddress, ResolvesTo, CFRecord that resolves to
  // TODO: Find a way to avoid hardcoding the interfaces table!
  let mut resp = db
    .query("BEGIN TRANSACTION")
    .query(
      "DELETE type::table($s_table) WHERE $if_name IN (<-handles<-interfaces.name) RETURN BEFORE",
    )
    .query(
      "DELETE type::table($ip_table) WHERE $if_name IN (<-has_ip<-interfaces.name) RETURN BEFORE",
    )
    .query("DELETE type::thing($if_table, $if_name) RETURN BEFORE")
    .query("COMMIT TRANSACTION")
    .bind(("s_table", Subdomain::TABLE_NAME))
    .bind(("ip_table", IPAddress::TABLE_NAME))
    .bind(("if_table", Interface::TABLE_NAME))
    .bind(("if_name", interface.name().to_string()))
    .await?;

  let errors = resp.take_errors();
  if !errors.is_empty() {
    errors
      .into_iter()
      .for_each(|(_, e)| log::error!("Interface removal error: {e}"))
  }

  Ok(())
}

pub async fn init<'a, C: Connection>(
  db: Arc<Surreal<C>>,
  auth: DBAuthType<'a>,
  namespace: Option<&'a str>,
  database: Option<&'a str>,
) -> surrealdb::Result<Jwt> {
  let jwt = auth.clone().authenticate(Arc::clone(&db)).await?;

  let namespace = namespace.unwrap_or(DEFAULT_NAMESPACE);
  let database = database.unwrap_or(DEFAULT_DATABASE);

  let mut q = db.query("BEGIN TRANSACTION");

  match auth {
    DBAuthType::Memory => {
      log::info!("Using an in-memory database");
      log::debug!("Using namespace {namespace}");
      log::debug!("Using database {database}");
      q = q
        .query(format!("DEFINE NAMESPACE IF NOT EXISTS {namespace}"))
        .query(format!("USE NAMESPACE {namespace}"))
        .query(format!("DEFINE DATABASE IF NOT EXISTS {database}"))
        .query(format!("USE DATABASE {database}"));
    }
    DBAuthType::Root(_) => {
      log::info!("Using Root authentication for the external database.");
      log::debug!("Using namespace {namespace}");
      log::debug!("Using database {database}");
      q = q
        .query(format!("DEFINE NAMESPACE IF NOT EXISTS {namespace}"))
        .query(format!("USE NAMESPACE {namespace}"))
        .query(format!("DEFINE DATABASE IF NOT EXISTS {database}"))
        .query(format!("USE DATABASE {database}"));
    }
    DBAuthType::Namespace(n) => {
      log::info!("Using Namespace authentication for the external database.");
      let namespace = n.namespace; // Shadows namespace
      log::info!("Using namespace {namespace}");
      log::info!("Using database {database}");
      q = q
        .query(format!("USE NAMESPACE {namespace}"))
        .query(format!("DEFINE DATABASE IF NOT EXISTS {database}"))
        .query(format!("USE DATABASE {database}"));
    }
    DBAuthType::Database(d) => {
      log::info!("Using Database authentication for the external database.");
      let namespace = d.namespace;
      let database = d.database;
      log::info!("Using namespace {namespace}");
      log::info!("Using database {database}");
      q = q
        .query(format!("USE NAMESPACE {namespace}"))
        .query(format!("USE DATABASE {database}"));
    }
  };

  let mut q = q
      // Records: pairs with DNSRecord
      .query(r#"DEFINE TABLE OVERWRITE records SCHEMAFULL"#)
      .query(r#"DEFINE FIELD OVERWRITE cf_id ON TABLE records TYPE string"#)
      .query(r#"DEFINE FIELD OVERWRITE content ON TABLE records TYPE string ASSERT $value.is_ip()"#)
      .query(r#"DEFINE FIELD OVERWRITE name ON TABLE records TYPE string ASSERT $value.is_domain()"#)
      .query(r#"DEFINE FIELD OVERWRITE proxied ON TABLE records TYPE bool"#)
      // TTL not optional since the code will provide a default depending on the registrar defaults
      .query(r#"DEFINE FIELD OVERWRITE ttl ON TABLE records TYPE number ASSERT ($value == 1 || $value in 60..=86400)"#)
      .query(r#"DEFINE FIELD OVERWRITE comment ON TABLE records TYPE option<string>"#)
      .query(r#"DEFINE FIELD OVERWRITE type ON TABLE records TYPE string"#)
  
      // Interfaces
      .query("DEFINE TABLE OVERWRITE interfaces SCHEMAFULL")
      .query("DEFINE FIELD OVERWRITE name ON TABLE interfaces TYPE string")
      .query("DEFINE FIELD OVERWRITE enabled ON TABLE interfaces TYPE bool")
      .query(r#"DEFINE FIELD OVERWRITE source ON TABLE interfaces TYPE string ASSERT $value in [ "Annotation", "CLI", "Env", "File" ]"#)
      
      // Subdomains
      .query("DEFINE TABLE OVERWRITE subdomains SCHEMAFULL")
      .query("DEFINE FIELD OVERWRITE name ON TABLE subdomains TYPE string ASSERT $value.is_domain()")
      .query(r#"DEFINE FIELD OVERWRITE source ON TABLE subdomains TYPE string ASSERT $value in [ "Annotation", "CLI", "Env", "File" ]"#)
      .query("DEFINE FIELD OVERWRITE enabled ON TABLE subdomains TYPE bool")
      .query(r#"DEFINE FIELD OVERWRITE interface ON TABLE subdomains TYPE string"#)
      .query(r#"DEFINE FIELD OVERWRITE config ON TABLE subdomains TYPE option<object>"#)
      .query(r#"DEFINE FIELD OVERWRITE config.comment ON TABLE subdomains TYPE option<string>"#)
      // Cannot set default TTL since different registrars may have different defaults
      .query(r#"DEFINE FIELD OVERWRITE config.ttl ON TABLE subdomains TYPE option<int>"#)
      .query(r#"DEFINE FIELD OVERWRITE config.proxied ON TABLE subdomains TYPE option<bool>"#)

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
  
      // Events //
      // On delete Interface => delete subdomains
      .query(r#"
      DEFINE EVENT OVERWRITE cleanup_interface ON TABLE interfaces WHEN $event == "DELETE" THEN {
        LET $if_name = $before.id.id(); -- NOT .id (only returns the interface name, escaped if necessary)
        LET $address = type::thing("ip_addresses", $if_name);
        LET $subdomains = SELECT id FROM subdomains WHERE interface == $if_name;
  
        DELETE $address RETURN NONE;
        FOR $sub in $subdomains { DELETE $sub RETURN NONE; };
      };
      "#)
      // TODO: On delete subdomain => delete CFRecord
  
      .query("COMMIT TRANSACTION")
      .await?;

  let init_errors = q.take_errors();
  if !init_errors.is_empty() {
    init_errors
      .into_iter()
      .for_each(|(n, e)| log::error!("Database initialization error on query {}: {e}", n + 1));
    std::process::exit(2)
  }
  log::info!("Successfully initialized DB");

  db.use_ns(namespace).use_db(database).await?;

  Ok(jwt)
}

pub async fn from_config(db_config: HashMap<String, String>) -> Result<Arc<Surreal<Any>>, Error> {
  let db_type = db_config.get("type").expect(
    "No database type in config while initializing the connection. This shouldn't have happened!",
  );
  
  let db: Arc<Surreal<Any>>= match db_type.as_str() {
    "internal" => {
      let db = Arc::new(any::connect("memory".to_owned()).await?);
      let jwt = db::init(Arc::clone(&db), DBAuthType::Memory, None, None).await?;
      db
    },
    "external" => {
      let auth_type = db_config.get("auth_type").expect("database.auth_type should be present anyway at this point!");
      log::info!("User requested {auth_type} auth type for external DB.");

      let endpoint = db_config.get("endpoint")
          .ok_or(ConfigError::NotFound("An external database is being used but no endpoint was specified".to_string()))?;

      let auth = DBAuthType::from_raw(
        &db_config.get("name"),
        &db_config.get("namespace"),
        &db_config.get("user"),
        &db_config.get("password")
      )?;

      if auth_type.ne(auth.as_str()) {
        // The user provided a level of authentication in --db-auth-type or DATABASE_AUTH_TYPE
        // that REQUIRES LESS INFO than those actually provided
        // It is OK because configuration::parse_db_config() makes sure that requested authentication
        // is proper compared to the data passed in
        /*
          The user runs with --db-auth-type=root but also provides --db-name and --db-namespace;
          We'll perform Root authentication and create the namespace and the database the user provided.
        */
        let final_auth = match auth_type.as_str() {
          a @ "root" => {
            let username = db_config.get("user").unwrap().as_str();  // safe
            let password = db_config.get("password").unwrap().as_str();  // safe
            log::debug!("Trying to perform {} authentication agains external DB.", a);
            DBAuthType::Root(Root { username, password })
          }
          a @ "namespace" => {
            let username = db_config.get("user").unwrap().as_str();  // safe
            let password = db_config.get("password").unwrap().as_str();  // safe
            let namespace = db_config.get("namespace").unwrap().as_str();  // safe
            log::debug!("Trying to perform {} authentication agains external DB.", a);
            DBAuthType::Namespace(Namespace {
              namespace,
              username,
              password,
            })
          }
          
          a @ "database" => {
            let username = db_config.get("user").unwrap().as_str();  // safe
            let password = db_config.get("password").unwrap().as_str();  // safe
            let namespace = db_config.get("namespace").unwrap().as_str();  // safe
            let database = db_config.get("name").unwrap().as_str();  // safe
            log::debug!("Trying to perform {} authentication agains external DB.", a);
            DBAuthType::Database(Database {
              namespace,
              database,
              username,
              password,
            })
          }
          _ => unreachable!("Reached an impossible authentication type during authentication build. Not possible.")
        };
        let db = Arc::new(any::connect(endpoint).await?);
        let jwt = db::init(
          Arc::clone(&db),
          final_auth,
          db_config.get("namespace").and_then(|s| Some(s.as_str())),
          db_config.get("name").and_then(|s| Some(s.as_str()))
        ).await?;
        db
      } else {
        // The authentication level computed is coherent with what the user asked (or with the default given, but that's for sure)
        // We're sure that auth contains all the data required
        let db = Arc::new(any::connect(endpoint).await?);
        let _jwt = db::init(
          Arc::clone(&db),
          auth,
          // Fixes: when requested and computed auth methods are the same it's not possible to leverage
          // additional auth data as config
          db_config.get("namespace").and_then(|s| Some(s.as_str())),
          db_config.get("name").and_then(|s| Some(s.as_str()))
        ).await?;
        db
      }
    }
    v => {
      log::error!("It should be impossible to have values other than `internal` or `external` for database.type, found {v}");
      unreachable!()
    }
  };
  Ok(db)
}

#[derive(Debug)]
pub enum Error {
  DBError(surrealdb::Error),
  ROSClientError(ROSError),
  ConfigError(config::ConfigError),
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
      Error::ROSClientError(e) => write!(f, "RouterOS client error: {e}"),
      Error::ConfigError(e) => write!(f, "Configuration error for the database: {e}"),
    }
  }
}

impl From<ConfigError> for Error {
  fn from(value: ConfigError) -> Self {
    Self::ConfigError(value)
  }
}

impl std::error::Error for Error {}
