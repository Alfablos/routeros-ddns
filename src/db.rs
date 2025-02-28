use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use surrealdb::{Connection, Response, Surreal};

use crate::configuration::Source;

use crate::ddns::{
    Subdomain,
    Interface,
    Handles
};

pub const DB_INTERFACES_TABLE: &str = "interfaces";
pub const DB_SUBDOMAINS_TABLE: &str = "subdomains";
pub const DB_HANDLES_TABLE: &str = "handles";



pub async fn upsert_handles_mapping<C: Connection>(db: Arc<Surreal<C>>, interface: Interface, subdomains: &Vec<Subdomain>, source: Source) -> surrealdb::Result<()> {
    let if_name = interface.to_string().clone();
    
    let all_subdomains: HashMap<String, Subdomain> = db.select::<Vec<Subdomain>>(DB_SUBDOMAINS_TABLE)
        .await?
        .into_iter()
        .map(|s| (s.name().to_string(), s))
        .collect();
    
    let all_interfaces: Vec<Interface> = db.select(DB_INTERFACES_TABLE)
        .await?;

    let query = r#"SELECT VALUE ->handles->subdomains.* FROM type::thing(interfaces, $interface)"#;
    let fetched_subdomains_for_if: Vec<Subdomain> = db.query(query)
        .bind((DB_INTERFACES_TABLE, if_name.clone()))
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
            &fetched_subdomains_for_if.iter().map(|s| s.name()).collect::<Vec<&str>>().join(", ")
        );
    }

    // let new_domains_hs: HashSet<&Subdomain> = subdomains.into_iter().collect();
    log::debug!(
        "Received new domains to insert for interface `{}`: {}",
        &if_name,
        subdomains.iter().map(|s| s.name()).collect::<Vec<&str>>().join(", ")
    );

    
    let existing_if = all_interfaces.iter().find(|i| i.name() == interface.name());
    if existing_if.is_some() {
        let existing = existing_if.unwrap();
        // if !(existing.source() == interface.source()) {
        //     log::warn!("Replacing existing interface `{}` (declared via {}) with current one (declared via {})", existing.name(), existing.source(), interface.source())
        // }
        match interface.source().cmp(existing.source()) {
            Ordering::Greater => {
                log::warn!("Replacing existing interface `{}` (declared via {}) with one from a higher priority source ({})", existing.name(), existing.source(), interface.source());
                db.upsert::<Vec<Interface>>(DB_INTERFACES_TABLE)
                    .content(interface.clone())
                    .await?;
            }
            Ordering::Equal => {
                if &interface == existing { log::trace!("No update needed for interface `{interface}` in the database") } else {
                    log::debug!("Updating interface `{interface}` in the database with one with different specs from the same source ({})", interface.source());
                }
                db.upsert::<Vec<Interface>>(DB_INTERFACES_TABLE)
                    .content(interface.clone())
                    .await?;
            }
            Ordering::Less => {
                log::error!("Refusing to update interface `{existing}` (declared via {}) in database with one from a lower priority source ({})", existing.source(), interface.source());
                return Ok(())
            }
        }
    }
    

    for subdomain in subdomains {
        let existing: Option<&Subdomain> = all_subdomains.get(subdomain.name());
        if existing.is_some() {
            let existing = existing.unwrap();
            match subdomain.source().cmp(existing.source()) {
                Ordering::Greater => {
                    log::warn!("Replacing existing subdomain `{}` for interface `{interface}` (declared via {}) with one from a higher priority source ({})", existing.name(), existing.source(), interface.source());
                    db.upsert::<Vec<Subdomain>>(DB_SUBDOMAINS_TABLE)
                        .content(subdomain.clone())
                        .await?;
                }
                Ordering::Equal => {
                    if subdomain.eq(&existing) { log::trace!("No update needed for subdomain `{interface}` in the database") } else {
                        log::trace!("Updating subdomain `{subdomain}` for interface `{interface}` in the database with one with different specs from the same source ({})", interface.source());
                    }
                    db.upsert::<Vec<Interface>>(DB_INTERFACES_TABLE)
                        .content(interface.clone())
                        .await?;
                }
                Ordering::Less => {
                    log::error!("Refusing to update interface `{existing}` (declared via {}) in database with one from a lower priority source ({})", existing.source(), interface.source());
                    return Ok(())
                }
            }
        }
        

        let previous_handles: Option<Handles> = db.select((DB_HANDLES_TABLE, subdomain.name()))
            .await?;

        match previous_handles {
            Some(h) => log::trace!("Deleting previous `handles` relation for subdomain {} [interface = {if_name}]: {}", subdomain.name(), &h),
            None => log::trace!("No handles had been found for subdomain {}.", subdomain.name())
        }


        let _ = db.delete::<Option<Handles>>(("handles", subdomain.name()))
            .await?;

        // Recreate them
        log::trace!("Recreating `handle` relation for subdomain {}", subdomain.name());
        db.insert::<Vec<Handles>>(())
            .relation(vec![
                Handles::new(interface.id().clone(), subdomain.id().clone(), source.clone())
            ])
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