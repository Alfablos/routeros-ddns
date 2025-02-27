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



pub async fn upsert_mapping<C: Connection>(db: Arc<Surreal<C>>, interface: Interface, subdomains: &Vec<Subdomain>, source: Source) -> surrealdb::Result<()> {
    let if_name = interface.to_string().clone();
    
    let all_subdomains: HashMap<String, Subdomain> = db.select::<Vec<Subdomain>>(DB_SUBDOMAINS_TABLE)
        .await?
        .into_iter()
        .map(|s| (s.name().to_string(), s))
        .collect();
    
    let all_interfaces: Vec<Interface> = db.select(DB_INTERFACES_TABLE)
        .await?;

    let query = r#"SELECT VALUE ->handles->subdomains.* as subs FROM type::thing(interfaces, $interface)"#;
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

    log::info!("Upserting interface {}", if_name);
    
    let existing_if = all_interfaces.iter().find(|i| i.name() == interface.name());
    if existing_if.is_some() {
        let existing = existing_if.unwrap();
        if !(existing.source() == interface.source()) {
            log::warn!("Replacing existing interface `{}` (declared via {}) with current one (declared via {})", existing.name(), existing.source(), interface.source())
        }
    }
    
    db.upsert::<Vec<Interface>>("interfaces")
        .content(interface.clone())
        .await?;

    for subdomain in subdomains {
        let existing_sd: Option<&Subdomain> = all_subdomains.get(subdomain.name());
        if existing_sd.is_some() {
            let existing = existing_sd.unwrap();
            if !(existing.source() == subdomain.source()) {
                log::warn!("Replacing existing subdomain `{}` (declared via {}) with current one (declared via {})", existing.name(), existing.source(), subdomain.source())
            }
        }
        
        log::debug!("Upserting subdomain {} [interface = {if_name}]...", subdomain.name());

        let previous_handles: Option<Handles> = db.select(("handles", subdomain.name()))
            .await?;

        match previous_handles {
            Some(h) => log::trace!("Deleting previous `handles` relation for subdomain {} [interface = {if_name}]: {}", subdomain.name(), &h),
            None => log::trace!("No handles had been found for subdomain {}.", subdomain.name())
        }

        db.upsert::<Vec<Subdomain>>("subdomains")
            .content(subdomain.clone())
            .await?;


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