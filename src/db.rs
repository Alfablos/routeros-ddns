use std::collections::HashSet;
use std::sync::Arc;
use surrealdb::{Connection, Response, Surreal};

use crate::configuration::Source;

use crate::ddns::{
    Subdomain,
    Interface,
    Handles
};


pub async fn upsert_mapping<S: ToString, C: Connection>(db: Arc<Surreal<C>>, interface: S, subdomains: &Vec<Subdomain>, source: Source) -> surrealdb::Result<()> {
    let if_name = interface.to_string().clone();
    let interface = Interface::new(interface.to_string());

    let query = r#"SELECT VALUE ->handles->subdomains.* as subs FROM type::thing("interfaces", $interface)"#;
    let mut fetched_domains_for_if: Response = db.query(query)
        .bind(("interface", if_name.clone()))
        .await?;
    let fetched_domains_for_if: Vec<Vec<Subdomain>> = fetched_domains_for_if.take(0)?;
    let fetched_domains_for_if: Vec<&Subdomain> = fetched_domains_for_if.iter().flatten().collect();
    // let fetched_domains_hs: HashSet<&Subdomain> = fetched_domains_for_if.into_iter().collect();
    let fetched_domains_str = &fetched_domains_for_if.iter().map(|s| s.name()).collect::<Vec<&str>>().join(", ");
    log::trace!("Found the following domains for interface `{}` in database: {}", &if_name, fetched_domains_str);

    // let new_domains_hs: HashSet<&Subdomain> = subdomains.into_iter().collect();
    let new_domains_str = subdomains.iter().map(|s| s.name()).collect::<Vec<&str>>().join(", ");
    log::debug!("Received new domains to insert for interface `{}`: {}", &if_name, new_domains_str);


    log::info!("Upserting interface {}", if_name);
    db.upsert::<Vec<Interface>>("interfaces")
        .content(interface.clone())
        .await?;

    for subdomain in subdomains {
        log::debug!("Upserting subdomain {} [interface = {if_name}]...", subdomain.name());

        let previous_handles: Option<Handles> = db.select(("handles", subdomain.name()))
            .await?;

        match previous_handles {
            Some(h) => log::trace!("Deleted previous `handles` relation for subdomain {} [interface = {if_name}]: {}", subdomain.name(), &h),
            None => log::error!("No handles had been found for subdomain {}. Weird.", subdomain.name())
        }

        db.upsert::<Vec<Subdomain>>("subdomains")
            .content(subdomain.clone())
            .await?;


        log::trace!("Deleting `handles` relation for subdomain {}?", subdomain.name());
        let deleted = db.delete::<Option<Handles>>(("handles", subdomain.name()))
            .await?;
        log::trace!("`handle deletion resulted in {:?}", deleted);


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