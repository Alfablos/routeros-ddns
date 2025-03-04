use super::{ROS_API_ADDRESS_PATH, ROS_API_INTERFACE_PATH};
use crate::ddns::{IPAddress, Interface, Subdomain};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use config::Map;
use ipnetwork::Ipv4Network;
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use reqwest::{Client as HttpClient, Method, Response, StatusCode};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::format;
use std::net::Ipv4Addr;
use std::sync::Arc;
use surrealdb::{Connection, Surreal};
use surrealdb::opt::IntoQuery;
use url::Url;

use crate::routeros::address::ROSIpAddress;
use crate::routeros::auth::ROSAuth;
use crate::routeros::interface::ROSInterface;
use crate::routeros::Error;

use crate::configuration::Source;
use crate::{db::{self, SurrealId}, HClient};

#[derive(Deserialize)]
struct InterfaceNameResponse {
  name: String,
}

impl InterfaceNameResponse {
  fn inner(self) -> String {
    self.name
  }
}

/// Reads from RouterOS and
/// 1. Writes on the DB the mapping between interfaces and subdomains.
/// 2. Writes on the DB the mapping between interfaces and IP addresses.
pub struct ROSClient<C: Connection> {
  endpoint: String,
  client: HttpClient,
  db: Arc<Surreal<C>>,
}

impl<C: Connection> ROSClient<C> {
  pub fn new(ros_auth: ROSAuth, db: Arc<Surreal<C>>) -> Result<Self, Error> {
    let endpoint = ros_auth.endpoint().trim_end_matches('/').to_owned();
    let username = ros_auth.username();
    let password = ros_auth.password();

    if !endpoint.starts_with("https://") {
      return Err(Error::UnimplementedProtocol("HTTP".into()));
    }

    let mut header_map = HeaderMap::new();

    let base64_auth = BASE64_STANDARD.encode(username.to_owned() + ":" + password);
    let auth_header_value_string = "Basic ".to_owned() + &base64_auth;
    let mut auth_header = HeaderValue::from_str(&auth_header_value_string).unwrap();
    auth_header.set_sensitive(true);
    header_map.insert(AUTHORIZATION, auth_header);
    header_map.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

    let client = HttpClient::builder()
      .https_only(true)
      .danger_accept_invalid_certs(true)
      .default_headers(header_map)
      .build()
      .map_err(|e| Error::HTTPClientBuildError(e.to_string()))?;

    Ok(Self {
      endpoint,
      client,
      db,
    })
  }

  /// Syncs new annotation-sourced subdomains with existing ones, deleting those which are no longer needed
  pub async fn sync() {
    let existing = "SELECT VALUE name FROM subdomains WHERE source == \"annotations\"";

  }

  // These check if:
  // an IP address is available for interface, otherwise they disable interfaces, subdomains and addresses (if the address is available but disabled)

  pub async fn check_ip_mapping(mut mapping: HashMap<Interface, IPAddress>) {}
  pub async fn check_interface_mapping(&self, mut mapping: HashMap<Interface, Vec<Subdomain>>) -> Result<HashMap<Interface, Vec<Subdomain>>, Error> {
    let addresses: HashMap<String, ROSIpAddress> = self.get_addresses().await?
        .into_iter()
        .map(|a| (a.interface().to_string(), a))
        .collect();

    let router_interfaces: HashMap<String, ROSInterface> = self.get_interfaces().await?;
    let mut final_mapping: HashMap<Interface, Vec<Subdomain>> = HashMap::with_capacity(mapping.len());

    // Is the interface in the router?
    // Is the interface enabled?
    //   If so, does it have an IP address?
    for (interface, subdomains) in mapping.iter_mut() {
      let mut interface = interface.clone();
      let in_router = router_interfaces.get(interface.name());
      if in_router.is_none() {
        log::warn!("Interface `{interface}` declared in {} is not (yet?) present on the router, storing it as disabled. The mapping will not be effective until the interface shows up and acquires an IP address.", interface.source());
        interface.disable();
        subdomains.iter_mut().for_each(|s| s.disable())
      } else {
        let in_router = in_router.unwrap();
        if !in_router.enabled() {
          log::warn!("Storing interface {interface} as disabled since it is disabled on the router");
          interface.disable();
          subdomains.iter_mut()
              .for_each(Subdomain::disable)
        }
      }
      
      
      if let Some(address) = addresses.get(interface.name()) {
        if !address.enabled() {
          log::warn!("Storing interface {interface} as disabled since its IP address is disabled");
          interface.disable();
          subdomains.iter_mut()
              .for_each(Subdomain::disable)
        }
      } else {
        log::warn!("Storing interface {interface} as disabled since it has no IP address");
        interface.disable();
        subdomains.iter_mut()
            .for_each(Subdomain::disable)
      }
      final_mapping.insert(interface, subdomains.clone());
    }

    Ok(final_mapping)
  }

  pub async fn insert_address_mapping(&self) -> Result<(), Error> {
    for (interface, address) in self.get_address_mapping()
        .await? {
      db::upsert_ip_mapping(Arc::clone(&self.db), &interface, &address)
          .await?;
    }
    Ok(())
  }
  
  /// Maps interfaces to their respective IP addresses, only if they have one
  pub async fn get_address_mapping(&self) -> Result<HashMap<Interface, IPAddress>, Error> {
    let mut address_mapping: HashMap<Interface, IPAddress> = HashMap::new();
    
    let mut interfaces: Vec<Interface> = self.db.select(Interface::TABLE_NAME)
        .await?;

    for address in self.get_addresses().await?.into_iter() {
      // Try to find the interface in the DB
      let interface = interfaces.iter_mut().find(|i| i.name() == address.interface());
      // If It's not found it's because we're not interested in It and Its IP address
      if interface.is_none() {
        continue  // We're not interested in that interface
      }
      
      let interface = interface.unwrap();


      let ip_address = IPAddress::new(address.address().to_owned(), interface.name(), address.enabled());
      // Only one ip per interface is allowed
      if let Some(_already) =
        address_mapping.insert(interface.clone(), ip_address)
      {
        return Err(Error::DuplicateAddressPerInterface(
          address.interface().to_string(),
        ));
      }
    }
    
    // for interface in &mut interfaces {
    //   if let None = address_mapping.get(&interface) {
    //     log::warn!("Disabling interface {interface} since it has no IP addresses");
    //     interface.disable();
    //     let if_name = interface.name().to_string();
    //     self.db.query(r#"FOR $sub IN (SELECT VALUE ->handles->subdomains.id FROM type::thing("interfaces", $iface)).flatten() { UPDATE $sub SET enabled = false; };"#)
    //         .bind(("iface", if_name))
    //         .await?;
    //   }
    // }
    
    for interface in interfaces {
      self.db.update::<Option<Interface>>(interface.id().clone())
          .content(interface)
          .await?;
    }
    
    Ok(address_mapping)
  }


  /// Lists all the addresses from the RouterOS address table
  async fn get_addresses(&self) -> Result<Vec<ROSIpAddress>, Error> {
    let addresses = self.call(
      Method::GET,
      ROS_API_ADDRESS_PATH,
      HashMap::new(),
      None as Option<&str>,
    );

    let addresses =
      serde_json::from_str::<Vec<ROSIpAddress>>(&addresses.await.unwrap().text().await.unwrap())
        .map_err(|e| Error::DeserializationError(e))?;

    for address in addresses.iter() {
      log::trace!(
        "Found address {} on associated interface {}",
        address.address().to_string(),
        address.interface()
      );
    }

    Ok(addresses)
  }

  /// Retrieves all the interface names on the router.
  /// Useful to check if mapping passed via CLI or env need to be put on hold due to unexisting interface.
  pub async fn get_all_interface_names(&self) -> Result<Vec<String>, Error> {
    let props = Vec::from(["name"]);
    let data: HashMap<&str, Vec<&str>> = HashMap::from([(".proplist", props)]);
    let url = ROS_API_INTERFACE_PATH.to_string() + "/print";

    let resp = self
      .call(Method::POST, &url, HashMap::new(), Some(&data))
      .await?;

    Ok(
      resp
        .json::<Vec<InterfaceNameResponse>>() // RouterOS returns [{"name": "ether1"},{"name": "ether2"},{"name": "ether3"}]
        .await
        .map_err(|e| Error::HTTPClientError {
          source: e,
          url,
          method: Method::POST,
        })?
        .into_iter()
        .map(InterfaceNameResponse::inner)
        .collect::<Vec<String>>(),
    )
  }

  /// Inserts interface mappings into the database
  pub async fn insert_interface_mapping(&self) -> Result<(), Error> {
    let mapping = self.get_annontated_interface_mapping().await?;
    for (interface, subdomains) in self.get_annontated_interface_mapping().await? {
      db::upsert_handles_mapping(
        Arc::clone(&self.db),
        &interface,
        &subdomains,
        Source::Annotation,
      )
      .await?
    }
    Ok(())
  }

  async fn get_interfaces(&self) -> Result<HashMap<String, ROSInterface>, Error> {
    let resp = self
        .call(
          Method::GET,
          ROS_API_INTERFACE_PATH,
          HashMap::new(),
          None as Option<&str>,
        )
        .await?;

    let interfaces = resp.json::<Vec<ROSInterface>>().await;
    if interfaces.is_err() {
      return Err(Error::ROSApiError {
        source: interfaces.unwrap_err(),
        path: ROS_API_INTERFACE_PATH.to_string(),
        method: Method::GET,
      });
    }
    
    Ok(interfaces.unwrap()
        .into_iter()
        .map(|i| (i.name().to_string(), i))
        .collect())
  }
  
  /// Parses RouterOS interfaces and returns *annotated ones* with their associated subdomains
  pub async fn get_annontated_interface_mapping(
    &self,
  ) -> Result<HashMap<Interface, Vec<Subdomain>>, Error> {
    let interfaces: Vec<ROSInterface> = self.get_interfaces().await?
        .into_values()
        .collect();
    let mut mapping: HashMap<Interface, Vec<Subdomain>> = HashMap::with_capacity(interfaces.len());

    for interface in interfaces {
      let if_name = interface.name().to_string();
      if let Some(single_mapping) = interface
        .parse_domains()
        .map_err(|e| Error::ParseError(e))?
      {
        mapping.extend(single_mapping);
      } else {
        log::debug!("No domains found for interface {} via annotation", if_name);
      }
    }
    // let mapping = self.check_interface_mapping(&mut mapping).await?;
    Ok(mapping)
  }

  /// Base method for performing API calls against RouterOS
  async fn call<T: Serialize + ?Sized>(
    &self,
    method: Method,
    path: impl AsRef<str>,
    query_params: HashMap<&str, &str>,
    data: Option<&T>,
  ) -> Result<Response, Error> {
    let url_string = self.endpoint.clone() + path.as_ref();
    let mut url: Url =
      Url::parse(&url_string).map_err(|e| Error::HTTPClientBuildError(e.to_string()))?;

    if query_params.len() != 0 {
      url = reqwest::Url::parse_with_params(&url_string, query_params)
        .map_err(|e| Error::HTTPClientBuildError(e.to_string()))?;
    }

    match method {
      Method::GET => {
        log::debug!("Calling {url}");
        let resp = self
          .client
          .get(url.clone())
          .send()
          .await
          .map_err(|e| Error::HTTPClientError {
            source: e,
            url: url.to_string(),
            method,
          });

        if resp.is_err() {
          log::error!("{}", resp.unwrap_err());
          Err(Error::InternalError(String::from("GET failed")))
        } else {
          let resp = resp?;
          let sc = resp.status();
          if &sc != &StatusCode::OK {
            log::error!("RouterOS returned a bad status code: {}", sc);
          }
          log::debug!("{} returned {sc}", url.clone());
          Ok(resp)
        }
        
        
      }

      Method::POST => {
        let mut req = self.client.post(url.as_str());

        if let Some(data) = data {
          req = req.json(data);
        }

        let resp = req.send().await;
        if resp.is_err() {
          Err(Error::HTTPClientError {
            source: resp.unwrap_err(),
            url: url.to_string(),
            method,
          })
        } else {
          resp.map_err(|e| Error::HTTPClientError {
            source: e,
            url: url.to_string(),
            method,
          })
        }
      }
      _ => Err(Error::UnimplementedMethod(Method::POST)),
    }
  }
}
