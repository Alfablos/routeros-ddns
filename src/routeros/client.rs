use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use config::Map;
use ipnetwork::Ipv4Network;
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use reqwest::{Client as HttpClient, Method, Response};
use serde::Serialize;
use std::collections::HashMap;
use std::fmt::format;
use std::net::Ipv4Addr;
use std::sync::Arc;
use surrealdb::engine::any::Any;
use surrealdb::opt::IntoQuery;
use surrealdb::Surreal;
use crate::ddns::Subdomain;
use super::{ROS_API_ADDRESS_PATH, ROS_API_INTERFACE_PATH};

use crate::routeros::address::ROSIpAddress;
use crate::routeros::auth::ROSAuth;
use crate::routeros::interface::{NoDomains, ROSInterface, WithDomains};
use crate::routeros::Error;
use crate::routeros::Error::AddressNotFoundForInterfaceError;

use crate::DB_INTERFACES_TABLE;

pub struct ROSClient {
  endpoint: String,
  client: HttpClient,
}

impl ROSClient {
  // TODO: review!
  pub async fn get_ip_mapping(
    &self,
    db: Arc<Surreal<Any>>,
    config: &config::Config
  ) -> Result<HashMap<Ipv4Addr, Vec<Subdomain>>, Error> {
    let mut db_response = db.query(r#"SELECT VALUE name from $table"#)
        .bind(("table", DB_INTERFACES_TABLE))
        .await?;
    let provided_interfaces: Vec<String> = db_response.take(0)?;

    let local_interfaces: Vec<String> = self
      .get_interfaces()
      .await?
      .into_iter()
      .map(|i| i.name().to_string())
      .collect();

    // Interfaces check
    // TODO: with HashSet
    for interface in &provided_interfaces {
      if !(&local_interfaces).contains(&interface) {
        return Err(Error::InterfaceNotFoundError(interface.to_string()));
      }
    }

    // ==> Interface Mapping
    let mut interface_mapping: HashMap<String, Vec<Subdomain>> = HashMap::new();

    // From config
    for interface in provided_interfaces.into_iter() {
      let mut subdomains = db.query(r#"SELECT VALUE ->handles->subdomains.* FROM interfaces:$interface"#)
          .bind(("interface", interface.clone()))
          .await?;
      let subdomains: Vec<Subdomain> = subdomains.take(0)?;

      // interface_mapping starts empty and interfaces are unique in the Indexmap::Map, no need to check for already existing values
      let _ = interface_mapping.insert(interface, subdomains);
    }

    // Getting mapping for the same interface via multiple sources (cli, env, annotations, file is allowed
    // but a precedence mechanism will take place
    if !config.get_bool("ignore_annotations").unwrap() {
      for (interface, domains) in self.get_interface_mapping().await?.into_iter() {
        let _ = interface_mapping.insert(interface.clone(), domains);
      }
    }
    
    // ==> IP Mapping
    let mut ip_mapping: HashMap<Ipv4Addr, Vec<Subdomain>> = HashMap::new();

    // for the build interface mapping get the IP on that interface from /ip/address
    let address_mapping = self.get_address_mapping().await?;

    for (interface, domains) in interface_mapping.into_iter() {
      // Checks if an address on that interface exists
      let ip = address_mapping
        .get(&interface)
        // TODO: shold we check for non existing interfaces earlier?
        .ok_or(AddressNotFoundForInterfaceError(interface.clone()))?;

      let _ = ip_mapping.insert(ip.ip(), domains);
    }

    Ok(ip_mapping)
  }
}

impl ROSClient {
  /// Maps interfaces to their respective IP addresses, only if they have one
  async fn get_address_mapping(&self) -> Result<HashMap<String, Ipv4Network>, Error> {
    let mut address_mapping: HashMap<String, Ipv4Network> = HashMap::new();

    for address in self.get_addresses().await?.into_iter() {
      // Only one ip per interface is allowed
      if let Some(_already) =
        address_mapping.insert(address.interface().to_string(), address.address())
      {
        return Err(Error::DuplicateAddressPerInterface(
          address.interface().to_string(),
        ));
      }
    }

    Ok(address_mapping)
  }

  /// Lists all the addresses from the RouterOS address table
  async fn get_addresses(&self) -> Result<Vec<ROSIpAddress>, Error> {
    let addresses = self.call(Method::GET, ROS_API_ADDRESS_PATH, None as Option<&str>);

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

  /// Reads the annotations on RouterOS interfaces
  /// *Only for autodiscovery*
  pub async fn get_interface_mapping(&self) -> Result<Map<String, Vec<Subdomain>>, Error> {
    let mut mapping: Map<String, Vec<Subdomain>> = Map::new();

    for interface in self.get_interfaces().await?.into_iter() {
      log::trace!("Working on interface {}", interface.name());

      let subdomains: Vec<Subdomain> = interface
          .domains()
          .into_iter()
          .map(|s| {
            log::trace!("Found subdomain {} for interface {}", s.name(), interface.name());
            s.clone()
          })
          .collect();

      if subdomains.is_empty() {
        log::trace!("No domains found for interface {}", interface.name());
        continue
      }

      // Make sure names are unique
      let if_name = interface.name().to_string();
      if let Some(_already) = mapping.insert(if_name, subdomains) {
        return Err(Error::DuplicateInterfaceNameDetectedError(
          interface.name().to_string(),
        ));
      }
    }
    Ok(mapping)
  }

  /// Lists all available RouterOS interfaces
  pub(crate) async fn get_interfaces(&self) -> Result<Vec<ROSInterface<WithDomains>>, Error> {
    let resp = self
      .call(Method::GET, ROS_API_INTERFACE_PATH, None as Option<&str>)
      .await?;

    let text = resp.text().await;
    if text.is_err() {
      return Err(Error::ROSApiError {
        source: text.unwrap_err(),
        path: ROS_API_INTERFACE_PATH.to_string(),
        method: Method::GET,
      });
    }

    let interfaces_no_domain = serde_json::from_str::<Vec<ROSInterface<NoDomains>>>(&text.unwrap())
      .map_err(|e| Error::DeserializationError(e))?;

    let mut interfaces_with_domains: Vec<ROSInterface<WithDomains>> = vec![];

    for interface_no_domain in interfaces_no_domain {
      let with_domains = interface_no_domain
        .parse_domains()
        .map_err(|e| Error::ROSInterfaceError(e))?;

      interfaces_with_domains.push(with_domains);
    }

    Ok(interfaces_with_domains)
  }

  async fn call<T: Serialize + ?Sized>(
    &self,
    method: Method,
    path: impl AsRef<str>,
    data: Option<&T>,
  ) -> Result<Response, Error> {
    let url = self.endpoint.clone() + path.as_ref();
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
            url: url.clone(),
            method,
          });

        if resp.is_err() {
          log::error!("{}", resp.unwrap_err());
          Err(Error::InternalError(String::from("GET failed")))
        } else {
          let resp = resp?;
          let sc = resp.status();
          log::debug!("{} returned {sc}", url.clone());
          Ok(resp)
        }
      }

      Method::POST => {
        let mut req = self.client.post(&url);

        if let Some(data) = data {
          req = req.json(data)
        }

        let resp = req.send().await;
        if resp.is_err() {
          Err(Error::HTTPClientError {
            source: resp.unwrap_err(),
            url,
            method,
          })
        } else {
          resp.map_err(|e| Error::HTTPClientError {
            source: e,
            url,
            method,
          })
        }
      }

      _ => Err(Error::UnimplementedMethod(Method::POST)),
    }
  }
}

impl<'c> TryFrom<ROSAuth> for ROSClient {
  type Error = Error;

  fn try_from(value: ROSAuth) -> Result<ROSClient, Self::Error> {
    if !value.endpoint().starts_with("https://") {
      return Err(Error::UnimplementedProtocol("HTTP".into()));
    }

    let mut header_map = HeaderMap::new();

    let base64_auth = BASE64_STANDARD.encode(value.username().to_owned() + ":" + value.password());
    let auth_header_value_string = "Basic ".to_owned() + &base64_auth;
    let mut auth_header = HeaderValue::from_str(&auth_header_value_string).unwrap();
    auth_header.set_sensitive(false);

    header_map.insert(AUTHORIZATION, auth_header);
    header_map.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

    let endpoint = value.endpoint().trim_end_matches("/").to_owned();
    let client = HttpClient::builder()
      .https_only(true)
      .danger_accept_invalid_certs(true)
      .default_headers(header_map)
      .build()
      .map_err(|e| Error::HTTPClientBuildError(e.to_string()))?;

    Ok(Self { endpoint, client })
  }
}
