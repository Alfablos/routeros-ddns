use super::{ROS_API_ADDRESS_PATH, ROS_API_INTERFACE_PATH};
use crate::ddns::{IPAddress, Interface, Subdomain};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use config::Map;
use ipnetwork::Ipv4Network;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use reqwest::{Client as HttpClient, Method, Response, StatusCode};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::{Write, format};
use std::net::Ipv4Addr;
use std::sync::Arc;
use surrealdb::opt::IntoQuery;
use surrealdb::{Connection, Surreal};
use url::Url;

use crate::routeros::Error;
use crate::routeros::address::ROSIpAddress;
use crate::routeros::auth::ROSAuth;
use crate::routeros::interface::ROSInterface;

use crate::configuration::Source;
use crate::db::{self, SurrealId};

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
#[derive(Debug)]
pub struct ROSClient {
  endpoint: String,
  client: HttpClient,
  // db: Arc<Surreal<C>>,
}

impl ROSClient {
  pub fn new(ros_auth: ROSAuth) -> Result<Self, Error> {
    let endpoint = ros_auth.endpoint().trim_end_matches('/').to_owned();
    let username = ros_auth.username();
    let password = ros_auth.password();

    let mut header_map = HeaderMap::new();

    let base64_auth = BASE64_STANDARD.encode(username.to_owned() + ":" + password);
    let auth_header_value_string = "Basic ".to_owned() + &base64_auth;
    let mut auth_header = HeaderValue::from_str(&auth_header_value_string).unwrap();
    auth_header.set_sensitive(true);
    header_map.insert(AUTHORIZATION, auth_header);
    header_map.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

    let client = HttpClient::builder()
      .https_only(endpoint.starts_with("https://"))
      .danger_accept_invalid_certs(true)
      .default_headers(header_map)
      .build()
      .map_err(|e| Error::HTTPClientBuildError(e.to_string()))?;

    Ok(Self { endpoint, client })
  }

  /// Given a mapping `Interface => [Subdomain]` this functions checks the following:
  /// - Is the interface in the router? It's possible to declare an interface that's not yet been created on the router, but It needs to be disabled.
  /// - Is the interface enabled?
  /// - Does it have an IP address?
  /// In an interface needs to be disabled It is and so are Its associated domains.
  ///
  /// **Params**:
  /// - An updated list of interfaces with the associated IP address (`&HashMap<String, ROSIpAddress>`)
  /// - A **mutable** `Interface => [Domains]` mapping the caller wants to check
  pub async fn check_interface_mapping(
    &self,
    addresses: &HashMap<String, ROSIpAddress>,
    mut mapping: HashMap<Interface, Vec<Subdomain>>,
  ) -> Result<HashMap<Interface, Vec<Subdomain>>, Error> {
    let mut final_mapping: HashMap<Interface, Vec<Subdomain>> =
      HashMap::with_capacity(mapping.len());
    let router_interfaces: HashMap<String, ROSInterface> = self.get_interfaces().await?;

    let keys: Vec<Interface> = mapping.keys().map(|i| i.clone()).collect();
    for mut interface in keys {
      let mut subdomains = mapping.remove(&interface).unwrap();

      let disabled = !interface.enabled();

      let interface_in_router = router_interfaces.get(interface.name());
      let interface_ip = addresses.get(interface.name());

      let mut msg = String::new();

      if interface_in_router.is_none() {
        log::warn!(
          "Interface `{interface}` declared in {} is not (yet?) present on the router, storing it as disabled. The mapping will not be effective until the interface shows up and has an IP address.",
          interface.source()
        );
        interface.disable();
        subdomains.iter_mut().for_each(|s| s.disable());
        final_mapping.insert(interface, subdomains);
        continue;
      }

      if !interface_in_router.unwrap().enabled() {
        if disabled {
          write!(msg, "Keeping mappings disabled for interface {interface}").unwrap();
        } else {
          write!(msg, "Disabling mappings for interface {interface}").unwrap()
        }
        log::warn!(
          "{msg} since it is disabled on the router. The mapping will not be effective until the interface is enabled and has an IP address."
        );
        interface.disable();
        subdomains.iter_mut().for_each(Subdomain::disable);
        final_mapping.insert(interface, subdomains);
        continue;
      }

      if interface_ip.is_none() {
        if disabled {
          write!(msg, "Keeping mappings disabled for interface {interface}").unwrap();
        } else {
          write!(msg, "Disabling mappings for interface {interface}").unwrap()
        }
        log::warn!(
          "{msg} since it has no IP address. The mapping will not be effective until the acquires an IP address."
        );
        interface.disable();
        subdomains.iter_mut().for_each(Subdomain::disable);
        final_mapping.insert(interface, subdomains);
        continue;
      }

      if !interface_ip.unwrap().enabled() {
        if disabled {
          write!(msg, "Keeping mappings disabled for interface {interface}").unwrap();
        } else {
          write!(msg, "Disabling mappings for interface {interface}").unwrap()
        }
        log::warn!("{msg} since its IP address is disabled on the router");
        interface.disable();
        subdomains.iter_mut().for_each(Subdomain::disable);
        final_mapping.insert(interface, subdomains);
        continue;
      }

      // If we reach this we can enable the interface and its subdomains
      if disabled {
        log::info!(
          "Enabling interface {interface} since it is now enabled on the router and has an active IP address."
        )
      }
      interface.enable();
      subdomains.iter_mut().for_each(|s| s.enable());
      final_mapping.insert(interface, subdomains);
    }

    Ok(final_mapping)
  }

  /// Maps interfaces to their respective IP addresses, only if they have one.
  /// Provided a list of interfaces we're interested in (not necessarily all the interfaces available),
  /// this function tries to find Its IP address. It's also responsible for checking if an elected
  /// interface has **more than one IP address**, which is **not supported**.
  ///
  /// **Params**:
  /// - A list of interfaces we want to map to an IP address
  pub async fn get_address_mapping(
    &self,
    selected_interfaces: Vec<Interface>,
  ) -> Result<HashMap<Interface, IPAddress>, Error> {
    let mut address_mapping: HashMap<Interface, IPAddress> = HashMap::new();

    for address in self.get_addresses().await?.into_iter() {
      // Try to find the interface in the DB
      let Some(interface) = selected_interfaces
        .iter()
        .find(|i| i.name() == address.interface())
      else {
        // If It's not found it's because we're not interested in It and Its IP address
        continue; // We're not interested in that interface
      };

      let ip_address = IPAddress::new(
        address.address().to_owned(),
        interface.name(),
        address.enabled(),
      );
      // Only one ip per interface is allowed
      if let Some(_already) = address_mapping.insert(interface.clone(), ip_address) {
        return Err(Error::DuplicateAddressPerInterface(
          address.interface().to_string(),
        ));
      }
    }
    Ok(address_mapping)
  }

  /// Lists all the addresses from the RouterOS address table
  pub async fn get_addresses(&self) -> Result<Vec<ROSIpAddress>, Error> {
    let addresses = self.call(
      Method::GET,
      ROS_API_ADDRESS_PATH,
      HashMap::new(),
      None as Option<&str>,
    );

    let addresses =
      serde_json::from_str::<Vec<ROSIpAddress>>(&addresses.await.unwrap().text().await.unwrap())
        .map_err(|e| Error::DeserializationError(e))?;

    addresses.iter().for_each(|a| {
      log::trace!(
        "Found address {} on associated interface {}",
        a.address().to_string(),
        a.interface()
      );
    });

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

    Ok(
      interfaces
        .unwrap()
        .into_iter()
        .map(|i| (i.name().to_string(), i))
        .collect(),
    )
  }

  /// Parses RouterOS interfaces and returns *annotated ones* with their associated subdomains
  pub async fn get_annotated_interface_mapping(
    &self,
  ) -> Result<HashMap<Interface, Vec<Subdomain>>, Error> {
    let interfaces: Vec<ROSInterface> = self.get_interfaces().await?.into_values().collect();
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
