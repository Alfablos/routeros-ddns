
use std::collections::HashMap;
use std::fmt::format;
use std::net::Ipv4Addr;
use base64::Engine;
use reqwest::{Client as HttpClient, Method, Response};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use clap::value_parser;
use config::Map;
use ipnetwork::Ipv4Network;
use serde::Serialize;

use super::{
    ROS_API_INTERFACE_PATH,
    ROS_API_ADDRESS_PATH
};

use crate::routeros::auth::ROSAuth;
use crate::routeros::address::ROSIpAddress;
use crate::routeros::interface::{
    ROSInterface, WithDomains, NoDomains
};
use crate::routeros::Error;
use crate::routeros::Error::AddressNotFoundForInterfaceError;

pub struct ROSClient {
    endpoint: String,
    client: HttpClient
}

impl ROSClient {
    pub async fn get_ip_mapping(&self, config: &config::Config) -> Result<HashMap<Ipv4Addr, Vec<String>>, Error> {
        let provided_interface_mapping = config.get_table("interface_mapping").unwrap();
        let local_interfaces: Vec<String> = self.get_interfaces()
            .await?
            .into_iter()
            .map(|i| i.name().to_string())
            .collect();
        
        // Interfaces check
        for interface in provided_interface_mapping.keys() {
            if ! local_interfaces.contains(interface) {
                return Err(Error::InterfaceNotFoundError(interface.to_string()));
            }
        }
        
        // ==> Interface Mapping
        let mut interface_mapping: HashMap<String, Vec<String>> = HashMap::new();
        
        // From config
        for (interface, domains) in provided_interface_mapping.into_iter() {
            let domains = domains.into_array()
                // It's already a vector from configuration build
                .unwrap()
                .into_iter()
                .map(|d| d.into_string().unwrap())
                .collect::<Vec<String>>();
            
            // interface_mapping starts empty and interfaces are unique in the Indexmap::Map, no need to check for already existing values
            let _ = interface_mapping.insert(interface, domains);
            
        }
        
        // From RouterOS (annotations)
        if ! &config.get_bool("ignore_annotations")
            .unwrap() {
            for (interface, domains) in self.get_interface_mapping()
                .await?
                .into_iter() {
                if let Some(already_mapped) = interface_mapping.insert(interface.clone(), domains) {
                    return Err(Error::DuplicateInterfaceNameDetectedError(
                        format!("Interface {} mapped both via CLI/env and annotation. Only one source for each interface is allowed.", interface)
                    ))
                }
            }
        }
        
        // ==> IP Mapping
        let mut ip_mapping: HashMap<Ipv4Addr, Vec<String>> = HashMap::new();

        // for the build interface mapping get the IP on that interface from /ip/address
        let address_mapping = self.get_address_mapping().await?;
        
        for (interface, domains) in interface_mapping.into_iter() {
            // Checks if an address on that interface exists
            let ip = address_mapping.get(&interface)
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
        
        for address in self.get_addresses()
            .await?
            .into_iter() {
            // Only one ip per interface is allowed
            if let Some(_already) = address_mapping.insert(address.interface().to_string(), address.address()) {
                return Err(Error::DuplicateAddressPerInterface(address.interface().to_string()));
            }
        }
        
        Ok(address_mapping)
    }

    /// Lists all the addresses from the RouterOS address table
    async fn get_addresses(&self) -> Result<Vec<ROSIpAddress>, Error> {
        let addresses = self.call(
            Method::GET,
            ROS_API_ADDRESS_PATH,
            None as Option<&str>,
        );
        
        let addresses = serde_json::from_str::<Vec<ROSIpAddress>>(&addresses.await.unwrap().text().await.unwrap())
            .map_err(|e| Error::DeserializationError(e))?;
        
        for address in addresses.iter() {
            log::trace!("Found address {} on associated interface {}", address.address().to_string(), address.interface());
        }
        
        Ok(addresses)
    }

    /// Reads the annotations on RouterOS interfaces loogking for the pattern ddns:$domain1,$domain2...
    /// *Only for autodiscovery*
    pub async fn get_interface_mapping(&self) -> Result<Map<String, Vec<String>>, Error> {
        let mut mapping: Map<String, Vec<String>> = Map::new();

        for interface in self.get_interfaces()
            .await?
            .into_iter() {
            log::trace!("Working on interface {}", interface.name());
            // Only want relevant interfaces
            if interface.domains().len() != 0 {
                log::trace!("Interface {} has domains [{}]", interface.name(), interface.domains().join(", "));
                // Make sure names are unique
                if let Some(_already) = mapping.insert(interface.name().to_string(), interface.domains()) {
                    return Err(Error::DuplicateInterfaceNameDetectedError(interface.name().to_string()))
                }
            }
        }

        Ok(mapping)
    }

    /// Lists all available RouterOS interfaces
    pub(crate) async fn get_interfaces(&self) -> Result<Vec<ROSInterface<WithDomains>>, Error> {
        let resp = self.call(
            Method::GET,
            ROS_API_INTERFACE_PATH,
            None as Option<&str>,
        ).await?;

        let text = resp.text().await;
        if text.is_err() { return Err(Error::ROSApiError {
            source: text.unwrap_err(),
            path: ROS_API_INTERFACE_PATH.to_string(),
            method: Method::GET,
        }); }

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

    async fn call<T: Serialize + ?Sized>(&self, method: Method, path: impl AsRef<str>, data: Option<&T>) -> Result<Response, Error> {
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
                
                
            },

            Method::POST => {
                let mut req = self.client
                    .post(&url);

                if let Some(data) = data {
                    req = req.json(data)
                }

                let resp = req.send().await;
                if resp.is_err() {
                    Err(Error::HTTPClientError {
                        source:resp.unwrap_err(),
                        url,
                        method,
                    })

                } else {
                    resp
                        .map_err(|e| Error::HTTPClientError {
                            source: e,
                            url,
                            method,
                        })
                }

            },

            _ => Err(Error::UnimplementedMethod(Method::POST))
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




