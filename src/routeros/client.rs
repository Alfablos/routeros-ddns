
use std::collections::HashMap;
use base64::Engine;
use reqwest::{Client as HttpClient, Method, Response};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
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


pub struct ROSClient {
    endpoint: String,
    client: HttpClient
}

impl ROSClient {
    pub async fn get_ip_mapping(&self, config: &config::Config) -> Result<HashMap<Ipv4Network, Vec<String>>, Error> {
        
        let interface_mapping = self.get_interface_mapping().await?;
        
        let mut ip_mapping: HashMap<Ipv4Network, Vec<String>> = HashMap::new();
    
        for (interface, address) in self.get_address_mapping()
            .await?
            .into_iter() {
            
            let corresponding_interface = interface_mapping.get(&interface);
            if corresponding_interface.is_none() {
                // The corresponding interface contains no domains (is not in the list from get_interface_mapping(), so no action needed
                log::debug!("Address {} is on interface {} which is not annotated. Skipping DDNS setup.", address, interface);
                continue
            }

            let domains = corresponding_interface.unwrap();
            log::info!("Address {} is on an annotated interface for domains [{}]", address, domains.join(", "));
            let _ = ip_mapping.insert(address, domains.clone());
        }
    
        Ok(ip_mapping)
    }
}

impl ROSClient {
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

    async fn get_addresses(&self) -> Result<Vec<ROSIpAddress>, Error> {
        let addresses = self.call(
            Method::GET,
            ROS_API_ADDRESS_PATH,
            None as Option<&str>,
        );
        
        let addresses = serde_json::from_str::<Vec<ROSIpAddress>>(&addresses.await.unwrap().text().await.unwrap())
            .map_err(|e| Error::DeserializationError(e))?;
        
        for address in addresses.iter() {
            log::trace!("Found address {} within associated interface {}", address.address().to_string(), address.interface());
        }
        
        Ok(addresses)
    }

    async fn get_interface_mapping(&self) -> Result<HashMap<String, Vec<String>>, Error> {
        let mut mapping: HashMap<String, Vec<String>> = HashMap::new();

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
            Method::GET => self
                .client
                .get(&url)
                .send()
                .await
                .map_err(|e| Error::HTTPClientError {
                    source: e,
                    url,
                    method,
                }),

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




