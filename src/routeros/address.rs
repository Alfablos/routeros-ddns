use ipnetwork::Ipv4Network;
use serde::Deserialize;
use std::net::Ipv4Addr;
use std::str::FromStr;

#[derive(Deserialize, Debug)]
pub struct ROSIpAddress {
    #[serde(rename = ".id")]
    _id: String,
    #[serde(deserialize_with = "de_ipv4address_from_str")]
    address: Ipv4Network,
    interface: String,
}

impl ROSIpAddress {
    pub fn address(&self) -> Ipv4Network {
        self.address
    }
    pub fn interface(&self) -> &str {
        &self.interface
    }
}

fn de_ipv4address_from_str<'de, D>(deserializer: D) -> Result<Ipv4Network, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let s = String::deserialize(deserializer)?;
    Ipv4Network::from_str(&s).map_err(serde::de::Error::custom)
}
