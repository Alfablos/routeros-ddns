use regex::Regex;
use serde::Deserialize;
use std::sync::LazyLock;

use crate::utils::de_bool_from_str;

static IP_NOMASK_REGEX: LazyLock<Regex> = LazyLock::new(|| Regex::new("[^/]+").unwrap());

/// The representation of a RouterOS address as in '/ip/address'
#[derive(Deserialize, Debug)]
pub struct ROSIpAddress {
  #[serde(rename = ".id")]
  _id: String,
  #[serde(deserialize_with = "de_ip_address_nomask")]
  address: String,
  interface: String,
  #[serde(deserialize_with = "de_bool_from_str")]
  disabled: bool,
}

impl ROSIpAddress {
  pub fn address(&self) -> &str {
    &self.address
  }
  pub fn interface(&self) -> &str {
    &self.interface
  }
  pub fn enabled(&self) -> bool {
    !self.disabled
  }
}

fn de_ip_address_nomask<'de, D>(deserializer: D) -> Result<String, D::Error>
where
  D: serde::Deserializer<'de>,
{
  let s = String::deserialize(deserializer)?;
  let captures = IP_NOMASK_REGEX
    .captures(&s)
    .ok_or(serde::de::Error::custom(format!(
      "IP address {s} didn't match regex `[^/]+`"
    )))?;

  let m = captures.get(0).ok_or(serde::de::Error::custom(format!(
    "IP address {s} didn't match regex `[^/]+`"
  )))?;

  Ok(m.as_str().to_string())
}
