use std::collections::HashMap;
use crate::configuration::Source;
use crate::ddns::{Interface, Subdomain};
use crate::parser::{DomainParser, ParseError};
use crate::utils::de_bool_from_str;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Representation of RouterOS interface as in '/interface'
#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct ROSInterface {
  #[serde(rename = ".id")]
  id: String,
  name: String,
  comment: Option<String>,
  // Interfaces can be disabled either because they don't exist (yet?)
  // or because they do but don't have an IP address
  #[serde(deserialize_with = "de_bool_from_str")]
  disabled: bool, /*
                    Disabling the running check since I may want a DNS record even though no cable is attached to the interface
                  */
                  // #[serde(deserialize_with = "de_bool_from_str")]
                  // running: bool,
}

impl ROSInterface {
  pub fn name(&self) -> &str {
    &self.name
  }
  // pub fn domains_mut(&mut self) -> &mut Vec<String> { &mut self.domains }
  pub(crate) fn enabled(&self) -> bool {
    !self.disabled
  }

  /// Parses domains associated with the interface using the '@ddns(...)' syntax
  /// *Returns* a HashMap of 1 interface and its associated domains
  /// *Errors* if the comment contains a 'ddns' directive that couldn't be parsed
  pub fn parse_domains(
    self,
  ) -> Result<Option<HashMap<Interface, Vec<Subdomain>>>, ParseError> {
    log::trace!("Parsing domains for interface {}", self.name);

    let mut interface: Interface = Interface::new(self.name.to_string(), Source::Annotation);

    // Alternative:
    // let Some(comment) = &self.comment else {     // https://notes.iveselov.info/programming/refs-and-pattern-matching-in-rust
    let Some(ref comment) = self.comment else {
      log::trace!(
        "No domains found for interface {} via annotations",
        self.name
      );
      return Ok(None);
    };

    let mut subdomains: Vec<Subdomain> =
      DomainParser::parse_comment(
        comment,
        self.name.clone()
      )?;

    if subdomains.is_empty() {
      log::trace!(
        "No domains found for interface {} via annotations",
        self.name
      );
      return Ok(None);
    }

    subdomains
      .iter()
      .for_each(|s| log::trace!("Found subdomain `{}` on interface `{}`", s, interface));

    if !self.enabled() {
      log::warn!(
        "An annotation was set for subdomains [{}] on interface `{}`, but the interface is disabled. DNS records will not be created until an IP address is assigned.",
        subdomains.iter().map(|d| d.name()).collect::<Vec<&str>>().join(", "),
        self.name
      );
      interface.disable();
      subdomains.iter_mut().for_each(|s| {
        log::warn!(
          "Subdomain `{}` on interface `{}` will be disabled.",
          s,
          interface
        );
        s.disable()
      })
    }

    Ok(Some(HashMap::from([(interface, subdomains)])))
  }
}

#[derive(Debug, Error)]
pub enum Error {
  #[error("Interface `{interface_name}` is either disabled or stopped. Associated DNS records cannot be created/updated")]
  DisabledOrStoppedInterfaceError { interface_name: String },
  #[error("Failed to deserialize ROS interface: {0}")]
  DeserializationError(#[source] #[from] serde_json::Error),
  #[error("Invalid domain name: {0}")]
  InvalidDomainError(String),
  #[error("Failed to parse. Comment contains invalid configuration: {0}")]
  CommentParseError(String),
}
