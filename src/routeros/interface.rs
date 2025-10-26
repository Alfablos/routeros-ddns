use std::collections::HashMap;
use std::fmt::{Display, Formatter};
use std::marker::PhantomData;

use crate::DDNS_ANNOTATION_TAG_STR;
use crate::configuration::Source;
use crate::ddns::{Interface, Subdomain};
use crate::parser;
use crate::parser::{DomainParser, ParseError};
use crate::utils::de_bool_from_str;
use crate::validators::validate_domain;
use serde::{Deserialize, Serialize};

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
  fn comment(&self) -> Option<&str> {
    self.comment.as_deref()
  }
  // pub fn domains_mut(&mut self) -> &mut Vec<String> { &mut self.domains }
  pub(crate) fn enabled(&self) -> bool {
    !self.disabled
  }
  pub fn parse_domains(self) -> Result<Option<HashMap<Interface, Vec<Subdomain>>>, ParseError> {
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

    let mut subdomains = DomainParser::parse_comment(comment, self.name.clone())?;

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
        subdomains
          .iter()
          .map(|d| d.name())
          .collect::<Vec<&str>>()
          .join(", "),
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

#[derive(Debug)]
pub enum Error {
  DisabledOrStoppedInterfaceError { interface_name: String },
  DeserializationError(serde_json::Error),
  InvalidDomainError(String),
  CommentParseError(String),
}

impl From<parser::ParseError> for Error {
  fn from(err: parser::ParseError) -> Self {
    Error::CommentParseError(err.to_string())
  }
}

impl Display for Error {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    match self {
      Error::DisabledOrStoppedInterfaceError { interface_name } => writeln!(
        f,
        "Interface `{}` is either disabled or stopped. Associated DNS records cannot be created/updated",
        interface_name
      ),
      Error::DeserializationError(err) => {
        writeln!(f, "Failed to deserialize ROS interface: {}", err)
      }
      Error::InvalidDomainError(domain) => writeln!(f, "Invalid domain name: {}", domain),
      Error::CommentParseError(comment) => writeln!(
        f,
        "Failed to parse. Comment contains invalid configuration: {}",
        comment
      ),
    }
  }
}

impl std::error::Error for Error {}
