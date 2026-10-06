use std::collections::HashMap;

use crate::configuration::Source;
use crate::ddns::{Interface, Subdomain};
use crate::parser::{DomainParser, ParseError};
use crate::utils::de_bool_from_str;
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct ROSInterface {
  #[serde(rename = ".id")]
  id: String,
  name: String,
  comment: Option<String>,
  #[serde(deserialize_with = "de_bool_from_str")]
  disabled: bool,
}

impl ROSInterface {
  pub fn name(&self) -> &str {
    &self.name
  }

  pub(crate) fn enabled(&self) -> bool {
    !self.disabled
  }

  /// Declarations remain active even while an interface cannot provide an address.
  pub fn parse_domains(self) -> Result<Option<HashMap<Interface, Vec<Subdomain>>>, ParseError> {
    let Some(comment) = self.comment else {
      return Ok(None);
    };
    let subdomains = DomainParser::parse_comment(&comment, self.name.clone())?;
    if subdomains.is_empty() {
      return Ok(None);
    }
    Ok(Some(HashMap::from([(
      Interface::new(self.name, Source::Annotation),
      subdomains,
    )])))
  }
}
