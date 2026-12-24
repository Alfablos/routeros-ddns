use crate::ddns::Subdomain;
use crate::parser::{ParseError, parse_comment};
use crate::utils::de_bool_from_str;
use serde::{Deserialize, Serialize};

/// One row from RouterOS `/rest/interface`.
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
  /// Returns the RouterOS interface name as reported by the router.
  pub fn name(&self) -> &str {
    &self.name
  }

  /// Returns `true` when the interface is enabled (`disabled == "false"`).
  pub(crate) fn enabled(&self) -> bool {
    !self.disabled
  }

  /// Extracts `@ddns(...)` declarations from this interface's comment, if any.
  ///
  /// Declarations are parsed even when the interface is disabled so that the
  /// controller still reports the affected records as blocked instead of
  /// dropping them silently.
  pub fn parse_domains(&self) -> Result<Vec<Subdomain>, ParseError> {
    let Some(comment) = &self.comment else {
      return Ok(Vec::new());
    };
    parse_comment(comment, &self.name)
  }
}
