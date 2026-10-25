use crate::ddns::state::Source;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::{Display, Formatter};

#[derive(Serialize, Deserialize, Debug, Clone, Eq, PartialEq, Hash)]
pub struct Subdomain {
  name: String,
  interface: String,
  enabled: bool,
  source: Source,
  config: Option<SubdomainConfig>,
}

impl Subdomain {
  pub fn new(name: String, interface: String, source: Source) -> Self {
    Self {
      name,
      interface,
      enabled: true,
      source,
      config: None,
    }
  }

  pub fn with_config(
    name: String,
    interface: String,
    config: SubdomainConfig,
    source: Source,
  ) -> Self {
    Self {
      config: Some(config),
      ..Self::new(name, interface, source)
    }
  }

  pub fn name(&self) -> &str {
    &self.name
  }

  pub fn interface(&self) -> &str {
    &self.interface
  }

  pub fn config(&self) -> Option<&SubdomainConfig> {
    self.config.as_ref()
  }

  pub fn source(&self) -> &Source {
    &self.source
  }

  pub fn enabled(&self) -> bool {
    self.enabled
  }

  pub fn enable(&mut self) {
    self.enabled = true;
  }

  pub fn disable(&mut self) {
    self.enabled = false;
  }
}

impl Display for Subdomain {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    write!(f, "{}", self.name)?;
    if let Some(config) = &self.config {
      write!(f, "{}", config)?;
    }
    Ok(())
  }
}

/// Settings block of one declaration (`<ttl=60;proxied;NoDelete>`), as parsed.
///
/// Provider settings are kept as written until the declaration meets the
/// provider ([`crate::ddns::state::Declaration::from_subdomain`]).
#[derive(Serialize, Deserialize, Debug, Clone, Default, Eq, PartialEq, Hash)]
pub struct SubdomainConfig {
  ttl: Option<u32>,
  no_delete: Option<bool>,
  /// Provider settings as written: `Some(text)` for `key=text` (the text may be
  /// empty), `None` for a bare `key`. The provider gives them a kind later.
  settings: BTreeMap<String, Option<String>>,
}

impl SubdomainConfig {
  /// Settings block with the two keys the library owns, `ttl` and `NoDelete`.
  pub fn new(ttl: Option<u32>, no_delete: Option<bool>) -> Self {
    Self {
      ttl,
      no_delete,
      settings: BTreeMap::new(),
    }
  }

  /// Add a provider setting as written: `Some("x")` for `key=x`, `Some("")` for
  /// `key=`, `None` for a bare `key`.
  pub fn with_setting(mut self, key: impl Into<String>, value: Option<&str>) -> Self {
    self.settings.insert(key.into(), value.map(str::to_owned));
    self
  }

  pub fn ttl(&self) -> &Option<u32> {
    &self.ttl
  }

  pub fn no_delete(&self) -> Option<bool> {
    self.no_delete
  }

  /// Provider settings as written, before validation against the provider.
  pub fn settings(&self) -> &BTreeMap<String, Option<String>> {
    &self.settings
  }
}

impl Display for SubdomainConfig {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    let mut fields = Vec::new();
    if let Some(ttl) = self.ttl {
      fields.push(format!("ttl={ttl}"));
    }
    for (key, value) in &self.settings {
      fields.push(match value {
        Some(value) => format!("{key}={value}"),
        None => key.clone(),
      });
    }
    if let Some(no_delete) = self.no_delete {
      fields.push(format!("NoDelete={no_delete}"));
    }
    write!(f, "<{}>", fields.join(";"))
  }
}

#[derive(Serialize, Deserialize, Debug, Clone, Eq, PartialEq, Hash)]
pub struct Interface {
  name: String,
  enabled: bool,
  source: Source,
}

impl Interface {
  pub fn new(name: String, source: Source) -> Self {
    Self {
      name,
      enabled: true,
      source,
    }
  }

  pub fn name(&self) -> &str {
    &self.name
  }

  pub fn source(&self) -> &Source {
    &self.source
  }

  pub fn enabled(&self) -> bool {
    self.enabled
  }

  pub fn enable(&mut self) {
    self.enabled = true;
  }

  pub fn disable(&mut self) {
    self.enabled = false;
  }
}

impl Display for Interface {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    write!(f, "{}", self.name)
  }
}
