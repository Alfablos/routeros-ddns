use crate::ddns::state::Source;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::{Display, Formatter};

/// One parsed declaration: a DNS name, the interface whose address it should
/// carry, where it came from, and its settings block as written.
///
/// The parser produces it from a CLI or environment mapping or a RouterOS
/// annotation. [`crate::ddns::state::Declaration::from_subdomain`] then checks
/// it against the provider.
#[derive(Serialize, Deserialize, Debug, Clone, Eq, PartialEq, Hash)]
pub struct Subdomain {
  name: String,
  interface: String,
  enabled: bool,
  source: Source,
  config: Option<SubdomainConfig>,
}

impl Subdomain {
  /// Creates a declaration without a settings block. Callers should pass a
  /// normalized DNS name (see [`crate::validators::domains::normalize_domain`]).
  pub fn new(name: String, interface: String, source: Source) -> Self {
    Self {
      name,
      interface,
      enabled: true,
      source,
      config: None,
    }
  }

  /// Creates a declaration with a settings block (`name<...>`), which may be empty.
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

  /// The DNS name.
  pub fn name(&self) -> &str {
    &self.name
  }

  /// The interface whose IPv4 address the record should carry.
  pub fn interface(&self) -> &str {
    &self.interface
  }

  /// The settings block, or `None` when the declaration had none.
  pub fn config(&self) -> Option<&SubdomainConfig> {
    self.config.as_ref()
  }

  /// Where the declaration came from: annotation, CLI or environment.
  pub fn source(&self) -> &Source {
    &self.source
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

  /// The `ttl` written in the block, in seconds, if any.
  pub fn ttl(&self) -> &Option<u32> {
    &self.ttl
  }

  /// The `NoDelete` value written in the block, if any; a bare `NoDelete` is `true`.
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

/// An interface named by declarations of one source, used to group them.
///
/// It is a name only; whether the interface exists and has an address comes
/// from the RouterOS snapshot of each cycle.
#[derive(Serialize, Deserialize, Debug, Clone, Eq, PartialEq, Hash)]
pub struct Interface {
  name: String,
  enabled: bool,
  source: Source,
}

impl Interface {
  /// The interface `name` as declared by `source`.
  pub fn new(name: String, source: Source) -> Self {
    Self {
      name,
      enabled: true,
      source,
    }
  }

  /// The interface name as written; not lowercased.
  pub fn name(&self) -> &str {
    &self.name
  }

  /// The source whose declarations name this interface.
  pub fn source(&self) -> &Source {
    &self.source
  }
}

impl Display for Interface {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    write!(f, "{}", self.name)
  }
}
