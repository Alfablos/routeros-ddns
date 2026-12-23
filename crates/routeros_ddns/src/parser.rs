//! Shared syntax for CLI mappings, environment mappings, and RouterOS interface
//! annotations.
//!
//! Parsing normalizes DNS names and leaves omitted settings unset; it does not
//! merge sources, apply provider creation defaults, or check which settings a
//! particular DNS provider supports. Those checks happen later in the
//! reconciliation controller.
//! See [declaration syntax](../../../operator-guide.html#declarations) and
//! [source merging](../../../operator-guide.html#source-merging).

use crate::ddns::state::Source;
use crate::ddns::{Interface, Subdomain, SubdomainConfig};
use crate::validators;
use std::collections::{HashMap, HashSet};
use thiserror::Error;

const DDNS_ANNOTATION_TAG_START_STR: &str = "@ddns(";

/// Parses declaration syntax without converting it into effective desired state.
pub struct DomainParser;

impl DomainParser {
  /// Scans every `@ddns(...)` tag in a RouterOS interface comment, ignoring
  /// surrounding ordinary text.
  ///
  /// An unclosed `@ddns(` tag, a malformed domain specification, or a repeated
  /// normalized DNS name fails the entire comment. Every returned declaration is
  /// tagged as [`Source::Annotation`] for `interface`; a comment with no tags
  /// returns an empty vector.
  pub fn parse_comment(comment: &str, interface: String) -> Result<Vec<Subdomain>, ParseError> {
    let mut domains = Vec::new();
    let mut seen = HashMap::new();
    let mut remaining = comment;
    while let Some(start) = remaining.find(DDNS_ANNOTATION_TAG_START_STR) {
      remaining = &remaining[start + DDNS_ANNOTATION_TAG_START_STR.len()..];
      let end = remaining
        .find(')')
        .ok_or_else(|| ParseError::DomainInvalidSpec(comment.to_string()))?;
      for spec in split_domain_specs(&remaining[..end])? {
        let domain = Self::parse_domain_spec(spec, interface.clone(), Source::Annotation)?;
        if let Some(previous) = seen.insert(domain.name().to_string(), domain.to_string()) {
          return Err(ParseError::DuplicateRecord {
            name: domain.name().to_string(),
            first: format!("{interface}:{previous}"),
            second: format!("{interface}:{domain}"),
          });
        }
        domains.push(domain);
      }
      remaining = &remaining[end + 1..];
    }
    Ok(domains)
  }

  /// Parses `DOMAIN` or `DOMAIN<field=value;...>` with optional matching outer quotes.
  ///
  /// Names are validated and normalized by the shared domain validator. Settings
  /// require one closed, non-nested angle-bracket block. Omitted fields remain
  /// unset, including `NoDelete`; explicit `false` and empty text values (`key=`)
  /// are preserved as explicit values.
  ///
  /// This function checks only syntax and basic value types (`ttl` as `u32` and
  /// `NoDelete` as `bool`). Cross-source overlap, competing interfaces, IPv4
  /// support, and provider-specific settings are checked later by the controller.
  pub fn parse_domain_spec(
    domain_config: &str,
    interface: String,
    source: Source,
  ) -> Result<Subdomain, ParseError> {
    let spec = domain_config.trim();
    let spec = if let Some(inner) = spec.strip_prefix('"') {
      inner.strip_suffix('"')
    } else if let Some(inner) = spec.strip_prefix('\'') {
      inner.strip_suffix('\'')
    } else {
      Some(spec)
    }
    .ok_or_else(|| ParseError::DomainInvalidSpec(domain_config.to_string()))?;

    let (name, config) = if let Some((name, rest)) = spec.split_once('<') {
      let config = rest
        .strip_suffix('>')
        .filter(|value| !value.contains(['<', '>']))
        .ok_or_else(|| ParseError::DomainInvalidSpec(domain_config.to_string()))?;
      (name, Some(config))
    } else {
      (spec, None)
    };
    let name = validators::domains::normalize_domain(name).map_err(|source| {
      ParseError::DomainValidationError {
        domain_string: name.to_string(),
        source,
      }
    })?;

    match config {
      Some(config) => {
        let config = Self::parse_domain_config(&name, config)?;
        Ok(Subdomain::with_config(name, interface, config, source))
      }
      None => Ok(Subdomain::new(name, interface, source)),
    }
  }

  /// Keys are case-sensitive. The library owns `ttl` (a u32, not a provider-specific
  /// range) and `NoDelete` (bare means true); every other key is a provider setting,
  /// kept as written: `key=text` or a bare `key`. The provider's declared settings
  /// are checked later, when the declaration meets the provider, so an unknown key
  /// still fails with a message that names the provider. Repeated keys and keys
  /// that are not identifiers are rejected here, so typos never disappear.
  /// Values are not generally trimmed or escaped, and semicolons always split fields.
  /// An empty block preserves all omissions; a trailing empty field is invalid.
  fn parse_domain_config(domain: &str, config: &str) -> Result<SubdomainConfig, ParseError> {
    let mut ttl = None;
    let mut no_delete = None;
    let mut settings = Vec::new();
    let mut seen = HashSet::new();
    if config.trim().is_empty() {
      return Ok(SubdomainConfig::default());
    }
    for field in config.split(';') {
      let field = field.trim();
      let (key, value) = match field.split_once('=') {
        Some((key, value)) => (key.trim(), Some(value)),
        None => (field, None),
      };
      if !key.starts_with(|first: char| first.is_ascii_alphabetic())
        || !key
          .chars()
          .all(|character| character.is_ascii_alphanumeric() || matches!(character, '_' | '-'))
      {
        return Err(ParseError::InvalidFieldName {
          domain: domain.to_string(),
          field: key.to_string(),
        });
      }
      if !seen.insert(key) {
        return Err(ParseError::RepeatedField {
          domain: domain.to_string(),
          field: key.to_string(),
        });
      }
      match key {
        "ttl" => {
          let value = value.unwrap_or_default();
          ttl = Some(
            value
              .parse()
              .map_err(|_| ParseError::DomainInvalidTTLValue {
                domain: domain.to_string(),
                ttl: value.to_string(),
              })?,
          );
        }
        "NoDelete" => {
          let value = value.unwrap_or("true");
          no_delete = Some(
            value
              .parse()
              .map_err(|_| ParseError::DomainInvalidNoDeleteValue {
                domain: domain.to_string(),
                no_delete: value.to_string(),
              })?,
          );
        }
        _ => settings.push((key, value)),
      }
    }
    Ok(settings.into_iter().fold(
      SubdomainConfig::new(ttl, no_delete),
      |config, (key, value)| config.with_setting(key, value),
    ))
  }
}

// A comma separates records, except inside a record's `<...>` settings block.
// Quote characters do not form an escaping language here. Only angle-bracket
// depth protects commas, so malformed or nested blocks fail before individual
// records are parsed.
fn split_domain_specs(input: &str) -> Result<Vec<&str>, ParseError> {
  let mut specs = Vec::new();
  let mut in_config = false;
  let mut start = 0;
  for (index, character) in input.char_indices() {
    match character {
      '<' if !in_config => in_config = true,
      '>' if in_config => in_config = false,
      '<' | '>' => return Err(ParseError::DomainInvalidSpec(input.to_string())),
      ',' if !in_config => {
        specs.push(input[start..index].trim());
        start = index + 1;
      }
      _ => {}
    }
  }
  if in_config {
    return Err(ParseError::DomainInvalidSpec(input.to_string()));
  }
  specs.push(input[start..].trim());
  if specs.iter().any(|spec| spec.is_empty()) {
    return Err(ParseError::DomainInvalidSpec(input.to_string()));
  }
  Ok(specs)
}

/// Parses CLI or environment mappings, tagging each declaration with `source`.
///
/// Each string starts with `INTERFACE:DOMAIN`; following comma-separated domains
/// inherit that interface until another `INTERFACE:` header appears. Inheritance
/// resets for each string. Only colons before a `<...>` block select an
/// interface, so colons inside setting values (such as comments) are preserved.
///
/// Empty interface names and duplicate normalized DNS names anywhere within the
/// same source return an error, even if the duplicates name different
/// interfaces. Cross-source overlap and provider-specific setting validation are
/// deferred to the controller.
pub fn parse_interface_mapping(
  mappings: &[String],
  source: Source,
) -> Result<HashMap<Interface, Vec<Subdomain>>, ParseError> {
  let mut result: HashMap<Interface, Vec<Subdomain>> = HashMap::new();
  let mut seen = HashMap::new();
  for mapping in mappings {
    let mut current_interface = None;
    let specs = split_domain_specs(mapping).map_err(|e| ParseError::Mapping(e.to_string()))?;
    for spec in specs {
      let header = spec.split('<').next().unwrap_or(spec);
      let domain_spec = if let Some((interface, _)) = header.split_once(':') {
        let interface = interface.trim();
        if interface.is_empty() {
          return Err(ParseError::Mapping(format!(
            "Missing interface in mapping `{spec}`"
          )));
        }
        current_interface = Some(interface);
        // The colon was found before any settings, so colons inside comments are preserved.
        spec
          .split_once(':')
          .expect("mapping header contains a colon")
          .1
      } else {
        spec
      };
      let interface = current_interface.ok_or_else(|| {
        ParseError::Mapping(format!(
          "Missing interface in mapping `{spec}`; expected INTERFACE:DOMAIN"
        ))
      })?;
      let domain = DomainParser::parse_domain_spec(domain_spec, interface.to_string(), source)
        .map_err(|e| ParseError::Mapping(e.to_string()))?;
      // As written, not normalized: two spellings of one name must both be visible.
      let declaration = format!("{interface}:{}", domain_spec.trim());
      if let Some(previous) = seen.insert(domain.name().to_string(), declaration.clone()) {
        return Err(ParseError::Mapping(format!(
          "Duplicate record `{}` in {source}: `{previous}` conflicts with `{declaration}`; a record cannot be declared twice or use competing interfaces",
          domain.name()
        )));
      }
      result
        .entry(Interface::new(interface.to_string(), source))
        .or_default()
        .push(domain);
    }
  }
  Ok(result)
}

/// Syntax, DNS-name normalization, or within-source duplication failure.
///
/// This represents invalid declaration input, not a network or storage error.
#[derive(Debug, Error)]
pub enum ParseError {
  /// A CLI or environment mapping is malformed; the text explains why.
  #[error("{0}")]
  Mapping(String),
  /// The specification is not `DOMAIN` or `DOMAIN<...>` with one closed,
  /// non-nested settings block, or an annotation has no closing `)`.
  #[error(
    "Malformed domain specification: `{0}`; expected DOMAIN or DOMAIN<ttl=60;proxied=false;comment=;NoDelete=true>"
  )]
  DomainInvalidSpec(String),
  /// The DNS name is invalid.
  #[error("Validation error for domain `{domain_string}` while parsing: `{source}`")]
  DomainValidationError {
    /// The name as written.
    domain_string: String,
    /// Why the name is invalid.
    #[source]
    source: validators::ValidationError,
  },
  /// `ttl=` is not an unsigned 32-bit integer.
  #[error("Unable to parse TTL value as u32 for domain `{domain}`. Offending value: `{ttl}`")]
  DomainInvalidTTLValue {
    /// The DNS name.
    domain: String,
    /// The value as written.
    ttl: String,
  },
  /// `NoDelete=` is not `true` or `false`.
  #[error(
    "Unable to parse `NoDelete` value as boolean for domain `{domain}`. Offending value: `{no_delete}`"
  )]
  DomainInvalidNoDeleteValue {
    /// The DNS name.
    domain: String,
    /// The value as written.
    no_delete: String,
  },
  /// A setting key does not start with a letter or contains other characters
  /// than letters, digits, `_` or `-`.
  #[error(
    "Invalid field name `{field}` for domain `{domain}`; a name starts with a letter and contains letters, digits, `_` or `-`"
  )]
  InvalidFieldName {
    /// The DNS name.
    domain: String,
    /// The key as written.
    field: String,
  },
  /// The same key appears twice in one settings block; the last value does not win.
  #[error("Repeated field `{field}` for domain `{domain}`")]
  RepeatedField {
    /// The DNS name.
    domain: String,
    /// The repeated key.
    field: String,
  },
  /// The same normalized name appears twice in one source.
  #[error("Duplicate normalized record `{name}`: `{first}` conflicts with `{second}`")]
  DuplicateRecord {
    /// The normalized name.
    name: String,
    /// The first declaration, as `interface:specification`.
    first: String,
    /// The second declaration, as `interface:specification`.
    second: String,
  },
}
