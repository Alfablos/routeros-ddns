use crate::configuration::Source;
use crate::ddns::{Interface, Subdomain, SubdomainConfig};
use crate::validators;
use config::ConfigError;
use regex::{Match, Regex};
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::fmt::{Debug, Display, Formatter};
use std::sync::LazyLock;
use thiserror::Error;

const DDNS_ANNOTATION_TAG_START_STR: &str = "@ddns(";
const DDNS_ANNOTATION_TAG_END_STR: &str = ")";

const DOMAIN_CONFIG_PARSE_REGEX: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(r"^(?<domain>[^<]*)?(?<config><.*>)?$").unwrap() // Matches "mysub.domain.com<ttl=360;proxied=true>" and "mysub.domain.com"
});

const COMMENT_PARSE_REGEX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"@ddns\(.*?\)").unwrap());

pub struct DomainParser {}

impl DomainParser {
  pub fn parse_comment(comment: &str, interface: String) -> Result<Vec<Subdomain>, ParseError> {
    let r = COMMENT_PARSE_REGEX;
    let mut domains: Vec<Subdomain> = vec![];
    let comment_directives = r
      .find_iter(comment)
      .map(|m| m.as_str())
      .collect::<Vec<&str>>(); // [ "@ddns(mysub.domain.com<comment=this is a comment!;ttl=360;proxied=true>,othersub.domain.com)", "@ddns(othersub2.domain.com)" ]

    for directive_str in comment_directives {
      // Example: @ddns(mysub.domain.com<comment=this is a comment!;ttl=360;proxied=true>,othersub.domain.com) <- contains multiple domains
      let domain_configs: Vec<&str> = directive_str
        .trim_start_matches(DDNS_ANNOTATION_TAG_START_STR)
        .trim_end_matches(DDNS_ANNOTATION_TAG_END_STR)
        .split(',')
        .filter(|s| s.ne(&""))
        .map(|s| s.trim())
        .collect();
      for domain_config in domain_configs {
        let parsed_domain =
          Self::parse_domain_spec(domain_config, interface.clone(), Source::Annotation)?;
        domains.push(parsed_domain)
      }
    }
    Ok(domains)
  }

  pub fn parse_domain_spec(
    domain_config: &str,
    interface: String,
    source: Source,
  ) -> Result<Subdomain, ParseError> {
    // mysub.domain.com<comment=this is a comment!;ttl=360;proxied=true>
    // or
    // othersub.domain.com
    let domain_config = domain_config
      .trim_start_matches('"')
      .trim_end_matches('"')
      .trim_start_matches("'")
      .trim_end_matches("'");
    let captures =
      DOMAIN_CONFIG_PARSE_REGEX
        .captures(domain_config)
        .ok_or(ParseError::DomainInvalidSpec(format!(
          "<not parsed> {}",
          domain_config
        )))?;

    log::trace!("Parsing domain config {:?}", &captures);

    let name = captures
      .name("domain")
      .map(|ma| ma.as_str().to_string())
      .ok_or(ParseError::DomainInvalidSpec(format!(
        "<not parsed> {}",
        domain_config
      )))?;

    if let Err(e) = validators::domains::validate_domain(&name) {
      return Err(ParseError::DomainValidationError {
        domain_string: name.to_string(),
        source: e,
      });
    }

    match captures.name("config") {
      None => {
        log::debug!("No configuration provided for domain {name}, using defaults...");
        Ok(Subdomain::new(name, interface, source))
      }
      Some(cfg) => Ok(Subdomain::with_config(
        name.clone(),
        interface,
        Self::parse_domain_config(&name, cfg.as_str())?,
        source,
      )),
    }
  }

  fn parse_domain_config(domain: &str, config: &str) -> Result<SubdomainConfig, ParseError> {
    let config: Vec<&str> = config
      .trim_start_matches('<')
      .trim_end_matches('>')
      .split(';')
      .map(|s| s.trim())
      .collect();

    let ttl = config
      .iter()
      .find(|s| s.starts_with("ttl="))
      .map(|s| s.split('=').collect::<Vec<&str>>()[1])
      .map(ToString::to_string);
    let ttl = if let Some(ttl) = ttl {
      Some(
        ttl
          .parse::<u32>()
          .map_err(|_| ParseError::DomainInvalidTTLValue {
            domain: domain.to_string(),
            ttl,
          })?,
      )
    } else {
      None
    };

    let proxied = config
      .iter()
      .find(|s| s.starts_with("proxied="))
      .map(|s| s.split('=').collect::<Vec<&str>>()[1]);
    let proxied = if let Some(proxied) = proxied {
      Some(
        proxied
          .parse::<bool>()
          .map_err(|_| ParseError::DomainInvalidProxiedValue {
            domain: domain.to_string(),
            proxied: proxied.to_string(),
          })?,
      )
    } else {
      None
    };

    let comment = config.iter().find(|s| s.starts_with("comment")).map(|s| {
      let split = s.split("=").collect::<Vec<&str>>();
      if split.len() > 1 {
        split[1].to_string()
      } else {
        "".to_string()
      }
    });

    let no_delete: Option<&str> = config.into_iter().find(|s| s.starts_with("NoDelete"));

    let no_delete: Result<bool, ParseError> = if let Some(no_delete) = no_delete {
      if no_delete.eq("NoDelete") {
        Ok(true)
      } else if !no_delete.contains('=') {
        Err(ParseError::DomainInvalidNoDeleteValue {
          domain: domain.to_string(),
          no_delete: no_delete.to_string(),
        })
      } else {
        let no_delete = no_delete.split('=').collect::<Vec<&str>>()[1];
        no_delete
          .parse::<bool>()
          .map_err(|_| ParseError::DomainInvalidNoDeleteValue {
            domain: domain.to_string(),
            no_delete: no_delete.to_string(),
          })
      }
    } else {
      // Defaulting to not deleting subdomains
      Ok(true)
    };

    Ok(SubdomainConfig::new(ttl, proxied, comment, no_delete?))
  }
}

pub fn parse_interface_mapping(
  mappings: &Vec<String>,
  source: Source,
) -> Result<HashMap<Interface, Vec<Subdomain>>, ConfigError> {
  let mut result: HashMap<Interface, Vec<Subdomain>> = HashMap::new();
  let mut result_set: HashSet<&str> = HashSet::new();

  for mapping in mappings {
    let split: Vec<&str> = mapping.split(':').collect();
    if split.len() != 2 {
      return Err(ConfigError::Message(format!(
        "Malformed mapping `{}`; found multiple `:`",
        mapping
      )));
    }
    let (interface, domain_spec) = (split[0], split[1]);
    let domain =
      DomainParser::parse_domain_spec(domain_spec, interface.to_string(), source.clone())
        .map_err(|e| ConfigError::Message(e.to_string()))?;

    let is_new = result_set.insert(interface);
    if !is_new {
      return Err(ConfigError::Message(format!(
        "Duplicate mapping for {interface} => {domain}"
      )));
    }

    let interface = Interface::new(interface.to_owned(), source.clone());
    match result.entry(interface.clone()) {
      Entry::Occupied(records) => {
        if records.get().contains(&domain) {
          continue;
        }
        records.into_mut().push(domain);
      }
      Entry::Vacant(_) => {
        let _ = result.insert(interface.into(), vec![domain]);
      }
    }
  }
  Ok(result)
}

pub fn trim_escape(s: String) -> String {
  let open = '⟨';
  let close = '⟩';

  s.trim_start_matches(open)
    .trim_end_matches(close)
    .to_string()
}

#[derive(Debug, Error)]
pub enum ParseError {
  #[error(
    "Malformed domain specification, I couldn't parse domains. A ddns directive was passed in but I was unable to decode it. Offending value: `{0}`\
    Valid configurations are, for example, `@ddns(mysub.domain.com)`, `@ddns(mysub.domain.com<ttl=60>)`, `mysub.domain.com<comment=a comment;ttl=360;proxied=true>)` and so on."
  )]
  DomainInvalidSpec(String),
  #[error("Validation error for domain `{domain_string}` while parsing: `{source}`")]
  DomainValidationError {
    domain_string: String,
    #[source]
    source: validators::ValidationError,
  },
  #[error("Unable to parse TTL value as u32 for domain `{domain}`. Offending value: `{ttl}`")]
  DomainInvalidTTLValue { domain: String, ttl: String },
  #[error(
    "Unable to parse `proxied` value as boolean for domain `{domain}`. Offending value: `{proxied}`"
  )]
  DomainInvalidProxiedValue { domain: String, proxied: String },
  #[error(
    "Unable to parse `NoDelete` value as boolean for domain `{domain}`. Offending value: `{no_delete}`\""
  )]
  DomainInvalidNoDeleteValue { domain: String, no_delete: String },
}
