use crate::configuration::Source;
use crate::ddns::{Interface, Subdomain, SubdomainConfig};
use crate::validators;
use config::ConfigError;
use regex::{Match, Regex};
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::fmt::{Debug, Display, Formatter};
use std::sync::LazyLock;

const DDNS_ANNOTATION_TAG_START_STR: &str = "@ddns(";
const DDNS_ANNOTATION_TAG_END_STR: &str = ")";

const DOMAIN_CONFIG_PARSE_REGEX: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(r"^(?<domain>[^<]*)?(?<config><.*>)?$").unwrap() // Matches "mysub.domain.com<ttl=360;proxied=true>" and "mysub.domain.com"
});

const COMMENT_PARSE_REGEX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"@ddns\(.*?\)").unwrap());

pub struct DomainParser {}

impl DomainParser {
  pub fn parse_comment(
    comment: &str,
    interface: String,
  ) -> Result<Vec<Subdomain>, DomainParserError> {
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
  ) -> Result<Subdomain, DomainParserError> {
    // mysub.domain.com<comment=this is a comment!;ttl=360;proxied=true>
    // or
    // othersub.domain.com
    let domain_config = domain_config
      .trim_start_matches('"')
      .trim_end_matches('"')
      .trim_start_matches("'")
      .trim_end_matches("'");
    let captures = DOMAIN_CONFIG_PARSE_REGEX
      .captures(domain_config)
      .ok_or(DomainParserError {
        domain: format!("<not yet parsed> {}", domain_config),
        reason: DomainParserErrorReason::InvalidDomainSpec(domain_config.to_string()),
      })?;

    log::trace!("Parsing domain config {:?}", &captures);

    let name = captures
      .name("domain")
      .map(|ma| ma.as_str().to_string())
      .ok_or(DomainParserError {
        domain: format!("<not yet parsed> {}", domain_config),
        reason: DomainParserErrorReason::InvalidDomainSpec(domain_config.to_string()),
      })?;

    if let Err(e) = validators::is_valid_domain(&name) {
      return Err(DomainParserError {
        domain: name.to_string(),
        reason: DomainParserErrorReason::ValidationError(e),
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

  fn parse_domain_config(domain: &str, config: &str) -> Result<SubdomainConfig, DomainParserError> {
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
      Some(ttl.parse::<u32>().map_err(|_| DomainParserError {
        domain: domain.to_string(),
        reason: DomainParserErrorReason::InvalidTTLValue(ttl),
      })?)
    } else {
      None
    };

    let proxied = config
      .iter()
      .find(|s| s.starts_with("proxied="))
      .map(|s| s.split('=').collect::<Vec<&str>>()[1]);
    let proxied = if let Some(proxied) = proxied {
      Some(proxied.parse::<bool>().map_err(|_| DomainParserError {
        domain: domain.to_string(),
        reason: DomainParserErrorReason::InvalidProxiedValue(proxied.to_string()),
      })?)
    } else {
      None
    };

    let comment = config
      .iter()
      .find(|s| s.starts_with("comment"))
      .map(|s| {
        let split = s.split("=").collect::<Vec<&str>>();
        if split.len() > 1 {
          split[1].to_string()
        } else {
          "".to_string()
        }
      });

    let no_delete: Option<&str> = config.into_iter().find(|s| s.starts_with("NoDelete"));

    let no_delete: Result<bool, DomainParserError> = if let Some(no_delete) = no_delete {
      if no_delete.eq("NoDelete") {
        Ok(true)
      } else if !no_delete.contains('=') {
        Err(DomainParserError {
          domain: domain.to_string(),
          reason: DomainParserErrorReason::InvalidNoDeleteValue(no_delete.to_string()),
        })
      } else {
        let no_delete = no_delete.split('=').collect::<Vec<&str>>()[1];
        no_delete.parse::<bool>().map_err(|_| DomainParserError {
          domain: domain.to_string(),
          reason: DomainParserErrorReason::InvalidProxiedValue(no_delete.to_string()),
        })
      }
    } else {
      // Defaulting to not deleting subdomains
      Ok(true)
    };

    Ok(SubdomainConfig::new(ttl, proxied, comment, no_delete?))
  }
}

#[derive(Debug)]
pub struct DomainParserError {
  domain: String,
  reason: DomainParserErrorReason,
}

#[derive(Debug)]
pub enum DomainParserErrorReason {
  InvalidDomainSpec(String),
  ValidationError(validators::Error),
  InvalidTTLValue(String),
  InvalidProxiedValue(String),
  InvalidNoDeleteValue(String),
}

impl Display for DomainParserError {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    match &self.reason {
      DomainParserErrorReason::InvalidDomainSpec(s) => {
        write!(f, "Malformed domain specification for domains `{}`. A ddns directive was passed in but I was unable to decode it. Value: `{}`\n", &self.domain, s)?;
        write!(f, "Valid configurations are, for example, `@ddns(mysub.domain.com)`, `@ddns(mysub.domain.com<ttl=60>)`, `mysub.domain.com<comment=a comment;ttl=360;proxied=true>)` and so on.")
      }
      DomainParserErrorReason::ValidationError(ve) => write!(
        f,
        "Validation error for domain `{}` while parsing: `{ve}`",
        &self.domain
      ),
      DomainParserErrorReason::InvalidTTLValue(ttl) => write!(
        f,
        "Unable to parse TTL value as u32 for domain `{}`. Offending value: `{ttl}`",
        &self.domain
      ),
      DomainParserErrorReason::InvalidProxiedValue(proxied) => write!(
        f,
        "Unable to parse `proxied` value as boolean for domain `{}`. Offending value: `{proxied}`",
        &self.domain
      ),
      DomainParserErrorReason::InvalidNoDeleteValue(no_delete) => write!(
        f,
        "Unable to parse `NoDelete` value as boolean for domain `{}`: Offending value: `{no_delete}`",
        &self.domain
      )
    }
  }
}

impl std::error::Error for DomainParserError {}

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
