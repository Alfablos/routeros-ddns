use std::fmt::{Debug, Display, Formatter};
use std::net::ToSocketAddrs;
use std::sync::LazyLock;
use regex::{Match, Regex};
use surrealdb::sql::parse;
use crate::ddns;
use crate::ddns::{Subdomain, SubdomainConfig};
use crate::parser::DomainParserError::{InvalidTTLValue, ValidationError};
use crate::validators::Error as ValidatorsError;
use crate::validators;


const DDNS_ANNOTATION_TAG_START_STR: &str = "@ddns(";
const DDNS_ANNOTATION_TAG_END_STR: &str = ")";


const DOMAIN_CONFIG_PARSE_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?<domain>[^<]*)?(?<config><.*>)?$").unwrap()         // Matches "mysub.domain.com<ttl=360;proxied=true>" and "mysub.domain.com"
});


const COMMENT_PARSE_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"@ddns\(.*?\)").unwrap()
});



pub struct DomainParser {}

impl DomainParser {
    pub fn parse_comment(comment: &str) -> Result<Vec<Subdomain>, DomainParserError> {
        let r = COMMENT_PARSE_REGEX;
        let mut domains: Vec<Subdomain> = vec![];
        let comment_directives = r.find_iter(comment).map(|m| m.as_str()).collect::<Vec<&str>>(); // [ "@ddns(mysub.domain.com<comment=this is a comment!;ttl=360;proxied=true>,othersub.domain.com)", "@ddns(othersub2.domain.com)" ]

        for directive_str in comment_directives {
            // Example: @ddns(mysub.domain.com<comment=this is a comment!;ttl=360;proxied=true>,othersub.domain.com) <- contains multiple domains
            let domain_configs: Vec<&str> = directive_str.trim_start_matches(DDNS_ANNOTATION_TAG_START_STR)
                .trim_end_matches(DDNS_ANNOTATION_TAG_END_STR)
                .split(',')
                .collect();
            for domain_config in domain_configs {
                let parsed_domain = Self::parse_domain_spec(domain_config)?;
                domains.push(parsed_domain)
            }
        }
        Ok(domains)
    }

    pub fn parse_domain_spec(domain_config: &str) -> Result<Subdomain, DomainParserError> {
        // mysub.domain.com<comment=this is a comment!;ttl=360;proxied=true>
        // or
        // othersub.domain.com
        let captures = DOMAIN_CONFIG_PARSE_REGEX.captures(domain_config)
            .ok_or(DomainParserError::InvalidDomainSpec(domain_config.to_string()))?;

        log::debug!("Parsing domain {:?}", &captures);
        
        let name = captures.name("domain")
            .map(|ma| ma.as_str().to_string())
            .ok_or(DomainParserError::InvalidDomainSpec(domain_config.to_string()))?;
        

        if let Err(e) = validators::is_valid_domain(&name) {
            return Err(DomainParserError::ValidationError(e))
        }
        
        
        match captures.name("config") {
            None => {
                log::debug!("No configuration provided for domain {name}, using defaults...");
                Ok(Subdomain::new(name))
            },
            Some(cfg) => {
                Ok(Subdomain::with_config(
                    name,
                    Self::parse_domain_config(cfg.as_str())?
                ))
            }
        }

    }

    fn parse_domain_config(config: &str) -> Result<SubdomainConfig, DomainParserError> {
        let config: Vec<&str> = config
            .trim_start_matches('<')
            .trim_end_matches('>')
            .split(';')
            .map(|s| s.trim())
            .collect();

        let ttl = config.iter()
            .find(|s| s.starts_with("ttl="))
            .map(|s| s.split('=').collect::<Vec<&str>>()[1])
            .map(ToString::to_string);
        let ttl = if let Some(ttl) = ttl {
            Some(ttl.parse::<u32>()
                .map_err(|_| InvalidTTLValue(ttl))?)
        } else { None };

        let proxied = config
            .iter()
            .find(|s| s.starts_with("proxied="))
            .map(|s| s.split('=').collect::<Vec<&str>>()[1]);
        let proxied = if let Some(proxied) = proxied {
            Some(proxied.parse::<bool>()
                .map_err(|_| DomainParserError::InvalidProxiedValue(proxied.to_string()))?)
        } else { None };

        let comment = config
            .iter()
            .find(|s| s.starts_with("comment"))
            .map(|s| s.to_string());
        
        Ok(SubdomainConfig::new(ttl, proxied, comment))
    }
}


#[derive(Debug)]
pub enum DomainParserError {
    InvalidDomainSpec(String),
    ValidationError(crate::validators::Error),
    InvalidTTLValue(String),
    InvalidProxiedValue(String),
}

impl Display for DomainParserError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            DomainParserError::InvalidDomainSpec(s) => {
                write!(f, "Malformed domain specification. A ddns directive was passed in but I was unable to decode it. Value: {}\n", s)?;
                write!(f, "Valid configurations are, for example, `@ddns(mysub.domain.com)`, `@ddns(mysub.domain.com<ttl=60>)` or `mysub.domain.com<comment=a comment;ttl=360;proxied=true>)`")
            },
            DomainParserError::ValidationError(ve) => write!(f, "Validation error while parsing: {ve}"),
            DomainParserError::InvalidTTLValue(ttl) => write!(f, "Unable to parse TTL value as u32: {ttl}"),
            DomainParserError::InvalidProxiedValue(proxied) => write!(f, "Unable to parse `proxied` value as boolean: {proxied}"),
        }
    }
}

impl std::error::Error for DomainParserError {
    
}