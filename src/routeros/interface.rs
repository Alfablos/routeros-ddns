use std::fmt::{Display, Formatter};
use std::marker::PhantomData;

use serde::{Deserialize, Serialize};
use mikrotik_cloudflare::DDNS_ANNOTATION_TAG_STR;
use mikrotik_cloudflare::validators::is_valid_domain;
use mikrotik_cloudflare::de_bool_from_str;

pub trait DomainState: Clone {}

#[derive(Clone)]
pub struct NoDomains;
impl DomainState for NoDomains {}

#[derive(Clone, Debug)]
pub struct WithDomains;
impl DomainState for WithDomains {}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct ROSInterface<D: DomainState> {
    #[serde(rename = ".id")]
    id:         String,
    name:       String,
    comment:    Option<String>,
    #[serde(deserialize_with = "de_bool_from_str")]
    disabled: bool,
    #[serde(deserialize_with = "de_bool_from_str")]
    running: bool,

    #[serde(skip)]
    domains: Vec<String>,
    #[serde(skip)]
    phantom_data: PhantomData<D>
}

impl ROSInterface<WithDomains> {
    pub fn id(&self) -> &str { &self.id }
    pub fn name(&self) -> &str { &self.name }
    pub fn domains(&self) -> Vec<String> { self.domains.clone() }
}

impl From<ROSInterface<NoDomains>> for ROSInterface<WithDomains> {
    fn from(interface: ROSInterface<NoDomains>) -> Self {
        ROSInterface {
            id: "".to_string(),
            name: "".to_string(),
            comment: None,
            disabled: false,
            running: false,
            domains: vec![],
            phantom_data: Default::default(),
        }
    }
}


impl ROSInterface<NoDomains> {

    fn comment(&self) -> Option<&str> {
        self.comment.as_deref()
    }
    
    // pub fn domains_mut(&mut self) -> &mut Vec<String> { &mut self.domains }
    fn is_available(&self) -> bool {
        ! self.disabled && self.running
    }
    pub fn parse_domains(self) -> Result<ROSInterface<WithDomains>, Error> {
        log::debug!("Parsing domains for interface {}", self.name);
        
        let mut updated = ROSInterface {
            id: self.id.clone(),
            name: self.name.clone(),
            comment: self.comment.clone(),
            disabled: self.disabled,
            running: self.running,
            domains: vec![],
            phantom_data: Default::default(),
        };
        
        if self.comment.is_none() { return Ok(updated) }



        // Check each space-separated element for `ddns:` as starter. The SEPARATOR is SPACE
        // It covers as comment:
        // - ddns:my.domain.com
        // - ddns:my.domain.com,my.other.domain.com
        // - some cool info in the comment ddns:m.y.domain.com,mydomain.com and other stuff
        let domains = self.comment
            .as_deref()
            .unwrap()
            // Separator is space
            .split(' ')
            // Only interested in lines starting with DDNS_ANNOTATION_TAG after splitting
            .filter(|line| line.starts_with(DDNS_ANNOTATION_TAG_STR))
            // Get rid of punctuation in cases such as a comment like `bla bla bla ddns:this.domain.com, and other stuff
            // Or `ddns:my.domain.com. This interface is very important
            .map(|line| line.trim_end_matches(|c: char| c.is_ascii_punctuation()))
            // We no longer need the DDNS_ANNOTATION_TAG
            .map(|line| line.trim_start_matches(DDNS_ANNOTATION_TAG_STR))
            // for case `ddns:one.domain.com,two.domain.com,three.domain.com we need to flatten nested vectors
            .flat_map(|line| line.split(','))
            .map(String::from)
            .collect::<Vec<String>>();
        
        for domain in &domains {
            is_valid_domain(domain)
                .map_err(|e| Error::InvalidDomainError(e))?
        }
        
        updated.domains = domains;
        
        // No list is returned if the interface is not available
        if ! self.is_available() && updated.domains.len() > 0 {
            // return Err(Error::DisabledOrStoppedInterfaceError {
            //     interface_name: self.name.clone()
            // })
            log::warn!("An annotation was set for domains [{}] on interface {}, but the interface is either stopped or disabled. Subdomains will neither be created nor updated.", updated.domains.join(", "), self.name);
            updated.domains = vec![]
        }
        
        match updated.domains.len() {
            0 => log::debug!("No domains found for interface {} via annotations", self.name),
            _ => log::info!("Found domains for interface {} : [{}]", self.name, updated.domains.join(", "))
        }
                
        Ok(updated)
    }
}

#[derive(Debug)]
pub enum Error {
    DisabledOrStoppedInterfaceError {
        interface_name: String,
    },
    DeserializationError(serde_json::Error),
    InvalidDomainError(String),
}

impl Display for Error {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::DisabledOrStoppedInterfaceError {
                interface_name
            } => writeln!(f, "Interface `{}` is either disabled or stopped. Associated DNS records cannot be created/updated", interface_name),
            Error::DeserializationError(err) => writeln!(f, "Failed to deserialize ROS interface: {}", err),
            Error::InvalidDomainError(domain) => writeln!(f, "Invalid domain name: {}", domain),
        }
    }
}

impl std::error::Error for Error {}


