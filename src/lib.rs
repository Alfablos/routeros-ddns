use std::fmt::{Debug, Display, Formatter};
use std::str::FromStr;
use serde::Deserialize;

pub mod validators;

pub const DDNS_ANNOTATION_TAG_STR: &str = "ddns:";

pub struct Pair<'s> {
    key: &'s str,
    value: &'s str
}

impl<'s> Pair<'s> {
    pub fn key(&self) -> &'s str { self.key }
    pub fn value(&self) -> &'s str { self.value }
}

impl<'s> Pair<'s> {
    pub fn with_separator(s: &'s str, separator: char) -> Result<Pair<'s>, ParseError> {
        let pos = s.find(separator)
            .ok_or_else(|| ParseError(format!("Unable to find separator '{}' in string '{}'", separator, s)))?;
        
        Ok(Pair { key: &s[..pos], value: &s[pos + 1 ..] })
    }
}


#[derive(Debug)]
pub struct ParseError(String);

impl ParseError {
    pub fn new(s: String) -> ParseError {
        Self(s)
    }
}

impl Display for ParseError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for ParseError {
    
}


pub fn de_bool_from_str<'de, D>(deserializer: D) -> Result<bool, D::Error>
where D: serde::Deserializer<'de>
{
    let s = String::deserialize(deserializer)?;
    bool::from_str(&s).map_err(serde::de::Error::custom)
}