use std::{
    str::FromStr,
    fmt::Write
};
use config::ConfigError;
use serde::Deserialize;
use crate::errors;
use crate::errors::ParseError;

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


pub fn de_bool_from_str<'de, D>(deserializer: D) -> Result<bool, D::Error>
where D: serde::Deserializer<'de>
{
    let s = String::deserialize(deserializer)?;
    bool::from_str(&s).map_err(serde::de::Error::custom)
}


impl From<errors::ParseError> for ConfigError {
    fn from(value: errors::ParseError) -> Self {
        ConfigError::Message(format!("Unable to parse configuration: {}", value.0))
    }
}



pub fn report_err<E: std::error::Error>(error: E) -> String {

    let mut error_src = error.source();
    let mut s = format!("{}", error);

    while let Some(src) = error_src {
        let _ = write!(s, "\n\ncaused by: {}", src);
        error_src = src.source();
    }

    s
}