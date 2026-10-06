use crate::validators;
use serde::Deserialize;
use std::str::FromStr;

pub struct StringMapping<'s> {
  key: &'s str,
  value: &'s str,
}

impl<'s> StringMapping<'s> {
  pub fn key(&self) -> &'s str {
    self.key
  }
  pub fn value(&self) -> &'s str {
    self.value
  }
}

impl<'s> StringMapping<'s> {
  pub fn with_separator(
    s: &'s str,
    separator: char,
  ) -> Result<StringMapping<'s>, validators::ValidationError> {
    let pos = s.find(separator).ok_or_else(|| {
      validators::ValidationError::InvalidString(format!(
        "Unable to find separator '{}' in string '{}'",
        separator, s
      ))
    })?;

    Ok(StringMapping {
      key: &s[..pos],
      value: &s[pos + 1..],
    })
  }
}

pub fn de_bool_from_str<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
  D: serde::Deserializer<'de>,
{
  let s = String::deserialize(deserializer)?;
  bool::from_str(&s).map_err(serde::de::Error::custom)
}
