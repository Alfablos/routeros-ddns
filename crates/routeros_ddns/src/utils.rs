use serde::Deserialize;
use std::str::FromStr;

/// Deserialize RouterOS's `"true"`/`"false"` strings into a `bool`.
pub fn de_bool_from_str<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
  D: serde::Deserializer<'de>,
{
  let s = String::deserialize(deserializer)?;
  bool::from_str(&s).map_err(serde::de::Error::custom)
}
