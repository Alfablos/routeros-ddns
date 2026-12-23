use serde::Deserialize;
use std::net::Ipv4Addr;

use crate::utils::de_bool_from_str;

/// One row from RouterOS `/rest/ip/address`.
///
/// The raw `address` field is deserialized as-is so an empty or malformed row
/// on one interface does not abort reading addresses for other interfaces.
/// Use [`Self::parse_ipv4`] to validate the host and optional CIDR prefix.
#[derive(Deserialize, Debug)]
pub struct ROSIpAddress {
  #[serde(rename = ".id")]
  _id: String,
  address: String,
  interface: String,
  #[serde(deserialize_with = "de_bool_from_str")]
  disabled: bool,
}

impl ROSIpAddress {
  /// Returns the host part before the first `/`, or the whole raw value when
  /// no `/` is present.
  ///
  /// This does not validate that the host is an IPv4 address or that any CIDR
  /// prefix is valid; a leading slash such as `"/192.0.2.1"` returns `""`.
  pub fn address(&self) -> &str {
    strip_cidr_prefix(&self.address)
  }

  /// Returns the RouterOS interface name this row belongs to.
  pub fn interface(&self) -> &str {
    &self.interface
  }

  /// Returns whether this address row is enabled (`disabled == "false"`).
  pub fn enabled(&self) -> bool {
    !self.disabled
  }

  /// Parses the raw RouterOS address field as an IPv4 address with an optional
  /// `/0`..=`/32` CIDR prefix.
  pub(crate) fn parse_ipv4(&self) -> Option<Ipv4Addr> {
    parse_ipv4_host(&self.address)
  }
}

/// Returns the substring before the first `/`, or the whole input if there is
/// no `/`.
fn strip_cidr_prefix(raw: &str) -> &str {
  raw.split_once('/').map_or(raw, |(host, _)| host)
}

/// Parses an IPv4 host string, accepting either a bare address (`"192.0.2.1"`)
/// or CIDR notation with an ASCII decimal prefix length in `0..=32`
/// (`"192.0.2.1/24"`).
///
/// Empty strings, leading slashes (`"/192.0.2.1"`), empty or non-numeric
/// prefixes (`"192.0.2.1/"`, `"192.0.2.1/abc"`), out-of-range prefixes
/// (`"192.0.2.1/33"`), and extra slashes (`"192.0.2.1/24/8"`) return `None`.
pub(crate) fn parse_ipv4_host(raw: &str) -> Option<Ipv4Addr> {
  let host = match raw.split_once('/') {
    Some((host, prefix)) => {
      // Reject empty, signed (`+24`), non-ASCII-digit, extra-slash, or
      // out-of-range CIDR prefix lengths.
      if prefix.is_empty() || !prefix.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
      }
      let bits: u8 = prefix.parse().ok()?;
      if bits > 32 {
        return None;
      }
      host
    }
    None => raw,
  };
  host.parse::<Ipv4Addr>().ok()
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn deserializes_raw_address_rows_including_empty_and_malformed_values() {
    let payload = r#"[
      {".id": "*1", "address": "192.0.2.1/24", "interface": "wan", "disabled": "false"},
      {".id": "*2", "address": "198.51.100.5", "interface": "wan2", "disabled": "false"},
      {".id": "*3", "address": "", "interface": "empty", "disabled": "false"},
      {".id": "*4", "address": "/", "interface": "slash", "disabled": "true"},
      {".id": "*5", "address": "/192.0.2.1", "interface": "leading", "disabled": "false"}
    ]"#;

    let rows: Vec<ROSIpAddress> = serde_json::from_str(payload).unwrap();
    assert_eq!(rows.len(), 5);

    assert_eq!(rows[0].interface(), "wan");
    assert_eq!(rows[0].address(), "192.0.2.1");
    assert_eq!(rows[0].parse_ipv4(), Some(Ipv4Addr::new(192, 0, 2, 1)));
    assert!(rows[0].enabled());

    assert_eq!(rows[1].address(), "198.51.100.5");
    assert_eq!(rows[1].parse_ipv4(), Some(Ipv4Addr::new(198, 51, 100, 5)));

    assert_eq!(rows[2].address(), "");
    assert_eq!(rows[2].parse_ipv4(), None);

    assert_eq!(rows[3].address(), "");
    assert_eq!(rows[3].parse_ipv4(), None);
    assert!(!rows[3].enabled());

    assert_eq!(rows[4].address(), "");
    assert_eq!(rows[4].parse_ipv4(), None);
  }

  #[test]
  fn parse_ipv4_host_accepts_bare_and_valid_cidr_and_rejects_malformed_values() {
    for (input, expected) in [
      ("192.0.2.1/24", Some(Ipv4Addr::new(192, 0, 2, 1))),
      ("192.0.2.1/0", Some(Ipv4Addr::new(192, 0, 2, 1))),
      ("192.0.2.1/32", Some(Ipv4Addr::new(192, 0, 2, 1))),
      ("192.0.2.1", Some(Ipv4Addr::new(192, 0, 2, 1))),
      ("", None),
      ("/", None),
      ("/192.0.2.1", None),
      ("/24", None),
      ("192.0.2.1/", None),
      ("192.0.2.1/33", None),
      ("192.0.2.1/256", None),
      ("192.0.2.1/-1", None),
      ("192.0.2.1/+24", None),
      ("192.0.2.1/abc", None),
      ("192.0.2.1/24/8", None),
      ("192.0.2.1/24 ", None),
      (" 192.0.2.1/24", None),
      ("999.0.2.1/24", None),
      ("not-an-ip/24", None),
      ("2001:db8::1/64", None),
      ("2001:db8::1/32", None),
      ("2001:db8::1", None),
    ] {
      assert_eq!(parse_ipv4_host(input), expected, "input={input:?}");
    }
  }
}
