//! Cloudflare record codecs, identifier formatting, setting validation, and
//! JSON request payload builders.

use super::api::CFRecordResponse;
use routeros_ddns::ddns::state::RecordKey;
use routeros_ddns::provider::{
  NewRecord, ProviderError, ProviderRecord, RecordChange, RecordId, SettingChange, SettingKind,
  SettingSpec, SettingValue,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

/// The longest record comment Cloudflare accepts on every plan: the Free-plan
/// limit, in characters (paid plans allow 500).
const COMMENT_LIMIT: usize = 100;

/// Settings Cloudflare accepts besides name, address and TTL.
pub(super) const SETTINGS: &[SettingSpec] = &[
  SettingSpec {
    key: "proxied",
    kind: SettingKind::Bool,
    create_default: Some(SettingValue::Bool(false)),
  },
  SettingSpec {
    key: "comment",
    kind: SettingKind::Text { clearable: true },
    create_default: None,
  },
];

/// Format the composite Cloudflare [`RecordId`] (`zone_id/record_id`).
pub(super) fn record_id(zone_id: &str, cf_record_id: &str) -> RecordId {
  RecordId::new(format!("{zone_id}/{cf_record_id}"))
}

/// Split a Cloudflare [`RecordId`] (`zone_id/record_id`) into its two parts.
pub(super) fn split_id(id: &RecordId) -> Result<(&str, &str), ProviderError> {
  match id.as_str().split_once('/') {
    Some((zone, record)) if !zone.is_empty() && !record.is_empty() && !record.contains('/') => {
      Ok((zone, record))
    }
    _ => Err(ProviderError::InvalidRequest {
      detail: format!("{id} is not a Cloudflare record identifier (zone_id/record_id)"),
    }),
  }
}

/// Convert a Cloudflare A record into a [`ProviderRecord`] for `key`.
pub(super) fn record_from(
  zone_id: &str,
  key: &RecordKey,
  record: &CFRecordResponse,
) -> Result<ProviderRecord, ProviderError> {
  let address = record.content().parse::<Ipv4Addr>();
  let (false, Ok(address)) = (record.id().is_empty(), address) else {
    return Err(ProviderError::Other(
      format!("Invalid Cloudflare A record for {}", key.name()).into(),
    ));
  };
  let mut settings = BTreeMap::new();
  if let Some(proxied) = record.proxied() {
    settings.insert("proxied".to_string(), SettingValue::Bool(proxied));
  }
  if let Some(comment) = record.comment() {
    settings.insert(
      "comment".to_string(),
      SettingValue::Text(comment.to_string()),
    );
  }
  Ok(ProviderRecord {
    id: record_id(zone_id, record.id()),
    key: key.clone(),
    address: address.into(),
    ttl: record.ttl(),
    settings,
  })
}

/// Parse `proxied` as `true`/`false`, and check `comment` against the Free-plan
/// length limit and single-line rule.
pub(super) fn parse_setting(key: &str, raw: &str) -> Result<SettingValue, ProviderError> {
  let invalid = |detail: String| ProviderError::InvalidSetting {
    key: key.to_string(),
    detail,
  };
  match key {
    "proxied" => raw
      .parse()
      .map(SettingValue::Bool)
      .map_err(|_| invalid(format!("expected true or false, got {raw:?}"))),
    "comment" if raw.chars().count() > COMMENT_LIMIT => Err(invalid(format!(
      "at most {COMMENT_LIMIT} characters, the limit of Cloudflare's Free plan (paid plans allow 500), got {}; to keep a longer comment, do not declare it here and manage it in Cloudflare",
      raw.chars().count()
    ))),
    "comment" if raw.contains(['\n', '\r']) => Err(invalid(
      "Cloudflare does not accept a line break in a comment".into(),
    )),
    "comment" => Ok(SettingValue::Text(raw.to_string())),
    _ => Err(invalid(format!(
      "not a setting of provider cloudflare, got {raw:?}"
    ))),
  }
}

/// Accept 1 ("automatic") or 60 to 86400 seconds.
pub(super) fn validate_ttl(ttl: u32) -> Result<(), ProviderError> {
  if ttl == 1 || (60..=86400).contains(&ttl) {
    Ok(())
  } else {
    Err(ProviderError::InvalidSetting {
      key: "ttl".into(),
      detail: format!(
        "Cloudflare accepts 1 (automatic) or 60 to 86400 seconds, not {ttl}; 30 to 59 need an Enterprise plan, which this application does not support"
      ),
    })
  }
}

/// Insert Cloudflare JSON fields for a record's settings into `body`.
///
/// `None` represents [`SettingChange::Remove`] and serializes as JSON `null`,
/// which removes the field at Cloudflare; an empty comment string is rejected.
fn settings_json<'a>(
  settings: impl Iterator<Item = (&'a str, Option<&'a SettingValue>)>,
  body: &mut serde_json::Map<String, Value>,
) -> Result<(), ProviderError> {
  for (key, value) in settings {
    let json = match (key, value) {
      ("proxied", Some(SettingValue::Bool(value))) => Value::Bool(*value),
      ("comment", Some(SettingValue::Text(text))) if !text.is_empty() => {
        Value::String(text.clone())
      }
      ("comment", None) => Value::Null,
      (key, value) => {
        return Err(ProviderError::InvalidSetting {
          key: key.to_string(),
          detail: format!("Cloudflare cannot set {key} to {value:?}"),
        });
      }
    };
    body.insert(key.to_string(), json);
  }
  Ok(())
}

/// Build the JSON payload for creating a Cloudflare A record.
pub(super) fn create_body(record: &NewRecord) -> Result<Value, ProviderError> {
  if !record.address.is_ipv4() || record.key.ip_version() != 4 {
    return Err(ProviderError::InvalidRequest {
      detail: format!(
        "Cloudflare writes support IPv4 (A records) only: {}",
        record.key.name()
      ),
    });
  }
  let mut body = serde_json::Map::new();
  body.insert("type".into(), "A".into());
  body.insert("name".into(), record.key.name().into());
  body.insert("content".into(), record.address.to_string().into());
  if let Some(ttl) = record.ttl {
    body.insert("ttl".into(), ttl.into());
  }
  settings_json(
    record
      .settings
      .iter()
      .map(|(key, value)| (key.as_str(), Some(value))),
    &mut body,
  )?;
  Ok(Value::Object(body))
}

/// Build the JSON field map for patching a Cloudflare A record.
pub(super) fn patch_body(
  change: &RecordChange,
) -> Result<serde_json::Map<String, Value>, ProviderError> {
  let mut body = serde_json::Map::new();
  if let Some(address) = change.address {
    if !address.is_ipv4() {
      return Err(ProviderError::InvalidRequest {
        detail: "Cloudflare writes support IPv4 (A records) only".into(),
      });
    }
    body.insert("content".into(), address.to_string().into());
  }
  if let Some(ttl) = change.ttl {
    body.insert("ttl".into(), ttl.into());
  }
  settings_json(
    change.settings.iter().map(|(key, change)| {
      (
        key.as_str(),
        match change {
          SettingChange::Set(value) => Some(value),
          SettingChange::Remove => None,
        },
      )
    }),
    &mut body,
  )?;
  Ok(body)
}
