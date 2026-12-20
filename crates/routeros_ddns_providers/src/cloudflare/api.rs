use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
pub(super) struct CFResponse<R> {
  pub success: bool,
  #[serde(default)]
  pub errors: Vec<Value>,
  pub result: Option<Vec<R>>,
  pub result_info: Option<CFPaginationInfo>,
}

#[derive(Deserialize)]
pub(super) struct CFPaginationInfo {
  pub page: u32,
  pub total_pages: u32,
}

#[derive(Deserialize)]
pub(super) struct CFZone {
  pub id: String,
  pub name: String,
}

#[derive(Deserialize)]
pub(super) struct CFRecordResponse {
  id: String,
  content: String,
  comment: Option<String>,
  name: String,
  proxied: Option<bool>,
  ttl: Option<u32>,
  r#type: String,
}

/// Accessors used by the client; the fields stay private to this module.
impl CFRecordResponse {
  pub(super) fn id(&self) -> &str {
    &self.id
  }

  pub(super) fn name(&self) -> &str {
    &self.name
  }

  pub(super) fn content(&self) -> &str {
    &self.content
  }

  pub(super) fn ttl(&self) -> Option<u32> {
    self.ttl
  }

  pub(super) fn proxied(&self) -> &Option<bool> {
    &self.proxied
  }

  pub(super) fn r#type(&self) -> &String {
    &self.r#type
  }

  pub(super) fn comment(&self) -> Option<&String> {
    self.comment.as_ref()
  }
}

/// Envelope of a response whose `result` is one object, not a list.
#[derive(Deserialize)]
pub(super) struct CFSingleResponse<R> {
  pub success: bool,
  #[serde(default)]
  pub errors: Vec<Value>,
  pub result: Option<R>,
}

/// `result` of `POST /zones/{zone_id}/dns_records/batch`, one list per operation kind.
///
/// Cloudflare sends `null` for a kind the batch did not use (for example
/// `"deletes": null` in a batch of creates), so `null` and a missing field both
/// mean an empty list.
#[derive(Deserialize)]
pub(super) struct CFBatchResult {
  #[serde(default, deserialize_with = "null_as_empty")]
  pub deletes: Vec<CFDeleted>,
  #[serde(default, deserialize_with = "null_as_empty")]
  pub patches: Vec<CFRecordResponse>,
  #[serde(default, deserialize_with = "null_as_empty")]
  pub posts: Vec<CFRecordResponse>,
}

/// A list that Cloudflare may send as `null`.
fn null_as_empty<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
  D: serde::Deserializer<'de>,
  T: Deserialize<'de>,
{
  Ok(Option::<Vec<T>>::deserialize(deserializer)?.unwrap_or_default())
}

/// A deleted record in a batch result; only the identifier is used.
#[derive(Deserialize)]
pub(super) struct CFDeleted {
  #[allow(dead_code)] // Present in Cloudflare's response; outcomes need no field.
  pub id: Option<String>,
}
