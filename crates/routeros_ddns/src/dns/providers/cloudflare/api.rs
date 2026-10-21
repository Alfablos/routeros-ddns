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
