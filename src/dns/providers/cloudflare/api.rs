use crate::dns::ToDNSRecord;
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
  #[serde(default)]
  tags: Vec<String>,
  ttl: Option<u32>,
  r#type: String,
}

impl ToDNSRecord for CFRecordResponse {
  fn id(&self) -> &str {
    &self.id
  }

  fn name(&self) -> &str {
    &self.name
  }

  fn content(&self) -> &str {
    &self.content
  }

  fn tags(&self) -> &Vec<String> {
    &self.tags
  }

  fn ttl(&self) -> Option<u32> {
    self.ttl
  }

  fn proxied(&self) -> &Option<bool> {
    &self.proxied
  }

  fn r#type(&self) -> &String {
    &self.r#type
  }

  fn comment(&self) -> Option<&String> {
    self.comment.as_ref()
  }
}
