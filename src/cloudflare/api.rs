use crate::SurrealId;
use reqwest::{IntoUrl, Method, Response};
use serde::de::Error;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::io::{ErrorKind, Write};
use surrealdb::RecordId;

pub trait CloudflareResult {}
impl CloudflareResult for CFRecordResponse {}
impl CloudflareResult for CFZonesResponse {}

#[derive(Deserialize, Debug)]
pub struct CFResponse<R: CloudflareResult> {
  errors: Vec<String>,
  messages: Vec<String>,
  success: bool,
  result_info: CFPaginationInfo,
  result: Vec<R>,
}

impl<R: CloudflareResult> CFResponse<R> {
  pub fn errors(&self) -> &[String] {
    &self.errors
  }
  pub fn messages(&self) -> &[String] {
    &self.messages
  }
  pub fn success(&self) -> bool {
    self.success
  }
  pub fn result_info(&self) -> &CFPaginationInfo {
    &self.result_info
  }
}

impl CFResponse<CFRecordResponse> {
  pub fn result(&self) -> &[CFRecordResponse] {
    &self.result
  }
}

impl CFResponse<CFZonesResponse> {
  pub fn result(&self) -> &[CFZonesResponse] {
    &self.result
  }
}

#[derive(Deserialize, Debug)]
pub struct CFPaginationInfo {
  count: u32,
  pub page: u32,
  pub per_page: u32,
  total_count: u32,
  pub total_pages: u32,
}

#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct CFZonesResponse {
  id: String,
  name: String,
}

impl CFZonesResponse {
  pub fn id(&self) -> &str {
    &self.id
  }
  pub fn name(&self) -> &str {
    &self.name
  }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct CFRecordResponse {
  created_on: String, // (format: date-time)
  meta: HashMap<String, Value>,
  modified_on: String, //(format: date-time)
  proxiable: bool,
  comment_modified_on: Option<String>, // (format: date-time)
  tags_modified_on: Option<String>,    // (format: date-time)
  // #[serde(flatten)]
  // record: CFRecord
  id: String,
  content: String,
  name: String,
  proxied: bool,
  #[serde(default)]
  tags: Vec<String>,
  ttl: u32,
  // #[serde(rename = "type")]
  r#type: String,
}

/*
// Trying to fix
// Error: Db(Serialization("untagged and internally tagged enums do not support enum input"))

#[derive(Deserialize, Serialize, Debug, Clone)]
#[serde(untagged)]
pub enum CFRecordIdVar {
    RecordId(RecordId),
    String(String),
}

#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct CFRecordId {
    id: CFRecordIdVar,
}

impl From<String> for CFRecordId {
    fn from(value: String) -> Self {
        Self { id: CFRecordIdVar::String(value) }
    }
}

impl From<&CFRecordId> for RecordId {
    fn from(value: &CFRecordId) -> Self {
        match &value.id {
            CFRecordIdVar::RecordId(r) => r.clone(),
            CFRecordIdVar::String(s) => RecordId::from((CFRecord::TABLE_NAME, s.clone())),
        }
    }
}

*/

#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct CFRecord {
  // Vedere cosa è optional
  // #[serde(deserialize_with = "string_or_thing_to_record_id_cfrecord")]  // No way: you can't deserialize from two types to one without using untagged enums
  id: RecordId,
  cf_id: String,
  content: String,
  name: String,
  proxied: bool,
  #[serde(default)]
  tags: Vec<String>,
  #[serde(default)]
  ttl: u32,
  // #[serde(rename = "type")]
  r#type: String,
}

impl CFRecord {
  pub fn id(&self) -> RecordId {
    RecordId::from((CFRecord::TABLE_NAME, self.name.clone()))
  }
  pub fn r#type(&self) -> &str {
    &self.r#type
  }
  pub fn content(&self) -> &str {
    &self.content
  }
  pub fn is_in_zone(&self, zone: &str) -> bool {
    (&self.content).ends_with(zone)
  }
  pub fn zone_for_record<'z>(&self, zones: &'z [&str]) -> Option<&&'z str> {
    zones.into_iter().find(|zone| self.is_in_zone(zone))
  }
}

impl From<CFRecordResponse> for CFRecord {
  fn from(value: CFRecordResponse) -> Self {
    let CFRecordResponse {
      created_on,
      meta,
      modified_on,
      proxiable,
      comment_modified_on,
      tags_modified_on,
      id,
      content,
      name,
      proxied,
      tags,
      ttl,
      r#type,
    } = value;

    CFRecord {
      id: RecordId::from((CFRecord::TABLE_NAME, &name)),
      cf_id: id,
      content,
      name,
      proxied,
      tags,
      ttl,
      r#type,
    }
  }
}

impl crate::SurrealId for CFRecord {
  const TABLE_NAME: &'static str = "records";
}
