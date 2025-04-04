use crate::db::SurrealId;
use reqwest::{IntoUrl, Method, Response};
use serde::de::Error;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::io::{ErrorKind, Write};
use surrealdb::RecordId;

use crate::ddns::{model::DNSRecord, CanResolveTo, ToDNSRecord};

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
  comment: Option<String>,
  name: String,
  proxied: Option<bool>,
  #[serde(default)]
  tags: Vec<String>,
  ttl: u32,
  r#type: String,
}

impl CFRecordResponse {
  pub fn id(&self) -> &str {
    &self.id
  }
  pub fn r#type(&self) -> &str {
    &self.r#type
  }
  pub fn name(&self) -> &str { &self.name }
  pub fn tags(&self) -> &Vec<String> { &self.tags }
  pub fn ttl(&self) -> u32 { self.ttl }
}

impl ToDNSRecord for CFRecordResponse {
  fn id(&self) -> &str {
    &self.id
  }

  fn name(&self) -> &str {
    &self.name
  }

  fn tags(&self) -> &Vec<String> {
    &self.tags
  }

  fn ttl(&self) -> u32 {
    self.ttl
  }
}

impl From<CFRecordResponse> for DNSRecord {
  fn from(resp: CFRecordResponse) -> Self {
    let CFRecordResponse {
      created_on,
      meta,
      modified_on,
      proxiable,
      comment_modified_on,
      tags_modified_on,
      id,
      content,
      comment,
      name,
      proxied,
      tags,
      ttl,
      r#type,
    } = resp;
    DNSRecord {
      id: RecordId::from((DNSRecord::TABLE_NAME, name.as_str())),
      server_id: id,
      content,
      comment,
      name,
      proxied,
      tags,
      ttl,
      r#type,
      no_delete: true
    }
  }
}

// #[derive(Serialize)]
// pub struct CFRecordRequest {
//   id: String,
//   content: String,
//   comment: Option<String>,
//   name: String,
//   proxied: Option<bool>,
//   #[serde(default)]
//   tags: Vec<String>,
//   #[serde(default)]
//   ttl: u32,
//   r#type: String,
// }
//
// // Records are read from the database and the Cloudflare client must know how to turn them (generic entities) into a proper
// impl From<DNSRecord> for CFRecordRequest {
//   fn from(record: DNSRecord) -> Self {
//     let DNSRecord { id, server_id, content, comment, name, proxied, tags, ttl, r#type } = record;
//     Self {
//       id: server_id,
//       content,
//       comment,
//       name,
//       proxied,
//       tags,
//       ttl,
//       r#type,
//     }
//   }
// }

// TODO: Treat CFRecord as CFRecordResponse? Do I need the response fields?
#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct CFRecord {
  // #[serde(deserialize_with = "string_or_thing_to_record_id_cfrecord")]  // No way: you can't deserialize from two types to one without using untagged enums (which surreal can't use due to a serde issue)
  id: RecordId,
  cf_id: String,
  content: String,
  comment: Option<String>,
  name: String,
  proxied: Option<bool>,
  #[serde(default)]
  tags: Vec<String>,
  #[serde(default)]
  ttl: u32,
  r#type: String,
}

impl CFRecord {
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

impl CanResolveTo for CFRecord {
  fn enity_dns_name(&self) -> &str {
    &self.name
  }

  fn table(&self) -> &str {
    &self.id.table()
  }
}

impl From<CFRecordResponse> for CFRecord {
  fn from(value: CFRecordResponse) -> Self {
    let CFRecordResponse {
      id,
      content,
      comment,
      name,
      proxied,
      tags,
      ttl,
      r#type,
      ..
    } = value;

    CFRecord {
      id: RecordId::from((CFRecord::TABLE_NAME, &name)),
      cf_id: id,
      content,
      comment,
      name,
      proxied,
      tags,
      ttl,
      r#type,
    }
  }
}

impl crate::db::SurrealId for CFRecord {
  const TABLE_NAME: &'static str = "records";
  fn id(&self) -> &RecordId {
    &self.id
  }
}
