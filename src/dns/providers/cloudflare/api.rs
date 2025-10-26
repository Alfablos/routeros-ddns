use crate::db::SurrealId;
use reqwest::{IntoUrl, Method, Response};
use serde::de::Error;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::io::{ErrorKind, Write};
use surrealdb::RecordId;

use crate::ddns::{CanResolveTo, Subdomain};

use crate::dns::{DNSRecord, ToDNSRecord};

pub trait CloudflareResult {}
impl CloudflareResult for CFRecordResponse {}
impl CloudflareResult for CFZonesResponse {}

#[derive(Deserialize, Debug)]
pub struct CFBatchResponse<R: CloudflareResult> {
  #[serde(default)]
  errors: Vec<String>,
  #[serde(default)]
  messages: Vec<String>,
  success: bool,
  result: CFBatchResponseFields<R>,
}

impl<R: CloudflareResult> CFBatchResponse<R> {
  pub fn errors(&self) -> &[String] {
    &self.errors
  }
  pub fn messages(&self) -> &[String] {
    &self.messages
  }
  pub fn success(&self) -> bool {
    self.success
  }
  pub fn result(&self) -> &CFBatchResponseFields<R> {
    &self.result
  }
}

#[derive(Deserialize, Debug)]
// Need to use option here since serde(defalt) needs R to implement Default, which makes no sense in case of DNS records
pub struct CFBatchResponseFields<R: CloudflareResult> {
  deletes: Option<Vec<R>>,
  patches: Option<Vec<R>>,
  puts: Option<Vec<R>>,
  posts: Option<Vec<R>>,
}

impl<R: CloudflareResult> CFBatchResponseFields<R> {
  pub fn deletes(&self) -> Option<&Vec<R>> {
    self.deletes.as_ref()
  }
  pub fn patches(&self) -> Option<&Vec<R>> {
    self.patches.as_ref()
  }
  pub fn puts(&self) -> Option<&Vec<R>> {
    self.puts.as_ref()
  }
  pub fn posts(&self) -> Option<&Vec<R>> {
    self.posts.as_ref()
  }
}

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
  ttl: Option<u32>,
  r#type: String,
}

impl CFRecordResponse {
  pub fn id(&self) -> &str {
    &self.id
  }
  pub fn r#type(&self) -> &str {
    &self.r#type
  }
  pub fn name(&self) -> &str {
    &self.name
  }
  pub fn tags(&self) -> &Vec<String> {
    &self.tags
  }
  pub fn ttl(&self) -> Option<u32> {
    self.ttl
  }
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

  fn table(&self) -> &'static str {
    "records"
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
      id: RecordId::from(("records", name.as_str())),
      server_id: id,
      content,
      comment,
      name,
      proxied,
      tags,
      ttl,
      r#type,
      no_delete: true,
    }
  }
}

// for both create and update
#[derive(Serialize)]
pub struct CFRecordRequest {
  pub id: Option<String>,
  pub content: String,
  pub comment: Option<String>,
  pub name: String,
  pub proxied: Option<bool>,
  #[serde(default)]
  pub tags: Vec<String>,
  #[serde(default)]
  pub ttl: u32,
  pub r#type: String,
}
