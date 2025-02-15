use std::collections::HashMap;
use std::io::{ErrorKind, Write};
use reqwest::{IntoUrl, Method, Response};
use serde::{Serialize, Deserialize, Deserializer};
use serde_json::Value;
use serde::de::Error;
use surrealdb::RecordId;
use crate::SurrealId;


#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(untagged)]
pub enum CloudflareResult {
    RecordResponse(Vec<CFRecordResponse>),
    ZonesResponse(Vec<CFZonesResponse>)
}

#[derive(Deserialize, Debug)]
pub struct CFResponse {
    errors: Vec<String>,
    messages: Vec<String>,
    success: bool,
    pub result_info: CFPaginationInfo,
    result: CloudflareResult
}

impl CFResponse {
    pub fn result(&self) -> &CloudflareResult {
        &self.result
    }
}

impl CFResponse {
    pub fn get_result(&self) -> &CloudflareResult {
        &self.result
    }
    pub fn errors(&self) -> &[String] {
        &self.errors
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
    name: String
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
    tags_modified_on: Option<String>, // (format: date-time)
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
    r#type: String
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
pub struct CFRecord { // Vedere cosa è optional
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
    r#type: String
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
}

impl From<CFRecordResponse> for CFRecord {
    fn from(value: CFRecordResponse) -> Self {
        let CFRecordResponse { created_on, meta, modified_on, proxiable, comment_modified_on, tags_modified_on, id, content, name, proxied, tags, ttl, r#type } = value;

        CFRecord {
            id: RecordId::from((CFRecord::TABLE_NAME, &name)),
            cf_id: id,
            content,
            name,
            proxied ,
            tags,
            ttl,
            r#type,
        }
    }
}


impl crate::SurrealId for CFRecord {
    const TABLE_NAME: &'static str = "records";
}


