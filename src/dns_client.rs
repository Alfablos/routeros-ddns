use std::fmt::{Display, Formatter};
use async_trait::async_trait;
use crate::ddns::model::{IPAddress, Subdomain};
use crate::ddns::ToDNSRecord;
use crate::error::DNSClientError;

#[async_trait]
pub trait DNSClient {
  // fn ensure(&self, record: &DNSRecord) -> Result<(), DNSClientError>;
  // fn ensure_list(&self, list: &[DNSRecord]) -> Result<(), DNSClientError>;
  async fn to_records(
    &self,
    subdomains: &[Subdomain],
  ) -> Result<Vec<Box<dyn ToDNSRecord + Send>>, DNSClientError>;
  async fn create(
    &self,
    subdomains: &[(Subdomain, IPAddress)],
  ) -> Result<Vec<Box<dyn ToDNSRecord + Send>>, DNSClientError>;
}

