//! Cloudflare GET-only observations with per-read zone discovery.
//!
//! Authentication is either one global email/API-key header set or normalized
//! zone-to-bearer-token mappings, never both. Token selection uses the longest
//! label-boundary suffix covering each requested name; there is no credential
//! fallback when that token lacks access or its zone cannot be discovered.
//! Zone discovery is deferred until reads so temporary visibility failures become
//! observations that polling can retry, not construction-time cached absence.
//!
//! See [provider-read lifecycle](../../../../../../architecture.html#provider-reads)
//! and [transport limits](../../../../../../operator-guide.html#transport-security).

use super::CLOUDFLARE_BASEURL;
use super::api::{CFRecordResponse, CFResponse, CFZone};
use super::auth::{CloudflareAuth, name_in_zone};
use crate::ddns::Subdomain;
use crate::dns::{DNSClient, DNSClientError, DNSProviderError, Result, ToDNSRecord};
use crate::validators;
use async_trait::async_trait;
use config::{Config, ConfigError};
use reqwest::header::HeaderMap;
use reqwest::{Client, Method, Url};
use serde::de::DeserializeOwned;
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::time::Duration;

/// Read-only HTTP client; credentials remain in sensitive authentication headers.
pub(crate) struct CloudFlareClient {
  inner: Client,
  auth: CloudflareAuth,
  zones_url: Url,
}

impl CloudFlareClient {
  /// Validates auth and endpoint locally, without network discovery.
  ///
  /// The endpoint defaults to Cloudflare's API base. HTTP(S) with a host is accepted;
  /// URL credentials, query and fragment are rejected. A custom path is preserved.
  /// Redirects are disabled and each request has a 30-second timeout. There is no
  /// dedicated retry/backoff/rate limiter or special 429 handling; polling owns the
  /// next attempt. Endpoint validation is not a host allowlist. An HTTP endpoint
  /// requires the explicit permission checked by [`crate::configuration::provider_plain_http`].
  pub(crate) fn from_config(config: &Config) -> std::result::Result<Self, DNSProviderError> {
    let auth = CloudflareAuth::from_config(config)?;
    let endpoint = match config.get_string("dns.endpoint") {
      Ok(endpoint) => endpoint,
      Err(ConfigError::NotFound(_)) => CLOUDFLARE_BASEURL.into(),
      Err(_) => {
        return Err(Self::build_error(
          "dns.endpoint must be an HTTP(S) base URL",
        ));
      }
    };
    let endpoint =
      Url::parse(&endpoint).map_err(|_| Self::build_error("Invalid dns.endpoint URL"))?;
    if !matches!(endpoint.scheme(), "https" | "http")
      || endpoint.host_str().is_none()
      || !endpoint.username().is_empty()
      || endpoint.password().is_some()
      || endpoint.query().is_some()
      || endpoint.fragment().is_some()
    {
      return Err(Self::build_error(
        "dns.endpoint must be an HTTP(S) base URL without credentials, query, or fragment",
      ));
    }
    // Refuse plain HTTP before this client can send credentials.
    crate::configuration::provider_plain_http(config).map_err(|error| {
      DNSProviderError::ClientBuildError {
        provider: "cloudflare".into(),
        error: DNSClientError::ParseError(error.to_string()),
      }
    })?;
    let base = format!("{}/", endpoint.as_str().trim_end_matches('/'));
    let zones_url = Url::parse(&base)
      .and_then(|url| url.join("zones"))
      .map_err(|_| Self::build_error("Invalid dns.endpoint base path"))?;
    let inner = Client::builder()
      .redirect(reqwest::redirect::Policy::none())
      .timeout(Duration::from_secs(30))
      .build()
      .map_err(|error| DNSProviderError::ClientBuildError {
        provider: "cloudflare".into(),
        error: DNSClientError::HTTPClientError(error.without_url()),
      })?;
    Ok(Self {
      inner,
      auth,
      zones_url,
    })
  }

  /// Keep configuration diagnostics static so malformed secret-bearing input is
  /// not echoed through a URL parser's error text.
  fn build_error(message: &str) -> DNSProviderError {
    DNSProviderError::ClientBuildError {
      provider: "cloudflare".into(),
      error: DNSClientError::ParseError(message.into()),
    }
  }

  /// Collect every page or fail the whole read; partial pages cannot prove absence.
  ///
  /// Sends GET with page/per_page=50. Requires successful HTTP status, valid JSON,
  /// success=true, no API errors, a result list and pagination metadata. Returned
  /// page numbers and total-page counts must agree across the read; an empty
  /// zero-page result is allowed. Network errors omit URLs, JSON errors omit bodies,
  /// and API diagnostics expose numeric codes only, not echoed credential text.
  async fn paginate<R: DeserializeOwned>(&self, url: Url, headers: &HeaderMap) -> Result<Vec<R>> {
    let mut page = 1;
    let mut total_pages = None;
    let mut results = Vec::new();
    loop {
      // There is intentionally no general-purpose request method or mutation body.
      let response = self
        .inner
        .get(url.clone())
        .headers(headers.clone())
        .query(&[("page", page), ("per_page", 50)])
        .send()
        .await
        .map_err(|error| DNSClientError::HTTPClientError(error.without_url()))?;
      if !response.status().is_success() {
        return Err(DNSClientError::BadStatusCode {
          method: Method::GET,
          url: url.to_string(),
          status_code: response.status(),
        });
      }
      let response = response.json::<CFResponse<R>>().await.map_err(|_| {
        DNSClientError::UnexpectedResponse("Invalid Cloudflare response JSON".into())
      })?;
      if !response.success || !response.errors.is_empty() {
        // Error bodies can echo submitted credentials. Numeric API codes are safe to report.
        let mut errors: Vec<String> = response
          .errors
          .iter()
          .map(
            |error| match error.get("code").and_then(serde_json::Value::as_u64) {
              Some(code) => format!("Cloudflare API error {code}"),
              None => "Cloudflare reported an error without a numeric code".into(),
            },
          )
          .collect();
        if errors.is_empty() {
          errors.push("Cloudflare reported success=false without error details".into());
        }
        return Err(DNSClientError::ErrorsInResponse {
          method: Method::GET,
          url: url.to_string(),
          errors,
        });
      }
      let result = response.result.ok_or_else(|| {
        DNSClientError::UnexpectedResponse("Cloudflare response has no result list".into())
      })?;
      let info = response.result_info.ok_or_else(|| {
        DNSClientError::UnexpectedResponse("Cloudflare response has no pagination metadata".into())
      })?;
      if info.page != page
        || (info.total_pages == 0 && !result.is_empty())
        || (info.total_pages > 0 && info.total_pages < page)
        || total_pages.is_some_and(|total| total != info.total_pages)
      {
        return Err(DNSClientError::UnexpectedResponse(
          "Cloudflare returned inconsistent pagination metadata".into(),
        ));
      }
      results.extend(result);
      total_pages = Some(info.total_pages);
      if page >= info.total_pages {
        return Ok(results);
      }
      page += 1;
    }
  }
}

#[async_trait]
impl DNSClient for CloudFlareClient {
  /// Deduplicates normalized requested names and groups them by selected credentials.
  ///
  /// Global credentials discover visible zones and choose the longest covering
  /// suffix. Tokens discover their exact configured zone only; duplicate zone names,
  /// invalid zone names or empty IDs fail. Each name then reads all exact-name A
  /// record pages. Server-side filters are rechecked locally, and matching records
  /// require nonempty IDs and valid IPv4 content. Multiple valid matches are retained
  /// for the controller to classify as ambiguous, rather than choosing one here.
  /// A failure in any group/name rejects this call's complete result.
  async fn to_records(&self, subdomains: &[Subdomain]) -> Result<Vec<Box<dyn ToDNSRecord + Send>>> {
    let mut groups: BTreeMap<Option<&str>, (&HeaderMap, BTreeSet<String>)> = BTreeMap::new();
    for subdomain in subdomains {
      let name = subdomain.name().trim_end_matches('.').to_ascii_lowercase();
      let (zone, headers) = self.auth.for_name(&name)?;
      groups
        .entry(zone)
        .or_insert_with(|| (headers, BTreeSet::new()))
        .1
        .insert(name);
    }

    let mut records: Vec<Box<dyn ToDNSRecord + Send>> = Vec::with_capacity(subdomains.len());
    for (token_zone, (headers, names)) in groups {
      // Resolve zones on each read, never during construction. Failed discovery is retried
      // by the next polling cycle, including tokens for zones not yet available.
      let mut zones_url = self.zones_url.clone();
      if let Some(zone) = token_zone {
        zones_url.query_pairs_mut().append_pair("name", zone);
      }
      let mut zones: Vec<CFZone> = self.paginate(zones_url, headers).await?;
      for zone in &mut zones {
        zone.name = validators::domains::normalize_domain(&zone.name).map_err(|_| {
          DNSClientError::UnexpectedResponse("Cloudflare returned an invalid zone name".into())
        })?;
        if zone.id.is_empty() {
          return Err(DNSClientError::UnexpectedResponse(
            "Cloudflare returned an empty zone ID".into(),
          ));
        }
      }
      for name in names {
        let zone = zones
          .iter()
          .filter(|zone| token_zone.is_none_or(|configured| configured == zone.name))
          .filter(|zone| name_in_zone(&name, &zone.name))
          .max_by_key(|zone| zone.name.len())
          .ok_or_else(|| DNSClientError::ZoneNotFound(name.clone()))?;
        if zones
          .iter()
          .filter(|candidate| candidate.name == zone.name)
          .count()
          != 1
        {
          return Err(DNSClientError::UnexpectedResponse(format!(
            "Ambiguous Cloudflare zone for {name}"
          )));
        }
        let mut url = self.zones_url.clone();
        url
          .path_segments_mut()
          .map_err(|_| DNSClientError::ParseError("Invalid Cloudflare zones URL".into()))?
          .push(&zone.id)
          .push("dns_records");
        url
          .query_pairs_mut()
          .append_pair("name.exact", &name)
          .append_pair("type", "A")
          .append_pair("match", "all");
        let found: Vec<CFRecordResponse> = self.paginate(url, headers).await?;
        for record in found {
          if record.r#type() != "A"
            || !record
              .name()
              .trim_end_matches('.')
              .eq_ignore_ascii_case(&name)
          {
            continue;
          }
          if record.id().is_empty() || record.content().parse::<Ipv4Addr>().is_err() {
            return Err(DNSClientError::UnexpectedResponse(format!(
              "Invalid Cloudflare A record for {name}"
            )));
          }
          records.push(Box::new(record));
        }
      }
    }
    Ok(records)
  }
}
